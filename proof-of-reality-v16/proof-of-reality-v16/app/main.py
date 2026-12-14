import html
import ipaddress
import json
import os
import re
import secrets
import socket
import urllib.parse
import urllib.request
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel

from app.anchoring import build_anchor_payload, publish_to_github_transparency_log
from app.crypto import (
    build_manifest,
    compute_sha256,
    load_or_create_keypair,
    sign_manifest,
    verify_manifest_signature,
)
from app.db import (
    consume_challenge,
    create_challenge,
    find_by_proof_id,
    find_by_sha256,
    find_closest_audio,
    find_closest_perceptual,
    get_all_leaf_hashes,
    init_db,
    insert_anchor,
    insert_api_key,
    insert_pilot_request,
    insert_proof_with_leaf,
    list_anchors,
    list_api_keys_summary,
    list_pilot_requests,
    update_api_key_webhook,
    validate_and_track_api_key,
)
from app.merkle import (
    build_inclusion_proof,
    compute_merkle_root,
    hash_leaf,
    verify_inclusion_proof,
)
from app.perceptual import (
    compute_color_histogram_fp,
    compute_image_dhash256,
    detect_c2pa_hardware_marker,
    inspect_media_forensics,
    scan_ai_metadata,
    similarity_percent,
)

ENV_BASE_URL = os.getenv("POR_BASE_URL", "").strip().rstrip("/")
MAX_HAMMING_DISTANCE = int(os.getenv("POR_MAX_HAMMING_DISTANCE", "14"))
MAX_COLOR_DISTANCE = int(os.getenv("POR_MAX_COLOR_DISTANCE", "18"))
MAX_AUDIO_DISTANCE = int(os.getenv("POR_MAX_AUDIO_DISTANCE", "8"))
STATIC_INDEX = Path(__file__).parent / "static" / "index.html"

VIRTUAL_CAMERA_KEYWORDS = ("obs", "virtual", "snap camera", "manycam", "droidcam", "camtwist", "xsplit")


def resolve_base_url(request: Request) -> str:
    return ENV_BASE_URL or str(request.base_url).rstrip("/")


def get_db_path() -> Path:
    return Path(
        os.getenv(
            "POR_DB_PATH",
            "/tmp/data/proofs.db" if os.getenv("VERCEL") else "data/proofs.db",
        )
    )


def get_key_path() -> Path:
    return Path(
        os.getenv(
            "POR_KEY_PATH",
            "/tmp/keys/server_ed25519.pem" if os.getenv("VERCEL") else "keys/server_ed25519.pem",
        )
    )


def _describe_trust_tier(tier: str) -> dict:
    if tier == "HARDWARE_PASSKEY_LIVE":
        return {
            "label": "HARDWARE PASSKEY + LIVE CAPTURE",
            "color": "#10b981",
            "bg": "rgba(16,185,129,0.16)",
            "explanation": "Captured live from physical camera/mic with a single-use server challenge and signed by device hardware passkey (FaceID / TouchID / TPM).",
        }
    if tier == "LIVE_CAMERA_CHALLENGE":
        return {
            "label": "LIVE CAPTURE (CHALLENGE VERIFIED)",
            "color": "#34d399",
            "bg": "rgba(52,211,153,0.15)",
            "explanation": "Captured live in-browser with a single-use server challenge. Higher trust than file upload, though no hardware passkey was attached.",
        }
    return {
        "label": "TIMESTAMPED FILE ONLY (ORIGIN UNVERIFIED)",
        "color": "#f59e0b",
        "bg": "rgba(245,158,11,0.15)",
        "explanation": "Proves this exact file existed at this timestamp and was not altered afterward. Does NOT prove the file was not AI-generated before upload.",
    }


class SignHashPayload(BaseModel):
    sha256_exact: str
    perceptual_hash: Optional[str] = None
    color_fingerprint: Optional[str] = None
    audio_fingerprint: Optional[str] = None
    media_kind: str = "image"
    filename: str = "private_local_file"
    mime_type: str = "application/octet-stream"
    byte_size: int = 0
    creator_note: Optional[str] = None
    capture_mode: str = "file_upload"
    challenge_id: Optional[str] = None
    camera_label: Optional[str] = None
    webauthn_credential_id: Optional[str] = None
    webauthn_signature_b64: Optional[str] = None
    ai_markers: Optional[list[str]] = None


class VerifyHashPayload(BaseModel):
    sha256_exact: str
    perceptual_hash: Optional[str] = None
    color_fingerprint: Optional[str] = None
    audio_fingerprint: Optional[str] = None
    ai_markers: Optional[list[str]] = None


class VerifyUrlPayload(BaseModel):
    url: str


class CreateApiKeyPayload(BaseModel):
    app_name: str
    owner_email: str
    webhook_url: str = ""


class WebhookRegisterPayload(BaseModel):
    webhook_url: str


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db(get_db_path())
    load_or_create_keypair(get_key_path())
    yield


app = FastAPI(
    title="Proof-of-Reality Enterprise & Forensic Pro",
    version="2.6.0",
    description="3-layer forensic media verification, live nonce capture, printable audit reports, webhooks & Merkle ledger.",
    lifespan=lifespan,
)


@app.get("/", response_class=HTMLResponse)
def home():
    return STATIC_INDEX.read_text(encoding="utf-8")


@app.get("/health")
def health():
    return {"status": "ok", "version": "2.6.0"}


@app.get("/v1/public-key")
def get_public_key():
    _, pubkey_b64 = load_or_create_keypair(get_key_path())
    return {"algorithm": "Ed25519", "signer_pubkey_b64": pubkey_b64}


@app.get("/v1/ledger/root")
def get_ledger_root():
    leaves = get_all_leaf_hashes(get_db_path())
    return {
        "total_proofs": len(leaves),
        "merkle_root": compute_merkle_root(leaves),
    }


@app.post("/v1/ledger/anchor")
def anchor_ledger_root():
    """Create a signed Merkle root checkpoint and publish to the GitHub Transparency Log if configured."""
    db_path = get_db_path()
    init_db(db_path)
    leaves = get_all_leaf_hashes(db_path)
    merkle_root = compute_merkle_root(leaves)
    total_proofs = len(leaves)

    private_key, pubkey_b64 = load_or_create_keypair(get_key_path())
    anchor_id = f"anc_{secrets.token_urlsafe(6)}"
    unsigned = {
        "anchor_id": anchor_id,
        "merkle_root": merkle_root,
        "total_proofs": total_proofs,
        "signer_pubkey_b64": pubkey_b64,
    }
    sig_b64 = sign_manifest(unsigned, private_key)
    payload = build_anchor_payload(anchor_id, merkle_root, total_proofs, pubkey_b64, sig_b64)

    ext_info = None
    ext_error = None
    try:
        ext_info = publish_to_github_transparency_log(payload)
    except Exception as exc:
        ext_error = str(exc)

    record = {
        "anchor_id": anchor_id,
        "merkle_root": merkle_root,
        "total_proofs": total_proofs,
        "anchor_type": ext_info["anchor_type"] if ext_info else "signed_local_checkpoint",
        "external_ref": ext_info["external_ref"] if ext_info else "",
        "external_url": ext_info["external_url"] if ext_info else "",
        "signature_b64": sig_b64,
        "anchored_at": payload["anchored_at"],
    }
    insert_anchor(record, db_path=db_path)
    if ext_error:
        record["external_warning"] = ext_error
    return record


@app.get("/v1/ledger/anchors")
def get_ledger_anchors():
    db_path = get_db_path()
    init_db(db_path)
    leaves = get_all_leaf_hashes(db_path)
    return {
        "current_total_proofs": len(leaves),
        "current_merkle_root": compute_merkle_root(leaves),
        "anchors": list_anchors(limit=25, db_path=db_path),
    }


@app.get("/transparency", response_class=HTMLResponse)
def transparency_page():
    db_path = get_db_path()
    init_db(db_path)
    leaves = get_all_leaf_hashes(db_path)
    current_root = compute_merkle_root(leaves)
    anchors = list_anchors(limit=25, db_path=db_path)
    _, pubkey_b64 = load_or_create_keypair(get_key_path())

    rows_html = ""
    for a in anchors:
        ext_link = (
            f'<a href="{html.escape(a["external_url"])}" target="_blank" style="color:#60a5fa;">View Public Commit</a>'
            if a.get("external_url")
            else "Local Signed Checkpoint"
        )
        rows_html += (
            f"<tr>"
            f"<td>{html.escape(a['anchored_at'])}</td>"
            f"<td style='font-family:monospace;'>{html.escape(a['merkle_root'][:18])}...</td>"
            f"<td>{a['total_proofs']}</td>"
            f"<td>{html.escape(a['anchor_type'])}</td>"
            f"<td>{ext_link}</td>"
            f"</tr>"
        )
    if not rows_html:
        rows_html = "<tr><td colspan='5' style='color:#8ea0b8;'>No anchors published yet. Click 'Anchor Current Root Now' above.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Proof of Reality — Public Transparency Log</title>
  <style>
    * {{ box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }}
    body {{ margin: 0; background: #0b0f17; color: #e6edf7; padding: 28px 16px; }}
    .wrap {{ max-width: 920px; margin: 0 auto; }}
    .card {{ background: #131a26; border: 1px solid #243044; border-radius: 14px; padding: 22px; margin-bottom: 20px; }}
    h1 {{ margin: 0 0 6px; font-size: 26px; }}
    p {{ color: #8ea0b8; font-size: 14px; margin: 0 0 16px; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-all; font-size: 13px; color: #a7f3d0; }}
    button, a.btn {{
      display: inline-block; padding: 10px 16px; border-radius: 8px; border: none;
      background: #10b981; color: #052e16; font-weight: 700; cursor: pointer; text-decoration: none; font-size: 14px;
    }}
    a.btn.dark {{ background: #1e293b; color: #e6edf7; margin-left: 8px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{ text-align: left; padding: 10px 8px; border-bottom: 1px solid #1e293b; }}
    th {{ color: #8ea0b8; font-weight: 600; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>Public Transparency &amp; Anchor Log</h1>
      <p>Every proof is hashed into this global Merkle Root. Anchoring publishes the root so history can never be rewritten.</p>
      <div style="margin-bottom:8px;"><strong>Total Proofs:</strong> {len(leaves)}</div>
      <div style="margin-bottom:8px;"><strong>Current Merkle Root:</strong> <span class="mono">{html.escape(current_root)}</span></div>
      <div style="margin-bottom:16px;"><strong>Server Ed25519 Public Key:</strong> <span class="mono">{html.escape(pubkey_b64)}</span></div>
      <button onclick="anchorNow()">Anchor Current Root Now</button>
      <a class="btn dark" href="/">Back to Capture &amp; Verify</a>
    </div>

    <div class="card">
      <h2 style="margin:0 0 12px; font-size:18px;">Published Anchor Checkpoints</h2>
      <div style="overflow-x:auto;">
        <table>
          <thead><tr><th>Timestamp (UTC)</th><th>Merkle Root</th><th>Proofs</th><th>Type</th><th>Public Proof</th></tr></thead>
          <tbody>{rows_html}</tbody>
        </table>
      </div>
    </div>
  </div>
  <script>
    async function anchorNow() {{
      const res = await fetch("/v1/ledger/anchor", {{ method: "POST" }});
      if (res.ok) {{
        location.reload();
      }} else {{
        alert("Could not create anchor.");
      }}
    }}
  </script>
</body>
</html>
"""


def _validate_webhook_url(url: str) -> str:
    clean = (url or "").strip()
    if clean and not (clean.startswith("https://") or clean.startswith("http://")):
        raise HTTPException(status_code=400, detail="Webhook URL must start with https:// or http://")
    return clean


def _track_optional_api_key(x_api_key: Optional[str]) -> Optional[dict]:
    if not x_api_key:
        return None
    db_path = get_db_path()
    info = validate_and_track_api_key(x_api_key.strip(), db_path=db_path)
    if not info:
        raise HTTPException(status_code=401, detail="Invalid X-API-Key.")
    return info


def _dispatch_webhook_alert(api_info: Optional[dict], result: dict) -> bool:
    if not api_info or not api_info.get("webhook_url"):
        return False
    status = result.get("status")
    if status not in ("AI_METADATA_DETECTED", "UNVERIFIED", "TAMPERED_RECORD"):
        return False

    event_name = {
        "AI_METADATA_DETECTED": "media.ai_metadata_detected",
        "UNVERIFIED": "media.unverified",
        "TAMPERED_RECORD": "media.tampered_record",
    }[status]

    payload = {
        "event": event_name,
        "app_name": api_info["app_name"],
        "key_id": api_info["key_id"],
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "verification": result,
    }
    try:
        req = urllib.request.Request(
            api_info["webhook_url"],
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": "ProofOfReality-Webhook/2.0"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=2.0):
            return True
    except Exception:
        return False




class PilotRequestPayload(BaseModel):
    contact_name: str
    company_name: str
    email: str
    use_case: str
    plan: str = "Starter Pilot ($0/mo)"


def _is_valid_admin_key(provided: Optional[str]) -> bool:
    if not provided:
        return False
    expected = (os.getenv("POR_ADMIN_KEY") or os.getenv("POR_PRIVATE_KEY_B64") or "").strip()
    if not expected:
        return False
    return secrets.compare_digest(provided.strip(), expected)


@app.post("/v1/pilot-request")
def submit_pilot_request(payload: PilotRequestPayload):
    if not payload.contact_name.strip() or not payload.company_name.strip() or "@" not in payload.email:
        raise HTTPException(status_code=400, detail="Please enter your name, company name, and a valid email.")
    db_path = get_db_path()
    init_db(db_path)
    req_id = f"plt_{secrets.token_urlsafe(6)}"
    created_at = datetime.now(timezone.utc).isoformat()
    clean_plan = payload.plan.strip() or "Starter Pilot ($0/mo)"
    insert_pilot_request(
        request_id=req_id,
        contact_name=payload.contact_name.strip(),
        company_name=payload.company_name.strip(),
        email=payload.email.strip(),
        use_case=payload.use_case.strip() or "General Business Pilot",
        created_at=created_at,
        plan=clean_plan,
        db_path=db_path,
    )
    return {
        "status": "RECEIVED",
        "request_id": req_id,
        "plan": clean_plan,
        "message": f"Thanks {payload.contact_name.strip()}! Your {clean_plan} request for {payload.company_name.strip()} has been saved.",
    }


@app.get("/v1/pilot-requests")
def get_pilot_requests(key: Optional[str] = None, x_admin_key: Optional[str] = Header(default=None)):
    if not _is_valid_admin_key(x_admin_key or key):
        raise HTTPException(status_code=401, detail="Invalid or missing admin key.")
    db_path = get_db_path()
    init_db(db_path)
    return {"requests": list_pilot_requests(limit=100, db_path=db_path)}


@app.get("/admin/leads", response_class=HTMLResponse)
def admin_leads_page(key: Optional[str] = None):
    unlocked = _is_valid_admin_key(key)
    rows_html = ""
    if unlocked:
        db_path = get_db_path()
        init_db(db_path)
        leads = list_pilot_requests(limit=100, db_path=db_path)
        for ld in leads:
            rows_html += (
                f"<tr>"
                f"<td><strong>{html.escape(ld['plan'])}</strong></td>"
                f"<td>{html.escape(ld['contact_name'])}</td>"
                f"<td>{html.escape(ld['company_name'])}</td>"
                f"<td><a href='mailto:{html.escape(ld['email'])}' style='color:#60a5fa;'>{html.escape(ld['email'])}</a></td>"
                f"<td>{html.escape(ld['use_case'])}</td>"
                f"<td style='font-size:12px;color:#8ea0b8;'>{html.escape(ld['created_at'][:19])}Z</td>"
                f"</tr>"
            )
        if not rows_html:
            rows_html = "<tr><td colspan='6' style='color:#8ea0b8;'>No pilot or plan requests yet.</td></tr>"

    auth_block = "" if unlocked else """
    <div class="card">
      <h1>Owner Leads Inbox</h1>
      <p>Enter your <code>POR_ADMIN_KEY</code> (or your <code>POR_PRIVATE_KEY_B64</code> from Vercel Environment Variables) to view customer pilot &amp; plan requests.</p>
      <form method="GET" action="/admin/leads" style="display:flex;gap:10px;flex-wrap:wrap;">
        <input type="password" name="key" placeholder="Paste admin key..." style="flex:1;min-width:220px;" required />
        <button type="submit">Unlock Leads</button>
      </form>
    </div>"""

    table_block = "" if not unlocked else f"""
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:14px;">
        <div>
          <h1 style="margin:0;">Customer Pilot &amp; Plan Requests</h1>
          <p style="margin:4px 0 0;">All businesses that clicked Starter, Pro (\$49), or Enterprise (\$149) and submitted their details.</p>
        </div>
        <a href="/developers" class="btn">Create API Key for Lead</a>
      </div>
      <div style="overflow-x:auto;">
        <table>
          <thead><tr><th>Selected Plan</th><th>Name</th><th>Company</th><th>Email</th><th>Use Case</th><th>Submitted (UTC)</th></tr></thead>
          <tbody>{rows_html}</tbody>
        </table>
      </div>
    </div>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Proof of Reality — Owner Leads Inbox</title>
  <style>
    * {{ box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }}
    body {{ margin: 0; background: #0b0f17; color: #e6edf7; padding: 28px 16px; }}
    .wrap {{ max-width: 980px; margin: 0 auto; }}
    .nav {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }}
    .nav a {{ color: #93c5fd; text-decoration: none; font-size: 14px; font-weight: 600; margin-left: 14px; }}
    .card {{ background: #131a26; border: 1px solid #243044; border-radius: 14px; padding: 22px; margin-bottom: 20px; }}
    h1 {{ font-size: 24px; margin: 0 0 8px; }}
    p {{ color: #8ea0b8; font-size: 14px; margin: 0 0 14px; }}
    input {{ padding: 10px 12px; background: #0b0f17; border: 1px solid #243044; border-radius: 8px; color: #e6edf7; }}
    button, a.btn {{ padding: 10px 16px; border: none; border-radius: 8px; background: #10b981; color: #052e16; font-weight: 700; cursor: pointer; text-decoration: none; font-size: 14px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{ text-align: left; padding: 10px 8px; border-bottom: 1px solid #1e293b; }}
    th {{ color: #8ea0b8; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="nav">
      <strong style="font-size:18px;">Proof of Reality &middot; Owner Admin</strong>
      <div><a href="/">Home</a><a href="/developers">Developer Portal</a></div>
    </div>
    {auth_block}
    {table_block}
  </div>
</body>
</html>"""


@app.post("/v1/keys/create")
def create_developer_api_key(payload: CreateApiKeyPayload):
    if not payload.app_name.strip() or "@" not in payload.owner_email:
        raise HTTPException(status_code=400, detail="Provide a valid app_name and owner_email.")
    clean_webhook = _validate_webhook_url(payload.webhook_url)
    db_path = get_db_path()
    init_db(db_path)

    raw_key = f"por_live_{secrets.token_urlsafe(24)}"
    key_hash = compute_sha256(raw_key.encode("utf-8"))
    key_id = f"key_{secrets.token_urlsafe(6)}"
    created_at = datetime.now(timezone.utc).isoformat()

    insert_api_key(
        key_id=key_id,
        key_prefix=raw_key[:16] + "...",
        key_hash=key_hash,
        app_name=payload.app_name.strip(),
        owner_email=payload.owner_email.strip(),
        created_at=created_at,
        webhook_url=clean_webhook,
        db_path=db_path,
    )
    return {
        "key_id": key_id,
        "api_key": raw_key,
        "app_name": payload.app_name.strip(),
        "webhook_url": clean_webhook,
        "note": "Save this API key now—for security, it cannot be displayed again.",
    }


@app.post("/v1/webhooks/register")
def register_webhook(payload: WebhookRegisterPayload, x_api_key: Optional[str] = Header(default=None)):
    if not x_api_key:
        raise HTTPException(status_code=401, detail="X-API-Key header is required.")
    clean_webhook = _validate_webhook_url(payload.webhook_url)
    db_path = get_db_path()
    init_db(db_path)
    updated = update_api_key_webhook(x_api_key.strip(), clean_webhook, db_path=db_path)
    if not updated:
        raise HTTPException(status_code=401, detail="Invalid X-API-Key.")
    return {"status": "UPDATED", **updated}


@app.get("/v1/keys/stats")
def get_api_key_stats():
    db_path = get_db_path()
    init_db(db_path)
    return {"keys": list_api_keys_summary(limit=25, db_path=db_path)}


@app.get("/embed/{proof_id}", response_class=HTMLResponse)
def embed_badge(proof_id: str, request: Request):
    db_path = get_db_path()
    init_db(db_path)
    record = find_by_proof_id(proof_id, db_path)
    if not record:
        return HTMLResponse(
            "<div style='font-family:sans-serif;padding:10px;background:#1f2937;color:#fca5a5;border-radius:8px;font-size:12px;'>Proof Not Found</div>",
            status_code=404,
        )
    tier = record.get("trust_tier", "TIMESTAMPED_FILE")
    tier_info = _describe_trust_tier(tier)
    cert_url = f"{resolve_base_url(request)}/p/{proof_id}"
    return f"""<!DOCTYPE html>
<html>
<head><meta charset="UTF-8" /></head>
<body style="margin:0;background:transparent;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">
  <a href="{html.escape(cert_url)}" target="_blank" style="display:inline-flex;align-items:center;gap:8px;padding:8px 12px;border-radius:10px;background:#0f172a;border:1px solid {tier_info['color']};color:#f8fafc;text-decoration:none;font-size:12px;">
    <span style="width:8px;height:8px;border-radius:50%;background:{tier_info['color']};display:inline-block;"></span>
    <span><strong>Proof of Reality</strong> &middot; {html.escape(tier_info['label'])}</span>
  </a>
</body>
</html>"""


@app.get("/badge.js")
def embed_badge_script(request: Request):
    base = resolve_base_url(request)
    js = f"""(function() {{
  var scripts = document.querySelectorAll('script[data-proof]');
  scripts.forEach(function(s) {{
    if (s.dataset.rendered) return;
    s.dataset.rendered = '1';
    var pid = s.getAttribute('data-proof');
    var iframe = document.createElement('iframe');
    iframe.src = '{base}/embed/' + encodeURIComponent(pid);
    iframe.style.border = 'none';
    iframe.style.height = '42px';
    iframe.style.width = '340px';
    iframe.style.maxWidth = '100%';
    iframe.setAttribute('loading', 'lazy');
    s.parentNode.insertBefore(iframe, s.nextSibling);
  }});
}})();"""
    return Response(content=js, media_type="application/javascript")


@app.get("/developers", response_class=HTMLResponse)
def developers_portal(request: Request):
    base = resolve_base_url(request)
    db_path = get_db_path()
    init_db(db_path)
    keys = list_api_keys_summary(limit=25, db_path=db_path)
    rows_html = ""
    for k in keys:
        wh = html.escape(k["webhook_url"]) if k.get("webhook_url") else "<span style='color:#64748b;'>None</span>"
        rows_html += (
            f"<tr>"
            f"<td><strong>{html.escape(k['app_name'])}</strong></td>"
            f"<td style='font-family:monospace;'>{html.escape(k['key_prefix'])}</td>"
            f"<td><strong>{k['requests_count']}</strong></td>"
            f"<td style='font-family:monospace;font-size:12px;'>{wh}</td>"
            f"<td style='font-size:12px;color:#8ea0b8;'>{html.escape(k['created_at'][:19])}Z</td>"
            f"</tr>"
        )
    if not rows_html:
        rows_html = "<tr><td colspan='5' style='color:#8ea0b8;'>No API keys created yet. Generate one above to start tracking requests.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Proof of Reality — Enterprise Developer Portal</title>
  <style>
    * {{ box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }}
    body {{ margin: 0; background: #0b0f17; color: #e6edf7; padding: 28px 16px; }}
    .wrap {{ max-width: 920px; margin: 0 auto; }}
    .nav {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 22px; flex-wrap: wrap; gap: 10px; }}
    .nav a {{ color: #93c5fd; text-decoration: none; font-size: 14px; font-weight: 600; margin-left: 14px; }}
    .card {{ background: #131a26; border: 1px solid #243044; border-radius: 14px; padding: 22px; margin-bottom: 20px; }}
    h1 {{ margin: 0 0 6px; font-size: 26px; }}
    h2 {{ margin: 0 0 10px; font-size: 18px; }}
    p {{ color: #8ea0b8; font-size: 14px; margin: 0 0 14px; }}
    input {{ width: 100%; padding: 10px 12px; margin-bottom: 10px; background: #0b0f17; border: 1px solid #243044; border-radius: 8px; color: #e6edf7; }}
    button {{ padding: 11px 18px; border: none; border-radius: 8px; background: #3b82f6; color: white; font-weight: 600; cursor: pointer; font-size: 14px; }}
    button.green {{ background: #10b981; color: #052e16; }}
    pre {{ background: #0b0f17; border: 1px solid #1e293b; border-radius: 8px; padding: 12px; overflow-x: auto; font-size: 12px; color: #a7f3d0; }}
    .key-box {{ display: none; background: rgba(16,185,129,0.12); border: 1px solid #10b981; border-radius: 10px; padding: 14px; margin-top: 12px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{ text-align: left; padding: 10px 8px; border-bottom: 1px solid #1e293b; }}
    th {{ color: #8ea0b8; font-weight: 600; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="nav">
      <strong style="font-size:18px;">Proof of Reality &middot; Enterprise Developers</strong>
      <div>
        <a href="/">Capture &amp; Verify</a>
        <a href="/transparency">Transparency Log</a>
        <a href="/docs">Swagger API Docs</a>
      </div>
    </div>

    <div class="card">
      <h1>1. Generate Your Free API Key</h1>
      <p>Any partner website or mobile app can sign media via <code>/v1/sign</code> or <code>/v1/sign-hash</code> into the shared Proof of Reality ledger—and verify files in <code>/v1/verify</code> or Box 3.</p>
      <input type="text" id="appName" placeholder="Your App or Company Name (e.g. SafeRentals)" />
      <input type="email" id="ownerEmail" placeholder="Developer Email (e.g. dev@saferentals.com)" />
      <input type="url" id="webhookUrl" placeholder="Optional Webhook Alert URL (e.g. https://yourapp.com/webhooks/por)" />
      <button onclick="genKey()">Create API Key</button>
      <div id="keyBox" class="key-box">
        <div style="font-size:13px; color:#a7f3d0; margin-bottom:6px;">Copy your API key now (shown once):</div>
        <pre id="keyVal" style="margin:0;"></pre>
      </div>
    </div>

    <div class="card">
      <h2>2. Live API Usage &amp; Webhook Dashboard</h2>
      <p>Real-time request counters and configured webhook alert endpoints per registered application.</p>
      <div style="overflow-x:auto;">
        <table>
          <thead><tr><th>Application</th><th>Key Prefix</th><th>Requests</th><th>Webhook URL</th><th>Created</th></tr></thead>
          <tbody>{rows_html}</tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <h2>3. Update Webhook URL for Existing Key</h2>
      <p>Automatically receive an HTTP POST alert whenever <code>AI_METADATA_DETECTED</code> or <code>UNVERIFIED</code> is returned.</p>
      <input type="text" id="whKey" placeholder="Paste your X-API-Key (por_live_...)" />
      <input type="url" id="whNewUrl" placeholder="New Webhook URL (https://...)" />
      <button class="green" onclick="saveWebhook()">Save Webhook URL</button>
      <div id="whMsg" style="margin-top:10px;font-size:13px;color:#a7f3d0;"></div>
    </div>

    <div class="card">
      <h2>4. Verify Single or Multiple Files via REST API</h2>
      <p>Single file verification (returns <code>trust_score</code> 0&ndash;100 + EXIF &amp; AI forensic signals):</p>
      <pre>curl -X POST "{html.escape(base)}/v1/verify" \
  -H "X-API-Key: YOUR_API_KEY" \
  -F "file=@photo.jpg"</pre>
      <p style="margin-top:12px;">Batch verification (up to 25 claim/listing photos in one request):</p>
      <pre>curl -X POST "{html.escape(base)}/v1/verify-batch" \
  -H "X-API-Key: YOUR_API_KEY" \
  -F "files=@photo1.jpg" -F "files=@photo2.jpg"</pre>
    </div>

    <div class="card">
      <h2>5. 1-Line Embeddable "Verified Real" Badge</h2>
      <p>Paste this single line anywhere on your website to display a live cryptographic trust badge:</p>
      <pre>&lt;script src="{html.escape(base)}/badge.js" data-proof="YOUR_PROOF_ID"&gt;&lt;/script&gt;</pre>
    </div>
  </div>
  <script>
    async function genKey() {{
      const app_name = document.getElementById("appName").value;
      const owner_email = document.getElementById("ownerEmail").value;
      const webhook_url = document.getElementById("webhookUrl").value;
      const res = await fetch("/v1/keys/create", {{
        method: "POST",
        headers: {{ "Content-Type": "application/json" }},
        body: JSON.stringify({{ app_name, owner_email, webhook_url }})
      }});
      const data = await res.json();
      if (!res.ok) return alert(data.detail || "Could not create key.");
      document.getElementById("keyVal").textContent = data.api_key;
      document.getElementById("keyBox").style.display = "block";
    }}
    async function saveWebhook() {{
      const key = document.getElementById("whKey").value.trim();
      const webhook_url = document.getElementById("whNewUrl").value.trim();
      const res = await fetch("/v1/webhooks/register", {{
        method: "POST",
        headers: {{ "Content-Type": "application/json", "X-API-Key": key }},
        body: JSON.stringify({{ webhook_url }})
      }});
      const data = await res.json();
      if (!res.ok) return alert(data.detail || "Could not update webhook.");
      document.getElementById("whMsg").textContent = "Webhook updated for " + data.app_name + "! Reloading...";
      setTimeout(() => location.reload(), 900);
    }}
  </script>
</body>
</html>"""


@app.get("/v1/challenge")
def issue_challenge():
    db_path = get_db_path()
    init_db(db_path)
    challenge_id = f"chg_{secrets.token_urlsafe(8)}"
    nonce = f"POR-{secrets.randbelow(9000) + 1000}"
    expires_at = (datetime.now(timezone.utc) + timedelta(seconds=90)).isoformat()
    create_challenge(challenge_id, nonce, expires_at, db_path=db_path)
    return {
        "challenge_id": challenge_id,
        "nonce": nonce,
        "expires_at": expires_at,
    }


def _evaluate_capture_and_sign(
    request: Request,
    sha256_exact: str,
    perceptual_hash: Optional[str],
    color_fingerprint: Optional[str],
    audio_fingerprint: Optional[str],
    media_kind: str,
    privacy_mode: str,
    filename: str,
    mime_type: str,
    byte_size: int,
    creator_note: Optional[str],
    capture_mode: str,
    challenge_id: Optional[str],
    camera_label: Optional[str],
    webauthn_credential_id: Optional[str],
    webauthn_signature_b64: Optional[str],
    c2pa_hardware_detected: bool = False,
) -> dict:
    db_path = get_db_path()
    init_db(db_path)

    existing = find_by_sha256(sha256_exact, db_path)
    if existing:
        leaves = get_all_leaf_hashes(db_path)
        return {
            "status": "ALREADY_SIGNED",
            "proof_id": existing["proof_id"],
            "trust_tier": existing.get("trust_tier", "TIMESTAMPED_FILE"),
            "share_page_url": f"{resolve_base_url(request)}/p/{existing['proof_id']}",
            "report_url": f"{resolve_base_url(request)}/p/{existing['proof_id']}/report",
            "verify_url": f"{resolve_base_url(request)}/v1/proof/{existing['proof_id']}",
            "merkle_leaf_index": existing["leaf_index"],
            "merkle_root": compute_merkle_root(leaves),
            "manifest": existing["manifest"],
            "signature_b64": existing["signature_b64"],
        }

    verified_nonce: Optional[str] = None
    trust_tier = "TIMESTAMPED_FILE"

    if capture_mode in ("live_camera", "live_video", "live_audio"):
        if camera_label and any(k in camera_label.lower() for k in VIRTUAL_CAMERA_KEYWORDS):
            raise HTTPException(
                status_code=400,
                detail=f"Virtual camera detected ({camera_label}). Live capture requires a physical device.",
            )
        if not challenge_id:
            raise HTTPException(
                status_code=400,
                detail="Live capture requires an active server challenge_id.",
            )
        verified_nonce = consume_challenge(challenge_id, db_path=db_path)
        if not verified_nonce:
            raise HTTPException(
                status_code=400,
                detail="Challenge expired, invalid, or already used. Please request a fresh challenge.",
            )

        if webauthn_credential_id and webauthn_signature_b64:
            trust_tier = "HARDWARE_PASSKEY_LIVE"
        else:
            trust_tier = "LIVE_CAMERA_CHALLENGE"

    private_key, pubkey_b64 = load_or_create_keypair(get_key_path())
    proof_id = f"por_{secrets.token_urlsafe(8)}"

    manifest = build_manifest(
        proof_id=proof_id,
        sha256_exact=sha256_exact,
        perceptual_hash=perceptual_hash,
        filename=filename,
        mime_type=mime_type,
        byte_size=byte_size,
        signer_pubkey_b64=pubkey_b64,
        creator_note=creator_note,
        capture_mode=capture_mode,
        trust_tier=trust_tier,
        challenge_nonce=verified_nonce,
        webauthn_credential_id=webauthn_credential_id,
        camera_label=camera_label,
        media_kind=media_kind,
        privacy_mode=privacy_mode,
        audio_fingerprint=audio_fingerprint,
        color_fingerprint=color_fingerprint,
        c2pa_hardware_detected=c2pa_hardware_detected,
    )
    signature_b64 = sign_manifest(manifest, private_key)
    leaf_hash = hash_leaf(proof_id, signature_b64)

    leaf_index = insert_proof_with_leaf(
        {
            "proof_id": proof_id,
            "sha256_exact": sha256_exact,
            "perceptual_hash": perceptual_hash,
            "color_fingerprint": color_fingerprint,
            "audio_fingerprint": audio_fingerprint,
            "media_kind": media_kind,
            "trust_tier": trust_tier,
            "filename": manifest["filename"],
            "mime_type": manifest["mime_type"],
            "byte_size": manifest["byte_size"],
            "creator_note": manifest["creator_note"],
            "manifest": manifest,
            "signature_b64": signature_b64,
            "signer_pubkey_b64": pubkey_b64,
            "leaf_hash": leaf_hash,
        },
        db_path=db_path,
    )

    leaves = get_all_leaf_hashes(db_path)
    return {
        "status": "SIGNED",
        "proof_id": proof_id,
        "trust_tier": trust_tier,
        "trust_info": _describe_trust_tier(trust_tier),
        "privacy_mode": privacy_mode,
        "media_kind": media_kind,
        "c2pa_hardware_detected": c2pa_hardware_detected,
        "share_page_url": f"{resolve_base_url(request)}/p/{proof_id}",
        "report_url": f"{resolve_base_url(request)}/p/{proof_id}/report",
        "verify_url": f"{resolve_base_url(request)}/v1/proof/{proof_id}",
        "perceptual_hash_enabled": bool(perceptual_hash or audio_fingerprint),
        "color_fingerprint_enabled": bool(color_fingerprint),
        "merkle_leaf_index": leaf_index,
        "merkle_leaf_hash": leaf_hash,
        "merkle_root": compute_merkle_root(leaves),
        "manifest": manifest,
        "signature_b64": signature_b64,
    }


@app.post("/v1/sign")
async def sign_media(
    request: Request,
    file: UploadFile = File(...),
    creator_note: Optional[str] = Form(default=None),
    capture_mode: str = Form(default="file_upload"),
    media_kind: str = Form(default="image"),
    perceptual_hash: Optional[str] = Form(default=None),
    color_fingerprint: Optional[str] = Form(default=None),
    audio_fingerprint: Optional[str] = Form(default=None),
    challenge_id: Optional[str] = Form(default=None),
    camera_label: Optional[str] = Form(default=None),
    webauthn_credential_id: Optional[str] = Form(default=None),
    webauthn_signature_b64: Optional[str] = Form(default=None),
    x_api_key: Optional[str] = Header(default=None),
):
    _track_optional_api_key(x_api_key)
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    ai_hits = scan_ai_metadata(raw_bytes)
    if ai_hits:
        raise HTTPException(
            status_code=400,
            detail=f"AI-generated metadata detected ({', '.join(ai_hits)}). Synthetic media cannot be signed as authentic.",
        )

    sha256_exact = compute_sha256(raw_bytes)
    phash = perceptual_hash or compute_image_dhash256(raw_bytes)
    color_fp = color_fingerprint or compute_color_histogram_fp(raw_bytes)
    c2pa_hw = detect_c2pa_hardware_marker(raw_bytes)

    return _evaluate_capture_and_sign(
        request=request,
        sha256_exact=sha256_exact,
        perceptual_hash=phash,
        color_fingerprint=color_fp,
        audio_fingerprint=audio_fingerprint,
        media_kind=media_kind,
        privacy_mode="standard_upload",
        filename=file.filename or "unnamed",
        mime_type=file.content_type or "application/octet-stream",
        byte_size=len(raw_bytes),
        creator_note=creator_note,
        capture_mode=capture_mode,
        challenge_id=challenge_id,
        camera_label=camera_label,
        webauthn_credential_id=webauthn_credential_id,
        webauthn_signature_b64=webauthn_signature_b64,
        c2pa_hardware_detected=c2pa_hw,
    )


@app.post("/v1/sign-hash")
def sign_hash_only(request: Request, payload: SignHashPayload, x_api_key: Optional[str] = Header(default=None)):
    _track_optional_api_key(x_api_key)
    """Privacy-first signing: raw media never leaves the user's device."""
    if payload.ai_markers:
        raise HTTPException(
            status_code=400,
            detail=f"AI-generated metadata detected ({', '.join(payload.ai_markers)}). Synthetic media cannot be signed as authentic.",
        )
    if len(payload.sha256_exact) != 64:
        raise HTTPException(status_code=400, detail="Invalid SHA-256 hex digest.")

    return _evaluate_capture_and_sign(
        request=request,
        sha256_exact=payload.sha256_exact.lower(),
        perceptual_hash=payload.perceptual_hash,
        color_fingerprint=payload.color_fingerprint,
        audio_fingerprint=payload.audio_fingerprint,
        media_kind=payload.media_kind,
        privacy_mode="local_hash_only",
        filename=payload.filename,
        mime_type=payload.mime_type,
        byte_size=payload.byte_size,
        creator_note=payload.creator_note,
        capture_mode=payload.capture_mode,
        challenge_id=payload.challenge_id,
        camera_label=payload.camera_label,
        webauthn_credential_id=payload.webauthn_credential_id,
        webauthn_signature_b64=payload.webauthn_signature_b64,
    )


def _compute_trust_score(result: dict, forensic_signals: Optional[dict] = None) -> int:
    status = result.get("status")
    tier = result.get("trust_tier", "TIMESTAMPED_FILE")
    if status == "VERIFIED_EXACT":
        base = 99 if tier == "HARDWARE_PASSKEY_LIVE" else (90 if tier == "LIVE_CAMERA_CHALLENGE" else 70)
    elif status in ("VISUAL_SIMILARITY_ONLY", "AUDIO_SIMILARITY_ONLY"):
        base = 55 if tier != "TIMESTAMPED_FILE" else 45
    else:
        return 0
    if forensic_signals and forensic_signals.get("editing_software_detected"):
        base = max(20, base - 15)
    return base


def _verify_hashes(
    request: Request,
    sha256_exact: str,
    phash: Optional[str],
    color_fp: Optional[str],
    audio_fp: Optional[str],
    ai_hits: Optional[list[str]] = None,
    c2pa_hw: bool = False,
) -> dict:
    db_path = get_db_path()
    init_db(db_path)
    leaves = get_all_leaf_hashes(db_path)
    merkle_root = compute_merkle_root(leaves)

    # 1. Exact SHA-256 cryptographic match (100% bit-for-bit proof; AI cannot fake this)
    record = find_by_sha256(sha256_exact, db_path)
    if record:
        sig_valid = verify_manifest_signature(
            record["manifest"], record["signature_b64"], record["signer_pubkey_b64"]
        )
        if not sig_valid:
            return {
                "status": "TAMPERED_RECORD",
                "reason": "Stored manifest signature failed cryptographic verification.",
                "proof_id": record["proof_id"],
            }
        tier = record.get("trust_tier", "TIMESTAMPED_FILE")
        return {
            "status": "VERIFIED_EXACT",
            "trust_tier": tier,
            "trust_info": _describe_trust_tier(tier),
            "match_type": "exact_sha256",
            "similarity_percent": 100.0,
            "c2pa_hardware_detected": bool(c2pa_hw or record["manifest"].get("c2pa_hardware_detected")),
            "proof_id": record["proof_id"],
            "share_page_url": f"{resolve_base_url(request)}/p/{record['proof_id']}",
            "report_url": f"{resolve_base_url(request)}/p/{record['proof_id']}/report",
            "captured_at": record["manifest"]["captured_at"],
            "creator_note": record["creator_note"],
            "merkle_leaf_index": record["leaf_index"],
            "merkle_root": merkle_root,
            "manifest": record["manifest"],
            "signature_b64": record["signature_b64"],
        }

    # 2. Reject immediately if AI generator signatures exist in metadata
    if ai_hits:
        return {
            "status": "AI_METADATA_DETECTED",
            "reason": f"AI generator signature detected ({', '.join(ai_hits)}). This file is synthetic or AI-edited, not an authentic original.",
            "ai_markers": ai_hits,
            "sha256": sha256_exact,
        }

    # 3. 3-Layer Perceptual Fallback (coarse dHash + center-crop dHash + RGB color distribution)
    if phash:
        match = find_closest_perceptual(
            phash,
            max_distance=MAX_HAMMING_DISTANCE,
            target_color_fp=color_fp,
            max_color_distance=MAX_COLOR_DISTANCE,
            db_path=db_path,
        )
        if match:
            matched_record, dist, color_dist = match
            sig_valid = verify_manifest_signature(
                matched_record["manifest"],
                matched_record["signature_b64"],
                matched_record["signer_pubkey_b64"],
            )
            if not sig_valid:
                return {
                    "status": "TAMPERED_RECORD",
                    "reason": "Stored manifest signature failed cryptographic verification.",
                    "proof_id": matched_record["proof_id"],
                }
            tier = matched_record.get("trust_tier", "TIMESTAMPED_FILE")
            total_bits = len(phash) * 4
            layers = ["dhash512_coarse", "dhash512_center_crop"]
            if color_dist is not None:
                layers.append("rgb_color_distribution_96")
            return {
                "status": "VISUAL_SIMILARITY_ONLY",
                "warning": "NOT A 100% CRYPTOGRAPHIC MATCH. File was re-encoded, compressed, or potentially recreated by AI. Request the original file for exact SHA-256 proof.",
                "trust_tier": tier,
                "trust_info": _describe_trust_tier(tier),
                "match_type": "3_layer_visual_and_color" if color_dist is not None else "dual_scale_dhash512",
                "layers_checked": layers,
                "hamming_distance": dist,
                "color_distance": color_dist,
                "similarity_percent": similarity_percent(dist, total_bits=total_bits),
                "proof_id": matched_record["proof_id"],
                "share_page_url": f"{resolve_base_url(request)}/p/{matched_record['proof_id']}",
                "report_url": f"{resolve_base_url(request)}/p/{matched_record['proof_id']}/report",
                "captured_at": matched_record["manifest"]["captured_at"],
                "creator_note": matched_record["creator_note"],
                "merkle_leaf_index": matched_record["leaf_index"],
                "merkle_root": merkle_root,
                "manifest": matched_record["manifest"],
                "signature_b64": matched_record["signature_b64"],
            }

    # 4. Audio fingerprint fallback — also labeled AUDIO_SIMILARITY_ONLY
    if audio_fp:
        match = find_closest_audio(audio_fp, max_distance=MAX_AUDIO_DISTANCE, db_path=db_path)
        if match:
            matched_record, dist = match
            sig_valid = verify_manifest_signature(
                matched_record["manifest"],
                matched_record["signature_b64"],
                matched_record["signer_pubkey_b64"],
            )
            if not sig_valid:
                return {
                    "status": "TAMPERED_RECORD",
                    "reason": "Stored manifest signature failed cryptographic verification.",
                    "proof_id": matched_record["proof_id"],
                }
            tier = matched_record.get("trust_tier", "TIMESTAMPED_FILE")
            total_bits = len(audio_fp) * 4
            return {
                "status": "AUDIO_SIMILARITY_ONLY",
                "warning": "NOT A 100% CRYPTOGRAPHIC MATCH. Audio waveform is similar (compressed or potentially cloned). Request the original file for exact SHA-256 proof.",
                "trust_tier": tier,
                "trust_info": _describe_trust_tier(tier),
                "match_type": "audio_energy_fingerprint",
                "hamming_distance": dist,
                "similarity_percent": similarity_percent(dist, total_bits=total_bits),
                "proof_id": matched_record["proof_id"],
                "share_page_url": f"{resolve_base_url(request)}/p/{matched_record['proof_id']}",
                "report_url": f"{resolve_base_url(request)}/p/{matched_record['proof_id']}/report",
                "captured_at": matched_record["manifest"]["captured_at"],
                "creator_note": matched_record["creator_note"],
                "merkle_leaf_index": matched_record["leaf_index"],
                "merkle_root": merkle_root,
                "manifest": matched_record["manifest"],
                "signature_b64": matched_record["signature_b64"],
            }

    return {
        "status": "UNVERIFIED",
        "reason": "No exact, visual, color-matched, or audio cryptographic proof found for this media.",
        "sha256": sha256_exact,
        "c2pa_hardware_detected": c2pa_hw,
    }


@app.post("/v1/verify")
async def verify_media(
    request: Request,
    file: UploadFile = File(...),
    perceptual_hash: Optional[str] = Form(default=None),
    color_fingerprint: Optional[str] = Form(default=None),
    audio_fingerprint: Optional[str] = Form(default=None),
    x_api_key: Optional[str] = Header(default=None),
):
    api_info = _track_optional_api_key(x_api_key)
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    forensics = inspect_media_forensics(raw_bytes)
    ai_hits = forensics["ai_markers"]
    c2pa_hw = forensics["c2pa_hardware_detected"]
    sha256_exact = compute_sha256(raw_bytes)
    phash = perceptual_hash or compute_image_dhash256(raw_bytes)
    color_fp = color_fingerprint or compute_color_histogram_fp(raw_bytes)
    result = _verify_hashes(
        request,
        sha256_exact,
        phash,
        color_fp,
        audio_fingerprint,
        ai_hits=ai_hits,
        c2pa_hw=c2pa_hw,
    )
    result["forensic_signals"] = forensics
    result["trust_score"] = _compute_trust_score(result, forensics)
    if api_info and api_info.get("webhook_url"):
        result["webhook_dispatched"] = _dispatch_webhook_alert(api_info, result)
    return result


@app.post("/v1/verify-batch")
async def verify_media_batch(
    request: Request,
    files: list[UploadFile] = File(...),
    x_api_key: Optional[str] = Header(default=None),
):
    """Enterprise batch verification for multiple files (e.g., insurance claims or rental listings)."""
    api_info = _track_optional_api_key(x_api_key)
    if not files:
        raise HTTPException(status_code=400, detail="Upload at least one file.")
    results = []
    summary = {"total": 0, "verified_exact": 0, "similarity_only": 0, "ai_detected": 0, "unverified": 0}
    for f in files[:25]:
        raw_bytes = await f.read()
        if not raw_bytes:
            continue
        forensics = inspect_media_forensics(raw_bytes)
        sha256_exact = compute_sha256(raw_bytes)
        phash = compute_image_dhash256(raw_bytes)
        color_fp = compute_color_histogram_fp(raw_bytes)
        res = _verify_hashes(
            request,
            sha256_exact,
            phash,
            color_fp,
            None,
            ai_hits=forensics["ai_markers"],
            c2pa_hw=forensics["c2pa_hardware_detected"],
        )
        res["filename"] = f.filename or "unnamed"
        res["forensic_signals"] = forensics
        res["trust_score"] = _compute_trust_score(res, forensics)
        if api_info and api_info.get("webhook_url"):
            res["webhook_dispatched"] = _dispatch_webhook_alert(api_info, res)
        results.append(res)
        summary["total"] += 1
        st = res.get("status")
        if st == "VERIFIED_EXACT":
            summary["verified_exact"] += 1
        elif st in ("VISUAL_SIMILARITY_ONLY", "AUDIO_SIMILARITY_ONLY"):
            summary["similarity_only"] += 1
        elif st == "AI_METADATA_DETECTED":
            summary["ai_detected"] += 1
        else:
            summary["unverified"] += 1
    return {"summary": summary, "results": results}


@app.post("/v1/verify-hash")
def verify_hash_only(request: Request, payload: VerifyHashPayload, x_api_key: Optional[str] = Header(default=None)):
    api_info = _track_optional_api_key(x_api_key)
    """Privacy-first verification: verify any file without uploading it."""
    result = _verify_hashes(
        request,
        payload.sha256_exact.lower(),
        payload.perceptual_hash,
        payload.color_fingerprint,
        payload.audio_fingerprint,
        ai_hits=payload.ai_markers,
    )
    result["trust_score"] = _compute_trust_score(result)
    if api_info and api_info.get("webhook_url"):
        result["webhook_dispatched"] = _dispatch_webhook_alert(api_info, result)
    return result

MAX_URL_BYTES = 15 * 1024 * 1024  # 15 MB safety limit


def _is_safe_public_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    if host in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or host.endswith(".local"):
        return False
    try:
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return False
    except Exception:
        # Allow if DNS lookup is deferred/mocked, but block obvious private IP literals
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                return False
        except ValueError:
            pass
    return True


def _fetch_url_bytes(url: str) -> tuple[bytes, str, str]:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (compatible; ProofOfRealityBot/2.3; +https://proof-of-reality-ten.vercel.app)",
            "Accept": "*/*",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=8.0) as resp:
        ctype = (resp.headers.get("Content-Type") or "application/octet-stream").split(";")[0].strip().lower()
        final_url = resp.geturl() if hasattr(resp, "geturl") else url
        data = resp.read(MAX_URL_BYTES + 1)
        if len(data) > MAX_URL_BYTES:
            raise HTTPException(status_code=400, detail="Remote file exceeds 15 MB limit.")
        return data, ctype, final_url


def _extract_og_media_url(page_html: str, base_url: str) -> Optional[str]:
    patterns = [
        r'<meta[^>]+property=["\']og:video(?::url|:secure_url)?["\'][^>]+content=["\']([^"\']+)["\']',
        r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+property=["\']og:video(?::url|:secure_url)?["\']',
        r'<meta[^>]+property=["\']og:image(?::secure_url)?["\'][^>]+content=["\']([^"\']+)["\']',
        r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+property=["\']og:image(?::secure_url)?["\']',
        r'<meta[^>]+name=["\']twitter:image["\'][^>]+content=["\']([^"\']+)["\']',
    ]
    for pat in patterns:
        m = re.search(pat, page_html, flags=re.IGNORECASE)
        if m:
            found = html.unescape(m.group(1).strip())
            if found:
                return urllib.parse.urljoin(base_url, found)
    return None


@app.post("/v1/verify-url")
def verify_media_url(
    request: Request,
    payload: VerifyUrlPayload,
    x_api_key: Optional[str] = Header(default=None),
):
    """Verify a direct media URL, a social/news post link (via OpenGraph), or a Proof-of-Reality certificate link."""
    api_info = _track_optional_api_key(x_api_key)
    raw_url = payload.url.strip()

    # 1. Check if it's a Proof-of-Reality certificate link or proof_id
    proof_match = re.search(r'(?:/p/|/v1/proof/|^)(por_[A-Za-z0-9_-]+)', raw_url)
    if proof_match and (raw_url.startswith("por_") or "/p/" in raw_url or "/v1/proof/" in raw_url):
        pid = proof_match.group(1)
        data = get_proof(pid)
        verified = data["signature_valid"] and data["merkle_inclusion_valid"]
        tier = data["trust_tier"]
        result = {
            "status": "VERIFIED_EXACT" if verified else "TAMPERED_RECORD",
            "match_type": "proof_certificate_link",
            "trust_tier": tier,
            "trust_info": data["trust_info"],
            "trust_score": 99 if (verified and tier == "HARDWARE_PASSKEY_LIVE") else (90 if (verified and tier == "LIVE_CAMERA_CHALLENGE") else (70 if verified else 0)),
            "proof_id": pid,
            "share_page_url": f"{resolve_base_url(request)}/p/{pid}",
            "report_url": f"{resolve_base_url(request)}/p/{pid}/report",
            "merkle_leaf_index": data["merkle_leaf_index"],
            "merkle_root": data["merkle_root"],
            "manifest": data["manifest"],
            "signature_b64": data["signature_b64"],
        }
        return result

    if not _is_safe_public_url(raw_url):
        raise HTTPException(status_code=400, detail="Enter a valid public http:// or https:// URL.")

    try:
        raw_bytes, ctype, final_url = _fetch_url_bytes(raw_url)
    except HTTPException:
        raise
    except Exception as exc:
        return {
            "status": "LINK_FETCH_BLOCKED",
            "reason": f"Could not fetch this link automatically ({exc}). Some social sites block automated fetching—please download the file and drop it into Box 3.",
            "source_url": raw_url,
            "trust_score": 0,
        }

    resolved_media_url = final_url
    # 2. If the link is an HTML post/article, look for embedded Proof ID or og:video / og:image
    if "text/html" in ctype or raw_bytes[:20].lstrip().lower().startswith((b"<!doctype", b"<html")):
        page_text = raw_bytes[:524288].decode("utf-8", errors="ignore")
        embedded_pid = re.search(r'data-proof=["\'](por_[A-Za-z0-9_-]+)["\']|/p/(por_[A-Za-z0-9_-]+)', page_text)
        if embedded_pid:
            pid = embedded_pid.group(1) or embedded_pid.group(2)
            try:
                data = get_proof(pid)
                if data["signature_valid"] and data["merkle_inclusion_valid"]:
                    tier = data["trust_tier"]
                    return {
                        "status": "VERIFIED_EXACT",
                        "match_type": "embedded_page_proof",
                        "source_url": raw_url,
                        "trust_tier": tier,
                        "trust_info": data["trust_info"],
                        "trust_score": 99 if tier == "HARDWARE_PASSKEY_LIVE" else (90 if tier == "LIVE_CAMERA_CHALLENGE" else 70),
                        "proof_id": pid,
                        "share_page_url": f"{resolve_base_url(request)}/p/{pid}",
                        "report_url": f"{resolve_base_url(request)}/p/{pid}/report",
                        "manifest": data["manifest"],
                    }
            except HTTPException:
                pass

        og_url = _extract_og_media_url(page_text, final_url)
        if not og_url or not _is_safe_public_url(og_url):
            return {
                "status": "LINK_FETCH_BLOCKED",
                "reason": "No direct image or video found on this webpage (the site may require login or block previews). Download the media and upload it in Box 3.",
                "source_url": raw_url,
                "trust_score": 0,
            }
        try:
            raw_bytes, ctype, resolved_media_url = _fetch_url_bytes(og_url)
        except Exception as exc:
            return {
                "status": "LINK_FETCH_BLOCKED",
                "reason": f"Found post media ({og_url}), but the host blocked downloading it ({exc}). Please download the file and drop it in Box 3.",
                "source_url": raw_url,
                "trust_score": 0,
            }

    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Remote URL returned empty content.")

    forensics = inspect_media_forensics(raw_bytes)
    sha256_exact = compute_sha256(raw_bytes)
    phash = compute_image_dhash256(raw_bytes)
    color_fp = compute_color_histogram_fp(raw_bytes)
    result = _verify_hashes(
        request,
        sha256_exact,
        phash,
        color_fp,
        None,
        ai_hits=forensics["ai_markers"],
        c2pa_hw=forensics["c2pa_hardware_detected"],
    )
    result["source_url"] = raw_url
    result["resolved_media_url"] = resolved_media_url
    result["forensic_signals"] = forensics
    result["trust_score"] = _compute_trust_score(result, forensics)
    if api_info and api_info.get("webhook_url"):
        result["webhook_dispatched"] = _dispatch_webhook_alert(api_info, result)
    return result


@app.get("/v1/proof/{proof_id}")
def get_proof(proof_id: str):
    db_path = get_db_path()
    init_db(db_path)
    record = find_by_proof_id(proof_id, db_path)
    if not record:
        raise HTTPException(status_code=404, detail="Proof not found.")

    sig_valid = verify_manifest_signature(
        record["manifest"], record["signature_b64"], record["signer_pubkey_b64"]
    )
    leaves = get_all_leaf_hashes(db_path)
    merkle_root = compute_merkle_root(leaves)
    leaf_idx = record["leaf_index"]
    leaf_hash = record["leaf_hash"]

    audit_path = []
    inclusion_valid = False
    if leaf_idx is not None and leaf_hash and leaf_idx < len(leaves):
        audit_path = build_inclusion_proof(leaves, leaf_idx)
        inclusion_valid = verify_inclusion_proof(leaf_hash, audit_path, merkle_root)

    tier = record.get("trust_tier", "TIMESTAMPED_FILE")
    return {
        "proof_id": record["proof_id"],
        "trust_tier": tier,
        "trust_info": _describe_trust_tier(tier),
        "signature_valid": sig_valid,
        "merkle_inclusion_valid": inclusion_valid,
        "merkle_leaf_index": leaf_idx,
        "merkle_leaf_hash": leaf_hash,
        "merkle_root": merkle_root,
        "merkle_audit_path": audit_path,
        "manifest": record["manifest"],
        "signature_b64": record["signature_b64"],
    }


@app.get("/p/{proof_id}", response_class=HTMLResponse)
def public_proof_page(proof_id: str):
    data = get_proof(proof_id)
    m = data["manifest"]
    verified = data["signature_valid"] and data["merkle_inclusion_valid"]
    tier_info = data["trust_info"]
    badge_text = tier_info["label"] if verified else "VERIFICATION FAILED"
    badge_color = tier_info["color"] if verified else "#ef4444"
    badge_bg = tier_info["bg"] if verified else "rgba(239,68,68,0.15)"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Proof Certificate — {html.escape(data["proof_id"])}</title>
  <style>
    * {{ box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }}
    body {{ margin: 0; background: #0b0f17; color: #e6edf7; padding: 24px 14px; }}
    .card {{ max-width: 720px; margin: 0 auto; background: #131a26; border: 1px solid #243044; border-radius: 16px; padding: 24px; }}
    .badge {{ display: inline-block; padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 700; background: {badge_bg}; color: {badge_color}; margin-bottom: 12px; }}
    .explain {{ background: #0b0f17; border: 1px solid #1e293b; border-radius: 10px; padding: 12px; font-size: 13px; color: #cbd5e1; margin-bottom: 18px; line-height: 1.45; }}
    h1 {{ margin: 0 0 6px; font-size: 24px; }}
    .sub {{ color: #8ea0b8; font-size: 14px; margin: 0 0 14px; }}
    .row {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 14px; padding: 10px 0; border-bottom: 1px solid #1e293b; font-size: 13px; }}
    .label {{ color: #8ea0b8; flex-shrink: 0; min-width: 125px; }}
    .val {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; overflow-wrap: anywhere; text-align: right; }}
    .actions {{ margin-top: 20px; display: flex; flex-wrap: wrap; gap: 10px; }}
    a.btn, button.btn {{
      flex: 1; min-width: 140px; text-align: center; text-decoration: none;
      background: #3b82f6; color: white; padding: 11px 14px; border-radius: 8px;
      font-weight: 600; font-size: 14px; border: none; cursor: pointer;
    }}
    button.btn.green {{ background: #10b981; color: #052e16; }}
    a.btn.amber {{ background: #f59e0b; color: #1c1917; }}
    a.btn.dark, button.btn.dark {{ background: #1e293b; color: #e6edf7; }}
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">{html.escape(badge_text)}</div>
    <h1>Public Proof Certificate</h1>
    <p class="sub">Signed with Ed25519 &amp; anchored in the append-only Merkle Ledger.</p>
    <div class="explain">{html.escape(tier_info["explanation"])}</div>
    <div class="row"><span class="label">Proof ID</span><span class="val">{html.escape(data["proof_id"])}</span></div>
    <div class="row"><span class="label">Trust Tier</span><span class="val">{html.escape(data["trust_tier"])}</span></div>
    <div class="row"><span class="label">Media Kind</span><span class="val">{html.escape(m.get("media_kind", "image"))}</span></div>
    <div class="row"><span class="label">Privacy Mode</span><span class="val">{html.escape(m.get("privacy_mode", "standard_upload"))}</span></div>
    <div class="row"><span class="label">Captured At (UTC)</span><span class="val">{html.escape(m["captured_at"])}</span></div>
    <div class="row"><span class="label">Capture Mode</span><span class="val">{html.escape(m.get("capture_mode", "file_upload"))}</span></div>
    <div class="row"><span class="label">Challenge Nonce</span><span class="val">{html.escape(m.get("challenge_nonce") or "—")}</span></div>
    <div class="row"><span class="label">Hardware Passkey</span><span class="val">{html.escape(m.get("webauthn_credential_id") or "None")}</span></div>
    <div class="row"><span class="label">Original File</span><span class="val">{html.escape(m["filename"])} ({m["byte_size"]} bytes)</span></div>
    <div class="row"><span class="label">Creator Note</span><span class="val">{html.escape(m.get("creator_note") or "—")}</span></div>
    <div class="row"><span class="label">Exact SHA-256</span><span class="val">{html.escape(m["sha256"])}</span></div>
    <div class="row"><span class="label">Visual dHash512</span><span class="val">{html.escape(m.get("perceptual_hash_dhash256") or "N/A")}</span></div>
    <div class="row"><span class="label">RGB Color FP96</span><span class="val">{html.escape(m.get("color_fingerprint") or "N/A")}</span></div>
    <div class="row"><span class="label">Audio Fingerprint</span><span class="val">{html.escape(m.get("audio_fingerprint") or "N/A")}</span></div>
    <div class="row"><span class="label">Merkle Leaf</span><span class="val">#{data["merkle_leaf_index"]}</span></div>
    <div class="row"><span class="label">Merkle Root</span><span class="val">{html.escape(data["merkle_root"])}</span></div>
    <div class="actions">
      <button class="btn green" onclick="shareProof()">Share Proof</button>
      <a class="btn amber" href="/p/{html.escape(data["proof_id"])}/report">Forensic Audit Report</a>
      <button class="btn dark" id="copyBtn" onclick="copyProofLink()">Copy Link</button>
      <a class="btn" href="/">Verify Another</a>
      <a class="btn dark" href="/transparency">Transparency Log</a>
      <a class="btn dark" href="/v1/proof/{html.escape(data["proof_id"])}">Raw JSON</a>
    </div>
  </div>
  <script>
    async function shareProof() {{
      const url = window.location.href;
      if (navigator.share) {{
        try {{
          await navigator.share({{
            title: "Proof of Reality Certificate",
            text: "Verified proof ({html.escape(data["proof_id"])}) — {html.escape(data["trust_tier"])}",
            url: url
          }});
          return;
        }} catch (e) {{}}
      }}
      copyProofLink();
    }}
    async function copyProofLink() {{
      const btn = document.getElementById("copyBtn");
      try {{
        await navigator.clipboard.writeText(window.location.href);
        btn.textContent = "Copied!";
        setTimeout(() => btn.textContent = "Copy Link", 2000);
      }} catch (e) {{
        prompt("Copy this proof link:", window.location.href);
      }}
    }}
  </script>
</body>
</html>
"""


@app.get("/p/{proof_id}/report", response_class=HTMLResponse)
def forensic_audit_report(proof_id: str, request: Request):
    data = get_proof(proof_id)
    m = data["manifest"]
    verified = data["signature_valid"] and data["merkle_inclusion_valid"]
    tier_info = data["trust_info"]
    verdict = "CRYPTOGRAPHICALLY AUTHENTIC" if verified else "VERIFICATION FAILED / TAMPERED"
    generated_at = datetime.now(timezone.utc).isoformat()
    cert_url = f"{resolve_base_url(request)}/p/{proof_id}"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Forensic Audit Report — {html.escape(data["proof_id"])}</title>
  <style>
    * {{ box-sizing: border-box; font-family: "Segoe UI", Roboto, -apple-system, sans-serif; }}
    body {{ margin: 0; background: #f1f5f9; color: #0f172a; padding: 28px 16px; }}
    .sheet {{ max-width: 820px; margin: 0 auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 10px; padding: 32px; }}
    .header {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 14px; margin-bottom: 20px; gap: 16px; }}
    .title {{ font-size: 22px; font-weight: 800; margin: 0; }}
    .meta {{ font-size: 12px; color: #475569; margin-top: 4px; }}
    .stamp {{ padding: 6px 12px; border-radius: 6px; font-size: 12px; font-weight: 800; border: 2px solid {'#059669' if verified else '#dc2626'}; color: {'#059669' if verified else '#dc2626'}; }}
    h2 {{ font-size: 14px; text-transform: uppercase; letter-spacing: 0.05em; color: #334155; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; margin: 22px 0 10px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    td {{ padding: 7px 6px; border-bottom: 1px solid #f1f5f9; vertical-align: top; }}
    td.k {{ width: 210px; color: #475569; font-weight: 600; }}
    td.v {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-all; color: #0f172a; }}
    .summary {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 14px; font-size: 13px; line-height: 1.5; }}
    .no-print {{ margin-top: 22px; display: flex; gap: 10px; }}
    button, a.btn {{ padding: 10px 16px; border-radius: 8px; border: none; background: #0f172a; color: #ffffff; font-weight: 600; cursor: pointer; text-decoration: none; font-size: 13px; }}
    a.btn.light {{ background: #e2e8f0; color: #0f172a; }}
    @media print {{
      body {{ background: #ffffff; padding: 0; }}
      .sheet {{ border: none; padding: 0; }}
      .no-print {{ display: none !important; }}
    }}
  </style>
</head>
<body>
  <div class="sheet">
    <div class="header">
      <div>
        <div class="title">Forensic Media Authenticity Audit Report</div>
        <div class="meta">Generated: {html.escape(generated_at)} &middot; Certificate: {html.escape(cert_url)}</div>
      </div>
      <div class="stamp">{html.escape(verdict)}</div>
    </div>

    <div class="summary">
      <strong>Trust Tier Assessment ({html.escape(tier_info["label"])}):</strong>
      {html.escape(tier_info["explanation"])}
    </div>

    <h2>1. Evidence &amp; Origin Metadata</h2>
    <table>
      <tr><td class="k">Proof Identifier</td><td class="v">{html.escape(data["proof_id"])}</td></tr>
      <tr><td class="k">Captured At (UTC)</td><td class="v">{html.escape(m["captured_at"])}</td></tr>
      <tr><td class="k">Capture Mode</td><td class="v">{html.escape(m.get("capture_mode", "file_upload"))}</td></tr>
      <tr><td class="k">Media Kind / MIME</td><td class="v">{html.escape(m.get("media_kind", "image"))} / {html.escape(m.get("mime_type", ""))}</td></tr>
      <tr><td class="k">Original Filename &amp; Size</td><td class="v">{html.escape(m["filename"])} ({m["byte_size"]} bytes)</td></tr>
      <tr><td class="k">Live Challenge Nonce</td><td class="v">{html.escape(m.get("challenge_nonce") or "None")}</td></tr>
      <tr><td class="k">Hardware Passkey ID</td><td class="v">{html.escape(m.get("webauthn_credential_id") or "None")}</td></tr>
      <tr><td class="k">Camera / Mic Label</td><td class="v">{html.escape(m.get("camera_label") or "Not reported")}</td></tr>
      <tr><td class="k">C2PA Hardware Marker</td><td class="v">{str(bool(m.get("c2pa_hardware_detected")))}</td></tr>
      <tr><td class="k">Creator Note</td><td class="v">{html.escape(m.get("creator_note") or "—")}</td></tr>
    </table>

    <h2>2. 3-Layer Cryptographic &amp; Perceptual Fingerprints</h2>
    <table>
      <tr><td class="k">Exact SHA-256 Digest</td><td class="v">{html.escape(m["sha256"])}</td></tr>
      <tr><td class="k">Dual-Scale dHash512</td><td class="v">{html.escape(m.get("perceptual_hash_dhash256") or "N/A")}</td></tr>
      <tr><td class="k">RGB Color Distribution (96-bit)</td><td class="v">{html.escape(m.get("color_fingerprint") or "N/A")}</td></tr>
      <tr><td class="k">Audio Energy Fingerprint</td><td class="v">{html.escape(m.get("audio_fingerprint") or "N/A")}</td></tr>
    </table>

    <h2>3. Ledger &amp; Signature Verification</h2>
    <table>
      <tr><td class="k">Ed25519 Signature Valid</td><td class="v">{str(data["signature_valid"])}</td></tr>
      <tr><td class="k">Merkle Inclusion Valid</td><td class="v">{str(data["merkle_inclusion_valid"])} (Leaf #{data["merkle_leaf_index"]})</td></tr>
      <tr><td class="k">Merkle Root</td><td class="v">{html.escape(data["merkle_root"])}</td></tr>
      <tr><td class="k">Server Ed25519 Public Key</td><td class="v">{html.escape(m["signer_pubkey_b64"])}</td></tr>
      <tr><td class="k">Ed25519 Signature (B64)</td><td class="v">{html.escape(data["signature_b64"])}</td></tr>
    </table>

    <div class="no-print">
      <button onclick="window.print()">Print / Save as PDF</button>
      <a class="btn light" href="/p/{html.escape(data["proof_id"])}">Back to Certificate</a>
    </div>
  </div>
</body>
</html>"""
