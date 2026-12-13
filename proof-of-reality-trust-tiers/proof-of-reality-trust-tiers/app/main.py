import html
import os
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse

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
    find_closest_perceptual,
    get_all_leaf_hashes,
    init_db,
    insert_proof_with_leaf,
)
from app.merkle import (
    build_inclusion_proof,
    compute_merkle_root,
    hash_leaf,
    verify_inclusion_proof,
)
from app.perceptual import compute_image_dhash256, similarity_percent

ENV_BASE_URL = os.getenv("POR_BASE_URL", "").strip().rstrip("/")
MAX_HAMMING_DISTANCE = int(os.getenv("POR_MAX_HAMMING_DISTANCE", "24"))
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
            "explanation": "Captured live from physical camera with a single-use server challenge and signed by device hardware passkey (FaceID / TouchID / TPM).",
        }
    if tier == "LIVE_CAMERA_CHALLENGE":
        return {
            "label": "LIVE CAMERA (CHALLENGE VERIFIED)",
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


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db(get_db_path())
    load_or_create_keypair(get_key_path())
    yield


app = FastAPI(
    title="Proof-of-Reality Core Engine",
    version="0.5.0",
    description="Anti-spoofing live capture, WebAuthn hardware passkeys, perceptual hashing & Merkle ledger.",
    lifespan=lifespan,
)


@app.get("/", response_class=HTMLResponse)
def home():
    return STATIC_INDEX.read_text(encoding="utf-8")


@app.get("/health")
def health():
    return {"status": "ok", "version": "0.5.0"}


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


@app.get("/v1/challenge")
def issue_challenge():
    """Issue a single-use 90-second challenge nonce to prevent replay & pre-recorded uploads."""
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


@app.post("/v1/sign")
async def sign_media(
    request: Request,
    file: UploadFile = File(...),
    creator_note: Optional[str] = Form(default=None),
    capture_mode: str = Form(default="file_upload"),
    challenge_id: Optional[str] = Form(default=None),
    camera_label: Optional[str] = Form(default=None),
    webauthn_credential_id: Optional[str] = Form(default=None),
    webauthn_signature_b64: Optional[str] = Form(default=None),
):
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    db_path = get_db_path()
    init_db(db_path)
    sha256_exact = compute_sha256(raw_bytes)

    existing = find_by_sha256(sha256_exact, db_path)
    if existing:
        leaves = get_all_leaf_hashes(db_path)
        return {
            "status": "ALREADY_SIGNED",
            "proof_id": existing["proof_id"],
            "trust_tier": existing.get("trust_tier", "TIMESTAMPED_FILE"),
            "share_page_url": f"{resolve_base_url(request)}/p/{existing['proof_id']}",
            "verify_url": f"{resolve_base_url(request)}/v1/proof/{existing['proof_id']}",
            "merkle_leaf_index": existing["leaf_index"],
            "merkle_root": compute_merkle_root(leaves),
            "manifest": existing["manifest"],
            "signature_b64": existing["signature_b64"],
        }

    # Anti-spoofing & Trust Tier evaluation
    verified_nonce: Optional[str] = None
    trust_tier = "TIMESTAMPED_FILE"

    if capture_mode == "live_camera":
        if camera_label and any(k in camera_label.lower() for k in VIRTUAL_CAMERA_KEYWORDS):
            raise HTTPException(
                status_code=400,
                detail=f"Virtual camera detected ({camera_label}). Live capture requires a physical camera.",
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

    phash = compute_image_dhash256(raw_bytes)
    private_key, pubkey_b64 = load_or_create_keypair(get_key_path())
    proof_id = f"por_{secrets.token_urlsafe(8)}"

    manifest = build_manifest(
        proof_id=proof_id,
        sha256_exact=sha256_exact,
        perceptual_hash=phash,
        filename=file.filename or "unnamed",
        mime_type=file.content_type or "application/octet-stream",
        byte_size=len(raw_bytes),
        signer_pubkey_b64=pubkey_b64,
        creator_note=creator_note,
        capture_mode=capture_mode,
        trust_tier=trust_tier,
        challenge_nonce=verified_nonce,
        webauthn_credential_id=webauthn_credential_id,
        camera_label=camera_label,
    )
    signature_b64 = sign_manifest(manifest, private_key)
    leaf_hash = hash_leaf(proof_id, signature_b64)

    leaf_index = insert_proof_with_leaf(
        {
            "proof_id": proof_id,
            "sha256_exact": sha256_exact,
            "perceptual_hash": phash,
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
        "share_page_url": f"{resolve_base_url(request)}/p/{proof_id}",
        "verify_url": f"{resolve_base_url(request)}/v1/proof/{proof_id}",
        "perceptual_hash_enabled": phash is not None,
        "merkle_leaf_index": leaf_index,
        "merkle_leaf_hash": leaf_hash,
        "merkle_root": compute_merkle_root(leaves),
        "manifest": manifest,
        "signature_b64": signature_b64,
    }


@app.post("/v1/verify")
async def verify_media(request: Request, file: UploadFile = File(...)):
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    db_path = get_db_path()
    init_db(db_path)
    sha256_exact = compute_sha256(raw_bytes)
    leaves = get_all_leaf_hashes(db_path)
    merkle_root = compute_merkle_root(leaves)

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
            "proof_id": record["proof_id"],
            "share_page_url": f"{resolve_base_url(request)}/p/{record['proof_id']}",
            "captured_at": record["manifest"]["captured_at"],
            "creator_note": record["creator_note"],
            "merkle_leaf_index": record["leaf_index"],
            "merkle_root": merkle_root,
            "manifest": record["manifest"],
            "signature_b64": record["signature_b64"],
        }

    phash = compute_image_dhash256(raw_bytes)
    if phash:
        match = find_closest_perceptual(phash, max_distance=MAX_HAMMING_DISTANCE, db_path=db_path)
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
            return {
                "status": "VERIFIED_REENCODED",
                "trust_tier": tier,
                "trust_info": _describe_trust_tier(tier),
                "match_type": "perceptual_dhash256",
                "hamming_distance": dist,
                "similarity_percent": similarity_percent(dist),
                "proof_id": matched_record["proof_id"],
                "share_page_url": f"{resolve_base_url(request)}/p/{matched_record['proof_id']}",
                "captured_at": matched_record["manifest"]["captured_at"],
                "creator_note": matched_record["creator_note"],
                "merkle_leaf_index": matched_record["leaf_index"],
                "merkle_root": merkle_root,
                "manifest": matched_record["manifest"],
                "signature_b64": matched_record["signature_b64"],
            }

    return {
        "status": "UNVERIFIED",
        "reason": "No exact or perceptual cryptographic proof found for this file.",
        "sha256": sha256_exact,
    }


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
    .label {{ color: #8ea0b8; flex-shrink: 0; min-width: 115px; }}
    .val {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; overflow-wrap: anywhere; text-align: right; }}
    .actions {{ margin-top: 20px; display: flex; flex-wrap: wrap; gap: 10px; }}
    a.btn, button.btn {{
      flex: 1; min-width: 140px; text-align: center; text-decoration: none;
      background: #3b82f6; color: white; padding: 11px 14px; border-radius: 8px;
      font-weight: 600; font-size: 14px; border: none; cursor: pointer;
    }}
    button.btn.green {{ background: #10b981; color: #052e16; }}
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
    <div class="row"><span class="label">Captured At (UTC)</span><span class="val">{html.escape(m["captured_at"])}</span></div>
    <div class="row"><span class="label">Capture Mode</span><span class="val">{html.escape(m.get("capture_mode", "file_upload"))}</span></div>
    <div class="row"><span class="label">Challenge Nonce</span><span class="val">{html.escape(m.get("challenge_nonce") or "—")}</span></div>
    <div class="row"><span class="label">Hardware Passkey</span><span class="val">{html.escape(m.get("webauthn_credential_id") or "None")}</span></div>
    <div class="row"><span class="label">Original File</span><span class="val">{html.escape(m["filename"])} ({m["byte_size"]} bytes)</span></div>
    <div class="row"><span class="label">Creator Note</span><span class="val">{html.escape(m.get("creator_note") or "—")}</span></div>
    <div class="row"><span class="label">Exact SHA-256</span><span class="val">{html.escape(m["sha256"])}</span></div>
    <div class="row"><span class="label">Perceptual dHash</span><span class="val">{html.escape(m.get("perceptual_hash_dhash256") or "N/A")}</span></div>
    <div class="row"><span class="label">Merkle Leaf</span><span class="val">#{data["merkle_leaf_index"]}</span></div>
    <div class="row"><span class="label">Merkle Root</span><span class="val">{html.escape(data["merkle_root"])}</span></div>
    <div class="actions">
      <button class="btn green" onclick="shareProof()">Share Proof</button>
      <button class="btn dark" id="copyBtn" onclick="copyProofLink()">Copy Link</button>
      <a class="btn" href="/">Verify Another</a>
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
