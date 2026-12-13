import base64
import json
import os
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, Optional


def publish_to_github_transparency_log(
    anchor_payload: Dict[str, Any],
) -> Optional[Dict[str, str]]:
    """
    Append the Merkle root checkpoint to a public GitHub repository's `anchors.jsonl`
    using GitHub's Contents REST API (stdlib urllib only, zero extra dependencies).
    """
    token = os.getenv("POR_ANCHOR_GITHUB_TOKEN", "").strip()
    repo = os.getenv("POR_ANCHOR_GITHUB_REPO", "").strip()  # e.g. "sourov9394/proof-of-reality-anchors"
    file_path = os.getenv("POR_ANCHOR_GITHUB_PATH", "anchors.jsonl").strip()
    if not token or not repo:
        return None

    api_url = f"https://api.github.com/repos/{repo}/contents/{file_path}"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "Proof-of-Reality-Anchor-Bot",
        "Content-Type": "application/json",
    }

    existing_content = ""
    existing_sha: Optional[str] = None

    req = urllib.request.Request(api_url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            existing_sha = data.get("sha")
            raw_b64 = data.get("content", "")
            if raw_b64:
                existing_content = base64.b64decode(raw_b64).decode("utf-8")
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise

    line = json.dumps(anchor_payload, sort_keys=True) + "\n"
    new_content = existing_content + line
    body: Dict[str, Any] = {
        "message": f"Anchor Merkle root {anchor_payload['merkle_root'][:12]} ({anchor_payload['total_proofs']} proofs)",
        "content": base64.b64encode(new_content.encode("utf-8")).decode("ascii"),
    }
    if existing_sha:
        body["sha"] = existing_sha

    put_req = urllib.request.Request(
        api_url,
        data=json.dumps(body).encode("utf-8"),
        headers=headers,
        method="PUT",
    )
    with urllib.request.urlopen(put_req, timeout=12) as resp:
        res_data = json.loads(resp.read().decode("utf-8"))
        commit = res_data.get("commit", {})
        return {
            "anchor_type": "github_transparency_log",
            "external_ref": commit.get("sha", ""),
            "external_url": commit.get("html_url", f"https://github.com/{repo}/blob/main/{file_path}"),
        }


def build_anchor_payload(
    anchor_id: str,
    merkle_root: str,
    total_proofs: int,
    signer_pubkey_b64: str,
    signature_b64: str,
) -> Dict[str, Any]:
    return {
        "anchor_id": anchor_id,
        "merkle_root": merkle_root,
        "total_proofs": total_proofs,
        "anchored_at": datetime.now(timezone.utc).isoformat(),
        "signer_pubkey_b64": signer_pubkey_b64,
        "signature_b64": signature_b64,
    }
