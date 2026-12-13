import base64
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

DEFAULT_KEY_PATH = Path(
    os.getenv(
        "POR_KEY_PATH",
        "/tmp/keys/server_ed25519.pem" if os.getenv("VERCEL") else "keys/server_ed25519.pem",
    )
)


def load_or_create_keypair(key_path: Path = DEFAULT_KEY_PATH) -> Tuple[Ed25519PrivateKey, str]:
    env_b64 = os.getenv("POR_PRIVATE_KEY_B64", "").strip()
    if env_b64:
        raw_priv = base64.b64decode(env_b64)
        private_key = Ed25519PrivateKey.from_private_bytes(raw_priv)
    elif key_path.exists():
        pem_bytes = key_path.read_bytes()
        private_key = serialization.load_pem_private_key(pem_bytes, password=None)
        if not isinstance(private_key, Ed25519PrivateKey):
            raise TypeError("Loaded key is not an Ed25519 private key.")
    else:
        key_path.parent.mkdir(parents=True, exist_ok=True)
        private_key = Ed25519PrivateKey.generate()
        pem_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        key_path.write_bytes(pem_bytes)

    pub_raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pubkey_b64 = base64.b64encode(pub_raw).decode("ascii")
    return private_key, pubkey_b64


def compute_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json_bytes(payload: Dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def build_manifest(
    proof_id: str,
    sha256_exact: str,
    perceptual_hash: Optional[str],
    filename: str,
    mime_type: str,
    byte_size: int,
    signer_pubkey_b64: str,
    creator_note: Optional[str] = None,
    capture_mode: str = "file_upload",
    trust_tier: str = "TIMESTAMPED_FILE",
    challenge_nonce: Optional[str] = None,
    webauthn_credential_id: Optional[str] = None,
    camera_label: Optional[str] = None,
    media_kind: str = "image",
    privacy_mode: str = "standard_upload",
    audio_fingerprint: Optional[str] = None,
    color_fingerprint: Optional[str] = None,
    c2pa_hardware_detected: bool = False,
) -> Dict[str, Any]:
    return {
        "version": "2.2",
        "proof_id": proof_id,
        "trust_tier": trust_tier,
        "capture_mode": capture_mode,
        "media_kind": media_kind,
        "privacy_mode": privacy_mode,
        "sha256": sha256_exact,
        "perceptual_hash_dhash256": perceptual_hash or "",
        "color_fingerprint": color_fingerprint or "",
        "audio_fingerprint": audio_fingerprint or "",
        "c2pa_hardware_detected": bool(c2pa_hardware_detected),
        "filename": filename,
        "mime_type": mime_type,
        "byte_size": byte_size,
        "creator_note": creator_note or "",
        "challenge_nonce": challenge_nonce or "",
        "webauthn_credential_id": webauthn_credential_id or "",
        "camera_label": camera_label or "",
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "signer_pubkey_b64": signer_pubkey_b64,
    }


def sign_manifest(manifest: Dict[str, Any], private_key: Ed25519PrivateKey) -> str:
    sig_bytes = private_key.sign(canonical_json_bytes(manifest))
    return base64.b64encode(sig_bytes).decode("ascii")


def verify_manifest_signature(
    manifest: Dict[str, Any], signature_b64: str, signer_pubkey_b64: str
) -> bool:
    try:
        pub_raw = base64.b64decode(signer_pubkey_b64)
        sig_bytes = base64.b64decode(signature_b64)
        public_key = Ed25519PublicKey.from_public_bytes(pub_raw)
        public_key.verify(sig_bytes, canonical_json_bytes(manifest))
        return True
    except (InvalidSignature, ValueError):
        return False
