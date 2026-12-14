import hashlib
import json
import os
import sqlite3
import ssl
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from app.perceptual import hamming_distance_hex

DEFAULT_DB_PATH = Path(
    os.getenv(
        "POR_DB_PATH",
        "/tmp/data/proofs.db" if os.getenv("VERCEL") else "data/proofs.db",
    )
)


def _get_database_url() -> str:
    return (os.getenv("DATABASE_URL") or os.getenv("POSTGRES_URL") or "").strip()


def _is_postgres() -> bool:
    url = _get_database_url()
    return url.startswith("postgres://") or url.startswith("postgresql://")


def _pg_connect():
    import pg8000.dbapi

    url = _get_database_url()
    parsed = urlparse(url)
    ssl_ctx = ssl.create_default_context()
    return pg8000.dbapi.connect(
        user=parsed.username,
        password=parsed.password,
        host=parsed.hostname,
        port=parsed.port or 5432,
        database=(parsed.path or "/").lstrip("/"),
        ssl_context=ssl_ctx,
    )


def get_connection(db_path: Path = DEFAULT_DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path = DEFAULT_DB_PATH) -> None:
    if _is_postgres():
        conn = _pg_connect()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS proofs (
                    proof_id TEXT PRIMARY KEY,
                    sha256_exact TEXT NOT NULL,
                    perceptual_hash TEXT,
                    color_fingerprint TEXT,
                    audio_fingerprint TEXT,
                    media_kind TEXT DEFAULT 'image',
                    trust_tier TEXT DEFAULT 'TIMESTAMPED_FILE',
                    filename TEXT NOT NULL,
                    mime_type TEXT NOT NULL,
                    byte_size BIGINT NOT NULL,
                    creator_note TEXT,
                    manifest_json TEXT NOT NULL,
                    signature_b64 TEXT NOT NULL,
                    signer_pubkey_b64 TEXT NOT NULL,
                    leaf_index INTEGER,
                    leaf_hash TEXT,
                    created_at TEXT NOT NULL
                )
                """
            )
            cur.execute("ALTER TABLE proofs ADD COLUMN IF NOT EXISTS trust_tier TEXT DEFAULT 'TIMESTAMPED_FILE'")
            cur.execute("ALTER TABLE proofs ADD COLUMN IF NOT EXISTS color_fingerprint TEXT")
            cur.execute("ALTER TABLE proofs ADD COLUMN IF NOT EXISTS audio_fingerprint TEXT")
            cur.execute("ALTER TABLE proofs ADD COLUMN IF NOT EXISTS media_kind TEXT DEFAULT 'image'")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS challenges (
                    challenge_id TEXT PRIMARY KEY,
                    nonce TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            cur.execute("CREATE INDEX IF NOT EXISTS idx_proofs_sha256 ON proofs (sha256_exact)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_proofs_leaf_index ON proofs (leaf_index)")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS api_keys (
                    key_id TEXT PRIMARY KEY,
                    key_prefix TEXT NOT NULL,
                    key_hash TEXT NOT NULL UNIQUE,
                    app_name TEXT NOT NULL,
                    owner_email TEXT NOT NULL,
                    requests_count INTEGER NOT NULL DEFAULT 0,
                    webhook_url TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                )
                """
            )
            cur.execute("ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS webhook_url TEXT DEFAULT ''")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS pilot_requests (
                    request_id TEXT PRIMARY KEY,
                    contact_name TEXT NOT NULL,
                    company_name TEXT NOT NULL,
                    email TEXT NOT NULL,
                    use_case TEXT NOT NULL,
                    plan TEXT DEFAULT 'Starter Pilot',
                    created_at TEXT NOT NULL
                )
                """
            )
            cur.execute("ALTER TABLE pilot_requests ADD COLUMN IF NOT EXISTS plan TEXT DEFAULT 'Starter Pilot'")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS ledger_anchors (
                    anchor_id TEXT PRIMARY KEY,
                    merkle_root TEXT NOT NULL,
                    total_proofs INTEGER NOT NULL,
                    anchor_type TEXT NOT NULL,
                    external_ref TEXT,
                    external_url TEXT,
                    signature_b64 TEXT NOT NULL,
                    anchored_at TEXT NOT NULL
                )
                """
            )
            conn.commit()
        finally:
            conn.close()
        return

    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS proofs (
                proof_id TEXT PRIMARY KEY,
                sha256_exact TEXT NOT NULL,
                perceptual_hash TEXT,
                color_fingerprint TEXT,
                audio_fingerprint TEXT,
                media_kind TEXT DEFAULT 'image',
                trust_tier TEXT DEFAULT 'TIMESTAMPED_FILE',
                filename TEXT NOT NULL,
                mime_type TEXT NOT NULL,
                byte_size INTEGER NOT NULL,
                creator_note TEXT,
                manifest_json TEXT NOT NULL,
                signature_b64 TEXT NOT NULL,
                signer_pubkey_b64 TEXT NOT NULL,
                leaf_index INTEGER,
                leaf_hash TEXT,
                created_at TEXT NOT NULL
            )
            """
        )
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(proofs)").fetchall()]
        for col_name, col_type in [
            ("perceptual_hash", "TEXT"),
            ("color_fingerprint", "TEXT"),
            ("audio_fingerprint", "TEXT"),
            ("media_kind", "TEXT DEFAULT 'image'"),
            ("trust_tier", "TEXT DEFAULT 'TIMESTAMPED_FILE'"),
            ("leaf_index", "INTEGER"),
            ("leaf_hash", "TEXT"),
        ]:
            if col_name not in cols:
                conn.execute(f"ALTER TABLE proofs ADD COLUMN {col_name} {col_type}")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS challenges (
                challenge_id TEXT PRIMARY KEY,
                nonce TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                used INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_proofs_sha256 ON proofs (sha256_exact)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_proofs_leaf_index ON proofs (leaf_index)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS api_keys (
                key_id TEXT PRIMARY KEY,
                key_prefix TEXT NOT NULL,
                key_hash TEXT NOT NULL UNIQUE,
                app_name TEXT NOT NULL,
                owner_email TEXT NOT NULL,
                requests_count INTEGER NOT NULL DEFAULT 0,
                webhook_url TEXT DEFAULT '',
                created_at TEXT NOT NULL
            )
            """
        )
        api_cols = [r["name"] for r in conn.execute("PRAGMA table_info(api_keys)").fetchall()]
        if "webhook_url" not in api_cols:
            conn.execute("ALTER TABLE api_keys ADD COLUMN webhook_url TEXT DEFAULT ''")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pilot_requests (
                request_id TEXT PRIMARY KEY,
                contact_name TEXT NOT NULL,
                company_name TEXT NOT NULL,
                email TEXT NOT NULL,
                use_case TEXT NOT NULL,
                plan TEXT DEFAULT 'Starter Pilot',
                created_at TEXT NOT NULL
            )
            """
        )
        pilot_cols = [r["name"] for r in conn.execute("PRAGMA table_info(pilot_requests)").fetchall()]
        if "plan" not in pilot_cols:
            conn.execute("ALTER TABLE pilot_requests ADD COLUMN plan TEXT DEFAULT 'Starter Pilot'")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ledger_anchors (
                anchor_id TEXT PRIMARY KEY,
                merkle_root TEXT NOT NULL,
                total_proofs INTEGER NOT NULL,
                anchor_type TEXT NOT NULL,
                external_ref TEXT,
                external_url TEXT,
                signature_b64 TEXT NOT NULL,
                anchored_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def create_challenge(
    challenge_id: str, nonce: str, expires_at: str, db_path: Path = DEFAULT_DB_PATH
) -> None:
    if _is_postgres():
        conn = _pg_connect()
        try:
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO challenges (challenge_id, nonce, expires_at, used) VALUES (%s, %s, %s, 0)",
                (challenge_id, nonce, expires_at),
            )
            conn.commit()
        finally:
            conn.close()
        return

    with get_connection(db_path) as conn:
        conn.execute(
            "INSERT INTO challenges (challenge_id, nonce, expires_at, used) VALUES (?, ?, ?, 0)",
            (challenge_id, nonce, expires_at),
        )
        conn.commit()


def consume_challenge(
    challenge_id: str, db_path: Path = DEFAULT_DB_PATH
) -> Optional[str]:
    now_iso = datetime.now(timezone.utc).isoformat()
    if _is_postgres():
        conn = _pg_connect()
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT nonce, expires_at, used FROM challenges WHERE challenge_id = %s",
                (challenge_id,),
            )
            row = cur.fetchone()
            if not row or row[2] != 0 or row[1] < now_iso:
                return None
            cur.execute(
                "UPDATE challenges SET used = 1 WHERE challenge_id = %s AND used = 0",
                (challenge_id,),
            )
            conn.commit()
            return row[0]
        finally:
            conn.close()

    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT nonce, expires_at, used FROM challenges WHERE challenge_id = ?",
            (challenge_id,),
        ).fetchone()
        if not row or row["used"] != 0 or row["expires_at"] < now_iso:
            return None
        conn.execute(
            "UPDATE challenges SET used = 1 WHERE challenge_id = ? AND used = 0",
            (challenge_id,),
        )
        conn.commit()
        return row["nonce"]


def insert_proof_with_leaf(
    record: Dict[str, Any], db_path: Path = DEFAULT_DB_PATH
) -> int:
    trust_tier = record.get("trust_tier", "TIMESTAMPED_FILE")
    media_kind = record.get("media_kind", "image")
    color_fp = record.get("color_fingerprint")
    audio_fp = record.get("audio_fingerprint")
    if _is_postgres():
        conn = _pg_connect()
        try:
            cur = conn.cursor()
            cur.execute("SELECT COALESCE(MAX(leaf_index), -1) + 1 FROM proofs")
            next_idx = int(cur.fetchone()[0])
            cur.execute(
                """
                INSERT INTO proofs (
                    proof_id, sha256_exact, perceptual_hash, color_fingerprint, audio_fingerprint, media_kind,
                    trust_tier, filename, mime_type, byte_size,
                    creator_note, manifest_json, signature_b64, signer_pubkey_b64,
                    leaf_index, leaf_hash, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    record["proof_id"],
                    record["sha256_exact"],
                    record.get("perceptual_hash"),
                    color_fp,
                    audio_fp,
                    media_kind,
                    trust_tier,
                    record["filename"],
                    record["mime_type"],
                    record["byte_size"],
                    record.get("creator_note", ""),
                    json.dumps(record["manifest"], sort_keys=True),
                    record["signature_b64"],
                    record["signer_pubkey_b64"],
                    next_idx,
                    record["leaf_hash"],
                    record["manifest"]["captured_at"],
                ),
            )
            conn.commit()
            return next_idx
        finally:
            conn.close()

    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT COALESCE(MAX(leaf_index), -1) + 1 AS next_idx FROM proofs"
        ).fetchone()
        next_idx = int(row["next_idx"])

        conn.execute(
            """
            INSERT INTO proofs (
                proof_id, sha256_exact, perceptual_hash, color_fingerprint, audio_fingerprint, media_kind,
                trust_tier, filename, mime_type, byte_size,
                creator_note, manifest_json, signature_b64, signer_pubkey_b64,
                leaf_index, leaf_hash, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["proof_id"],
                record["sha256_exact"],
                record.get("perceptual_hash"),
                color_fp,
                audio_fp,
                media_kind,
                trust_tier,
                record["filename"],
                record["mime_type"],
                record["byte_size"],
                record.get("creator_note", ""),
                json.dumps(record["manifest"], sort_keys=True),
                record["signature_b64"],
                record["signer_pubkey_b64"],
                next_idx,
                record["leaf_hash"],
                record["manifest"]["captured_at"],
            ),
        )
        conn.commit()
    return next_idx


def get_all_leaf_hashes(db_path: Path = DEFAULT_DB_PATH) -> List[str]:
    if _is_postgres():
        conn = _pg_connect()
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT leaf_hash FROM proofs WHERE leaf_hash IS NOT NULL ORDER BY leaf_index ASC"
            )
            return [r[0] for r in cur.fetchall()]
        finally:
            conn.close()

    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT leaf_hash FROM proofs WHERE leaf_hash IS NOT NULL ORDER BY leaf_index ASC"
        ).fetchall()
    return [r["leaf_hash"] for r in rows]


_PG_COLS = (
    "proof_id, sha256_exact, perceptual_hash, color_fingerprint, audio_fingerprint, media_kind, "
    "trust_tier, filename, mime_type, byte_size, creator_note, manifest_json, "
    "signature_b64, signer_pubkey_b64, leaf_index, leaf_hash, created_at"
)


def find_by_sha256(
    sha256_exact: str, db_path: Path = DEFAULT_DB_PATH
) -> Optional[Dict[str, Any]]:
    if _is_postgres():
        conn = _pg_connect()
        try:
            cur = conn.cursor()
            cur.execute(
                f"SELECT {_PG_COLS} FROM proofs WHERE sha256_exact = %s ORDER BY created_at ASC LIMIT 1",
                (sha256_exact,),
            )
            row = cur.fetchone()
            return _pg_tuple_to_dict(row) if row else None
        finally:
            conn.close()

    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM proofs WHERE sha256_exact = ? ORDER BY created_at ASC LIMIT 1",
            (sha256_exact,),
        ).fetchone()
    return _row_to_dict(row) if row else None


def find_closest_perceptual(
    target_phash: str,
    max_distance: int = 14,
    target_color_fp: Optional[str] = None,
    max_color_distance: int = 18,
    db_path: Path = DEFAULT_DB_PATH,
) -> Optional[Tuple[Dict[str, Any], int, Optional[int]]]:
    if _is_postgres():
        conn = _pg_connect()
        try:
            cur = conn.cursor()
            cur.execute(
                f"SELECT {_PG_COLS} FROM proofs WHERE perceptual_hash IS NOT NULL AND perceptual_hash != ''"
            )
            rows = cur.fetchall()
        finally:
            conn.close()

        best_match: Optional[Dict[str, Any]] = None
        best_dist = max_distance + 1
        best_color_dist: Optional[int] = None
        for row in rows:
            if len(row[2]) != len(target_phash):
                continue
            dist = hamming_distance_hex(target_phash, row[2])
            if dist > max_distance:
                continue
            cand_color = row[3]
            c_dist: Optional[int] = None
            if target_color_fp and cand_color and len(cand_color) == len(target_color_fp):
                c_dist = hamming_distance_hex(target_color_fp, cand_color)
                if c_dist > max_color_distance:
                    continue
            if dist < best_dist:
                best_dist = dist
                best_color_dist = c_dist
                best_match = _pg_tuple_to_dict(row)
        if best_match is not None and best_dist <= max_distance:
            return best_match, best_dist, best_color_dist
        return None

    with get_connection(db_path) as conn:
        rows: List[sqlite3.Row] = conn.execute(
            "SELECT * FROM proofs WHERE perceptual_hash IS NOT NULL AND perceptual_hash != ''"
        ).fetchall()

    best_match = None
    best_dist = max_distance + 1
    best_color_dist = None

    for row in rows:
        if len(row["perceptual_hash"]) != len(target_phash):
            continue
        dist = hamming_distance_hex(target_phash, row["perceptual_hash"])
        if dist > max_distance:
            continue
        cand_color = row["color_fingerprint"] if "color_fingerprint" in row.keys() else None
        c_dist: Optional[int] = None
        if target_color_fp and cand_color and len(cand_color) == len(target_color_fp):
            c_dist = hamming_distance_hex(target_color_fp, cand_color)
            if c_dist > max_color_distance:
                continue
        if dist < best_dist:
            best_dist = dist
            best_color_dist = c_dist
            best_match = _row_to_dict(row)

    if best_match is not None and best_dist <= max_distance:
        return best_match, best_dist, best_color_dist
    return None


def find_closest_audio(
    target_afp: str,
    max_distance: int = 8,
    db_path: Path = DEFAULT_DB_PATH,
) -> Optional[Tuple[Dict[str, Any], int]]:
    if _is_postgres():
        conn = _pg_connect()
        try:
            cur = conn.cursor()
            cur.execute(
                f"SELECT {_PG_COLS} FROM proofs WHERE audio_fingerprint IS NOT NULL AND audio_fingerprint != ''"
            )
            rows = cur.fetchall()
        finally:
            conn.close()

        best_match: Optional[Dict[str, Any]] = None
        best_dist = max_distance + 1
        for row in rows:
            if len(row[4]) != len(target_afp):
                continue
            dist = hamming_distance_hex(target_afp, row[4])
            if dist < best_dist:
                best_dist = dist
                best_match = _pg_tuple_to_dict(row)
        if best_match is not None and best_dist <= max_distance:
            return best_match, best_dist
        return None

    with get_connection(db_path) as conn:
        rows: List[sqlite3.Row] = conn.execute(
            "SELECT * FROM proofs WHERE audio_fingerprint IS NOT NULL AND audio_fingerprint != ''"
        ).fetchall()

    best_match = None
    best_dist = max_distance + 1

    for row in rows:
        if len(row["audio_fingerprint"]) != len(target_afp):
            continue
        dist = hamming_distance_hex(target_afp, row["audio_fingerprint"])
        if dist < best_dist:
            best_dist = dist
            best_match = _row_to_dict(row)

    if best_match is not None and best_dist <= max_distance:
        return best_match, best_dist
    return None


def find_by_proof_id(
    proof_id: str, db_path: Path = DEFAULT_DB_PATH
) -> Optional[Dict[str, Any]]:
    if _is_postgres():
        conn = _pg_connect()
        try:
            cur = conn.cursor()
            cur.execute(
                f"SELECT {_PG_COLS} FROM proofs WHERE proof_id = %s",
                (proof_id,),
            )
            row = cur.fetchone()
            return _pg_tuple_to_dict(row) if row else None
        finally:
            conn.close()

    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM proofs WHERE proof_id = ?",
            (proof_id,),
        ).fetchone()
    return _row_to_dict(row) if row else None


def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
    keys = row.keys()
    return {
        "proof_id": row["proof_id"],
        "sha256_exact": row["sha256_exact"],
        "perceptual_hash": row["perceptual_hash"],
        "color_fingerprint": row["color_fingerprint"] if "color_fingerprint" in keys else None,
        "audio_fingerprint": row["audio_fingerprint"] if "audio_fingerprint" in keys else None,
        "media_kind": row["media_kind"] if "media_kind" in keys and row["media_kind"] else "image",
        "trust_tier": row["trust_tier"] if "trust_tier" in keys and row["trust_tier"] else "TIMESTAMPED_FILE",
        "filename": row["filename"],
        "mime_type": row["mime_type"],
        "byte_size": row["byte_size"],
        "creator_note": row["creator_note"],
        "manifest": json.loads(row["manifest_json"]),
        "signature_b64": row["signature_b64"],
        "signer_pubkey_b64": row["signer_pubkey_b64"],
        "leaf_index": row["leaf_index"],
        "leaf_hash": row["leaf_hash"],
        "created_at": row["created_at"],
    }


def _pg_tuple_to_dict(row: tuple) -> Dict[str, Any]:
    return {
        "proof_id": row[0],
        "sha256_exact": row[1],
        "perceptual_hash": row[2],
        "color_fingerprint": row[3],
        "audio_fingerprint": row[4],
        "media_kind": row[5] or "image",
        "trust_tier": row[6] or "TIMESTAMPED_FILE",
        "filename": row[7],
        "mime_type": row[8],
        "byte_size": row[9],
        "creator_note": row[10],
        "manifest": json.loads(row[11]),
        "signature_b64": row[12],
        "signer_pubkey_b64": row[13],
        "leaf_index": row[14],
        "leaf_hash": row[15],
        "created_at": row[16],
    }


def insert_anchor(anchor: Dict[str, Any], db_path: Path = DEFAULT_DB_PATH) -> None:
    if _is_postgres():
        conn = _pg_connect()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO ledger_anchors (
                    anchor_id, merkle_root, total_proofs, anchor_type,
                    external_ref, external_url, signature_b64, anchored_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    anchor["anchor_id"],
                    anchor["merkle_root"],
                    anchor["total_proofs"],
                    anchor["anchor_type"],
                    anchor.get("external_ref", ""),
                    anchor.get("external_url", ""),
                    anchor["signature_b64"],
                    anchor["anchored_at"],
                ),
            )
            conn.commit()
        finally:
            conn.close()
        return

    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO ledger_anchors (
                anchor_id, merkle_root, total_proofs, anchor_type,
                external_ref, external_url, signature_b64, anchored_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                anchor["anchor_id"],
                anchor["merkle_root"],
                anchor["total_proofs"],
                anchor["anchor_type"],
                anchor.get("external_ref", ""),
                anchor.get("external_url", ""),
                anchor["signature_b64"],
                anchor["anchored_at"],
            ),
        )
        conn.commit()


def list_anchors(limit: int = 25, db_path: Path = DEFAULT_DB_PATH) -> List[Dict[str, Any]]:
    if _is_postgres():
        conn = _pg_connect()
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT anchor_id, merkle_root, total_proofs, anchor_type, external_ref, external_url, signature_b64, anchored_at FROM ledger_anchors ORDER BY anchored_at DESC LIMIT %s",
                (limit,),
            )
            rows = cur.fetchall()
            return [
                {
                    "anchor_id": r[0],
                    "merkle_root": r[1],
                    "total_proofs": r[2],
                    "anchor_type": r[3],
                    "external_ref": r[4] or "",
                    "external_url": r[5] or "",
                    "signature_b64": r[6],
                    "anchored_at": r[7],
                }
                for r in rows
            ]
        finally:
            conn.close()

    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM ledger_anchors ORDER BY anchored_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        {
            "anchor_id": r["anchor_id"],
            "merkle_root": r["merkle_root"],
            "total_proofs": r["total_proofs"],
            "anchor_type": r["anchor_type"],
            "external_ref": r["external_ref"] or "",
            "external_url": r["external_url"] or "",
            "signature_b64": r["signature_b64"],
            "anchored_at": r["anchored_at"],
        }
        for r in rows
    ]


def insert_api_key(
    key_id: str,
    key_prefix: str,
    key_hash: str,
    app_name: str,
    owner_email: str,
    created_at: str,
    webhook_url: str = "",
    db_path: Path = DEFAULT_DB_PATH,
) -> None:
    if _is_postgres():
        conn = _pg_connect()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO api_keys (key_id, key_prefix, key_hash, app_name, owner_email, requests_count, webhook_url, created_at)
                VALUES (%s, %s, %s, %s, %s, 0, %s, %s)
                """,
                (key_id, key_prefix, key_hash, app_name, owner_email, webhook_url, created_at),
            )
            conn.commit()
        finally:
            conn.close()
        return

    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO api_keys (key_id, key_prefix, key_hash, app_name, owner_email, requests_count, webhook_url, created_at)
            VALUES (?, ?, ?, ?, ?, 0, ?, ?)
            """,
            (key_id, key_prefix, key_hash, app_name, owner_email, webhook_url, created_at),
        )
        conn.commit()


def validate_and_track_api_key(
    raw_key: str, db_path: Path = DEFAULT_DB_PATH
) -> Optional[Dict[str, Any]]:
    key_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    if _is_postgres():
        conn = _pg_connect()
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT key_id, app_name, requests_count, webhook_url FROM api_keys WHERE key_hash = %s",
                (key_hash,),
            )
            row = cur.fetchone()
            if not row:
                return None
            cur.execute(
                "UPDATE api_keys SET requests_count = requests_count + 1 WHERE key_id = %s",
                (row[0],),
            )
            conn.commit()
            return {
                "key_id": row[0],
                "app_name": row[1],
                "requests_count": row[2] + 1,
                "webhook_url": row[3] or "",
            }
        finally:
            conn.close()

    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT key_id, app_name, requests_count, webhook_url FROM api_keys WHERE key_hash = ?",
            (key_hash,),
        ).fetchone()
        if not row:
            return None
        conn.execute(
            "UPDATE api_keys SET requests_count = requests_count + 1 WHERE key_id = ?",
            (row["key_id"],),
        )
        conn.commit()
        return {
            "key_id": row["key_id"],
            "app_name": row["app_name"],
            "requests_count": row["requests_count"] + 1,
            "webhook_url": (row["webhook_url"] if "webhook_url" in row.keys() else "") or "",
        }


def update_api_key_webhook(
    raw_key: str, webhook_url: str, db_path: Path = DEFAULT_DB_PATH
) -> Optional[Dict[str, Any]]:
    key_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    if _is_postgres():
        conn = _pg_connect()
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT key_id, app_name FROM api_keys WHERE key_hash = %s",
                (key_hash,),
            )
            row = cur.fetchone()
            if not row:
                return None
            cur.execute(
                "UPDATE api_keys SET webhook_url = %s WHERE key_id = %s",
                (webhook_url, row[0]),
            )
            conn.commit()
            return {"key_id": row[0], "app_name": row[1], "webhook_url": webhook_url}
        finally:
            conn.close()

    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT key_id, app_name FROM api_keys WHERE key_hash = ?",
            (key_hash,),
        ).fetchone()
        if not row:
            return None
        conn.execute(
            "UPDATE api_keys SET webhook_url = ? WHERE key_id = ?",
            (webhook_url, row["key_id"]),
        )
        conn.commit()
        return {"key_id": row["key_id"], "app_name": row["app_name"], "webhook_url": webhook_url}


def list_api_keys_summary(limit: int = 25, db_path: Path = DEFAULT_DB_PATH) -> List[Dict[str, Any]]:
    if _is_postgres():
        conn = _pg_connect()
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT key_id, key_prefix, app_name, requests_count, webhook_url, created_at FROM api_keys ORDER BY created_at DESC LIMIT %s",
                (limit,),
            )
            rows = cur.fetchall()
            return [
                {
                    "key_id": r[0],
                    "key_prefix": r[1],
                    "app_name": r[2],
                    "requests_count": r[3],
                    "webhook_url": r[4] or "",
                    "created_at": r[5],
                }
                for r in rows
            ]
        finally:
            conn.close()

    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT key_id, key_prefix, app_name, requests_count, webhook_url, created_at FROM api_keys ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        {
            "key_id": r["key_id"],
            "key_prefix": r["key_prefix"],
            "app_name": r["app_name"],
            "requests_count": r["requests_count"],
            "webhook_url": (r["webhook_url"] if "webhook_url" in r.keys() else "") or "",
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def insert_pilot_request(
    request_id: str,
    contact_name: str,
    company_name: str,
    email: str,
    use_case: str,
    created_at: str,
    plan: str = "Starter Pilot",
    db_path: Path = DEFAULT_DB_PATH,
) -> None:
    if _is_postgres():
        conn = _pg_connect()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO pilot_requests (request_id, contact_name, company_name, email, use_case, plan, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (request_id, contact_name, company_name, email, use_case, plan, created_at),
            )
            conn.commit()
        finally:
            conn.close()
        return

    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO pilot_requests (request_id, contact_name, company_name, email, use_case, plan, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (request_id, contact_name, company_name, email, use_case, plan, created_at),
        )
        conn.commit()


def list_pilot_requests(limit: int = 100, db_path: Path = DEFAULT_DB_PATH) -> List[Dict[str, Any]]:
    if _is_postgres():
        conn = _pg_connect()
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT request_id, contact_name, company_name, email, use_case, plan, created_at FROM pilot_requests ORDER BY created_at DESC LIMIT %s",
                (limit,),
            )
            rows = cur.fetchall()
            return [
                {
                    "request_id": r[0],
                    "contact_name": r[1],
                    "company_name": r[2],
                    "email": r[3],
                    "use_case": r[4],
                    "plan": r[5] or "Starter Pilot",
                    "created_at": r[6],
                }
                for r in rows
            ]
        finally:
            conn.close()

    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM pilot_requests ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        {
            "request_id": r["request_id"],
            "contact_name": r["contact_name"],
            "company_name": r["company_name"],
            "email": r["email"],
            "use_case": r["use_case"],
            "plan": (r["plan"] if "plan" in r.keys() else None) or "Starter Pilot",
            "created_at": r["created_at"],
        }
        for r in rows
    ]
