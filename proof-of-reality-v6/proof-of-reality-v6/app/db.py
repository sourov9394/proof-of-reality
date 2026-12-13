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
                    proof_id, sha256_exact, perceptual_hash, audio_fingerprint, media_kind,
                    trust_tier, filename, mime_type, byte_size,
                    creator_note, manifest_json, signature_b64, signer_pubkey_b64,
                    leaf_index, leaf_hash, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    record["proof_id"],
                    record["sha256_exact"],
                    record.get("perceptual_hash"),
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
                proof_id, sha256_exact, perceptual_hash, audio_fingerprint, media_kind,
                trust_tier, filename, mime_type, byte_size,
                creator_note, manifest_json, signature_b64, signer_pubkey_b64,
                leaf_index, leaf_hash, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["proof_id"],
                record["sha256_exact"],
                record.get("perceptual_hash"),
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
    "proof_id, sha256_exact, perceptual_hash, audio_fingerprint, media_kind, "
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
    max_distance: int = 24,
    db_path: Path = DEFAULT_DB_PATH,
) -> Optional[Tuple[Dict[str, Any], int]]:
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
        for row in rows:
            if len(row[2]) != len(target_phash):
                continue
            dist = hamming_distance_hex(target_phash, row[2])
            if dist < best_dist:
                best_dist = dist
                best_match = _pg_tuple_to_dict(row)
        if best_match is not None and best_dist <= max_distance:
            return best_match, best_dist
        return None

    with get_connection(db_path) as conn:
        rows: List[sqlite3.Row] = conn.execute(
            "SELECT * FROM proofs WHERE perceptual_hash IS NOT NULL AND perceptual_hash != ''"
        ).fetchall()

    best_match = None
    best_dist = max_distance + 1

    for row in rows:
        if len(row["perceptual_hash"]) != len(target_phash):
            continue
        dist = hamming_distance_hex(target_phash, row["perceptual_hash"])
        if dist < best_dist:
            best_dist = dist
            best_match = _row_to_dict(row)

    if best_match is not None and best_dist <= max_distance:
        return best_match, best_dist
    return None


def find_closest_audio(
    target_afp: str,
    max_distance: int = 12,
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
            if len(row[3]) != len(target_afp):
                continue
            dist = hamming_distance_hex(target_afp, row[3])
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
        "audio_fingerprint": row[3],
        "media_kind": row[4] or "image",
        "trust_tier": row[5] or "TIMESTAMPED_FILE",
        "filename": row[6],
        "mime_type": row[7],
        "byte_size": row[8],
        "creator_note": row[9],
        "manifest": json.loads(row[10]),
        "signature_b64": row[11],
        "signer_pubkey_b64": row[12],
        "leaf_index": row[13],
        "leaf_hash": row[14],
        "created_at": row[15],
    }
