import json
import os
import sqlite3
import ssl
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
    return (
        os.getenv("DATABASE_URL")
        or os.getenv("POSTGRES_URL")
        or ""
    ).strip()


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
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_proofs_sha256 ON proofs (sha256_exact)"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_proofs_leaf_index ON proofs (leaf_index)"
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
            ("leaf_index", "INTEGER"),
            ("leaf_hash", "TEXT"),
        ]:
            if col_name not in cols:
                conn.execute(f"ALTER TABLE proofs ADD COLUMN {col_name} {col_type}")

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_proofs_sha256 ON proofs (sha256_exact)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_proofs_leaf_index ON proofs (leaf_index)"
        )
        conn.commit()


def insert_proof_with_leaf(
    record: Dict[str, Any], db_path: Path = DEFAULT_DB_PATH
) -> int:
    if _is_postgres():
        conn = _pg_connect()
        try:
            cur = conn.cursor()
            cur.execute("SELECT COALESCE(MAX(leaf_index), -1) + 1 FROM proofs")
            next_idx = int(cur.fetchone()[0])
            cur.execute(
                """
                INSERT INTO proofs (
                    proof_id, sha256_exact, perceptual_hash, filename, mime_type, byte_size,
                    creator_note, manifest_json, signature_b64, signer_pubkey_b64,
                    leaf_index, leaf_hash, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    record["proof_id"],
                    record["sha256_exact"],
                    record.get("perceptual_hash"),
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
                proof_id, sha256_exact, perceptual_hash, filename, mime_type, byte_size,
                creator_note, manifest_json, signature_b64, signer_pubkey_b64,
                leaf_index, leaf_hash, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["proof_id"],
                record["sha256_exact"],
                record.get("perceptual_hash"),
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


def find_by_sha256(
    sha256_exact: str, db_path: Path = DEFAULT_DB_PATH
) -> Optional[Dict[str, Any]]:
    if _is_postgres():
        conn = _pg_connect()
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT proof_id, sha256_exact, perceptual_hash, filename, mime_type, byte_size, creator_note, manifest_json, signature_b64, signer_pubkey_b64, leaf_index, leaf_hash, created_at FROM proofs WHERE sha256_exact = %s ORDER BY created_at ASC LIMIT 1",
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
                "SELECT proof_id, sha256_exact, perceptual_hash, filename, mime_type, byte_size, creator_note, manifest_json, signature_b64, signer_pubkey_b64, leaf_index, leaf_hash, created_at FROM proofs WHERE perceptual_hash IS NOT NULL AND perceptual_hash != ''"
            )
            rows = cur.fetchall()
        finally:
            conn.close()

        best_match: Optional[Dict[str, Any]] = None
        best_dist = max_distance + 1
        for row in rows:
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
        dist = hamming_distance_hex(target_phash, row["perceptual_hash"])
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
                "SELECT proof_id, sha256_exact, perceptual_hash, filename, mime_type, byte_size, creator_note, manifest_json, signature_b64, signer_pubkey_b64, leaf_index, leaf_hash, created_at FROM proofs WHERE proof_id = %s",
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
    return {
        "proof_id": row["proof_id"],
        "sha256_exact": row["sha256_exact"],
        "perceptual_hash": row["perceptual_hash"],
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
        "filename": row[3],
        "mime_type": row[4],
        "byte_size": row[5],
        "creator_note": row[6],
        "manifest": json.loads(row[7]),
        "signature_b64": row[8],
        "signer_pubkey_b64": row[9],
        "leaf_index": row[10],
        "leaf_hash": row[11],
        "created_at": row[12],
    }
