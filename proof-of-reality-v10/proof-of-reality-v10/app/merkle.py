import hashlib
from typing import Any, Dict, List


def hash_leaf(proof_id: str, signature_b64: str) -> str:
    payload = f"leaf:{proof_id}:{signature_b64}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def hash_node(left_hex: str, right_hex: str) -> str:
    payload = f"node:{left_hex}:{right_hex}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def compute_merkle_root(leaves: List[str]) -> str:
    if not leaves:
        return hashlib.sha256(b"empty_merkle_tree").hexdigest()

    level = list(leaves)
    while len(level) > 1:
        next_level: List[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            next_level.append(hash_node(left, right))
        level = next_level
    return level[0]


def build_inclusion_proof(leaves: List[str], target_index: int) -> List[Dict[str, str]]:
    if target_index < 0 or target_index >= len(leaves):
        raise IndexError("Leaf index out of range.")

    audit_path: List[Dict[str, str]] = []
    idx = target_index
    level = list(leaves)

    while len(level) > 1:
        is_right_node = idx % 2 == 1
        sibling_idx = idx - 1 if is_right_node else idx + 1
        sibling_hash = level[sibling_idx] if sibling_idx < len(level) else level[idx]
        audit_path.append(
            {
                "position": "left" if is_right_node else "right",
                "hash": sibling_hash,
            }
        )

        next_level: List[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            next_level.append(hash_node(left, right))
        level = next_level
        idx //= 2

    return audit_path


def verify_inclusion_proof(
    leaf_hash: str, audit_path: List[Dict[str, str]], expected_root: str
) -> bool:
    current = leaf_hash
    for step in audit_path:
        pos = step.get("position")
        sibling = step.get("hash", "")
        if pos == "left":
            current = hash_node(sibling, current)
        elif pos == "right":
            current = hash_node(current, sibling)
        else:
            return False
    return current == expected_root
