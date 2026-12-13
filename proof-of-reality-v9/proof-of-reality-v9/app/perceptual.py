import io
from typing import List, Optional
from PIL import Image, ImageOps

AI_MARKERS = [
    b"chatgpt",
    b"openai",
    b"dall-e",
    b"gpt-image",
    b"midjourney",
    b"stable diffusion",
    b"stability.ai",
    b"comfyui",
    b"automatic1111",
    b"adobe firefly",
    b"trainedalgorithmicmedia",
    b"c2pa.ai_generated",
    b"runwayml",
    b"elevenlabs",
]


def scan_ai_metadata(raw_bytes: bytes) -> List[str]:
    """Scan file headers/chunks for known AI generator or C2PA synthetic media signatures."""
    if not raw_bytes:
        return []
    # Check first 256KB and last 256KB (where EXIF/PNG/XMP/C2PA chunks live)
    sample = (raw_bytes[:262144] + raw_bytes[-262144:]).lower()
    hits = []
    for marker in AI_MARKERS:
        if marker in sample:
            hits.append(marker.decode("ascii", errors="ignore"))
    return sorted(set(hits))


def _dhash256_of_image(gray_img: Image.Image) -> str:
    resized = gray_img.resize((17, 16), Image.Resampling.LANCZOS)
    pixels = list(resized.getdata())
    bits = []
    for row in range(16):
        row_start = row * 17
        for col in range(16):
            bits.append("1" if pixels[row_start + col] > pixels[row_start + col + 1] else "0")
    return f"{int(''.join(bits), 2):064x}"


def compute_image_dhash256(raw_bytes: bytes) -> Optional[str]:
    """
    Compute a Dual-Scale 512-bit perceptual hash (128 hex chars):
    - First 64 hex chars: full-frame 256-bit dHash (coarse layout)
    - Second 64 hex chars: center 50% crop 256-bit dHash (fine detail/texture)
    """
    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
            gray = ImageOps.exif_transpose(img).convert("L")
            coarse = _dhash256_of_image(gray)
            w, h = gray.size
            left = w // 4
            top = h // 4
            right = max(left + 1, (3 * w) // 4)
            bottom = max(top + 1, (3 * h) // 4)
            center = gray.crop((left, top, right, bottom))
            detail = _dhash256_of_image(center)
            return coarse + detail
    except Exception:
        return None


def hamming_distance_hex(hex_a: str, hex_b: str) -> int:
    return (int(hex_a, 16) ^ int(hex_b, 16)).bit_count()


def similarity_percent(distance: int, total_bits: int = 512) -> float:
    return round((1.0 - (distance / total_bits)) * 100.0, 2)
