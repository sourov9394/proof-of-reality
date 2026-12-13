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
    b"ideogram",
    b"leonardo.ai",
    b"bing image creator",
]


def scan_ai_metadata(raw_bytes: bytes) -> List[str]:
    """Scan file headers/chunks for known AI generator or C2PA synthetic media signatures."""
    if not raw_bytes:
        return []
    sample = (raw_bytes[:262144] + raw_bytes[-262144:]).lower()
    hits = []
    for marker in AI_MARKERS:
        if marker in sample:
            hits.append(marker.decode("ascii", errors="ignore"))
    return sorted(set(hits))


def detect_c2pa_hardware_marker(raw_bytes: bytes) -> bool:
    """Detect non-AI C2PA / Content Credentials hardware capture markers."""
    if not raw_bytes:
        return False
    sample = (raw_bytes[:262144] + raw_bytes[-262144:]).lower()
    has_c2pa = b"c2pa" in sample or b"jumb" in sample
    has_capture = b"digitalcapture" in sample or b"c2pa.created" in sample
    return bool(has_c2pa and has_capture and not scan_ai_metadata(raw_bytes))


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


def compute_color_histogram_fp(raw_bytes: bytes) -> Optional[str]:
    """
    Layer 3 Accuracy Engine: 96-bit (24 hex chars) Spatial RGB Color Opponent Fingerprint.
    Resizes to 4x4 RGB (16 blocks) and encodes 6 color bits per block:
    (R>G, G>B, B>R, R>=128, G>=128, B>=128).
    """
    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
            rgb = ImageOps.exif_transpose(img).convert("RGB").resize((4, 4), Image.Resampling.BILINEAR)
            bits = []
            for r, g, b in rgb.getdata():
                bits.append("1" if r > g else "0")
                bits.append("1" if g > b else "0")
                bits.append("1" if b > r else "0")
                bits.append("1" if r >= 128 else "0")
                bits.append("1" if g >= 128 else "0")
                bits.append("1" if b >= 128 else "0")
            return f"{int(''.join(bits), 2):024x}"
    except Exception:
        return None


def hamming_distance_hex(hex_a: str, hex_b: str) -> int:
    return (int(hex_a, 16) ^ int(hex_b, 16)).bit_count()


def similarity_percent(distance: int, total_bits: int = 512) -> float:
    return round((1.0 - (distance / total_bits)) * 100.0, 2)
