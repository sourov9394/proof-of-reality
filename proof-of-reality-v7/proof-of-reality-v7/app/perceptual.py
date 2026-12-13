import io
from typing import Optional
from PIL import Image, ImageOps


def compute_image_dhash256(raw_bytes: bytes) -> Optional[str]:
    """Compute a 256-bit difference hash (dHash) for an image using Pillow."""
    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
            img = ImageOps.exif_transpose(img).convert("L")
            resized = img.resize((17, 16), Image.Resampling.LANCZOS)
            pixels = list(resized.getdata())
    except Exception:
        return None

    bits = []
    for row in range(16):
        row_start = row * 17
        for col in range(16):
            left = pixels[row_start + col]
            right = pixels[row_start + col + 1]
            bits.append("1" if left > right else "0")

    return f"{int(''.join(bits), 2):064x}"


def hamming_distance_hex(hex_a: str, hex_b: str) -> int:
    return (int(hex_a, 16) ^ int(hex_b, 16)).bit_count()


def similarity_percent(distance: int, total_bits: int = 256) -> float:
    return round((1.0 - (distance / total_bits)) * 100.0, 2)
