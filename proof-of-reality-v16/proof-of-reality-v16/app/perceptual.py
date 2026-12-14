import io
from typing import Any, Dict, List, Optional
from PIL import ExifTags, Image, ImageOps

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

EDITING_SOFTWARE_KEYWORDS = (
    "photoshop",
    "gimp",
    "lightroom",
    "canva",
    "snapseed",
    "picsart",
    "affinity",
    "pixelmator",
    "facetune",
    "remini",
)

AI_STANDARD_SIZES = {
    (512, 512),
    (768, 768),
    (1024, 1024),
    (1024, 1792),
    (1792, 1024),
    (1024, 1536),
    (1536, 1024),
    (1344, 768),
    (768, 1344),
}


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


def _estimate_micro_noise(gray_img: Image.Image) -> float:
    """Estimate high-frequency adjacent-pixel luminance variation on a 128x128 crop."""
    sample = gray_img.resize((128, 128), Image.Resampling.BILINEAR)
    px = list(sample.getdata())
    diffs = 0
    count = 0
    for y in range(128):
        row = y * 128
        for x in range(127):
            diffs += abs(px[row + x] - px[row + x + 1])
            count += 1
    return round(diffs / max(1, count), 2)


def inspect_media_forensics(raw_bytes: bytes) -> Dict[str, Any]:
    """Extract EXIF camera/software metadata, image geometry, sensor-noise estimate, and AI/edit risk."""
    ai_hits = scan_ai_metadata(raw_bytes)
    info: Dict[str, Any] = {
        "is_image": False,
        "format": None,
        "dimensions": None,
        "color_mode": None,
        "exif_make": "",
        "exif_model": "",
        "exif_software": "",
        "exif_datetime_original": "",
        "editing_software_detected": [],
        "c2pa_hardware_detected": detect_c2pa_hardware_marker(raw_bytes),
        "ai_markers": ai_hits,
        "micro_noise_score": None,
        "forensic_risk": "LOW",
        "forensic_risk_reasons": [],
    }
    width = 0
    height = 0
    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
            info["is_image"] = True
            info["format"] = img.format
            width, height = img.size
            info["dimensions"] = f"{width}x{height}"
            info["color_mode"] = img.mode
            exif = img.getexif()
            if exif:
                tag_map = {ExifTags.TAGS.get(k, str(k)): v for k, v in exif.items()}
                info["exif_make"] = str(tag_map.get("Make", "")).strip()
                info["exif_model"] = str(tag_map.get("Model", "")).strip()
                info["exif_software"] = str(tag_map.get("Software", "")).strip()
                info["exif_datetime_original"] = str(tag_map.get("DateTimeOriginal", "")).strip()
            gray = ImageOps.exif_transpose(img).convert("L")
            info["micro_noise_score"] = _estimate_micro_noise(gray)
    except Exception:
        pass

    sample_lower = (raw_bytes[:262144] + raw_bytes[-262144:]).lower()
    sw_lower = info["exif_software"].lower()
    editors = [
        kw for kw in EDITING_SOFTWARE_KEYWORDS
        if kw in sw_lower or kw.encode("ascii") in sample_lower
    ]
    info["editing_software_detected"] = sorted(set(editors))

    reasons: List[str] = []
    risk_points = 0

    if ai_hits:
        reasons.append(f"AI generator signature found: {', '.join(ai_hits)}")
        info["forensic_risk"] = "CRITICAL_AI_METADATA"
        info["forensic_risk_reasons"] = reasons
        info["forensic_verdict"] = "AI_METADATA_DETECTED"
        info["standalone_forensic_score"] = 0
        info["forensic_summary"] = "AI generator metadata found: " + ", ".join(ai_hits)
        return info

    if info["editing_software_detected"]:
        risk_points += 2
        reasons.append(f"Editing software tag detected: {', '.join(info['editing_software_detected'])}")

    if info["is_image"]:
        if not info["exif_make"] and not info["exif_model"] and not info["c2pa_hardware_detected"]:
            risk_points += 1
            reasons.append("No camera EXIF hardware metadata (stripped by social app or AI-generated)")
        if (width, height) in AI_STANDARD_SIZES:
            risk_points += 2
            reasons.append(f"AI-typical output dimensions ({width}x{height})")
        if info["micro_noise_score"] is not None and info["micro_noise_score"] < 1.8:
            risk_points += 1
            reasons.append(f"Very low micro-noise smoothness ({info['micro_noise_score']})")

    if risk_points >= 3:
        info["forensic_risk"] = "HIGH"
    elif risk_points >= 1:
        info["forensic_risk"] = "MEDIUM"
    else:
        info["forensic_risk"] = "LOW"
    info["forensic_risk_reasons"] = reasons

    has_cam_hw = bool(info["exif_make"] or info["exif_model"] or info["c2pa_hardware_detected"])
    if has_cam_hw and not info["editing_software_detected"] and info["forensic_risk"] == "LOW":
        cam_name = f"{info['exif_make']} {info['exif_model']}".strip() or "C2PA Hardware Camera"
        info["forensic_verdict"] = "REAL_CAMERA_SIGNALS"
        info["standalone_forensic_score"] = 75
        info["forensic_summary"] = f"Not in Proof ledger yet, but genuine camera hardware metadata found ({cam_name}) with natural sensor noise and no AI/editor tags."
    elif info["forensic_risk"] == "HIGH":
        info["forensic_verdict"] = "HIGH_AI_OR_EDIT_RISK"
        info["standalone_forensic_score"] = 10
        info["forensic_summary"] = "No Proof ledger record, and multiple AI/editing risk signals were detected: " + "; ".join(reasons)
    else:
        info["forensic_verdict"] = "METADATA_STRIPPED_UNVERIFIED"
        info["standalone_forensic_score"] = 35
        info["forensic_summary"] = "No Proof ledger record and camera EXIF is missing (stripped by WhatsApp/social media, or downloaded from AI)."
    return info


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
