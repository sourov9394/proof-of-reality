import io
import os
import random
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image

from app.main import app


def _make_noisy_photo(with_exif: bool = False) -> bytes:
    rng = random.Random(42)
    img = Image.new("RGB", (200, 200))
    px = [(rng.randint(20, 230), rng.randint(20, 230), rng.randint(20, 230)) for _ in range(200 * 200)]
    img.putdata(px)
    buf = io.BytesIO()
    if with_exif:
        exif = img.getexif()
        exif[0x010F] = "Apple"         # Make
        exif[0x0110] = "iPhone 15 Pro" # Model
        img.save(buf, format="JPEG", exif=exif.tobytes(), quality=92)
    else:
        img.save(buf, format="JPEG", quality=92)
    return buf.getvalue()


class TestStandaloneBox3V14(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        os.environ["POR_DB_PATH"] = str(Path(self.tmpdir.name) / "test.db")
        os.environ["POR_KEY_PATH"] = str(Path(self.tmpdir.name) / "test.pem")
        self.client = TestClient(app)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_real_phone_exif_detected_without_ledger(self):
        phone_jpg = _make_noisy_photo(with_exif=True)
        res = self.client.post("/v1/verify", files={"file": ("iphone.jpg", phone_jpg, "image/jpeg")})
        self.assertEqual(res.status_code, 200)
        fs = res.json()["forensic_signals"]
        self.assertEqual(fs["exif_make"], "Apple")
        self.assertEqual(fs["exif_model"], "iPhone 15 Pro")
        self.assertEqual(fs["forensic_verdict"], "REAL_CAMERA_SIGNALS")
        self.assertEqual(fs["standalone_forensic_score"], 75)

    def test_stripped_exif_photo_verdict(self):
        stripped_jpg = _make_noisy_photo(with_exif=False)
        res = self.client.post("/v1/verify", files={"file": ("wa.jpg", stripped_jpg, "image/jpeg")})
        self.assertEqual(res.status_code, 200)
        fs = res.json()["forensic_signals"]
        self.assertEqual(fs["forensic_verdict"], "METADATA_STRIPPED_UNVERIFIED")
        self.assertEqual(fs["standalone_forensic_score"], 35)
