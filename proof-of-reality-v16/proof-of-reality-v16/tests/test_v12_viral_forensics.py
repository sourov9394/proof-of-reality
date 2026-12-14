import io
import os
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image

from app.main import app


def _make_ai_sized_smooth_image() -> bytes:
    img = Image.new("RGB", (1024, 1024), (120, 140, 160))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class TestViralForensicsV12(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        os.environ["POR_DB_PATH"] = str(Path(self.tmpdir.name) / "test.db")
        os.environ["POR_KEY_PATH"] = str(Path(self.tmpdir.name) / "test.pem")
        self.client = TestClient(app)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_viral_unverified_high_forensic_risk(self):
        raw = _make_ai_sized_smooth_image()
        res = self.client.post("/v1/verify", files={"file": ("viral.png", raw, "image/png")})
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["status"], "UNVERIFIED")
        fs = body["forensic_signals"]
        self.assertEqual(fs["forensic_risk"], "HIGH")
        joined = " ".join(fs["forensic_risk_reasons"])
        self.assertIn("1024x1024", joined)
        self.assertIn("micro-noise", joined)

    def test_photoshop_editing_software_flagged(self):
        raw = _make_ai_sized_smooth_image() + b"Adobe Photoshop CC"
        res = self.client.post("/v1/verify", files={"file": ("edited.png", raw, "image/png")})
        self.assertEqual(res.status_code, 200)
        fs = res.json()["forensic_signals"]
        self.assertIn("photoshop", fs["editing_software_detected"])
        self.assertEqual(fs["forensic_risk"], "HIGH")

    def test_plain_english_box_titles(self):
        home = self.client.get("/")
        self.assertEqual(home.status_code, 200)
        self.assertIn("1. Take Live Proof Now (Camera / Voice)", home.text)
        self.assertIn("2. Date-Stamp a Saved File", home.text)
        self.assertIn("3. Check Any File (Real, Edited, or AI)", home.text)
