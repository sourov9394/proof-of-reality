import io
import os
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image, ImageDraw

from app.main import app


def make_photo_bytes() -> bytes:
    img = Image.new("RGB", (320, 240), color=(30, 60, 110))
    draw = ImageDraw.Draw(img)
    draw.rectangle([50, 40, 170, 190], fill=(240, 190, 60))
    draw.ellipse([160, 70, 270, 180], fill=(80, 210, 150))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class TestStrictSecurityV8(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        os.environ["POR_DB_PATH"] = str(Path(self.tmpdir.name) / "test_v8.db")
        os.environ["POR_KEY_PATH"] = str(Path(self.tmpdir.name) / "test_v8.pem")
        self.client_cm = TestClient(app)
        self.client = self.client_cm.__enter__()

    def tearDown(self):
        self.client_cm.__exit__(None, None, None)
        self.tmpdir.cleanup()

    def test_ai_metadata_blocked_and_fuzzy_match_downgraded(self):
        orig = make_photo_bytes()

        # 1. AI-tagged image is rejected from signing
        ai_fake = orig + b"\nSoftware: ChatGPT OpenAI DALL-E"
        bad_sign = self.client.post(
            "/v1/sign",
            files={"file": ("ai.png", ai_fake, "image/png")},
        )
        self.assertEqual(bad_sign.status_code, 400)
        self.assertIn("AI-generated metadata detected", bad_sign.json()["detail"])

        # 2. Sign clean original
        ok_sign = self.client.post(
            "/v1/sign",
            files={"file": ("real.png", orig, "image/png")},
        )
        self.assertEqual(ok_sign.status_code, 200)

        # 3. AI-tagged copy in /v1/verify is caught as AI_METADATA_DETECTED
        v_ai = self.client.post(
            "/v1/verify",
            files={"file": ("ai.png", ai_fake, "image/png")},
        )
        self.assertEqual(v_ai.json()["status"], "AI_METADATA_DETECTED")

        # 4. Compressed JPEG copy returns VISUAL_SIMILARITY_ONLY (never falsely claims VERIFIED_EXACT)
        with Image.open(io.BytesIO(orig)) as im:
            buf = io.BytesIO()
            im.save(buf, format="JPEG", quality=60)
            jpg = buf.getvalue()

        v_jpg = self.client.post(
            "/v1/verify",
            files={"file": ("compressed.jpg", jpg, "image/jpeg")},
        )
        self.assertEqual(v_jpg.json()["status"], "VISUAL_SIMILARITY_ONLY")
        self.assertIn("NOT A 100% CRYPTOGRAPHIC MATCH", v_jpg.json()["warning"])


if __name__ == "__main__":
    unittest.main()
