import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
from PIL import Image, ImageDraw

from app.main import app


def _make_striped_image(color_a=(20, 90, 220), color_b=(240, 200, 30), fmt="PNG") -> bytes:
    img = Image.new("RGB", (256, 256), color_a)
    draw = ImageDraw.Draw(img)
    for i in range(0, 256, 32):
        draw.rectangle([i, 0, i + 15, 255], fill=color_b)
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


def _make_recolored_same_luma(fmt="PNG") -> bytes:
    # Heavily invert RGB channels so grayscale structure is similar or shifted,
    # while RGB color histogram is completely different.
    img = Image.new("RGB", (256, 256), (220, 20, 30))
    draw = ImageDraw.Draw(img)
    for i in range(0, 256, 32):
        draw.rectangle([i, 0, i + 15, 255], fill=(10, 230, 210))
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


class TestEnterpriseV10(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        os.environ["POR_DB_PATH"] = str(Path(self.tmpdir.name) / "test.db")
        os.environ["POR_KEY_PATH"] = str(Path(self.tmpdir.name) / "test.pem")
        self.client = TestClient(app)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_3_layer_accuracy_and_color_rejection(self):
        orig_png = _make_striped_image()
        sign_res = self.client.post(
            "/v1/sign",
            files={"file": ("street.png", orig_png, "image/png")},
        )
        self.assertEqual(sign_res.status_code, 200)
        signed = sign_res.json()
        self.assertTrue(signed["color_fingerprint_enabled"])
        proof_id = signed["proof_id"]

        # Re-encode same image as JPEG -> should pass all 3 layers
        with Image.open(io.BytesIO(orig_png)) as im:
            jpg_buf = io.BytesIO()
            im.save(jpg_buf, format="JPEG", quality=85)
            reencoded_jpg = jpg_buf.getvalue()

        ver_res = self.client.post(
            "/v1/verify",
            files={"file": ("street_wa.jpg", reencoded_jpg, "image/jpeg")},
        )
        self.assertEqual(ver_res.status_code, 200)
        ver = ver_res.json()
        self.assertEqual(ver["status"], "VISUAL_SIMILARITY_ONLY")
        self.assertEqual(ver["match_type"], "3_layer_visual_and_color")
        self.assertIn("rgb_color_distribution_96", ver["layers_checked"])

        # Recolored image -> Layer 3 RGB color distribution rejects it
        recolored = _make_recolored_same_luma()
        rec_res = self.client.post(
            "/v1/verify",
            files={"file": ("recolored.png", recolored, "image/png")},
        )
        self.assertEqual(rec_res.status_code, 200)
        self.assertEqual(rec_res.json()["status"], "UNVERIFIED")

        # Printable Forensic Audit Report
        rep_res = self.client.get(f"/p/{proof_id}/report")
        self.assertEqual(rep_res.status_code, 200)
        self.assertIn("Forensic Media Authenticity Audit Report", rep_res.text)
        self.assertIn("CRYPTOGRAPHICALLY AUTHENTIC", rep_res.text)
        self.assertIn("RGB Color Distribution (96-bit)", rep_res.text)

    def test_enterprise_api_dashboard_and_webhook_dispatch(self):
        key_res = self.client.post(
            "/v1/keys/create",
            json={
                "app_name": "InsureGuard",
                "owner_email": "sec@insureguard.io",
                "webhook_url": "https://example.com/hook",
            },
        )
        self.assertEqual(key_res.status_code, 200)
        api_key = key_res.json()["api_key"]

        # Update webhook via /v1/webhooks/register
        upd_res = self.client.post(
            "/v1/webhooks/register",
            headers={"X-API-Key": api_key},
            json={"webhook_url": "https://example.com/hook-v2"},
        )
        self.assertEqual(upd_res.status_code, 200)
        self.assertEqual(upd_res.json()["webhook_url"], "https://example.com/hook-v2")

        # Verify AI-tagged file triggers webhook alert
        ai_bytes = _make_striped_image() + b"Created by ChatGPT OpenAI"
        mock_resp = MagicMock()
        mock_resp.__enter__.return_value = mock_resp
        mock_resp.__exit__.return_value = False

        with patch("app.main.urllib.request.urlopen", return_value=mock_resp) as mock_urlopen:
            ver_res = self.client.post(
                "/v1/verify",
                headers={"X-API-Key": api_key},
                files={"file": ("fake.png", ai_bytes, "image/png")},
            )
            self.assertEqual(ver_res.status_code, 200)
            body = ver_res.json()
            self.assertEqual(body["status"], "AI_METADATA_DETECTED")
            self.assertTrue(body["webhook_dispatched"])
            self.assertEqual(mock_urlopen.call_count, 1)
            sent_req = mock_urlopen.call_args[0][0]
            sent_payload = json.loads(sent_req.data.decode("utf-8"))
            self.assertEqual(sent_payload["event"], "media.ai_metadata_detected")
            self.assertEqual(sent_payload["app_name"], "InsureGuard")

        # Check /developers dashboard shows request count = 1 and webhook URL
        dev_res = self.client.get("/developers")
        self.assertEqual(dev_res.status_code, 200)
        self.assertIn("InsureGuard", dev_res.text)
        self.assertIn("https://example.com/hook-v2", dev_res.text)
        self.assertIn("<strong>1</strong>", dev_res.text)
