import os
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app


class TestLiveCaptureMode(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        os.environ["POR_DB_PATH"] = str(Path(self.tmpdir.name) / "test_week5.db")
        os.environ["POR_KEY_PATH"] = str(Path(self.tmpdir.name) / "test_week5.pem")
        self.client_cm = TestClient(app)
        self.client = self.client_cm.__enter__()

    def tearDown(self):
        self.client_cm.__exit__(None, None, None)
        self.tmpdir.cleanup()

    def test_live_camera_capture_manifest(self):
        chg = self.client.get("/v1/challenge").json()
        resp = self.client.post(
            "/v1/sign",
            files={"file": ("live_capture.jpg", b"fake-jpeg-bytes", "image/jpeg")},
            data={
                "creator_note": "Taken live",
                "capture_mode": "live_camera",
                "challenge_id": chg["challenge_id"],
                "camera_label": "Back Camera",
            },
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["manifest"]["capture_mode"], "live_camera")
        self.assertEqual(body["trust_tier"], "LIVE_CAMERA_CHALLENGE")

        page = self.client.get(f"/p/{body['proof_id']}")
        self.assertEqual(page.status_code, 200)
        self.assertIn("LIVE CAPTURE (CHALLENGE VERIFIED)", page.text)


if __name__ == "__main__":
    unittest.main()
