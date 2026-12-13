import os
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app


class TestLaunchAndDeveloperAPI(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        os.environ["POR_DB_PATH"] = str(Path(self.tmpdir.name) / "test_v9.db")
        os.environ["POR_KEY_PATH"] = str(Path(self.tmpdir.name) / "test_v9.pem")
        self.client_cm = TestClient(app)
        self.client = self.client_cm.__enter__()

    def tearDown(self):
        self.client_cm.__exit__(None, None, None)
        self.tmpdir.cleanup()

    def test_api_key_embed_badge_and_dev_portal(self):
        # 1. Create developer API key
        k_resp = self.client.post(
            "/v1/keys/create",
            json={"app_name": "SafeRentals", "owner_email": "dev@saferentals.com"},
        )
        self.assertEqual(k_resp.status_code, 200)
        api_key = k_resp.json()["api_key"]
        self.assertTrue(api_key.startswith("por_live_"))

        # 2. Invalid API key is rejected
        bad = self.client.post(
            "/v1/sign",
            headers={"X-API-Key": "por_live_invalid"},
            files={"file": ("a.txt", b"hello", "text/plain")},
        )
        self.assertEqual(bad.status_code, 401)

        # 3. Valid API key signs & returns proof_id
        ok = self.client.post(
            "/v1/sign",
            headers={"X-API-Key": api_key},
            files={"file": ("a.txt", b"hello-real", "text/plain")},
        )
        self.assertEqual(ok.status_code, 200)
        pid = ok.json()["proof_id"]

        # 4. Embeddable badge & JS widget work
        emb = self.client.get(f"/embed/{pid}")
        self.assertEqual(emb.status_code, 200)
        self.assertIn("Proof of Reality", emb.text)

        js = self.client.get("/badge.js")
        self.assertEqual(js.status_code, 200)
        self.assertIn("/embed/", js.text)

        # 5. Developer portal renders
        dev = self.client.get("/developers")
        self.assertEqual(dev.status_code, 200)
        self.assertIn("Generate Your Free API Key", dev.text)


if __name__ == "__main__":
    unittest.main()
