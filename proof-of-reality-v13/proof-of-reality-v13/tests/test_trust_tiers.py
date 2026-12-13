import os
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app


class TestTrustTiersAndAntiSpoof(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        os.environ["POR_DB_PATH"] = str(Path(self.tmpdir.name) / "test_tiers.db")
        os.environ["POR_KEY_PATH"] = str(Path(self.tmpdir.name) / "test_tiers.pem")
        self.client_cm = TestClient(app)
        self.client = self.client_cm.__enter__()

    def tearDown(self):
        self.client_cm.__exit__(None, None, None)
        self.tmpdir.cleanup()

    def test_trust_tiers_challenge_and_virtual_cam_block(self):
        # 1. File upload gets TIMESTAMPED_FILE tier
        up_resp = self.client.post(
            "/v1/sign",
            files={"file": ("upload.jpg", b"uploaded-bytes-1", "image/jpeg")},
            data={"capture_mode": "file_upload"},
        )
        self.assertEqual(up_resp.status_code, 200)
        self.assertEqual(up_resp.json()["trust_tier"], "TIMESTAMPED_FILE")

        # 2. Live camera without challenge is rejected
        no_chg = self.client.post(
            "/v1/sign",
            files={"file": ("live1.jpg", b"live-bytes-1", "image/jpeg")},
            data={"capture_mode": "live_camera"},
        )
        self.assertEqual(no_chg.status_code, 400)

        # 3. Virtual camera label is rejected
        chg = self.client.get("/v1/challenge").json()
        obs_resp = self.client.post(
            "/v1/sign",
            files={"file": ("obs.jpg", b"obs-bytes-1", "image/jpeg")},
            data={
                "capture_mode": "live_camera",
                "challenge_id": chg["challenge_id"],
                "camera_label": "OBS Virtual Camera",
            },
        )
        self.assertEqual(obs_resp.status_code, 400)

        # 4. Valid live camera + challenge -> LIVE_CAMERA_CHALLENGE
        live_resp = self.client.post(
            "/v1/sign",
            files={"file": ("cam.jpg", b"cam-bytes-1", "image/jpeg")},
            data={
                "capture_mode": "live_camera",
                "challenge_id": chg["challenge_id"],
                "camera_label": "Back Triple Camera",
            },
        )
        self.assertEqual(live_resp.status_code, 200)
        self.assertEqual(live_resp.json()["trust_tier"], "LIVE_CAMERA_CHALLENGE")

        # 5. Reusing same challenge fails (replay protection)
        replay = self.client.post(
            "/v1/sign",
            files={"file": ("cam2.jpg", b"cam-bytes-2", "image/jpeg")},
            data={
                "capture_mode": "live_camera",
                "challenge_id": chg["challenge_id"],
                "camera_label": "Back Triple Camera",
            },
        )
        self.assertEqual(replay.status_code, 400)

        # 6. Live camera + challenge + WebAuthn passkey -> HARDWARE_PASSKEY_LIVE
        chg2 = self.client.get("/v1/challenge").json()
        hw_resp = self.client.post(
            "/v1/sign",
            files={"file": ("hw.jpg", b"hw-bytes-1", "image/jpeg")},
            data={
                "capture_mode": "live_camera",
                "challenge_id": chg2["challenge_id"],
                "camera_label": "iPhone Back Camera",
                "webauthn_credential_id": "cred_abc123",
                "webauthn_signature_b64": "sig_xyz789",
            },
        )
        self.assertEqual(hw_resp.status_code, 200)
        self.assertEqual(hw_resp.json()["trust_tier"], "HARDWARE_PASSKEY_LIVE")


if __name__ == "__main__":
    unittest.main()
