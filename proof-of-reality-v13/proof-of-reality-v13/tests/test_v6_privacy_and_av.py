import os
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app


class TestPrivacyAndAudioVideo(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        os.environ["POR_DB_PATH"] = str(Path(self.tmpdir.name) / "test_v6.db")
        os.environ["POR_KEY_PATH"] = str(Path(self.tmpdir.name) / "test_v6.pem")
        self.client_cm = TestClient(app)
        self.client = self.client_cm.__enter__()

    def tearDown(self):
        self.client_cm.__exit__(None, None, None)
        self.tmpdir.cleanup()

    def test_privacy_hash_only_video_and_audio_verification(self):
        chg = self.client.get("/v1/challenge").json()
        fake_sha = "a" * 64
        audio_fp = "0123456789abcdef"  # 64-bit audio fingerprint

        sign_resp = self.client.post(
            "/v1/sign-hash",
            json={
                "sha256_exact": fake_sha,
                "perceptual_hash": "f" * 64,
                "audio_fingerprint": audio_fp,
                "media_kind": "video",
                "filename": "live_video.webm",
                "mime_type": "video/webm",
                "byte_size": 123456,
                "creator_note": "Private video proof",
                "capture_mode": "live_video",
                "challenge_id": chg["challenge_id"],
                "camera_label": "Back Camera",
            },
        )
        self.assertEqual(sign_resp.status_code, 200)
        sdata = sign_resp.json()
        self.assertEqual(sdata["privacy_mode"], "local_hash_only")
        self.assertEqual(sdata["media_kind"], "video")
        self.assertEqual(sdata["trust_tier"], "LIVE_CAMERA_CHALLENGE")

        # Verify exact hash without uploading file
        v_exact = self.client.post(
            "/v1/verify-hash",
            json={"sha256_exact": fake_sha},
        )
        self.assertEqual(v_exact.json()["status"], "VERIFIED_EXACT")

        # Verify slightly compressed audio copy (1 bit flipped in audio_fingerprint)
        v_audio = self.client.post(
            "/v1/verify-hash",
            json={
                "sha256_exact": "b" * 64,
                "audio_fingerprint": "0123456789abcdee",
            },
        )
        self.assertEqual(v_audio.status_code, 200)
        self.assertEqual(v_audio.json()["status"], "AUDIO_SIMILARITY_ONLY")
        self.assertEqual(v_audio.json()["match_type"], "audio_energy_fingerprint")

        # Check public certificate shows local_hash_only and video
        page = self.client.get(f"/p/{sdata['proof_id']}")
        self.assertEqual(page.status_code, 200)
        self.assertIn("local_hash_only", page.text)
        self.assertIn("video", page.text)


if __name__ == "__main__":
    unittest.main()
