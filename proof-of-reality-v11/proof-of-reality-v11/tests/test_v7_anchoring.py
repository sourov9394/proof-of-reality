import os
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app


class TestPublicMerkleAnchoring(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        os.environ["POR_DB_PATH"] = str(Path(self.tmpdir.name) / "test_v7.db")
        os.environ["POR_KEY_PATH"] = str(Path(self.tmpdir.name) / "test_v7.pem")
        os.environ.pop("POR_ANCHOR_GITHUB_TOKEN", None)
        os.environ.pop("POR_ANCHOR_GITHUB_REPO", None)
        self.client_cm = TestClient(app)
        self.client = self.client_cm.__enter__()

    def tearDown(self):
        self.client_cm.__exit__(None, None, None)
        self.tmpdir.cleanup()

    def test_anchor_and_transparency_page(self):
        # Sign a file first
        self.client.post(
            "/v1/sign",
            files={"file": ("doc.txt", b"anchor-test-doc", "text/plain")},
        )

        # Anchor current root
        anc_resp = self.client.post("/v1/ledger/anchor")
        self.assertEqual(anc_resp.status_code, 200)
        adata = anc_resp.json()
        self.assertEqual(adata["total_proofs"], 1)
        self.assertEqual(adata["anchor_type"], "signed_local_checkpoint")

        # List anchors
        list_resp = self.client.get("/v1/ledger/anchors")
        self.assertEqual(list_resp.status_code, 200)
        self.assertEqual(len(list_resp.json()["anchors"]), 1)

        # Transparency HTML page renders
        page = self.client.get("/transparency")
        self.assertEqual(page.status_code, 200)
        self.assertIn("Public Transparency", page.text)
        self.assertIn(adata["merkle_root"][:12], page.text)


if __name__ == "__main__":
    unittest.main()
