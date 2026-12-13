import os
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app
from app.merkle import verify_inclusion_proof


class TestProofOfRealityWeek3(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        os.environ["POR_DB_PATH"] = str(Path(self.tmpdir.name) / "test_week3.db")
        os.environ["POR_KEY_PATH"] = str(Path(self.tmpdir.name) / "test_week3.pem")
        self.client_cm = TestClient(app)
        self.client = self.client_cm.__enter__()

    def tearDown(self):
        self.client_cm.__exit__(None, None, None)
        self.tmpdir.cleanup()

    def test_merkle_ledger_and_public_certificate(self):
        proof_ids = []
        for idx in range(3):
            resp = self.client.post(
                "/v1/sign",
                files={"file": (f"doc_{idx}.txt", f"evidence-{idx}".encode(), "text/plain")},
                data={"creator_note": f"Item {idx}"},
            )
            self.assertEqual(resp.status_code, 200)
            body = resp.json()
            self.assertEqual(body["merkle_leaf_index"], idx)
            proof_ids.append(body["proof_id"])

        root_resp = self.client.get("/v1/ledger/root")
        self.assertEqual(root_resp.status_code, 200)
        self.assertEqual(root_resp.json()["total_proofs"], 3)
        current_root = root_resp.json()["merkle_root"]

        # Verify every leaf's inclusion proof against the global root
        for pid in proof_ids:
            cert = self.client.get(f"/v1/proof/{pid}")
            self.assertEqual(cert.status_code, 200)
            cdata = cert.json()
            self.assertTrue(cdata["signature_valid"])
            self.assertTrue(cdata["merkle_inclusion_valid"])
            self.assertTrue(
                verify_inclusion_proof(
                    cdata["merkle_leaf_hash"],
                    cdata["merkle_audit_path"],
                    current_root,
                )
            )

            # Verify public HTML certificate page renders
            page = self.client.get(f"/p/{pid}")
            self.assertEqual(page.status_code, 200)
            self.assertIn("TIMESTAMPED FILE ONLY (ORIGIN UNVERIFIED)", page.text)
            self.assertIn(pid, page.text)


if __name__ == "__main__":
    unittest.main()
