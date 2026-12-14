import os
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app


class TestLeadsAndPricingV16(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        os.environ["POR_DB_PATH"] = str(Path(self.tmpdir.name) / "test.db")
        os.environ["POR_KEY_PATH"] = str(Path(self.tmpdir.name) / "test.pem")
        os.environ["POR_ADMIN_KEY"] = "super_secret_admin_123"
        self.client = TestClient(app)

    def tearDown(self):
        os.environ.pop("POR_ADMIN_KEY", None)
        self.tmpdir.cleanup()

    def test_clickable_pricing_and_admin_leads_inbox(self):
        home = self.client.get("/")
        self.assertEqual(home.status_code, 200)
        self.assertIn("Choose Starter ($0/mo)", home.text)
        self.assertIn("Choose Pro ($49/mo)", home.text)
        self.assertIn("Choose Enterprise ($149/mo)", home.text)

        res = self.client.post(
            "/v1/pilot-request",
            json={
                "plan": "Enterprise ($149/mo)",
                "contact_name": "Nadia Ali",
                "company_name": "MegaAuto Claims",
                "email": "nadia@megaauto.com",
                "use_case": "Batch claim verification",
            },
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["plan"], "Enterprise ($149/mo)")

        unauth = self.client.get("/v1/pilot-requests")
        self.assertEqual(unauth.status_code, 401)

        auth = self.client.get("/v1/pilot-requests", headers={"X-Admin-Key": "super_secret_admin_123"})
        self.assertEqual(auth.status_code, 200)
        reqs = auth.json()["requests"]
        self.assertEqual(len(reqs), 1)
        self.assertEqual(reqs[0]["plan"], "Enterprise ($149/mo)")
        self.assertEqual(reqs[0]["email"], "nadia@megaauto.com")

        page = self.client.get("/admin/leads?key=super_secret_admin_123")
        self.assertEqual(page.status_code, 200)
        self.assertIn("MegaAuto Claims", page.text)
        self.assertIn("nadia@megaauto.com", page.text)
