import os
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app


class TestBusinessLaunchV15(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        os.environ["POR_DB_PATH"] = str(Path(self.tmpdir.name) / "test.db")
        os.environ["POR_KEY_PATH"] = str(Path(self.tmpdir.name) / "test.pem")
        self.client = TestClient(app)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_pilot_request_and_validation(self):
        res = self.client.post(
            "/v1/pilot-request",
            json={
                "contact_name": "Sara Khan",
                "company_name": "QuickRentals",
                "email": "sara@quickrentals.com",
                "use_case": "Car rental pickup inspection",
            },
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["status"], "RECEIVED")
        self.assertTrue(body["request_id"].startswith("plt_"))

        bad = self.client.post(
            "/v1/pilot-request",
            json={
                "contact_name": "Sara",
                "company_name": "QuickRentals",
                "email": "not-an-email",
                "use_case": "Rentals",
            },
        )
        self.assertEqual(bad.status_code, 400)

    def test_b2b_homepage_pricing_and_pilot_section(self):
        home = self.client.get("/")
        self.assertEqual(home.status_code, 200)
        self.assertIn("Stop AI Fakes &amp; Gallery Fraud in 5 Seconds.", home.text)
        self.assertIn("Simple Business Pricing", home.text)
        self.assertIn("Request a 14-Day Free Business Pilot", home.text)
        self.assertIn("Pro Business", home.text)
