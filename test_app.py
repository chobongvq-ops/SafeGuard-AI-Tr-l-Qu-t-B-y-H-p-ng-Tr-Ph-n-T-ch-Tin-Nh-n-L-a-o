from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest

import app as app_module
import database


class TestAppIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self._old_db_path = database.DB_PATH
        self._old_env = os.environ.get("SAFEGUARD_DB_PATH")
        temp_db = Path(self._tmp_dir.name) / "test_app_history.db"
        database.DB_PATH = temp_db
        os.environ["SAFEGUARD_DB_PATH"] = str(temp_db)
        database.init_history_db()

        app_module.app.config["TESTING"] = True
        self.client = app_module.app.test_client()

    def tearDown(self) -> None:
        database.DB_PATH = self._old_db_path
        if self._old_env is None:
            os.environ.pop("SAFEGUARD_DB_PATH", None)
        else:
            os.environ["SAFEGUARD_DB_PATH"] = self._old_env
        self._tmp_dir.cleanup()

    def test_empty_input_returns_400(self) -> None:
        resp = self.client.post(
            "/check-message",
            data=json.dumps({"message": ""}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertFalse(data["success"])
        self.assertIn("message", data)

    def test_history_endpoint_and_varying_risk_scores(self) -> None:
        r1 = self.client.post(
            "/check-message",
            data=json.dumps({"message": "Hôm nay trời đẹp"}),
            content_type="application/json",
        )
        self.assertEqual(r1.status_code, 200)
        d1 = r1.get_json()

        r2 = self.client.post(
            "/check-message",
            data=json.dumps({"message": "Cảnh báo khóa tài khoản, chuyển tiền gấp"}),
            content_type="application/json",
        )
        self.assertEqual(r2.status_code, 200)
        d2 = r2.get_json()

        self.assertNotEqual(d1["risk_score"], d2["risk_score"])

        resp = self.client.get("/history")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["success"])
        self.assertIn("items", data)
        self.assertGreaterEqual(len(data["items"]), 2)


if __name__ == "__main__":
    unittest.main()