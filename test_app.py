from __future__ import annotations

import io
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

    def test_invalid_and_empty_payloads(self) -> None:
        invalid_cases = [
            ("/check-message", {}),
            ("/check-message", {"message": "    "}),
            ("/check-message", {"message": 12345}),
            ("/check-message", {"message": ["không hợp lệ"]}),
            ("/check-contract", {"contract": ""}),
            ("/check-contract", {"contract": None}),
        ]
        for endpoint, payload in invalid_cases:
            resp = self.client.post(
                endpoint,
                data=json.dumps(payload),
                content_type="application/json",
            )
            self.assertEqual(resp.status_code, 400, f"Failed at {endpoint} with {payload}")
            body = resp.get_json()
            self.assertFalse(body.get("success", False))

    def test_long_text_and_special_characters(self) -> None:
        long_text = "Cảnh báo chuyển khoản khẩn cấp! <script>alert(1)</script> ' OR 1=1 -- " * 60
        for endpoint, key in [("/check-message", "message"), ("/check-contract", "contract")]:
            resp = self.client.post(
                endpoint,
                data=json.dumps({key: long_text}),
                content_type="application/json",
            )
            self.assertIn(resp.status_code, (200, 400))
            self.assertNotEqual(resp.status_code, 500)

    def test_history_limit_edge_cases(self) -> None:
        for query in ["?limit=abc", "?limit=0", "?limit=-5", "?limit=9999"]:
            resp = self.client.get(f"/history{query}")
            self.assertIn(resp.status_code, (200, 400))
            self.assertNotEqual(resp.status_code, 500)

    def test_extract_text_file(self) -> None:
        resp = self.client.post(
            "/api/extract-file",
            data={
                "file": (
                    io.BytesIO("Nội dung từ file".encode("utf-8")),
                    "message.txt",
                )
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()["text"], "Nội dung từ file")

    def test_malformed_pdf_returns_400(self) -> None:
        resp = self.client.post(
            "/api/extract-file",
            data={"file": (io.BytesIO(b"not a pdf"), "broken.pdf")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(resp.get_json()["success"])


if __name__ == "__main__":
    unittest.main()