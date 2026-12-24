from __future__ import annotations

import io
import json
import os
import sqlite3
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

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

        self._old_testing = app_module.app.testing
        app_module.app.testing = True
        self.client = app_module.app.test_client()

    def tearDown(self) -> None:
        app_module.app.testing = self._old_testing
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
        for endpoint, key in (("/check-message", "message"), ("/check-contract", "contract")):
            for value in ("", " \n\t ", "\u200b\ufeff", None, 123, False, ["abc"], {"text": "x"}):
                with self.subTest(endpoint=endpoint, value=value):
                    resp = self.client.post(endpoint, json={key: value})
                    self.assertEqual(resp.status_code, 400)
                    self.assertFalse(resp.json["success"])
                    self.assertTrue(resp.json["message"])
        self.assertEqual(database.get_check_history(), [])

    def test_invalid_json_and_missing_fields_do_not_create_history(self) -> None:
        for raw in ("", "  ", "{", "[]", "null", "123", '"abc"', '{"message":"\\ud800"}'):
            with self.subTest(raw=raw):
                resp = self.client.post("/api/check-message", data=raw, content_type="application/json")
                self.assertEqual(resp.status_code, 400)
                self.assertFalse(resp.json["success"])
        cases = [
            ("/check-message", {}),
            ("/check-message", {"unknown": "không phải nội dung"}),
            ("/check-message", {"message": "abc", "content": "khác"}),
            ("/check-message", {"content": "abc", "type": "contract"}),
            ("/check-message", {"content": "abc", "type": ["message"]}),
            ("/check-message", {"content": "abc", "type": "video"}),
            ("/check-message", {"url": "https://example.org", "type": "message"}),
            ("/check-contract", {"contract_text": "   ", "type": "contract"}),
            ("/check-contract", {"type": "contract"}),
            ("/check-contract", {"message": "nhầm loại"}),
            ("/check-contract?content=abc", {"type": "contract"}),
        ]
        for endpoint, payload in cases:
            with self.subTest(endpoint=endpoint, payload=payload):
                resp = self.client.post(endpoint, json=payload)
                self.assertEqual(resp.status_code, 400)
                self.assertEqual(resp.json["status"], "error")
        self.assertEqual(database.get_check_history(), [])

    def test_analysis_matches_persisted_history(self) -> None:
        cases = [
            ("/check-message", {"content": "  Chào    bạn! "}, "message", "Chào bạn!"),
            ("/api/check-message", {"content": "https://bit.ly/test"}, "link", "https://bit.ly/test"),
            ("/check-message", {"url": "https://example.org?a=1&b=2"}, "link", "https://example.org?a=1&b=2"),
            ("/api/check-contract", {"contract_text": "Cọc 3 tháng"}, "contract", "Cọc 3 tháng"),
            ("/check-contract", {"contract": "Phòng thoáng mát"}, "contract", "Phòng thoáng mát"),
        ]
        for endpoint, payload, kind, expected_text in cases:
            with self.subTest(endpoint=endpoint, payload=payload):
                resp = self.client.post(endpoint, json=payload)
                self.assertEqual(resp.status_code, 200)
                body = resp.get_json()
                self.assertTrue(body["success"])
                self.assertTrue(body["history_saved"])
                self.assertEqual(body["type"], kind)
                self.assertEqual(body["content_type"], kind)
                self.assertEqual(body["details"]["content_type"], kind)
                self.assertEqual(body["input_text"], expected_text)
                self.assertEqual(body["warning_count"], len(body["warnings"]))
                self.assertIs(type(body["risk_score"]), int)
                self.assertTrue(0 <= body["risk_score"] <= 100)
                history = self.client.get("/api/history", query_string={"content_type": kind}).json
                self.assertEqual(history["items"], history["history"])
                row = history["items"][0]
                for field in ("id", "input_text", "content_type", "risk_score", "warning_summary"):
                    self.assertEqual(row[field], body[field])
                self.assertEqual(row["risk_label"], body["risk_level"])
                self.assertEqual(row["risk_level"], database.to_db_risk(body["risk_level"]))
                self.assertEqual(row["created_at"], body["checked_at"])
        self.assertEqual(len(database.get_check_history()), len(cases))

    def test_form_aliases_and_duplicate_fields(self) -> None:
        form = {"contract_text": "Điều khoản thuê", "content": "Điều khoản thuê", "type": "hợp đồng"}
        self.assertEqual(self.client.post("/check-contract", data=form).json["type"], "contract")
        self.assertEqual(self.client.post("/check-message?text=hello").json["type"], "message")
        response = self.client.post("/check-message", data={"message": ["a", "b"]})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(len(database.get_check_history()), 2)

    def test_long_text_and_special_characters(self) -> None:
        sample = "Tiếng Việt ✨ 50% <b>mẫu</b> ' & \"\n"
        for endpoint, key in (("/check-message", "message"), ("/check-contract", "contract")):
            text = sample * 60
            response = self.client.post(endpoint, json={key: text})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json["input_text"], text.strip())
            self.assertEqual(database.get_check_history(1)[0]["input_text"], text.strip())
        html = self.client.get("/").get_data(as_text=True)
        self.assertIn("&lt;b&gt;mẫu&lt;/b&gt;", html)
        self.assertNotIn("<b>mẫu</b>", html)

    def test_truncation_boundary_and_body_limit(self) -> None:
        maximum = app_module.analyzer.MAX_INPUT_LENGTH
        for length in (maximum - 1, maximum, maximum + 1):
            response = self.client.post("/check-contract", json={"contract_text": "a" * length})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json["is_truncated"], length > maximum)
            codes = [item["code"] for item in response.json["warnings"]]
            self.assertEqual("INPUT_TRUNCATED" in codes, length > maximum)
            self.assertEqual(database.get_check_history(1)[0]["input_text"], "a" * min(length, maximum))
        too_large = "x" * app_module.app.config["MAX_CONTENT_LENGTH"]
        response = self.client.post("/check-message", json={"message": too_large})
        self.assertEqual(response.status_code, 413)
        self.assertFalse(response.json["success"])
        self.assertEqual(len(database.get_check_history()), 3)

    def test_incomplete_link_has_warning(self) -> None:
        response = self.client.post("/check-message", json={"link": "https://[broken.example/path"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["warnings"][0]["code"], "LINK_INVALID_FORMAT")

    def test_route_errors_never_analyze_or_save(self) -> None:
        for url in ("/", "/check-message", "/check-contract", "/api/check-message", "/api/check-contract"):
            self.assertEqual(self.client.get(url).status_code, 200)
        for method, route, status in [
            ("POST", "/unknown", 404),
            ("GET", "/unknown?content=abc", 404),
            ("POST", "/history", 405),
            ("PUT", "/api/check-contract", 405),
        ]:
            response = self.client.open(route, method=method, json={"content": "abc"})
            self.assertEqual(response.status_code, status)
            self.assertFalse(response.json["success"])
            if status == 405:
                self.assertIn("Allow", response.headers)
        self.assertEqual(database.get_check_history(), [])

    def test_history_limit_edge_cases(self) -> None:
        for i in range(21):
            database.save_check_history("message", str(i), "SAFE", "OK")
        for limit, count in (("abc", 20), ("0", 1), ("-5", 1), ("9999", 21)):
            response = self.client.get("/history", query_string={"limit": limit})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(len(response.json["items"]), count)
        with patch("app.get_check_history", return_value=[]) as query:
            self.client.get("/history?limit=9999")
            query.assert_called_once_with(limit=200, content_type=None)

    def test_database_unavailable_is_visible(self) -> None:
        with self.assertLogs(app_module.app.logger, level="ERROR"):
            with patch("app.save_check_history", side_effect=sqlite3.OperationalError("busy")):
                response = self.client.post("/check-message", json={"message": "Chào bạn!"})
                self.assertTrue(response.json["success"])
                self.assertFalse(response.json["history_saved"])
                self.assertNotIn("id", response.json)
            with patch("app.get_check_history", side_effect=sqlite3.OperationalError("busy")):
                response = self.client.get("/history")
                self.assertEqual(response.status_code, 503)
                self.assertFalse(response.json["success"])
                self.assertIn("Không thể tải lịch sử", self.client.get("/").get_data(as_text=True))

    def test_migrate_existing_database_preserves_history(self) -> None:
        path = str(Path(self._tmp_dir.name) / "old.db")
        conn = sqlite3.connect(path)
        try:
            with conn:
                conn.execute(
                    "CREATE TABLE check_history (id INTEGER PRIMARY KEY, content_type TEXT, "
                    "input_text TEXT, risk_level TEXT, warning_summary TEXT, created_at TEXT)"
                )
                conn.execute(
                    "INSERT INTO check_history VALUES (1, 'message', 'Cũ', 'SAFE', 'OK', '2026-01-01')"
                )
        finally:
            conn.close()
        database.init_db(path)
        database.init_db(path)
        database.save_check_history("message", "Mới", "SAFE", "OK", db_path=path, risk_score=0)
        new, old = database.get_check_history(db_path=path)
        self.assertEqual(new["risk_score"], 0)
        self.assertEqual(old["input_text"], "Cũ")
        self.assertIsNone(old["risk_score"])
        self.assertEqual(database.get_check_history(), [])


    def test_auto_analysis(self):
        for payload, kind in [
            ({"text": "Hợp đồng thuê phòng"}, "contract"),
            ({"contract_text": "Phòng đẹp"}, "contract"),
            ({"content": "Chào bạn"}, "message"),
            ({"url": "https://example.org"}, "link"),
        ]:
            response = self.client.post("/analyze", json=payload)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json["type"], kind)
        self.assertEqual(len(database.get_check_history()), 4)

    def test_score_written_to_disk(self):
        data = self.client.post("/check-message", json={"message": "Chuyển tiền gấp, gửi mã OTP"}).json
        conn = sqlite3.connect(database.DB_PATH)
        try:
            stored = conn.execute("SELECT risk_score FROM check_history WHERE id=?", (data["id"],)).fetchone()
            self.assertEqual(stored, (data["risk_score"],))
        finally:
            conn.close()

    def test_ocr_rejects_non_image(self):
        with patch("app.Image", object()), patch("app.pytesseract"):
            response = self.client.post("/api/ocr", data={"file": (io.BytesIO(b"test"), "a.txt")})
        self.assertEqual(response.status_code, 400)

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
