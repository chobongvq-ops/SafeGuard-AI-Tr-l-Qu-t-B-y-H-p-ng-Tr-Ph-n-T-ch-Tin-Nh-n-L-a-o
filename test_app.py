from __future__ import annotations

import json
import unittest

from app import app


class TestAppIntegration(unittest.TestCase):
    def setUp(self) -> None:
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_index_page_loads(self) -> None:
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)

    def test_check_contract_high_risk_form(self) -> None:
        sample = (
            "Phòng giá rẻ chốt gấp, yêu cầu cọc giữ chỗ 2 triệu trước khi xem phòng. "
            "Không cần ký hợp đồng, không hoàn lại cọc trong mọi trường hợp."
        )
        resp = self.client.post("/check-contract", data={"content": sample})
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["success"])
        self.assertEqual(data["type"], "contract")
        self.assertEqual(data["risk_level"], "Cao")
        self.assertGreaterEqual(data["warning_count"], 3)
        self.assertGreaterEqual(len(data["recommendations"]), 2)

    def test_check_message_json_and_type(self) -> None:
        resp = self.client.post(
            "/check-message",
            data=json.dumps({"message": "Chuyển tiền gấp để mở khóa tài khoản"}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["success"])
        self.assertEqual(data["type"], "message")
        self.assertEqual(data["risk_level"], "Cao")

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

    def test_history_endpoint(self) -> None:
        self.client.post(
            "/check-message",
            data=json.dumps({"message": "Hôm nay trời đẹp"}),
            content_type="application/json",
        )
        resp = self.client.get("/history")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["success"])
        self.assertIn("items", data)


if __name__ == "__main__":
    unittest.main()