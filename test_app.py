"""
SafeGuard AI - Unit Tests tích hợp Flask Routes (app.py <-> main.py)
Phụ trách: Kiên Phạm (KP) - Jira: N2SA-19
"""

import unittest
from app import app


class TestAppIntegration(unittest.TestCase):
    """Kiểm chứng các route trong app.py trả về đủ mức độ rủi ro, cảnh báo và gợi ý xử lý."""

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
        data = resp.get_json()

        self.assertEqual(resp.status_code, 200)
        self.assertTrue(data["success"])
        self.assertEqual(data["type"], "contract")
        self.assertEqual(data["risk_level"], "Cao")
        self.assertGreaterEqual(data["warning_count"], 3)
        self.assertTrue(len(data["warnings"]) >= 3)
        self.assertTrue(len(data["recommendations"]) >= 2)

    def test_check_message_high_risk_form(self) -> None:
        sample = (
            "Công an yêu cầu cập nhật VNeID qua đường dẫn http://vneid-xacminh.xyz/app.apk "
            "và cung cấp mã OTP ngay trong 10 phút."
        )
        resp = self.client.post("/check-message", data={"content": sample})
        data = resp.get_json()

        self.assertEqual(resp.status_code, 200)
        self.assertTrue(data["success"])
        self.assertEqual(data["type"], "message")
        self.assertEqual(data["risk_level"], "Cao")
        self.assertTrue(len(data["warnings"]) >= 3)
        self.assertTrue(len(data["recommendations"]) >= 2)

    def test_check_link_phishing_form(self) -> None:
        resp = self.client.post(
            "/check-link", data={"url": "http://vcb-xacminh.xyz/login"}
        )
        data = resp.get_json()

        self.assertEqual(resp.status_code, 200)
        self.assertTrue(data["success"])
        self.assertEqual(data["type"], "link")
        self.assertEqual(data["risk_level"], "Cao")
        self.assertTrue(len(data["warnings"]) >= 2)
        self.assertTrue(len(data["recommendations"]) >= 2)

    def test_empty_inputs_return_400(self) -> None:
        for endpoint, field in [
            ("/check-contract", "content"),
            ("/check-message", "content"),
            ("/check-link", "url"),
        ]:
            resp = self.client.post(endpoint, data={field: "   "})
            data = resp.get_json()
            self.assertEqual(resp.status_code, 400)
            self.assertFalse(data["success"])
            self.assertTrue(bool(data["message"]))

    def test_abnormal_json_payload_returns_400(self) -> None:
        resp_wrong_type = self.client.post("/check-contract", json={"content": 12345})
        self.assertEqual(resp_wrong_type.status_code, 400)
        self.assertFalse(resp_wrong_type.get_json()["success"])

        resp_invalid_json = self.client.post(
            "/check-message",
            data="{json-loi",
            content_type="application/json",
        )
        self.assertEqual(resp_invalid_json.status_code, 400)
        self.assertFalse(resp_invalid_json.get_json()["success"])

    def test_valid_json_body_supported(self) -> None:
        resp = self.client.post(
            "/check-message",
            json={"content": "Chiều nay 3 giờ nhóm mình họp ở thư viện nhé."},
        )
        data = resp.get_json()
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(data["success"])
        self.assertEqual(data["risk_level"], "Thấp")


if __name__ == "__main__":
    unittest.main()