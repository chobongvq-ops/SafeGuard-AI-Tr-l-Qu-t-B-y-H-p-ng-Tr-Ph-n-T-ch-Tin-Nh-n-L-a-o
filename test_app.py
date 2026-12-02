"""
SafeGuard AI - Unit Tests tích hợp Flask Routes & HTML Template (app.py <-> main.py <-> index.html)
"""

import unittest
from app import app


class TestAppIntegration(unittest.TestCase):
    """Kiểm chứng luồng form HTML và JSON API trả về đúng mức độ rủi ro, cảnh báo và gợi ý xử lý."""

    def setUp(self) -> None:
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_index_page_loads(self) -> None:
        resp = self.client.get("/")
        html = resp.get_data(as_text=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Phân tích nội dung", html)

    def test_form_contract_renders_risk_warnings_and_recommendations(self) -> None:
        sample = (
            "Phòng giá rẻ chốt gấp, yêu cầu cọc giữ chỗ 2 triệu trước khi xem phòng. "
            "Không cần ký hợp đồng, không hoàn lại cọc trong mọi trường hợp."
        )
        resp = self.client.post("/check-contract", data={"content": sample})
        html = resp.get_data(as_text=True)

        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("đang được tích hợp", html)
        self.assertIn("Nguy hiểm — Rủi ro Cao", html)
        self.assertIn("Dấu hiệu / Lý do cảnh báo", html)
        self.assertIn("Gợi ý xử lý an toàn", html)

    def test_form_auto_detects_scam_message_and_link(self) -> None:
        msg = "Công an yêu cầu cập nhật VNeID qua http://vneid-xacminh.xyz/app.apk và gửi mã OTP ngay."
        resp_msg = self.client.post("/check-contract", data={"content": msg})
        html_msg = resp_msg.get_data(as_text=True)
        self.assertEqual(resp_msg.status_code, 200)
        self.assertIn("Nguy hiểm — Rủi ro Cao", html_msg)

        resp_link = self.client.post(
            "/check-contract", data={"content": "http://vcb-xacminh.xyz/login"}
        )
        html_link = resp_link.get_data(as_text=True)
        self.assertEqual(resp_link.status_code, 200)
        self.assertIn("Đường dẫn (URL)", html_link)
        self.assertIn("Nguy hiểm — Rủi ro Cao", html_link)

    def test_form_safe_content_renders_safe_badge(self) -> None:
        resp = self.client.post(
            "/check-contract",
            data={"content": "Chiều nay 3 giờ nhóm mình họp ở thư viện nhé."},
        )
        html = resp.get_data(as_text=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("An toàn — Rủi ro Thấp", html)

    def test_form_empty_input_shows_error(self) -> None:
        resp = self.client.post("/check-contract", data={"content": "   "})
        html = resp.get_data(as_text=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Vui lòng nhập nội dung cần kiểm tra.", html)

    def test_json_endpoints_still_supported(self) -> None:
        resp = self.client.post(
            "/check-contract",
            json={"content": "Yêu cầu cọc giữ chỗ 2 triệu trước khi xem phòng, không hoàn cọc."},
        )
        data = resp.get_json()
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(data["success"])
        self.assertEqual(data["risk_level"], "Cao")
        self.assertTrue(len(data["warnings"]) >= 2)
        self.assertTrue(len(data["recommendations"]) >= 2)

        resp_err = self.client.post("/check-message", json={"content": ""})
        self.assertEqual(resp_err.status_code, 400)


if __name__ == "__main__":
    unittest.main()