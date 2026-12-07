from __future__ import annotations

import unittest

from main import (
    SafeGuardAnalyzer,
    analyze_content,
    analyze_contract_text,
    analyze_link_url,
    analyze_message_text,
)


class TestSafeGuardAnalyzer(unittest.TestCase):
    def setUp(self) -> None:
        self.analyzer = SafeGuardAnalyzer()

    def test_safe_message_low_risk(self) -> None:
        result = analyze_message_text(
            "Chiều nay 5h nhóm mình họp chuẩn bị slide thuyết trình nhé."
        )
        self.assertTrue(result["success"])
        self.assertEqual(result["type"], "message")
        self.assertEqual(result["risk_level"], "Thấp")
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["warning_count"], 0)
        self.assertGreaterEqual(len(result["recommendations"]), 2)

    def test_safe_contract_low_risk(self) -> None:
        result = analyze_contract_text("Hợp đồng thuê phòng minh bạch.")
        self.assertTrue(result["success"])
        self.assertEqual(result["type"], "contract")
        self.assertEqual(result["risk_level"], "Thấp")
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["warning_count"], 0)
        self.assertGreaterEqual(len(result["recommendations"]), 2)

    def test_high_risk_contract_warnings_count(self) -> None:
        result = analyze_contract_text(
            "Phòng giá rẻ chốt gấp, yêu cầu cọc giữ chỗ 2 triệu. "
            "Không cần ký hợp đồng, không hoàn lại cọc trong mọi trường hợp."
        )
        self.assertEqual(result["risk_level"], "Cao")
        self.assertGreaterEqual(result["warning_count"], 3)
        self.assertGreaterEqual(len(result["recommendations"]), 2)

    def test_official_bank_domain_not_flagged(self) -> None:
        result = analyze_link_url("https://www.vietcombank.com.vn/ca-nhan")
        self.assertTrue(result["success"])
        self.assertEqual(result["type"], "link")
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "Thấp")
        self.assertEqual(result["warning_count"], 0)

    def test_shortened_and_raw_ip_apk_links(self) -> None:
        short_res = analyze_link_url("https://bit.ly/khuyen-mai-123")
        self.assertIn("LINK_SHORTENED", {w["code"] for w in short_res["warnings"]})

        ip_res = analyze_link_url("http://192.168.1.10/dichvucong.apk")
        ip_codes = {w["code"] for w in ip_res["warnings"]}
        self.assertEqual(ip_res["risk_level"], "Cao")
        self.assertIn("LINK_RAW_IP", ip_codes)
        self.assertIn("LINK_APK_DOWNLOAD", ip_codes)

    def test_json_keys_compatible_with_app_py(self) -> None:
        result = analyze_contract_text("Hợp đồng thuê phòng minh bạch.")
        required_keys = {
            "success",
            "status",
            "type",
            "content_type",
            "risk_level",
            "risk_score",
            "warning_summary",
            "summary",
            "message",
            "warnings",
            "warning_count",
            "recommendations",
        }
        self.assertTrue(required_keys.issubset(result.keys()))

    def test_analyze_content_dispatch(self) -> None:
        res = analyze_content("Chuyển tiền gấp vào tài khoản này", content_type="message")
        self.assertEqual(res["type"], "message")
        self.assertEqual(res["risk_level"], "Cao")


if __name__ == "__main__":
    unittest.main()