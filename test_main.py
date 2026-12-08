from __future__ import annotations

import unittest

from main import SafeGuardAnalyzer, analyze_content, analyze_contract_text


class TestSafeGuardAnalyzer(unittest.TestCase):
    def setUp(self) -> None:
        self.analyzer = SafeGuardAnalyzer()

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
        self.assertEqual(result["risk_level"], "Thấp")
        self.assertEqual(result["risk_score"], 0)

    def test_analyze_content_dispatch_and_dynamic_scores(self) -> None:
        res_high = analyze_content(
            "Chuyển tiền gấp vào tài khoản này", content_type="message"
        )
        self.assertEqual(res_high["type"], "message")
        self.assertEqual(res_high["risk_level"], "Cao")
        self.assertGreaterEqual(res_high["risk_score"], 70)

        res_multi_high = analyze_content(
            "Khóa tài khoản khẩn cấp, yêu cầu chuyển tiền gấp và cung cấp mã OTP",
            content_type="message",
        )
        self.assertGreater(res_multi_high["risk_score"], res_high["risk_score"])


if __name__ == "__main__":
    unittest.main()