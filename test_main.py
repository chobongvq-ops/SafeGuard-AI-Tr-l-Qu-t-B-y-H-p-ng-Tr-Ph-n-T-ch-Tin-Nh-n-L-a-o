from __future__ import annotations

import os
import tempfile
import unittest

from database import (
    get_check_history,
    init_db,
    save_check_history,
    to_db_risk,
    to_vi_risk,
)
from main import (
    SafeGuardAnalyzer,
    analyze_content,
    analyze_contract,
    analyze_contract_text,
    analyze_link,
    analyze_link_text,
    analyze_link_url,
    analyze_message,
    analyze_message_text,
    analyze_url,
)


class TestSafeGuardAnalyzer(unittest.TestCase):
    def setUp(self) -> None:
        self.analyzer = SafeGuardAnalyzer()

    def test_high_risk_contract_rules(self) -> None:
        text = (
            "Hợp đồng thuê trọ yêu cầu cọc 3 tháng, cọc giữ chỗ trước khi xem phòng "
            "và không hoàn lại cọc trong mọi trường hợp."
        )
        res = analyze_contract_text(text)
        self.assertTrue(res["success"])
        self.assertEqual(res["type"], "contract")
        self.assertEqual(res["content_type"], "contract")
        self.assertEqual(res["risk_level"], "Cao")
        self.assertGreaterEqual(res["risk_score"], 70)
        self.assertGreaterEqual(res["warning_count"], 3)
        self.assertGreaterEqual(len(res["recommendations"]), 2)

    def test_medium_risk_contract_terms(self) -> None:
        text = "Hai bên thống nhất điều khoản bồi thường khi đơn phương chấm dứt hợp đồng."
        res = analyze_contract(text)
        self.assertTrue(res["success"])
        self.assertEqual(res["risk_level"], "Trung bình")
        self.assertTrue(40 <= res["risk_score"] <= 69)

    def test_safe_contract_low_risk(self) -> None:
        text = "Phòng trọ thoáng mát, giá thuê 2.5 triệu/tháng, thanh toán đầu tháng."
        res = analyze_contract_text(text)
        self.assertTrue(res["success"])
        self.assertEqual(res["risk_level"], "Thấp")
        self.assertEqual(res["risk_score"], 0)
        self.assertEqual(res["warnings"], [])

    def test_scam_message_with_otp_and_link(self) -> None:
        text = "Tài khoản sẽ bị khóa, bấm vào link http://vcb-xacminh.xyz/login và cung cấp mã OTP ngay!"
        res = analyze_message_text(text)
        self.assertTrue(res["success"])
        self.assertEqual(res["type"], "message")
        self.assertEqual(res["content_type"], "message")
        self.assertEqual(res["risk_level"], "Cao")
        self.assertGreaterEqual(res["risk_score"], 70)

    def test_safe_message_with_bank_warning_context(self) -> None:
        text = (
            "Cảnh báo giả mạo: Ngân hàng không gửi link và không bao giờ yêu cầu "
            "cung cấp mã OTP hay mật khẩu qua tin nhắn."
        )
        res = analyze_message(text)
        self.assertTrue(res["success"])
        self.assertEqual(res["risk_level"], "Thấp")
        self.assertEqual(res["risk_score"], 0)

    def test_safe_message_low_risk(self) -> None:
        res = analyze_message_text("Chiều nay 5h nhóm mình họp online nha.")
        self.assertTrue(res["success"])
        self.assertEqual(res["risk_level"], "Thấp")
        self.assertEqual(res["risk_score"], 0)

    def test_official_link_low_risk(self) -> None:
        res = analyze_link_url("https://www.vietcombank.com.vn/khach-hang-ca-nhan")
        self.assertTrue(res["success"])
        self.assertEqual(res["type"], "link")
        self.assertEqual(res["risk_level"], "Thấp")
        self.assertEqual(res["risk_score"], 0)

    def test_phishing_link_impersonation(self) -> None:
        res = analyze_link("https://vietcombank-xacminh.xyz/login")
        self.assertTrue(res["success"])
        self.assertEqual(res["risk_level"], "Cao")
        codes = {w["code"] for w in res["warnings"]}
        self.assertIn("LINK_BRAND_IMPERSONATION", codes)

    def test_shortened_and_raw_ip_apk_links(self) -> None:
        res_short = analyze_url("https://bit.ly/3abcXYZ")
        self.assertEqual(res_short["risk_level"], "Trung bình")

        res_ip_apk = analyze_link_text("http://192.168.1.55:8080/update-vneid.apk")
        self.assertEqual(res_ip_apk["risk_level"], "Cao")
        codes = {w["code"] for w in res_ip_apk["warnings"]}
        self.assertIn("LINK_RAW_IP", codes)
        self.assertIn("LINK_APK_DOWNLOAD", codes)

    def test_link_userinfo_and_punycode_edge_cases(self) -> None:
        res_at = analyze_link_url("https://vietcombank.com.vn@evil-login.xyz/auth")
        self.assertEqual(res_at["risk_level"], "Cao")
        self.assertIn("LINK_USERINFO_TRICK", {w["code"] for w in res_at["warnings"]})

        res_puny = analyze_link_url("https://xn--vietcombank-8ya.com/verify")
        self.assertEqual(res_puny["risk_level"], "Cao")
        self.assertIn("LINK_PUNYCODE_HOMOGRAPH", {w["code"] for w in res_puny["warnings"]})

    def test_edge_cases_schemeless_link_and_short_incomplete_contract(self) -> None:
        res_schemeless = analyze_link("www.bit.ly/ma-xac-thuc?ref=test")
        self.assertEqual(res_schemeless["type"], "link")
        self.assertEqual(res_schemeless["risk_level"], "Trung bình")

        res_short_contract = analyze_contract_text("Hợp đồng tạm.")
        self.assertTrue(res_short_contract["success"])
        self.assertEqual(res_short_contract["content_type"], "contract")
        self.assertEqual(res_short_contract["risk_level"], "Thấp")
        self.assertEqual(res_short_contract["risk_score"], 0)

        res_short_msg = analyze_message_text("Ok")
        self.assertTrue(res_short_msg["success"])
        self.assertEqual(res_short_msg["risk_level"], "Thấp")
        self.assertEqual(res_short_msg["risk_score"], 0)

    def test_scoring_consistency_across_similar_inputs(self) -> None:
        res_a = analyze_message_text("Chuyển khoản ngay để giữ chỗ.")
        res_b = analyze_message_text("Chuyển khoản ngay để giữ chỗ! Vui lòng làm sớm.")
        self.assertEqual(res_a["risk_level"], res_b["risk_level"])
        self.assertEqual(res_a["risk_score"], res_b["risk_score"])

    def test_edge_cases_empty_whitespace_and_non_string(self) -> None:
        for bad_input in ("", "   \n\t  ", "\u200b\ufeff", None):
            res = self.analyzer.analyze(bad_input)  # type: ignore[arg-type]
            self.assertFalse(res["success"])
            self.assertEqual(res["status"], "error")
            self.assertEqual(res["risk_level"], "Thấp")
            self.assertEqual(res["risk_score"], 0)
            self.assertEqual(res["warnings"], [])
            self.assertTrue(res["message"])

    def test_edge_case_very_long_string_truncated_safely(self) -> None:
        long_text = "Nội dung kiểm tra hợp đồng thuê phòng. " * 2000
        res = analyze_contract_text(long_text)
        self.assertTrue(res["success"])
        self.assertTrue(res["is_truncated"])
        self.assertLessEqual(len(res["input_text"]), SafeGuardAnalyzer.MAX_INPUT_LENGTH)
        self.assertIn(res["risk_level"], ("Trung bình", "Cao"))

    def test_edge_cases_special_characters_and_numeric_strings(self) -> None:
        res_num = analyze_content("12.500.000")
        self.assertEqual(res_num["type"], "message")
        self.assertEqual(res_num["risk_level"], "Thấp")

        res_punct = analyze_message_text("Xem gấp tại (https://bit.ly/kiem-tra-ngay)!")
        self.assertEqual(res_punct["risk_level"], "Trung bình")

    def test_schema_and_history_roundtrip_compatibility(self) -> None:
        res = analyze_content(
            "Chuyển khoản gấp 5 triệu để nhận thưởng ngay!", content_type="message"
        )
        required_keys = {
            "success",
            "status",
            "type",
            "content_type",
            "input_text",
            "risk_level",
            "risk_score",
            "score_breakdown",
            "warning_summary",
            "summary",
            "message",
            "warnings",
            "warning_count",
            "recommendations",
            "matched_keywords",
            "details",
            "checked_at",
        }
        self.assertTrue(required_keys.issubset(res.keys()))
        db_risk = to_db_risk(res["risk_level"])
        self.assertEqual(db_risk, "DANGER")
        self.assertEqual(to_vi_risk(db_risk), res["risk_level"])

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "test_safeguard.db")
            init_db(db_path)
            save_check_history(
                content_type=res["content_type"],
                content_text=res["input_text"],
                risk_level=res["risk_level"],
                risk_score=res["risk_score"],
                warning_summary=res["warning_summary"],
                checked_at=res["checked_at"],
                db_path=db_path,
            )
            rows = get_check_history(limit=5, db_path=db_path)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["content_type"], res["content_type"])
            self.assertEqual(rows[0]["risk_score"], res["risk_score"])
            self.assertEqual(to_vi_risk(rows[0]["risk_level"]), res["risk_level"])


if __name__ == "__main__":
    unittest.main()