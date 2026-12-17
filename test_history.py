from __future__ import annotations

import os
from pathlib import Path
import sqlite3
from contextlib import closing
import tempfile
import unittest

import database


class TestHistoryDatabase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self._old_db_path = database.DB_PATH
        self._old_env = os.environ.get("SAFEGUARD_DB_PATH")
        temp_db = Path(self._tmp_dir.name) / "test_history.db"
        database.DB_PATH = temp_db
        os.environ["SAFEGUARD_DB_PATH"] = str(temp_db)
        database._INITIALIZED_DBS.clear()
        database.init_history_db()

    def tearDown(self) -> None:
        database._INITIALIZED_DBS.clear()
        database.DB_PATH = self._old_db_path
        if self._old_env is None:
            os.environ.pop("SAFEGUARD_DB_PATH", None)
        else:
            os.environ["SAFEGUARD_DB_PATH"] = self._old_env
        self._tmp_dir.cleanup()

    def test_save_and_get_history(self) -> None:
        row_id = database.save_check_history(
            content_type="contract",
            input_text="Hợp đồng đặt cọc 3 tháng không hoàn trả.",
            risk_level="Cao",
            warning_summary="Rủi ro cọc cao.",
        )
        self.assertGreater(row_id, 0)

        items = database.get_check_history(limit=10)
        self.assertGreaterEqual(len(items), 1)
        self.assertEqual(items[0]["id"], row_id)
        self.assertEqual(items[0]["content_type"], "contract")
        self.assertEqual(items[0]["risk_level"], "DANGER")

    def test_empty_history_returns_empty_list(self) -> None:
        items = database.get_check_history(limit=20)
        self.assertEqual(items, [])

    def test_filter_by_content_type_and_non_matching_filter(self) -> None:
        database.save_check_history("contract", "Điều khoản A", "HIGH", "Cảnh báo A")
        database.save_check_history("message", "Tin nhắn B", "LOW", "An toàn B")

        contract_items = database.get_check_history(limit=20, content_type="CONTRACT")
        self.assertEqual(len(contract_items), 1)
        self.assertEqual(contract_items[0]["content_type"], "contract")

        no_match = database.get_check_history(limit=20, content_type="non_existent_type")
        self.assertEqual(no_match, [])

    def test_filter_by_risk_level_and_search_escaped_wildcards(self) -> None:
        database.save_check_history(
            "message", "Giảm giá 50% trong hôm nay", "Cao", "Ưu đãi bất thường"
        )
        database.save_check_history(
            "message", "Họp nhóm lúc 100% đúng giờ", "Thấp", "Bình thường"
        )
        database.save_check_history(
            "contract", "Phụ lục hop_dong_01 gia hạn", "Cao", "Rủi ro gia hạn"
        )
        database.save_check_history(
            "contract", "Phụ lục hopXdungX01 gia hạn", "Cao", "Rủi ro gia hạn"
        )

        high_items = database.get_check_history(limit=20, risk_level="Cao")
        self.assertEqual(len(high_items), 3)
        self.assertTrue(all(item["risk_level"] == "DANGER" for item in high_items))

        pct_items = database.get_check_history(limit=20, search="50%")
        self.assertEqual(len(pct_items), 1)
        self.assertIn("50%", pct_items[0]["input_text"])

        underscore_items = database.get_check_history(limit=20, search="hop_dong_01")
        self.assertEqual(len(underscore_items), 1)
        self.assertIn("hop_dong_01", underscore_items[0]["input_text"])

    def test_limit_and_order_newest_first(self) -> None:
        ids = []
        for idx in range(25):
            row_id = database.save_check_history(
                content_type="message",
                input_text=f"Bản ghi liên tiếp #{idx}",
                risk_level="SAFE" if idx % 2 == 0 else "DANGER",
                warning_summary=f"Tóm tắt #{idx}",
            )
            ids.append(row_id)

        top_five = database.get_check_history(limit=5)
        self.assertEqual(len(top_five), 5)
        self.assertEqual([item["id"] for item in top_five], list(reversed(ids[-5:])))

        self.assertEqual(database.get_check_history(limit=0), [])
        self.assertEqual(database.get_check_history(limit=-2), [])

    def test_empty_whitespace_and_none_inputs(self) -> None:
        row_id = database.save_check_history(
            content_type="   ",
            input_text="   \n  ",
            risk_level="",
            warning_summary=None,
        )
        self.assertGreater(row_id, 0)

        rows = database.get_check_history(limit=5)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["content_type"], "message")
        self.assertEqual(rows[0]["input_text"], "   \n  ")
        self.assertEqual(rows[0]["risk_level"], "WARNING")
        self.assertEqual(rows[0]["warning_summary"], "")

    def test_message_link_and_contract_content_types(self) -> None:
        msg_text = "Nhận mã OTP gấp\nKhông chia sẻ cho người lạ!"
        link_text = "https://example.test/verify?token=abc_123&rate=100%25&v=2"
        contract_text = (
            "ĐIỀU KHOẢN HỢP ĐỒNG:\n"
            "1. Phạt 30% nếu hủy trước mốc 21/12.\n"
            "2. Giữ nguyên dấu 'nháy đơn', \"nháy kép\" và ký tự &."
        )

        database.save_check_history("message", msg_text, "LOW", "Tin nhắn cảnh báo")
        database.save_check_history("link", link_text, "HIGH", "Liên kết nghi vấn")
        database.save_check_history("contract", contract_text, "MEDIUM", "Điều khoản hợp đồng")

        items = database.get_check_history(limit=10)
        by_type = {item["content_type"]: item for item in items}

        self.assertEqual(set(by_type.keys()), {"message", "link", "contract"})
        self.assertEqual(by_type["message"]["input_text"], msg_text)
        self.assertEqual(by_type["link"]["input_text"], link_text)
        self.assertEqual(by_type["contract"]["input_text"], contract_text)

    def test_combined_filters_and_missing_table_recovery(self) -> None:
        database.save_check_history("contract", "Hợp đồng thuê nhà", "HIGH", "Cọc cao")
        database.save_check_history("contract", "Hợp đồng mua bán", "LOW", "Ổn")
        database.save_check_history("message", "Tin nhắn thuê nhà", "HIGH", "Cảnh báo")

        filtered = database.get_check_history(
            limit=10,
            content_type="contract",
            risk_level="Cao",
            search="thuê nhà",
        )
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["input_text"], "Hợp đồng thuê nhà")

        with closing(sqlite3.connect(str(database.DB_PATH))) as conn:
            conn.execute("DROP TABLE check_history")
            conn.commit()
        database._INITIALIZED_DBS.clear()

        recovered_id = database.save_check_history(
            "link", "https://after-drop.test", "HIGH", "Khôi phục bảng"
        )
        self.assertGreater(recovered_id, 0)
        self.assertEqual(len(database.get_check_history(limit=5)), 1)


if __name__ == "__main__":
    unittest.main()
