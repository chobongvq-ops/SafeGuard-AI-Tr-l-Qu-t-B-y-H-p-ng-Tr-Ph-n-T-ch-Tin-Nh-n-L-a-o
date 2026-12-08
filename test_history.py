from __future__ import annotations

import os
from pathlib import Path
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
        database.init_history_db()

    def tearDown(self) -> None:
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
        database.save_check_history("message", "Giảm giá 50% trong hôm nay", "Cao", "Ưu đãi bất thường")
        database.save_check_history("message", "Họp nhóm lúc 100% đúng giờ", "Thấp", "Bình thường")

        high_items = database.get_check_history(limit=20, risk_level="Cao")
        self.assertEqual(len(high_items), 1)
        self.assertEqual(high_items[0]["risk_level"], "DANGER")

        # Kiểm tra ký tự '%' không khớp nhầm toàn bộ bản ghi
        pct_items = database.get_check_history(limit=20, search="50%")
        self.assertEqual(len(pct_items), 1)
        self.assertIn("50%", pct_items[0]["input_text"])

    def test_limit_and_order_newest_first(self) -> None:
        id1 = database.save_check_history("message", "Bản ghi 1", "SAFE", "OK 1")
        id2 = database.save_check_history("message", "Bản ghi 2", "WARNING", "OK 2")
        id3 = database.save_check_history("message", "Bản ghi 3", "DANGER", "OK 3")

        top_two = database.get_check_history(limit=2)
        self.assertEqual([item["id"] for item in top_two], [id3, id2])
        self.assertNotIn(id1, [item["id"] for item in top_two])

        zero_items = database.get_check_history(limit=0)
        self.assertEqual(zero_items, [])


if __name__ == "__main__":
    unittest.main()
