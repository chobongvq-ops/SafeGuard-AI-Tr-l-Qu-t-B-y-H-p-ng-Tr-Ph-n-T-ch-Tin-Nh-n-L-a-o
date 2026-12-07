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
        test_db = Path(self._tmp_dir.name) / "test_safeguard.db"
        os.environ["SAFEGUARD_DB_PATH"] = str(test_db)
        database.DB_PATH = test_db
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


if __name__ == "__main__":
    unittest.main()