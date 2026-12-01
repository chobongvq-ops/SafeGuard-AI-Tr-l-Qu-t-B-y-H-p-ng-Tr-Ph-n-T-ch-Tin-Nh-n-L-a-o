from contextlib import closing
from datetime import datetime
import sqlite3

DB_NAME = "safeguard_ai.db"
VALID_CONTENT_TYPES = {"contract", "message", "financial"}
VALID_RISK_LEVELS = {"SAFE", "WARNING", "DANGER"}


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_history_db() -> None:
    with closing(get_connection()) as conn:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS check_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    content_type TEXT NOT NULL,
                    input_text TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    warning_summary TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                )
                """
            )


def save_check_history(
    content_type: str,
    input_text: str,
    risk_level: str,
    warning_summary: str = "",
) -> int:
    normalized_type = content_type.strip().lower()
    normalized_risk = risk_level.strip().upper()
    cleaned_text = input_text.strip()

    if normalized_type not in VALID_CONTENT_TYPES:
        raise ValueError(f"content_type không hợp lệ: {content_type}")
    if normalized_risk not in VALID_RISK_LEVELS:
        raise ValueError(f"risk_level không hợp lệ: {risk_level}")
    if not cleaned_text:
        raise ValueError("input_text không được để trống.")

    init_history_db()
    created_at = datetime.now().isoformat(timespec="seconds")

    with closing(get_connection()) as conn:
        with conn:
            cursor = conn.execute(
                """
                INSERT INTO check_history (
                    content_type, input_text, risk_level, warning_summary, created_at
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    normalized_type,
                    cleaned_text,
                    normalized_risk,
                    warning_summary.strip(),
                    created_at,
                ),
            )
            return int(cursor.lastrowid)


def get_check_history(
    limit: int = 20,
    content_type: str | None = None,
    risk_level: str | None = None,
) -> list[dict]:
    init_history_db()

    query = """
        SELECT id, content_type, input_text, risk_level, warning_summary, created_at
        FROM check_history
    """
    conditions: list[str] = []
    params: list[object] = []

    if content_type:
        conditions.append("content_type = ?")
        params.append(content_type.strip().lower())

    if risk_level:
        conditions.append("risk_level = ?")
        params.append(risk_level.strip().upper())

    if conditions:
        query += " WHERE " + " AND ".join(conditions)

    query += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, limit))

    with closing(get_connection()) as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]


init_history_db()
