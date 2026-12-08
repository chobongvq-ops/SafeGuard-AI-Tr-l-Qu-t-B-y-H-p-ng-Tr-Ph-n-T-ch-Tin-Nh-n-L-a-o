from __future__ import annotations

from contextlib import closing
from datetime import datetime
import os
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional

DB_PATH = Path(
    os.environ.get("SAFEGUARD_DB_PATH")
    or (Path(__file__).resolve().parent / "safeguard_history.db")
)

RISK_TO_VI: Dict[str, str] = {
    "SAFE": "Thấp",
    "LOW": "Thấp",
    "THẤP": "Thấp",
    "THAP": "Thấp",
    "WARNING": "Trung bình",
    "MEDIUM": "Trung bình",
    "TRUNG BÌNH": "Trung bình",
    "TRUNG BINH": "Trung bình",
    "DANGER": "Cao",
    "HIGH": "Cao",
    "CAO": "Cao",
}

RISK_TO_DB: Dict[str, str] = {
    "THẤP": "SAFE",
    "THAP": "SAFE",
    "SAFE": "SAFE",
    "LOW": "SAFE",
    "TRUNG BÌNH": "WARNING",
    "TRUNG BINH": "WARNING",
    "WARNING": "WARNING",
    "MEDIUM": "WARNING",
    "CAO": "DANGER",
    "DANGER": "DANGER",
    "HIGH": "DANGER",
}


def _resolve_db_path() -> Path:
    env_path = os.environ.get("SAFEGUARD_DB_PATH")
    if env_path and env_path.strip():
        return Path(env_path.strip())
    return Path(DB_PATH)


def to_vi_risk(risk_level: Optional[str]) -> str:
    if not risk_level:
        return "Trung bình"
    cleaned = str(risk_level).strip()
    return RISK_TO_VI.get(cleaned.upper(), cleaned)


def to_db_risk(risk_level: Optional[str]) -> str:
    if not risk_level:
        return "WARNING"
    return RISK_TO_DB.get(str(risk_level).strip().upper(), "WARNING")


def get_connection() -> sqlite3.Connection:
    target_path = _resolve_db_path()
    target_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target_path))
    conn.row_factory = sqlite3.Row
    return conn


def init_history_db() -> None:
    with closing(get_connection()) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS check_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                content_type TEXT NOT NULL,
                input_text TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                warning_summary TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def save_check_history(
    content_type: str,
    input_text: str,
    risk_level: str,
    warning_summary: str,
    created_at: Optional[str] = None,
) -> int:
    init_history_db()
    ts = created_at or datetime.now().isoformat(timespec="seconds")
    db_risk = to_db_risk(risk_level)
    norm_type = (content_type or "message").strip().lower()
    with closing(get_connection()) as conn:
        cur = conn.execute(
            """
            INSERT INTO check_history (content_type, input_text, risk_level, warning_summary, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (norm_type, input_text, db_risk, warning_summary, ts),
        )
        conn.commit()
        return int(cur.lastrowid)


def get_check_history(
    limit: int = 20, content_type: Optional[str] = None
) -> List[Dict[str, Any]]:
    init_history_db()
    safe_limit = max(1, min(int(limit), 500))
    query = (
        "SELECT id, content_type, input_text, risk_level, warning_summary, created_at "
        "FROM check_history"
    )
    params: List[Any] = []
    if content_type and str(content_type).strip():
        query += " WHERE LOWER(content_type) = LOWER(?)"
        params.append(str(content_type).strip())
    query += " ORDER BY id DESC LIMIT ?"
    params.append(safe_limit)

    with closing(get_connection()) as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]