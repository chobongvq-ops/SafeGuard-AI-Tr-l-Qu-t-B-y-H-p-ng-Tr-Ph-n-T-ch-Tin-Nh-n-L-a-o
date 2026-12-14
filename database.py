from __future__ import annotations

from contextlib import closing
from datetime import datetime
import os
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional, Set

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

_INITIALIZED_DBS: Set[str] = set()


def _resolve_db_path() -> Path:
    env_path = os.environ.get("SAFEGUARD_DB_PATH")
    if env_path and env_path.strip():
        return Path(env_path.strip())
    return Path(DB_PATH)


def _db_key(target_path: Path) -> str:
    if str(target_path) == ":memory:":
        return ":memory:"
    return str(target_path.resolve())


def _normalize_limit(limit: Any, default: int = 20, max_limit: int = 500) -> int:
    try:
        parsed = int(limit)
    except (TypeError, ValueError):
        return default
    if parsed <= 0:
        return 0
    return min(parsed, max_limit)


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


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
    if str(target_path) != ":memory:":
        target_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def _ensure_initialized(force: bool = False) -> None:
    target_path = _resolve_db_path()
    key = _db_key(target_path)
    if not force and key in _INITIALIZED_DBS:
        if key == ":memory:" or target_path.exists():
            return
    init_history_db()
    _INITIALIZED_DBS.add(key)


def init_history_db() -> None:
    target_path = _resolve_db_path()
    key = _db_key(target_path)
    with closing(get_connection()) as conn:
        with conn:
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
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_check_history_content_id
                ON check_history (content_type, id DESC)
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_check_history_risk_id
                ON check_history (risk_level, id DESC)
                """
            )
    _INITIALIZED_DBS.add(key)


def save_check_history(
    content_type: str,
    input_text: Optional[str],
    risk_level: Optional[str],
    warning_summary: Optional[str],
    created_at: Optional[str] = None,
) -> int:
    _ensure_initialized()
    ts = (created_at or "").strip() or datetime.now().isoformat(timespec="seconds")
    db_risk = to_db_risk(risk_level)
    norm_type = (content_type or "message").strip().lower() or "message"
    clean_input = "" if input_text is None else str(input_text)
    clean_summary = "" if warning_summary is None else str(warning_summary)

    with closing(get_connection()) as conn:
        try:
            with conn:
                cur = conn.execute(
                    """
                    INSERT INTO check_history (
                        content_type,
                        input_text,
                        risk_level,
                        warning_summary,
                        created_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (norm_type, clean_input, db_risk, clean_summary, ts),
                )
        except sqlite3.OperationalError:
            init_history_db()
            with conn:
                cur = conn.execute(
                    """
                    INSERT INTO check_history (
                        content_type,
                        input_text,
                        risk_level,
                        warning_summary,
                        created_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (norm_type, clean_input, db_risk, clean_summary, ts),
                )
        return int(cur.lastrowid)


def get_check_history(
    limit: int = 20,
    content_type: Optional[str] = None,
    risk_level: Optional[str] = None,
    search: Optional[str] = None,
) -> List[Dict[str, Any]]:
    _ensure_initialized()
    safe_limit = _normalize_limit(limit)
    if safe_limit == 0:
        return []

    query = (
        "SELECT id, content_type, input_text, risk_level, warning_summary, created_at "
        "FROM check_history"
    )
    conditions: List[str] = []
    params: List[Any] = []

    if content_type and str(content_type).strip():
        conditions.append("LOWER(content_type) = LOWER(?)")
        params.append(str(content_type).strip())

    if risk_level and str(risk_level).strip():
        raw_risk = str(risk_level).strip().upper()
        mapped_risk = RISK_TO_DB.get(raw_risk)
        if mapped_risk:
            conditions.append("risk_level = ?")
            params.append(mapped_risk)
        else:
            return []

    if search and str(search).strip():
        escaped = _escape_like(str(search).strip())
        pattern = f"%{escaped}%"
        conditions.append(
            "(input_text LIKE ? ESCAPE '\\' OR warning_summary LIKE ? ESCAPE '\\')"
        )
        params.extend([pattern, pattern])

    if conditions:
        query += " WHERE " + " AND ".join(conditions)

    query += " ORDER BY id DESC LIMIT ?"
    params.append(safe_limit)

    with closing(get_connection()) as conn:
        try:
            rows = conn.execute(query, params).fetchall()
        except sqlite3.OperationalError:
            init_history_db()
            rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]
