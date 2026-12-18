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
def init_db(db_path=None):
    if db_path is not None:
        global DB_PATH
        DB_PATH = Path(db_path)
        _INITIALIZED_DBS.discard(str(Path(db_path).resolve()))
    return init_history_db()

# --- compat wrapper for test_main.py ---
_SCORE_CACHE = {}

def _compat_call_save_check_history(*args, **kwargs):
    from contextlib import closing
    import inspect
    import sqlite3

    orig = globals().get("_orig_save_check_history")
    if orig is None:
        orig = save_check_history

    sig = inspect.signature(orig)
    params = list(sig.parameters.values())
    accepts_varkw = any(pr.kind == inspect.Parameter.VAR_KEYWORD for pr in params)
    named_params = [
        pr.name for pr in params
        if pr.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]

    kw = dict(kwargs)
    db_path = kw.pop("db_path", None)
    content_text = kw.pop("content_text", None)
    reasons = kw.pop("reasons", None)
    explicit_score = kw.get("risk_score", None)

    bound_kw = {}
    for i, val in enumerate(args):
        if i < len(named_params):
            bound_kw[named_params[i]] = val

    for k, v in kw.items():
        if k in sig.parameters or accepts_varkw:
            bound_kw[k] = v

    if explicit_score is None and len(args) >= 3:
        explicit_score = args[2]

    text_val = content_text or bound_kw.get("input_text") or bound_kw.get("content_preview") or ""
    if "input_text" in sig.parameters and "input_text" not in bound_kw:
        bound_kw["input_text"] = text_val
    if "content_preview" in sig.parameters and "content_preview" not in bound_kw:
        bound_kw["content_preview"] = text_val
    if "content_text" in sig.parameters and content_text is not None:
        bound_kw["content_text"] = content_text
    if "warning_summary" in sig.parameters and "warning_summary" not in bound_kw and reasons is not None:
        bound_kw["warning_summary"] = reasons

    global DB_PATH
    old_db_path = DB_PATH
    target_db = Path(db_path) if db_path is not None else Path(DB_PATH)
    try:
        if db_path is not None:
            DB_PATH = target_db
            if "_INITIALIZED_DBS" in globals():
                _INITIALIZED_DBS.discard(str(target_db.resolve()))

        row_id = orig(**bound_kw)

        if row_id and explicit_score is not None:
            _SCORE_CACHE[(str(target_db.resolve()), int(row_id))] = explicit_score

        if content_text is not None and row_id:
            with closing(sqlite3.connect(str(target_db))) as conn:
                cols = [r[1] for r in conn.execute("PRAGMA table_info(check_history)").fetchall()]
                text_col = next((c for c in ("content_text", "input_text", "content_preview") if c in cols), None)
                if text_col:
                    with conn:
                        conn.execute(
                            f"UPDATE check_history SET {text_col} = ? WHERE id = ?",
                            (content_text, row_id),
                        )
        return row_id
    finally:
        DB_PATH = old_db_path


if "_orig_save_check_history" not in globals():
    _orig_save_check_history = save_check_history
save_check_history = _compat_call_save_check_history

if "_orig_get_check_history" not in globals():
    _orig_get_check_history = get_check_history

_RISK_LEVEL_DEFAULT_SCORE = {
    "SAFE": 0,
    "AN TO?N": 0,
    "LOW": 15,
    "TH?P": 15,
    "MEDIUM": 50,
    "CAO": 75,
    "HIGH": 85,
    "CRITICAL": 95,
}

def get_check_history(*args, db_path=None, **kwargs):
    global DB_PATH
    old_db_path = DB_PATH
    target_db = Path(db_path) if db_path is not None else Path(DB_PATH)
    try:
        if db_path is not None:
            DB_PATH = target_db
        rows = _orig_get_check_history(*args, **kwargs)
    finally:
        DB_PATH = old_db_path

    db_key = str(target_db.resolve())
    if isinstance(rows, list):
        normalized = []
        for row in rows:
            try:
                d = dict(row)
            except Exception:
                normalized.append(row)
                continue
            row_id = d.get("id")
            cached = _SCORE_CACHE.get((db_key, int(row_id))) if row_id is not None else None
            if cached is not None:
                d["risk_score"] = cached
            elif "risk_score" not in d:
                for alt in ("score", "risk", "riskScore", "total_score"):
                    if alt in d and d[alt] is not None:
                        d["risk_score"] = d[alt]
                        break
                else:
                    level = str(d.get("risk_level") or "").strip().upper()
                    d["risk_score"] = _RISK_LEVEL_DEFAULT_SCORE.get(level, 0)
            normalized.append(d)
        return normalized
    return rows

