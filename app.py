"""
SafeGuard AI - Flask Web Application (app.py)
Tích hợp phân tích rủi ro từ main.py và hiển thị kết quả trên templates/index.html.
"""

import re
from typing import Any, Dict, Optional, Tuple
from flask import Flask, jsonify, render_template, request
from main import analyze_contract_text, analyze_link_url, analyze_message_text

try:
    from database import get_check_history, save_check_history
except Exception:
    get_check_history = None
    save_check_history = None

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
app.config["JSON_AS_ASCII"] = False
if hasattr(app, "json"):
    app.json.ensure_ascii = False

_URL_RE = re.compile(
    r"^(https?://|www\.)\S+$|^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+(/[^\s]*)?$",
    re.IGNORECASE,
)
_CONTRACT_HINTS = (
    "hợp đồng", "hop dong", "thuê trọ", "thue tro", "thuê phòng", "thuê nhà",
    "tiền cọc", "đặt cọc", "cọc giữ chỗ", "hoàn cọc", "chủ trọ", "chủ nhà",
    "bên a", "bên b", "tiền phòng", "giá điện", "giá nước", "tạm trú",
)


def _detect_and_analyze(content: str, forced_type: Optional[str] = None) -> Dict[str, Any]:
    cleaned = content.strip()
    if forced_type == "link":
        return analyze_link_url(cleaned)
    if forced_type == "message":
        return analyze_message_text(cleaned)
    if forced_type == "contract":
        return analyze_contract_text(cleaned)
    if "\n" not in cleaned and " " not in cleaned and _URL_RE.match(cleaned):
        return analyze_link_url(cleaned)
    if any(h in cleaned.lower() for h in _CONTRACT_HINTS):
        return analyze_contract_text(cleaned)
    return analyze_message_text(cleaned)


def _normalize_result(raw: Dict[str, Any]) -> Dict[str, Any]:
    risk_level = str(raw.get("risk_level") or "Thấp")
    content_type = str(raw.get("type") or raw.get("input_type") or "contract")
    type_labels = {
        "contract": "Hợp đồng thuê trọ",
        "message": "Tin nhắn / Thông báo",
        "link": "Đường dẫn (URL)",
    }
    if risk_level == "Cao":
        status_label, badge_class = "Nguy hiểm — Rủi ro Cao", "risk-high"
    elif risk_level == "Trung bình":
        status_label, badge_class = "Cảnh báo — Rủi ro Trung bình", "risk-medium"
    else:
        status_label, badge_class = "An toàn — Rủi ro Thấp", "risk-low"

    warnings = raw.get("warnings") if isinstance(raw.get("warnings"), list) else []
    recommendations = raw.get("recommendations") if isinstance(raw.get("recommendations"), list) else []
    summary = str(raw.get("summary") or raw.get("message") or "")

    res = dict(raw)
    res.update({
        "success": bool(raw.get("success", True)),
        "type": content_type,
        "type_label": type_labels.get(content_type, "Nội dung kiểm tra"),
        "risk_level": risk_level,
        "risk_score": int(raw.get("risk_score") or 0),
        "status_label": status_label,
        "badge_class": badge_class,
        "summary": summary,
        "message": summary,
        "warnings": warnings,
        "warning_count": len(warnings),
        "recommendations": recommendations,
    })
    return res


def _persist_history(content_type: str, input_text: str, result: Dict[str, Any]) -> None:
    if not save_check_history or not result.get("success"):
        return
    try:
        warnings = result.get("warnings") or []
        first_title = warnings[0].get("title", "") if warnings and isinstance(warnings[0], dict) else ""
        save_check_history(
            content_type=content_type,
            input_text=input_text,
            risk_level=result.get("risk_level", "Thấp"),
            warning_summary=first_title or result.get("summary", ""),
        )
    except Exception:
        pass


def _handle_analysis(default_type: str, field_names: Tuple[str, ...], empty_msg: str):
    if request.is_json:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"success": False, "status": "error", "message": "Dữ liệu JSON không hợp lệ."}), 400
        raw_val = next((payload[k] for k in field_names if k in payload), None)
        if not isinstance(raw_val, str) or not raw_val.strip():
            return jsonify({"success": False, "status": "error", "message": empty_msg}), 400
        cleaned = raw_val.strip()
        forced = "contract" if default_type == "auto" else default_type
        result = _normalize_result(_detect_and_analyze(cleaned, forced_type=forced))
        _persist_history(result["type"], cleaned, result)
        return jsonify(result), (200 if result["success"] else 400)

    cleaned = next((request.form.get(k, "").strip() for k in field_names if request.form.get(k, "").strip()), "")
    if not cleaned:
        return render_template("index.html", content="", result=None, error=empty_msg)
    try:
        forced = (request.form.get("content_type") or "").strip().lower() or (
            None if default_type == "auto" else default_type
        )
        raw = _detect_and_analyze(cleaned, forced_type=forced)
        if not raw.get("success"):
            return render_template("index.html", content=cleaned, result=None, error=raw.get("message") or empty_msg)
        result = _normalize_result(raw)
        _persist_history(result["type"], cleaned, result)
        return render_template("index.html", content=cleaned, result=result, error=None)
    except Exception:
        return render_template("index.html", content=cleaned, result=None, error="Đã xảy ra lỗi khi xử lý.")


@app.errorhandler(413)
def handle_large_payload(_error):
    msg = "Nội dung gửi lên vượt quá giới hạn cho phép (10MB)."
    if request.is_json:
        return jsonify({"success": False, "status": "error", "message": msg}), 413
    return render_template("index.html", content="", result=None, error=msg), 413


@app.route("/")
def index():
    return render_template("index.html", content="", result=None, error=None)


@app.route("/check-contract", methods=["POST"])
def check_contract():
    return _handle_analysis("auto", ("content",), "Vui lòng nhập nội dung cần kiểm tra.")


@app.route("/check-message", methods=["POST"])
def check_message():
    return _handle_analysis("message", ("content", "message"), "Vui lòng nhập nội dung tin nhắn.")


@app.route("/check-link", methods=["POST"])
def check_link():
    return _handle_analysis("link", ("url", "link", "content"), "Vui lòng nhập đường link.")


@app.route("/history", methods=["GET"])
def api_history():
    if not get_check_history:
        return jsonify({"success": True, "history": []})
    try:
        return jsonify({"success": True, "history": [dict(r) for r in get_check_history(limit=10)]})
    except Exception:
        return jsonify({"success": True, "history": []})


if __name__ == "__main__":
    app.run(debug=True)