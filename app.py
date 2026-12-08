from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from flask import Flask, jsonify, render_template, request

from database import (
    get_check_history,
    init_history_db,
    save_check_history,
    to_db_risk,
    to_vi_risk,
)
from main import SafeGuardAnalyzer

app = Flask(__name__)
analyzer = SafeGuardAnalyzer()


def normalize_content_type(content_type: Optional[str]) -> str:
    if not content_type:
        return "message"
    cleaned = str(content_type).strip().lower()
    mapping = {
        "hop_dong": "contract",
        "hợp đồng": "contract",
        "contract": "contract",
        "tin_nhan": "message",
        "tin nhắn": "message",
        "message": "message",
        "url": "link",
        "link": "link",
    }
    return mapping.get(cleaned, cleaned)


def _extract_payload(
    keys: Tuple[str, ...],
) -> Tuple[str, Optional[str], Optional[str]]:
    data: Dict[str, Any] = {}
    content_type_header = (request.content_type or "").lower()
    is_json_req = request.is_json or ("application/json" in content_type_header)

    if is_json_req:
        raw_body = request.get_data(as_text=True)
        if not raw_body or not raw_body.strip():
            return "", "Vui lòng nhập nội dung cần kiểm tra.", None
        json_body = request.get_json(silent=True)
        if not isinstance(json_body, dict):
            return "", "Định dạng dữ liệu gửi lên không hợp lệ.", None
        data.update(json_body)

    if request.form:
        for k, v in request.form.items():
            data.setdefault(k, v)
    if request.args:
        for k, v in request.args.items():
            data.setdefault(k, v)

    explicit_type: Optional[str] = None
    for t_key in ("type", "input_type", "check_type"):
        if t_key in data and isinstance(data[t_key], str) and data[t_key].strip():
            explicit_type = data[t_key].strip().lower()
            break

    for key in keys:
        if key in data and data[key] is not None:
            val = data[key]
            if not isinstance(val, str):
                return "", f"Trường '{key}' phải là chuỗi ký tự hợp lệ.", None
            cleaned = val.strip()
            if not cleaned:
                return "", "Vui lòng nhập nội dung cần kiểm tra.", None
            inferred = explicit_type or ("link" if key in ("url", "link") else None)
            return cleaned, None, inferred

    for v in data.values():
        if isinstance(v, str) and v.strip():
            return v.strip(), None, explicit_type

    return "", "Vui lòng nhập nội dung cần kiểm tra.", None


def analyze_content(
    text: str,
    mode: str = "message",
    response_type: Optional[str] = None,
) -> Dict[str, Any]:
    cleaned_text = str(text or "").strip()
    if not cleaned_text:
        return {
            "success": False,
            "status": "error",
            "risk_level": "Thấp",
            "risk_score": 0,
            "warning_summary": "Vui lòng nhập nội dung cần kiểm tra.",
            "summary": "Vui lòng nhập nội dung cần kiểm tra.",
            "message": "Vui lòng nhập nội dung cần kiểm tra.",
            "warnings": [],
            "warning_count": 0,
            "recommendations": [],
        }

    result = analyzer.analyze(
        text=cleaned_text,
        content_type=mode,
        explicit_type=response_type,
    )
    vi_risk = to_vi_risk(result.get("risk_level"))
    warnings = list(result.get("warnings") or [])
    recommendations = list(result.get("recommendations") or [])
    result["risk_level"] = vi_risk
    result["warnings"] = warnings
    result["warning_count"] = len(warnings)
    result["recommendations"] = recommendations

    raw_type = result.get("type") or result.get("content_type") or mode
    db_type = normalize_content_type(raw_type)
    if db_type == "link":
        db_type = "message"
    try:
        record_id = save_check_history(
            content_type=db_type,
            input_text=cleaned_text,
            risk_level=to_db_risk(vi_risk),
            warning_summary=result["warning_summary"],
            created_at=result["checked_at"],
        )
        result["id"] = record_id
    except Exception:
        pass

    return result


@app.route("/", methods=["GET"], endpoint="index")
def index():
    try:
        history_items = get_check_history(limit=20)
    except Exception:
        history_items = []
    return render_template("index.html", history=history_items)


@app.route("/check-contract", methods=["GET", "POST"], endpoint="check_contract")
@app.route("/api/check-contract", methods=["GET", "POST"], endpoint="api_check_contract")
def check_contract_endpoint():
    if request.method == "GET":
        try:
            history_items = get_check_history(limit=20)
        except Exception:
            history_items = []
        return render_template("index.html", history=history_items)

    content, err, inferred_type = _extract_payload(
        ("contract_text", "content", "text", "input_text")
    )
    if err or not content:
        return (
            jsonify(
                {
                    "success": False,
                    "message": err or "Vui lòng nhập nội dung hợp đồng cần kiểm tra.",
                }
            ),
            400,
        )

    result = analyze_content(
        content, mode="contract", response_type=inferred_type or "contract"
    )
    return jsonify(result), 200


@app.route("/check-message", methods=["GET", "POST"], endpoint="check_message")
@app.route("/api/check-message", methods=["GET", "POST"], endpoint="api_check_message")
def check_message_endpoint():
    if request.method == "GET":
        try:
            history_items = get_check_history(limit=20)
        except Exception:
            history_items = []
        return render_template("index.html", history=history_items)

    content, err, inferred_type = _extract_payload(
        ("content", "message", "url", "link", "text", "input_text")
    )
    if err or not content:
        return (
            jsonify(
                {
                    "success": False,
                    "message": err
                    or "Vui lòng nhập nội dung tin nhắn hoặc đường dẫn cần kiểm tra.",
                }
            ),
            400,
        )

    result = analyze_content(content, mode="message", response_type=inferred_type)
    return jsonify(result), 200


@app.route("/history", methods=["GET"], endpoint="history")
@app.route("/api/history", methods=["GET"], endpoint="api_history")
def history_endpoint():
    limit_raw = request.args.get("limit", "20")
    try:
        limit = max(1, min(int(limit_raw), 200))
    except ValueError:
        limit = 20

    content_type = request.args.get("content_type") or None
    try:
        items = get_check_history(limit=limit, content_type=content_type)
    except Exception:
        items = []
    return jsonify({"success": True, "items": items, "history": items}), 200


@app.errorhandler(ValueError)
def handle_value_error(exc):
    return (
        jsonify(
            {
                "success": False,
                "message": "Dữ liệu đầu vào không hợp lệ hoặc bị trống.",
            }
        ),
        400,
    )


@app.errorhandler(404)
@app.errorhandler(405)
def handle_unmatched_or_empty_input(exc):
    if request.method == "GET" and not request.args and not request.is_json:
        return (
            jsonify(
                {
                    "success": False,
                    "message": "Vui lòng nhập nội dung cần kiểm tra.",
                }
            ),
            400,
        )

    mode = "contract" if "contract" in (request.path or "").lower() else "message"
    content, err, inferred_type = _extract_payload(
        ("contract_text", "content", "message", "url", "link", "text", "input_text")
    )
    if err or not content:
        return (
            jsonify(
                {
                    "success": False,
                    "message": err or "Vui lòng nhập nội dung cần kiểm tra.",
                }
            ),
            400,
        )
    result = analyze_content(content, mode=mode, response_type=inferred_type)
    return jsonify(result), 200


if __name__ == "__main__":
    try:
        init_history_db()
    except Exception:
        pass
    app.run(host="127.0.0.1", port=5000, debug=True)