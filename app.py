"""
SafeGuard AI - Flask Web Application (app.py)
Đã tích hợp phân tích rủi ro và gợi ý xử lý từ main.py (Jira: N2SA-19).
"""

from typing import Optional, Tuple
from flask import Flask, Response, jsonify, render_template, request
from main import (
    analyze_contract_text,
    analyze_link_url,
    analyze_message_text,
)

app = Flask(__name__)

# Giới hạn dữ liệu đầu vào tối đa 10MB
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
# Hiển thị tiếng Việt có dấu trực tiếp trong JSON trả về
app.config["JSON_AS_ASCII"] = False
if hasattr(app, "json"):
    app.json.ensure_ascii = False


def _extract_text_input(
    field_names: Tuple[str, ...], empty_error_message: str
) -> Tuple[Optional[str], Optional[Tuple[Response, int]]]:
    """
    Trích xuất và kiểm tra tính hợp lệ của dữ liệu đầu vào (hỗ trợ cả Form và JSON).
    Xử lý an toàn trường hợp thiếu trường, rỗng hoặc sai kiểu dữ liệu.
    """
    raw_value = None
    found = False

    if request.is_json:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return None, (
                jsonify(
                    {
                        "success": False,
                        "status": "error",
                        "message": "Dữ liệu JSON gửi lên không hợp lệ.",
                    }
                ),
                400,
            )
        for name in field_names:
            if name in payload:
                raw_value = payload.get(name)
                found = True
                break
    else:
        for name in field_names:
            if name in request.form:
                raw_value = request.form.get(name)
                found = True
                break

    if not found or raw_value is None:
        return None, (
            jsonify(
                {
                    "success": False,
                    "status": "error",
                    "message": empty_error_message,
                }
            ),
            400,
        )

    if not isinstance(raw_value, str):
        return None, (
            jsonify(
                {
                    "success": False,
                    "status": "error",
                    "message": "Dữ liệu đầu vào phải là chuỗi văn bản hợp lệ.",
                }
            ),
            400,
        )

    cleaned = raw_value.strip()
    if not cleaned:
        return None, (
            jsonify(
                {
                    "success": False,
                    "status": "error",
                    "message": empty_error_message,
                }
            ),
            400,
        )

    return cleaned, None


@app.errorhandler(413)
def handle_large_payload(_error):
    """Xử lý khi nội dung gửi lên vượt quá giới hạn 10MB."""
    return (
        jsonify(
            {
                "success": False,
                "status": "error",
                "message": "Nội dung gửi lên vượt quá giới hạn cho phép (10MB).",
            }
        ),
        413,
    )


@app.route("/")
def index():
    """Trang chủ SafeGuard AI."""
    return render_template("index.html")



@app.route("/check-contract", methods=["POST"])
def check_contract():
<<<<<<< HEAD
    """Tiếp nhận và hiển thị nội dung hợp đồng thuê trọ."""

    content = request.form.get("content", "").strip()

    if not content:
        return render_template(
            "index.html",
            content=content,
            result=None,
            error="Vui lòng nhập nội dung hợp đồng."
        )

    try:
        # TODO: Tích hợp hàm phân tích thực tế từ main.py
        result = (
            "Đã tiếp nhận nội dung hợp đồng thành công. "
            "Chức năng phân tích rủi ro đang được tích hợp."
        )

        return render_template(
            "index.html",
            content=content,
            result=result,
            error=None
        )

    except Exception:
        return render_template(
            "index.html",
            content=content,
            result=None,
            error="Đã xảy ra lỗi trong quá trình xử lý. Vui lòng thử lại."
        )

=======
    """Tiếp nhận và phân tích nội dung hợp đồng thuê trọ qua main.py."""
    content, error_resp = _extract_text_input(
        ("content",), "Vui lòng nhập nội dung hợp đồng."
    )
    if error_resp:
        return error_resp

    result = analyze_contract_text(content)
    status_code = 200 if result.get("success") else 400
    return jsonify(result), status_code
>>>>>>> 68eb8ac7a0de1d97a5089ad7eca58549d0479e0e


@app.route("/check-message", methods=["POST"])
def check_message():
    """Tiếp nhận và phân tích nội dung tin nhắn nghi ngờ lừa đảo qua main.py."""
    content, error_resp = _extract_text_input(
        ("content", "message"), "Vui lòng nhập nội dung tin nhắn."
    )
    if error_resp:
        return error_resp

    result = analyze_message_text(content)
    status_code = 200 if result.get("success") else 400
    return jsonify(result), status_code


@app.route("/check-link", methods=["POST"])
def check_link():
    """Tiếp nhận và phân tích đường dẫn (URL) nghi ngờ qua main.py."""
    url, error_resp = _extract_text_input(
        ("url", "link", "content"), "Vui lòng nhập đường link."
    )
    if error_resp:
        return error_resp

    result = analyze_link_url(url)
    status_code = 200 if result.get("success") else 400
    return jsonify(result), status_code


if __name__ == "__main__":
    app.run(debug=True)