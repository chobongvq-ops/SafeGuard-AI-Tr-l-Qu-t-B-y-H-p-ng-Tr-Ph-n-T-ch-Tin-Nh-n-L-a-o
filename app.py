from __future__ import annotations

import io
import sqlite3
import os
from pathlib import Path
import shutil
from typing import Any, Dict, Optional, Tuple

from flask import Flask, jsonify, render_template, request

from database import (
    get_check_history,
    init_history_db,
    save_check_history,
    to_vi_risk,
)

try:
    from PIL import Image
    import pytesseract
except Exception:  # pragma: no cover
    Image = None
    pytesseract = None

try:
    from pypdf import PdfReader
except Exception:  # pragma: no cover
    PdfReader = None

try:
    import docx as _docx
except Exception:  # pragma: no cover
    _docx = None

from main import SafeGuardAnalyzer

BASE_DIR = Path(__file__).resolve().parent

ALLOWED_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp"}
ALLOWED_DOC_EXTS = {".txt", ".md", ".pdf", ".docx"}
MAX_FILE_BYTES = 8 * 1024 * 1024

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
)
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_BYTES + 1024 * 1024

analyzer = SafeGuardAnalyzer()


def _resolve_tesseract_cmd() -> str:
    configured = os.environ.get("TESSERACT_CMD", "").strip()
    candidates = (
        configured,
        shutil.which("tesseract") or "",
        r"C:\Program Files\Tesseract-OCR\tesseract.exe",
        r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
    )

    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return candidate
    return ""


COMMON_KEYS = ("content", "text", "input_text", "content_text")
CONTRACT_KEYS = ("contract_text", "contract")
MESSAGE_KEYS = ("message", "url", "link")
TYPE_KEYS = ("type", "content_type", "input_type", "check_type")
TYPE_LABELS = {"message": "Tin nhắn", "link": "Đường dẫn", "contract": "Hợp đồng"}
EMPTY_INPUT = "Vui lòng nhập nội dung cần kiểm tra."


def normalize_content_type(content_type: Optional[str]) -> str:
    cleaned = (content_type or "message").strip().lower()
    mapping = {
        "hop_dong": "contract",
        "hợp đồng": "contract",
        "hop dong": "contract",
        "tin_nhan": "message",
        "tin nhắn": "message",
        "tin nhan": "message",
        "url": "link",
    }
    return mapping.get(cleaned, cleaned)


def _error(message: str, status: int = 400):
    return jsonify(success=False, status="error", message=message), status


def _extract_payload(mode: str) -> Tuple[str, Optional[str]]:
    if request.is_json:
        try:
            data = request.get_json(silent=True)
        except RecursionError:
            data = None
        if not isinstance(data, dict):
            raise ValueError("Yêu cầu phải là một đối tượng JSON hợp lệ.")
    else:
        if request.files:
            raise ValueError("Vui lòng gửi nội dung dưới dạng văn bản.")
        if request.mimetype not in ("", "application/x-www-form-urlencoded", "multipart/form-data"):
            raise ValueError("Vui lòng gửi dữ liệu JSON hoặc biểu mẫu.")
        # Older clients use POST with query parameters only. Never use a
        # query string to fill in missing fields in a submitted body.
        data = request.form if request.form or request.content_length else request.args
        if any(len(data.getlist(key)) > 1 for key in data):
            raise ValueError("Không gửi nhiều giá trị cho cùng một trường.")

    if mode == "auto":
        keys, wrong_keys = CONTRACT_KEYS + MESSAGE_KEYS, ()
        if any(k in data for k in CONTRACT_KEYS) and any(k in data for k in MESSAGE_KEYS):
            raise ValueError("Không gửi đồng thời hợp đồng và tin nhắn.")
    elif mode == "contract":
        keys, wrong_keys = CONTRACT_KEYS, MESSAGE_KEYS
    else:
        keys, wrong_keys = MESSAGE_KEYS, CONTRACT_KEYS
    if any(key in data for key in wrong_keys):
        raise ValueError("Trường nội dung không phù hợp với chức năng kiểm tra.")

    types = set()
    for key in TYPE_KEYS:
        if key in data:
            if not isinstance(data[key], str) or not data[key].strip():
                raise ValueError("Loại nội dung không hợp lệ.")
            types.add(normalize_content_type(data[key]))
    if "url" in data or "link" in data:
        types.add("link")
    allowed = {"contract"} if mode == "contract" else {"message", "link"}
    if mode == "auto":
        if any(k in data for k in CONTRACT_KEYS):
            types.add("contract")
        if "message" not in data:
            allowed.add("contract")
    if len(types) > 1 or not types.issubset(allowed):
        raise ValueError("Loại nội dung không phù hợp với chức năng kiểm tra.")

    values = set()
    for key in keys + COMMON_KEYS:
        if key not in data:
            continue
        value = data[key]
        if not isinstance(value, str):
            raise ValueError(f"Trường '{key}' phải là chuỗi ký tự.")
        value = value.strip()
        if not value:
            raise ValueError(EMPTY_INPUT)
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("Nội dung chứa ký tự Unicode không hợp lệ.") from None
        values.add(value)

    if not values:
        raise ValueError(EMPTY_INPUT)
    if len(values) != 1:
        raise ValueError("Các trường nội dung không trùng khớp.")
    return values.pop(), next(iter(types), None)


def analyze_content(
    text: str,
    mode: str = "message",
    response_type: Optional[str] = None,
) -> Dict[str, Any]:
    result = analyzer.analyze(text=text, content_type=mode, explicit_type=response_type)
    if not result["success"]:
        return result

    # Persist exactly what the analyzer checked, including normalization and truncation.
    try:
        result["id"] = save_check_history(
            content_type=result["content_type"],
            input_text=result["input_text"],
            risk_level=result["risk_level"],
            risk_score=result["risk_score"],
            warning_summary=result["warning_summary"],
            created_at=result["checked_at"],
        )
        result["history_saved"] = True
    except (sqlite3.Error, OSError):
        app.logger.exception("Không thể lưu lịch sử kiểm tra")
        result["history_saved"] = False
    return result


def _history_items(limit: int, content_type: Optional[str] = None):
    rows = get_check_history(limit=limit, content_type=content_type)
    for row in rows:
        # Keep the original risk code for clients using SAFE/WARNING/DANGER.
        row["risk_label"] = to_vi_risk(row["risk_level"])
        row["content_label"] = TYPE_LABELS.get(row["content_type"], "Nội dung khác")
    return rows


@app.get("/", endpoint="index")
def index():
    try:
        history = _history_items(20)
    except (sqlite3.Error, OSError):
        app.logger.exception("Không thể đọc lịch sử kiểm tra")
        history = None
    return render_template(
        "index.html",
        history=history,
        type_labels=TYPE_LABELS,
        max_length=analyzer.MAX_INPUT_LENGTH,
    )


def _check(mode: str):
    if request.method in ("GET", "HEAD"):
        return index()
    try:
        content, explicit_type = _extract_payload(mode)
    except ValueError as exc:
        return _error(str(exc))
    if mode == "auto":
        terms = ("hợp đồng", "đặt cọc", "bên thuê", "bên cho thuê", "điều khoản")
        mode = explicit_type or ("contract" if any(t in content.lower() for t in terms) else "message")
    result = analyze_content(content, mode, explicit_type)
    return jsonify(result), 200 if result["success"] else 400


@app.route("/check-contract", methods=["GET", "POST"], endpoint="check_contract")
@app.route("/api/check-contract", methods=["GET", "POST"], endpoint="api_check_contract")
def check_contract_endpoint():
    return _check("contract")


@app.route("/check-message", methods=["GET", "POST"], endpoint="check_message")
@app.route("/api/check-message", methods=["GET", "POST"], endpoint="api_check_message")
def check_message_endpoint():
    return _check("message")


@app.get("/history", endpoint="history")
@app.get("/api/history", endpoint="api_history")
def history_endpoint():
    limit = max(1, min(request.args.get("limit", 20, type=int), 200))
    raw_type = request.args.get("content_type")
    content_type = normalize_content_type(raw_type) if raw_type else None
    try:
        items = _history_items(limit, content_type)
    except (sqlite3.Error, OSError):
        app.logger.exception("Không thể đọc lịch sử kiểm tra")
        return _error("Không thể tải lịch sử. Vui lòng thử lại.", 503)
    if request.path == "/history":
        for row in items:
            row["risk_level"] = row["risk_label"]
    return jsonify(success=True, items=items, history=items)


@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(413)
def handle_request_error(exc):
    messages = {
        400: "Dữ liệu gửi lên không hợp lệ.",
        404: "Không tìm thấy đường dẫn yêu cầu.",
        405: "Phương thức HTTP không được hỗ trợ.",
        413: "Yêu cầu vượt quá 9 MB. Vui lòng chia nhỏ nội dung.",
    }
    response, status = _error(messages[exc.code], exc.code)
    if exc.code == 405 and exc.valid_methods:
        response.headers["Allow"] = ", ".join(exc.valid_methods)
    return response, status


@app.post("/analyze")
def analyze_endpoint():
    return _check("auto")


@app.route("/api/extract-file", methods=["POST"], endpoint="api_extract_file")
def extract_file_endpoint():
    file = request.files.get("file")
    if not file or not file.filename:
        return jsonify({"success": False, "message": "Vui lòng chọn tệp."}), 400

    ext = Path(file.filename).suffix.lower()
    if ext not in ALLOWED_DOC_EXTS:
        return jsonify({"success": False, "message": "Chỉ hỗ trợ TXT, MD, PDF, DOCX."}), 400

    raw = file.read()
    if not raw or len(raw) > MAX_FILE_BYTES:
        return jsonify({"success": False, "message": "Tệp rỗng hoặc vượt quá 8MB."}), 400

    if ext in {".txt", ".md"}:
        text = raw.decode("utf-8", errors="replace").strip()
    else:
        try:
            if ext == ".pdf":
                if PdfReader is None:
                    return (
                        jsonify(
                            {
                                "success": False,
                                "message": "Máy chủ chưa cài pypdf để đọc PDF.",
                            }
                        ),
                        501,
                    )
                reader = PdfReader(io.BytesIO(raw))
                text = "\n".join(
                    (page.extract_text() or "") for page in reader.pages
                ).strip()
            else:
                if _docx is None:
                    return (
                        jsonify(
                            {
                                "success": False,
                                "message": "Máy chủ chưa cài python-docx để đọc DOCX.",
                            }
                        ),
                        501,
                    )
                doc = _docx.Document(io.BytesIO(raw))
                text = "\n".join(
                    p.text for p in doc.paragraphs if p.text.strip()
                ).strip()
        except Exception:
            return (
                jsonify(
                    {
                        "success": False,
                        "message": "Không đọc được nội dung từ tệp. Hãy kiểm tra tệp hoặc thử tệp khác.",
                    }
                ),
                400,
            )

    if not text:
        return jsonify({"success": False, "message": "Không trích xuất được chữ từ tệp."}), 422

    return jsonify({"success": True, "text": text}), 200


@app.route("/api/ocr", methods=["POST"], endpoint="api_ocr")
def ocr_image_endpoint():
    if Image is None or pytesseract is None:
        return (
            jsonify(
                {
                    "success": False,
                    "message": "Máy chủ chưa cài Pillow / pytesseract để đọc ảnh.",
                }
            ),
            501,
        )

    tesseract_cmd = _resolve_tesseract_cmd()
    if tesseract_cmd:
        pytesseract.pytesseract.tesseract_cmd = tesseract_cmd

    file = request.files.get("file") or request.files.get("image")
    if not file or not file.filename:
        return jsonify({"success": False, "message": "Vui lòng chọn ảnh."}), 400

    ext = Path(file.filename).suffix.lower()
    if ext not in ALLOWED_IMAGE_EXTS:
        return jsonify({"success": False, "message": "Chỉ hỗ trợ PNG, JPG, JPEG, WEBP."}), 400

    raw = file.read()
    if not raw or len(raw) > MAX_FILE_BYTES:
        return jsonify({"success": False, "message": "Ảnh rỗng hoặc vượt quá 8MB."}), 400

    try:
        image = Image.open(io.BytesIO(raw)).convert("RGB")
        try:
            text = pytesseract.image_to_string(image, lang="vie+eng").strip()
        except Exception:
            text = pytesseract.image_to_string(image, lang="eng").strip()
    except Exception as exc:
        if "TesseractNotFound" in exc.__class__.__name__:
            return (
                jsonify(
                    {
                        "success": False,
                        "message": "Chưa cài Tesseract OCR trên máy. Hãy dán văn bản trực tiếp.",
                    }
                ),
                501,
            )
        return jsonify({"success": False, "message": f"Không đọc được ảnh: {exc}"}), 400

    if not text:
        return jsonify({"success": False, "message": "Không nhận diện được chữ rõ ràng từ ảnh."}), 422

    return jsonify({"success": True, "text": text}), 200


if __name__ == "__main__":
    init_history_db()
    app.run(host="127.0.0.1", port=5000)
