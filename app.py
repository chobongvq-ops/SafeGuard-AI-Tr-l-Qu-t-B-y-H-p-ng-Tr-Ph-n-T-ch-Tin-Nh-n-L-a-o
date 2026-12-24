from __future__ import annotations

import io
import os
from pathlib import Path
import shutil
from typing import Any, Dict, List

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

try:
    from main import SafeGuardAnalyzer
except Exception:  # pragma: no cover
    SafeGuardAnalyzer = None

BASE_DIR = Path(__file__).resolve().parent

ALLOWED_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp"}
ALLOWED_DOC_EXTS = {".txt", ".md", ".pdf", ".docx"}
MAX_FILE_BYTES = 8 * 1024 * 1024

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
)
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_BYTES + 1024 * 1024

analyzer = SafeGuardAnalyzer() if SafeGuardAnalyzer is not None else None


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


def _extract_text(payload: Any, keys: tuple[str, ...]) -> str:
    if not isinstance(payload, dict):
        return ""

    for key in keys:
        value = payload.get(key)
        if value is None:
            continue
        if not isinstance(value, str):
            return ""
        if value.strip():
            return value.strip()

    return ""


def save_history(
    content_type: str,
    input_text: str,
    risk_level: str,
    risk_score: int,
    warning_summary: str,
) -> None:
    save_check_history(
        content_type=content_type,
        input_text=input_text,
        risk_level=risk_level,
        risk_score=risk_score,
        warning_summary=warning_summary,
    )


def fetch_history(limit: int = 15) -> List[Dict[str, Any]]:
    safe_limit = max(1, min(int(limit), 100))
    items = get_check_history(limit=safe_limit)
    for item in items:
        item["risk_level"] = to_vi_risk(item.get("risk_level"))
    return items


def _fallback_analyze(content_type: str, text: str) -> Dict[str, Any]:
    lower = text.lower()
    warnings: List[str] = []
    recommendations: List[str] = []
    score = 10

    if content_type == "contract":
        if any(k in lower for k in ["không hoàn lại", "mất cọc", "bồi thường", "đơn phương"]):
            warnings.append("Điều khoản đặt cọc hoặc phạt hủy hợp đồng có dấu hiệu bất lợi.")
            score += 45
        if any(k in lower for k in ["tự động gia hạn", "phát sinh chi phí", "miễn trừ trách nhiệm"]):
            warnings.append("Có điều khoản ràng buộc trách nhiệm hoặc chi phí chưa rõ ràng.")
            score += 30
    else:
        if any(k in lower for k in ["otp", "mật khẩu", "khóa tài khoản", "chuyển tiền gấp", "apk"]):
            warnings.append("Nội dung mang yếu tố khẩn cấp, yêu cầu thông tin nhạy cảm hoặc file cài đặt.")
            score += 65
        if "http://" in lower or "https://" in lower:
            warnings.append("Có đường dẫn liên kết, cần đối chiếu tên miền chính thức trước khi mở.")
            score += 15

    score = min(score, 100)
    if score >= 65:
        level = "Cao"
        summary = "Phát hiện nhiều dấu hiệu rủi ro cao, không nên thao tác ngay."
    elif score >= 35:
        level = "Trung bình"
        summary = "Có một số yếu tố cần rà soát kỹ trước khi xác nhận."
    else:
        level = "Thấp"
        summary = "Chưa ghi nhận dấu hiệu bất thường nổi bật trong nội dung kiểm tra."

    if not warnings:
        recommendations.append("Vẫn nên xác minh nguồn gửi qua kênh chính thức.")
    else:
        recommendations.append("Không cung cấp OTP, mật khẩu hoặc đặt cọc khi chưa xác thực.")
        recommendations.append("Yêu cầu chỉnh sửa hoặc làm rõ điều khoản bằng văn bản.")

    return {
        "success": True,
        "risk_level": level,
        "risk_score": score,
        "warning_summary": summary,
        "warnings": warnings,
        "recommendations": recommendations,
    }


def _run_analysis(content_type: str, text: str) -> Dict[str, Any]:
    if analyzer is not None:
        try:
            if content_type == "contract" and hasattr(analyzer, "analyze_contract"):
                raw = analyzer.analyze_contract(text)
            elif hasattr(analyzer, "analyze_message"):
                raw = analyzer.analyze_message(text)
            else:
                raw = _fallback_analyze(content_type, text)

            if isinstance(raw, dict):
                warnings = raw.get("warnings") or []
                recs = raw.get("recommendations") or []
                score = int(raw.get("risk_score", 0))
                level = str(raw.get("risk_level") or "Thấp")
                summary = str(raw.get("warning_summary") or raw.get("summary") or "")
                return {
                    "success": True,
                    "risk_level": level,
                    "risk_score": score,
                    "warning_summary": summary,
                    "warnings": warnings,
                    "recommendations": recs,
                }
        except Exception:
            pass
    return _fallback_analyze(content_type, text)


@app.route("/", methods=["GET"])
def index():
    history = fetch_history(limit=10)
    return render_template("index.html", history=history)


@app.route("/history", methods=["GET"])
def history_endpoint():
    limit = request.args.get("limit", default=15, type=int)
    items = fetch_history(limit=limit)
    return jsonify({"success": True, "items": items, "history": items}), 200


@app.route("/analyze", methods=["POST"])
def analyze_endpoint():
    payload = request.get_json(silent=True)
    text = _extract_text(
        payload,
        ("content", "text", "contract_text", "message"),
    )
    if not text:
        return jsonify({"success": False, "message": "Vui lòng nhập nội dung cần kiểm tra."}), 400

    lower = text.lower()
    content_type = (
        "contract"
        if any(k in lower for k in ["hợp đồng", "đặt cọc", "bên thuê", "bên cho thuê", "điều khoản"])
        else "message"
    )
    result = _run_analysis(content_type, text)
    save_history(
        content_type=content_type,
        input_text=text[:300],
        risk_level=result["risk_level"],
        risk_score=result["risk_score"],
        warning_summary=result["warning_summary"],
    )
    return jsonify(result), 200


@app.route("/check-message", methods=["POST"])
def check_message_endpoint():
    payload = request.get_json(silent=True)
    text = _extract_text(payload, ("content", "message"))
    if not text:
        return jsonify({"success": False, "message": "Vui lòng nhập nội dung tin nhắn hoặc link."}), 400

    result = _run_analysis("message", text)
    save_history(
        content_type="message",
        input_text=text[:300],
        risk_level=result["risk_level"],
        risk_score=result["risk_score"],
        warning_summary=result["warning_summary"],
    )
    return jsonify(result), 200


@app.route("/check-contract", methods=["POST"])
def check_contract_endpoint():
    payload = request.get_json(silent=True)
    text = _extract_text(payload, ("contract_text", "content"))
    if not text:
        return jsonify({"success": False, "message": "Vui lòng nhập nội dung hợp đồng."}), 400

    result = _run_analysis("contract", text)
    save_history(
        content_type="contract",
        input_text=text[:300],
        risk_level=result["risk_level"],
        risk_score=result["risk_score"],
        warning_summary=result["warning_summary"],
    )
    return jsonify(result), 200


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
    app.run(host="127.0.0.1", port=5000, debug=True)