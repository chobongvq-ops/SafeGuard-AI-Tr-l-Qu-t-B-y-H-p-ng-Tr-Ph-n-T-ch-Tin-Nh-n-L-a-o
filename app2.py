from flask import Flask, render_template, request
from database import init_history_db, save_check_history, get_check_history

app = Flask(__name__)
init_history_db()


def analyze_risk(content_type: str, input_text: str) -> tuple[str, str]:
    # Thay thế bằng hàm phân tích thực tế của dự án SafeGuard AI
    return "WARNING", "Phát hiện dấu hiệu cần lưu ý khi kiểm tra"


@app.route("/", methods=["GET", "POST"])
def index():
    analysis_result = None

    if request.method == "POST":
        content_type = request.form.get("content_type", "message")
        input_text = request.form.get("input_text", "").strip()

        if input_text:
            risk_level, warning_summary = analyze_risk(content_type, input_text)
            save_check_history(
                content_type=content_type,
                input_text=input_text,
                risk_level=risk_level,
                warning_summary=warning_summary,
            )
            analysis_result = {
                "content_type": content_type,
                "input_text": input_text,
                "risk_level": risk_level,
                "warning_summary": warning_summary,
            }

    history_items = get_check_history(limit=20)
    return render_template(
        "index.html",
        result=analysis_result,
        history_items=history_items,
    )
