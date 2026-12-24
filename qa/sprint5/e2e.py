import csv, os, sys
from playwright.sync_api import sync_playwright, expect
from runtime import HERE, url, out, version, shutdown, db
import samples

rows = []
cases = [
    "form",
    "safe",
    "message",
    "link",
    "contract",
    "txt",
    "md",
    "pdf",
    "docx",
    "png",
    "jpg",
    "jpeg",
    "webp",
    "empty",
    "long",
    "tabs",
]
import sqlite3
from contextlib import closing


def history():
    with closing(sqlite3.connect(db)) as conn:
        return conn.execute(
            "select id,input_text from check_history order by id desc"
        ).fetchall()


def check(condition, reason):
    if not condition:
        raise AssertionError(reason)


def layout():
    check(
        page.evaluate("document.documentElement.scrollWidth <= innerWidth+1"),
        "Tràn ngang",
    )
    expect(btn).to_be_enabled()


def test(kind):
    page.goto(url)
    if kind == "form":
        expect(field).to_be_visible()
        expect(btn).to_be_visible()
        layout()
        return "Form sẵn sàng"
    before = history()
    if kind == "empty":
        field.fill("    ")
        btn.click()
        expect(page.locator("#errorBox")).to_be_visible()
        check(history() == before, "Đã lưu nội dung rỗng")
        layout()
        return "Báo lỗi, không ghi dữ liệu"
    if kind == "tabs":
        for i in range(20):
            page.locator(
                '[data-mode="' + ("contract" if i % 2 == 0 else "message") + '"]'
            ).click()
        check(
            page.locator(".tab-btn.active").count() == 1
            and page.locator(".tab-btn.active").get_attribute("data-mode") == "message",
            "Sai tab",
        )
    contract = kind in ("contract", "txt", "docx")
    if contract:
        page.locator("[data-mode=contract]").click()
    if kind in ("txt", "docx", "md", "pdf", "png", "jpg", "jpeg", "webp"):
        image = kind in ("png", "jpg", "jpeg", "webp")
        with page.expect_file_chooser() as picker:
            page.locator(
                'button[onclick*="' + ("imageFile" if image else "documentFile") + '"]'
            ).click()
        with page.expect_response(
            "**/api/" + ("ocr" if image else "extract-file")
        ) as resp:
            picker.value.set_files(HERE / "mau" / ("mau." + kind))
        check(resp.value.ok, str(resp.value.json().get("message", "Lỗi đọc tệp")))
        expect(field).not_to_have_value("")
        check(
            ("OTP" if not contract else "cọc") in field.input_value(),
            "Thiếu từ khóa trong nội dung trích xuất",
        )
    else:
        text = {
            "safe": samples.SAFE,
            "message": samples.URGENT,
            "link": samples.LINK,
            "contract": samples.CONTRACT,
            "long": "A" * int(field.get_attribute("maxlength") or 20000),
            "tabs": samples.URGENT,
        }[kind]
        field.fill(text)
    content = field.input_value()
    layout()
    with page.expect_response(
        "**/check-" + ("contract" if contract else "message")
    ) as answer, page.expect_response("**/history?limit=15") as hist:
        btn.click()
    data = answer.value.json()
    check(answer.value.ok and data.get("success") and hist.value.ok, "Lỗi API")
    expect(page.locator("#resultCard")).to_be_visible()
    badge = page.locator("#riskBadge").inner_text()
    check(
        data["risk_level"] in badge and str(data["risk_score"]) + "/100" in badge,
        "Sai điểm hoặc mức",
    )
    warnings = page.locator("#warningsList").inner_text()
    check(
        warnings.strip() and page.locator("#recommendationsList").inner_text().strip(),
        "Thiếu cảnh báo hoặc gợi ý",
    )
    saved = history()
    check(
        len(saved) == len(before) + 1 and saved[0][1][:40] == content[:40],
        "Lịch sử không khớp",
    )
    row = hist.value.json()["items"][0]
    check(
        row["id"] == saved[0][0] and row["risk_score"] == data["risk_score"],
        "Sai điểm lịch sử",
    )
    layout()
    page.locator("#resultCard").screenshot(path=out / f"{width}-{kind}.png")
    with page.expect_response("**/history?limit=15") as refreshed:
        page.locator('button[onclick*="loadHistory"]').click()
    check(refreshed.value.json()["items"][0]["id"] == saved[0][0], "Làm mới sai")
    for reload in (False, True):
        if reload:
            page.reload()
        expect(page.locator(".history-input").first).to_contain_text(content[:35])
        layout()
    check(history() == saved, "Lịch sử bị ghi trùng")
    if kind in ("message", "link", "contract") and not data.get("warnings"):
        raise AssertionError("Không có cảnh báo trên mẫu rủi ro: " + badge)
    if kind == "safe":
        check(data["risk_level"] == "Thấp", "Mẫu thông thường bị cảnh báo quá mức")
    if kind == "message":
        check(data["risk_level"] == "Cao", "Không phát hiện yêu cầu OTP")
    return badge + " | " + str(len(content)) + " ký tự"


with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.getenv("S5_BROWSER") or None)
    for width in (390, 1366):
        page = browser.new_page(viewport={"width": width, "height": 850})
        page.set_default_timeout(20000)
        field = page.locator("#contentInput")
        btn = page.locator("#analyzeBtn")
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        for kind in cases:
            errors.clear()
            try:
                detail = test(kind)
                check(not errors, str(errors))
                status = "PASS"
            except Exception as exc:
                status = "FAIL"
                detail = (str(exc).splitlines() or [type(exc).__name__])[0][:180]
                page.screenshot(path=out / f"{width}-{kind}-error.png")
            rows.append([version, width, kind, status, detail])
            print(*rows[-1], flush=True)
        page.close()
    browser.close()
shutdown()
with (out / "E2E.csv").open("w", encoding="utf-8-sig", newline="") as fh:
    writer = csv.writer(fh)
    writer.writerow(["Commit", "Rộng (px)", "Ca", "Kết quả", "Chi tiết"])
    writer.writerows(rows)
passed = sum(r[3] == "PASS" for r in rows)
print(f"{passed}/{len(rows)} PASS")
sys.exit(int(passed != len(rows)))
