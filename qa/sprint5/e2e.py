import csv, os
from playwright.sync_api import sync_playwright, expect
from runtime import HERE, url, out, version, shutdown, db
import samples

rows = []
cases = ["form"]


def check(condition, reason):
    if not condition:
        raise AssertionError(reason)


def layout():
    expect(btn).to_be_enabled()


def test(kind):
    page.goto(url)
    if kind == "form":
        expect(field).to_be_visible()
        expect(btn).to_be_visible()
        layout()
        return "Form sẵn sàng"


with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.getenv("S5_BROWSER") or None)
    for width in (1366,):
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
