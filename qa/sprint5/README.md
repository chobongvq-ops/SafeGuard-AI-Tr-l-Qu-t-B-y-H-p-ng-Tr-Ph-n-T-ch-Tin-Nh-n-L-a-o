# SafeGuard AI • Sprint 5
Kiểm thử từ thư mục gốc dự án. Dùng Python 3.12 hoặc 3.13 và môi trường ảo riêng.

```sh
python -m pip install -r requirements.txt -r qa/sprint5/requirements-e2e.txt
python -m playwright install chromium
```

Bộ kiểm thử chạy trên localhost, dùng SQLite tạm. Cần Tesseract OCR có dữ liệu eng cho bộ ảnh mẫu. Không dùng dữ liệu khách hàng.
