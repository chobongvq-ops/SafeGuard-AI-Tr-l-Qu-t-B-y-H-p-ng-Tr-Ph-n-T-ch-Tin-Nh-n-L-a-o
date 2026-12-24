# SafeGuard AI • Sprint 5
Kiểm thử từ thư mục gốc dự án. Dùng Python 3.12 hoặc 3.13 và môi trường ảo riêng.

```sh
python -m pip install -r requirements.txt -r qa/sprint5/requirements-e2e.txt
python -m playwright install chromium
```

Bộ kiểm thử chạy trên localhost, dùng SQLite tạm. Cần Tesseract OCR có dữ liệu eng cho bộ ảnh mẫu. Không dùng dữ liệu khách hàng.

## Chạy kiểm thử

```sh
python qa/sprint5/e2e.py
python qa/sprint5/restart.py
```

Mỗi chiều rộng chạy một kiểm tra khởi động form và 15 ca nghiệp vụ. Tổng cộng 32 lượt. Xem CSV và ảnh trong KetQua-<commit>. Mã thoát 1 cho biết có ca lỗi. Chạy lại cùng commit sẽ cập nhật kết quả cục bộ. Các thư mục kết quả này không đưa lên Git.

## Kết quả tham chiếu ngày 24/12/2026

Bản đầu tiên đã chạy 15 ca nghiệp vụ trên mỗi độ rộng 390 và 1366 px của Chromium ở main 5f9f6bc. Cả 30 lượt đạt. Bản tách module bổ sung bước xác nhận form ở cả hai độ rộng. Các kết quả đính kèm trong evidence/5f9f6bc là kết quả gốc, cần chạy lại khi main thay đổi.

- Tin nhắn, đường dẫn và điều khoản cọc đi qua phân tích, cảnh báo, gợi ý, SQLite và làm mới lịch sử.
- Tài liệu TXT, MD, PDF, DOCX và ảnh chữ tiếng Anh PNG, JPG, JPEG, WebP được tải qua nút chọn tệp. Chưa kiểm tra OCR tiếng Việt có dấu.
- Các ca biên gồm khoảng trắng, giới hạn độ dài, chuyển tab 20 lần và kiểm tra tràn ngang. Độ rộng mô phỏng không thay thế thử trên thiết bị vật lý.
- Kiểm tra độc lập restart.py phát hiện cùng bản ghi đổi điểm 75 → 0 trên main 5f9f6bc sau khi mở lại ứng dụng. API cho mẫu OTP trả 75 trong khi bộ phân tích trả 100. Bản ghép của PR #15 giữ 100 → 100. Cần xác minh lại sau khi tích hợp.
