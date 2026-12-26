# SafeGuard AI – Trợ Lý Quét Bẫy Hợp Đồng Trọ & Phân Tích Tin Nhắn Lừa Đảo

NHÓM 25 

## Giới thiệu

- Nhóm: 25
- Đề tài: SafeGuard AI – Trợ Lý Quét Bẫy Hợp Đồng Trọ & Phân Tích Tin Nhắn Lừa Đảo
- Mô tả: SafeGuard AI là ứng dụng web Flask hỗ trợ sinh viên và người dùng trực tuyến nhận diện rủi ro từ hợp đồng thuê trọ có điều khoản bất thường, tin nhắn giả mạo/lừa đảo tài chính hoặc yêu cầu OTP, đường link nghi ngờ (link rút gọn, domain giả mạo, địa chỉ IP) và nội dung trích xuất từ TXT, MD, PDF, DOCX cùng ảnh PNG/JPG/JPEG/WEBP. Kết quả phân tích gồm mức độ rủi ro, danh sách dấu hiệu cảnh báo, điểm rủi ro và gợi ý xử lý an toàn. Các lần kiểm tra được lưu vào SQLite để xem lại lịch sử.
- Công nghệ: Python, Flask, SQLite, HTML/CSS/JavaScript, Pillow/pytesseract (OCR), unittest/pytest
- Link Jira: https://chobongvq.atlassian.net/jira/software/projects/N2SA/list

## Cài đặt và chạy

1. Yêu cầu: Python 3.10+ (tích hợp sẵn SQLite3); tùy chọn cài Tesseract OCR nếu sử dụng tính năng `/api/ocr`.
2. Cài thư viện: `pip install -r requirements.txt`
3. Tạo cơ sở dữ liệu: Không cần (ứng dụng tự khởi tạo bảng `check_history` trong SQLite khi chạy; không commit file `.db` thực).
4. Chạy chương trình: `python app.py` (mở trình duyệt tại `http://127.0.0.1:5000`; chạy kiểm thử bằng `python -m unittest discover -v` hoặc `python -m pytest -v`).
5. Tài khoản dùng thử: Không cần

### Hướng dẫn chi tiết: Clone repository

Mở **Command Prompt** hoặc **PowerShell** tại thư mục muốn lưu dự án:

```powershell
git clone --branch main [https://github.com/chobongvq-ops/SafeGuard-AI-Tr-l-Qu-t-B-y-H-p-ng-Tr-Ph-n-T-ch-Tin-Nh-n-L-a-o.git](https://github.com/chobongvq-ops/SafeGuard-AI-Tr-l-Qu-t-B-y-H-p-ng-Tr-Ph-n-T-ch-Tin-Nh-n-L-a-o.git)
cd SafeGuard-AI-Tr-l-Qu-t-B-y-H-p-ng-Tr-Ph-n-T-ch-Tin-Nh-n-L-a-o
```

### Tạo môi trường ảo và cài requirements

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Nếu PowerShell chặn kích hoạt môi trường ảo:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.venv\Scripts\Activate.ps1
```

Không bắt buộc kích hoạt môi trường ảo; có thể gọi trực tiếp:

```powershell
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe app.py
```

### Chạy trên macOS/Linux

```bash
git clone --branch main [https://github.com/chobongvq-ops/SafeGuard-AI-Tr-l-Qu-t-B-y-H-p-ng-Tr-Ph-n-T-ch-Tin-Nh-n-L-a-o.git](https://github.com/chobongvq-ops/SafeGuard-AI-Tr-l-Qu-t-B-y-H-p-ng-Tr-Ph-n-T-ch-Tin-Nh-n-L-a-o.git)
cd SafeGuard-AI-Tr-l-Qu-t-B-y-H-p-ng-Tr-Ph-n-T-ch-Tin-Nh-n-L-a-o
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python app.py
```

## Thành viên

| Mã SV | Họ và tên | GitHub | Email commit | Vai trò |
|---|---|---|---|---|
| 25S1020009 | Trần Lê Hoàng Anh | chobongvq-ops | chobongvq@gmail.com | Nhóm trưởng |
| [25S1020122] | Tạ Nguyễn Việt Duy | vduy20112007-png | vduy20112007@gmail.com | Thành viên |
| 25S1020051 | Phạm Bá Kiên | kientuat | phambakien030407@gmail.com | Thành viên |
| 25S1020123 | Lô Bảo Gia | bgia260107-cmyk | bgia260107@gmail.com | Thành viên |

## Phân công và đóng góp

| Mã SV | Họ và tên | Nhiệm vụ chính | PR tiêu biểu | Đóng góp (%) |
|---|---|---|---|---|
| 25S1020009 | Trần Lê Hoàng Anh | Nhóm trưởng: điều phối dự án, thiết lập repo/Jira, xử lý xung đột & gộp PR, hoàn thiện README, dọn file trùng/tạm (`app2.py`, `database2.py`), hỗ trợ chốt bàn giao Sprint 3–5 (`N2SA-17`, `N2SA-18`, `N2SA-36`, `N2SA-37`) | #1, #2, #6, #7, #8, #9, #10, #13, #18, #19, #20 | 100 |
| [Mã SV Duy] | Tạ Nguyễn Việt Duy | Giao diện web & responsive, route Flask kiểm tra hợp đồng/tin nhắn/link, bộ kiểm thử E2E/UI/upload/OCR/history (`N2SA-5`, `N2SA-6`, `N2SA-19`, `N2SA-20`, `N2SA-24`, `N2SA-28`, `N2SA-33`–`N2SA-35`) | #3, #12, #20 | [số nguyên] |
| 25S1020051 | Phạm Bá Kiên | Logic phân tích hợp đồng/tin nhắn/link, thuật toán chấm điểm rủi ro, gợi ý an toàn, edge cases, tích hợp `main.py`–`app.py` và unit test (`N2SA-7`, `N2SA-8`, `N2SA-21`–`N2SA-23`, `N2SA-29`–`N2SA-31`) | #4, #5, #11, #14, #17 | [số nguyên] |
| 25S1020123 | Lô Bảo Gia | SQLite schema `check_history`, lưu/truy vấn/lọc lịch sử (`database.py`), `test_history.py` và kiểm tra roundtrip dữ liệu (`N2SA-9`, `N2SA-25`–`N2SA-27`, `N2SA-32`, `N2SA-36`) | #16 | [số nguyên] |

Ghi chú: PR #15 đóng do xung đột và đã được thay thế bằng các nhánh/PR khác đã gộp vào `main`. Các commit `fe366cc`, `a648bf5` và `154f87f` (dọn file trùng/tạm, cập nhật README và đánh dấu hoàn tất bàn giao) do `chobongvq-ops` đẩy lên `main` để đảm bảo tiến độ trước hạn nộp. Toàn bộ kiểm thử đạt 28/28 pytest pass (`test_history.py` 8/8 pass). Mọi cập nhật mục này đều thực hiện qua Pull Request và có xác nhận của nhóm.

## 1. Product Backlog

| Mã thẻ | User Story | Priority | Story Points | Assignee |
| :--- | :--- | :---: | :---: | :--- |
| `N2SA-5` | Người dùng dán hoặc tải nội dung hợp đồng thuê trọ để kiểm tra điều khoản có dấu hiệu bẫy | High | 5 | Duy |
| `N2SA-6` | Người dùng dán nội dung tin nhắn hoặc đường link nghi ngờ để phát hiện dấu hiệu lừa đảo | High | 5 | Duy |
| `N2SA-7` | Người dùng xem mức độ rủi ro và danh sách câu chữ/điều khoản cảnh báo chi tiết | High | 8 | Kiên |
| `N2SA-8` | Người dùng xem gợi ý cách xử lý và lưu ý an toàn khi gặp hợp đồng/tin nhắn rủi ro | Medium | 5 | Kiên |
| `N2SA-9` | Người dùng xem lại lịch sử các lần đã kiểm tra hợp đồng và tin nhắn | Medium | 3 | Bảo Gia |
| `N2SA-10` | Người dùng thao tác trên giao diện web gọn gàng trên máy tính và điện thoại | Medium | 3 | Hoàng Anh (Nhóm trưởng) |
| `N2SA-11` | Quản trị viên cập nhật thêm từ khóa, mẫu bẫy hợp đồng và kịch bản lừa đảo mới | Low | 5 | Hoàng Anh (Nhóm trưởng) |

**Tổng ước lượng: 34 Story Points cho 7 User Story.**

## 2. Lộ trình Sprint 1 – Sprint 5

| Sprint | Mã Jira | Mục tiêu / đầu ra | Trạng thái Jira |
| :--- | :--- | :--- | :--- |
| Sprint 1 | `N2SA-17` | Khởi tạo repository, cấu trúc thư mục và quy ước làm việc | Done |
| Sprint 1 | `N2SA-18` | Thiết lập không gian Jira và Product Backlog ban đầu | Done |
| Sprint 1 | `N2SA-19` | Xây dựng khung giao diện web và bố cục responsive | Done |
| Sprint 1 | `N2SA-20` | Thiết lập môi trường Flask và route nền tảng | Done |
| Sprint 2 | `N2SA-21` | Xây dựng route phân tích tin nhắn | Done |
| Sprint 2 | `N2SA-22` | Xây dựng route phân tích đường link nghi ngờ | Done |
| Sprint 2 | `N2SA-23` | Xây dựng route phân tích hợp đồng thuê trọ | Done |
| Sprint 2 | `N2SA-24` | Kết nối giao diện với API phân tích cơ bản | Done |
| Sprint 3 | `N2SA-25` | Khởi tạo SQLite và schema lịch sử kiểm tra | Done |
| Sprint 3 | `N2SA-26` | Lưu lịch sử sau mỗi lần kiểm tra | Done |
| Sprint 3 | `N2SA-27` | Truy vấn và hiển thị lịch sử kiểm tra | Done |
| Sprint 3 | `N2SA-28` | Đồng bộ luồng `main.py` – `database.py` – giao diện | Done |
| Sprint 4 | `N2SA-29` | Hoàn thiện logic chấm điểm rủi ro | Done |
| Sprint 4 | `N2SA-30` | Sinh gợi ý xử lý và lưu ý an toàn | Done |
| Sprint 4 | `N2SA-31` | Xử lý edge cases và dữ liệu đầu vào bất thường | Done |
| Sprint 4 | `N2SA-32` | Mở rộng unit test và kiểm tra hồi quy | Done |
| Sprint 5 | `N2SA-33` | Tích hợp trích xuất TXT, MD, PDF và DOCX | Done |
| Sprint 5 | `N2SA-34` | Tích hợp OCR PNG, JPG, JPEG và WEBP | Done |
| Sprint 5 | `N2SA-35` | Kiểm thử End-to-End các luồng người dùng | Done |
| Sprint 5 | `N2SA-36` | Kiểm tra toàn vẹn database, dọn tệp tạm và bàn giao | Done |
| Sprint 5 | `N2SA-37` | Hoàn thiện README, nhánh `main` và ghi chú bàn giao | Done |

## 3. Bảng phân công chi tiết theo Jira

| Mã Jira | Thành viên | Trách nhiệm chính | Trạng thái Jira |
| :--- | :--- | :--- | :--- |
| `N2SA-17` | Hoàng Anh Trần Lê | Khởi tạo repository, cấu trúc dự án và quy tắc làm việc | Done |
| `N2SA-18` | Hoàng Anh Trần Lê | Thiết lập Jira, backlog và điều phối sprint | Done |
| `N2SA-19` | Tạ Nguyễn Việt Duy | Xây dựng khung giao diện và bố cục responsive | Done |
| `N2SA-20` | Tạ Nguyễn Việt Duy | Thiết lập Flask, route nền tảng và cấu hình ứng dụng | Done |
| `N2SA-21` | Kiên Phạm | Xây dựng logic/route phân tích tin nhắn | Done |
| `N2SA-22` | Kiên Phạm | Xây dựng logic/route phân tích đường link | Done |
| `N2SA-23` | Kiên Phạm | Xây dựng logic/route phân tích hợp đồng | Done |
| `N2SA-24` | Tạ Nguyễn Việt Duy | Kết nối giao diện web với API phân tích | Done |
| `N2SA-25` | Lô Bảo Gia | Khởi tạo SQLite và schema lịch sử | Done |
| `N2SA-26` | Lô Bảo Gia | Lưu lịch sử kiểm tra và kiểm tra dữ liệu | Done |
| `N2SA-27` | Lô Bảo Gia | Truy vấn và hiển thị lịch sử kiểm tra | Done |
| `N2SA-28` | Tạ Nguyễn Việt Duy | Đồng bộ luồng `main.py` – `database.py` – giao diện | Done |
| `N2SA-29` | Kiên Phạm | Hoàn thiện thuật toán chấm điểm rủi ro | Done |
| `N2SA-30` | Kiên Phạm | Sinh gợi ý xử lý và lưu ý an toàn | Done |
| `N2SA-31` | Kiên Phạm | Xử lý edge cases và dữ liệu đầu vào bất thường | Done |
| `N2SA-32` | Lô Bảo Gia | Mở rộng unit test, hồi quy và kiểm tra dữ liệu | Done |
| `N2SA-33` | Tạ Nguyễn Việt Duy | Tích hợp tải/trích xuất TXT, MD, PDF, DOCX | Done |
| `N2SA-34` | Tạ Nguyễn Việt Duy | Tích hợp OCR PNG, JPG, JPEG, WEBP | Done |
| `N2SA-35` | Tạ Nguyễn Việt Duy | Kiểm thử End-to-End các luồng người dùng | Done |
| `N2SA-36` | Lô Bảo Gia | Kiểm tra toàn vẹn database, dọn tệp tạm và bàn giao | Done |
| `N2SA-37` | Hoàng Anh Trần Lê | Hoàn thiện README, nhánh `main` và ghi chú bàn giao | Done |

## Kiến trúc hệ thống

SafeGuard AI được tổ chức theo mô hình web phân tầng nhẹ:

1. **Tầng giao diện – `templates/index.html`:**
   - Nhận nội dung hợp đồng, tin nhắn, đường link hoặc file.
   - Gọi `/check-message`, `/check-contract`, `/api/extract-file`, `/api/ocr` và `/history`.
   - Hiển thị mức độ rủi ro, điểm rủi ro, dấu hiệu cảnh báo, gợi ý xử lý và lịch sử.
2. **Tầng điều phối – `app.py`:**
   - Khởi tạo Flask và render `templates/index.html`.
   - Xác thực dữ liệu đầu vào, giới hạn file 8 MB và kiểm tra phần mở rộng.
   - Trích xuất TXT/MD/PDF/DOCX, OCR ảnh và trả JSON.
   - Gọi logic phân tích và lưu lịch sử.
3. **Tầng phân tích – `main.py`:**
   - Chứa `SafeGuardAnalyzer`.
   - Đối chiếu quy tắc hợp đồng, tin nhắn và link.
   - Chấm điểm rủi ro, phân loại mức độ và sinh gợi ý.
4. **Tầng dữ liệu – `database.py`:**
   - Khởi tạo SQLite và bảng `check_history`.
   - Lưu/truy vấn lịch sử, lọc theo loại nội dung/rủi ro và giới hạn số bản ghi.
   - Mặc định dùng `safeguard_history.db`; có thể đổi bằng `SAFEGUARD_DB_PATH`.
5. **Tầng kiểm thử:**
   - `test_main.py` kiểm tra logic `SafeGuardAnalyzer`.
   - `test_app.py` kiểm tra route Flask, upload và xử lý file lỗi.
   - `test_history.py` kiểm tra SQLite, filter, limit và recovery.

## Luồng xử lý

1. Người dùng nhập văn bản, dán đường link hoặc tải file/ảnh trên giao diện.
2. `templates/index.html` gọi endpoint tương ứng trong `app.py`.
3. `app.py` kiểm tra payload/file, trích xuất văn bản hoặc OCR ảnh nếu cần.
4. `main.py` đối chiếu nội dung với quy tắc và tính điểm rủi ro.
5. `app.py` tổng hợp kết quả gồm mức độ rủi ro, điểm, dấu hiệu và gợi ý.
6. `database.py` lưu lần kiểm tra vào SQLite.
7. Giao diện hiển thị kết quả; `/history` trả lại lịch sử để render hoặc truy vấn.

## Cấu trúc repository

| Tệp / thư mục | Vai trò |
| :--- | :--- |
| `app.py` | Flask app, route web/API, upload, trích xuất tài liệu và OCR |
| `main.py` | Logic phân tích `SafeGuardAnalyzer`, quy tắc và chấm điểm |
| `database.py` | SQLite, schema `check_history`, lưu/truy vấn lịch sử |
| `templates/index.html` | Giao diện web và các lệnh `fetch` gọi API |
| `test_main.py` | Unit test logic phân tích |
| `test_app.py` | Test tích hợp Flask/API và xử lý file |
| `test_history.py` | Test database SQLite và lịch sử |
| `requirements.txt` | Dependency runtime |
| `.gitignore` | Loại trừ database/cache; cần bổ sung pattern cho tệp tạm nếu dự án tạo chúng |
| `database.db` | File DB có trong workspace; không nên commit dữ liệu thực |
| `safeguard_history.db` | DB lịch sử mặc định của ứng dụng; không nên commit dữ liệu thực |

## OCR và Tesseract

`requirements.txt` gồm Pillow và pytesseract, nhưng OCR vẫn cần chương trình **Tesseract OCR** được cài riêng trên máy.

`app.py` tìm Tesseract theo thứ tự:

1. Biến môi trường `TESSERACT_CMD`.
2. Lệnh `tesseract` trong `PATH`.
3. `C:\Program Files\Tesseract-OCR\tesseract.exe`.
4. `C:\Program Files (x86)\Tesseract-OCR\tesseract.exe`.

Ví dụ chỉ định đường dẫn trong PowerShell:

```powershell
$env:TESSERACT_CMD = "C:\Program Files\Tesseract-OCR\tesseract.exe"
python app.py
```

Khi OCR chạy, ứng dụng thử `lang="vie+eng"` trước, sau đó thử `lang="eng"` nếu không đọc được với bộ ngôn ngữ Việt–Anh.

Lưu ý:

- Không có Tesseract: `/api/ocr` trả lỗi 501 và hướng dẫn cài Tesseract.
- Không có Pillow/pytesseract: `/api/ocr` trả lỗi 501.
- Ảnh hợp lệ: PNG, JPG, JPEG, WEBP, tối đa 8 MB.
- OCR không nhận diện được chữ: API trả lỗi 422.
- Phân tích văn bản và upload tài liệu vẫn có thể chạy khi OCR chưa được cấu hình.

## API thật trong repository

| Method | Endpoint | Input | Kết quả |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | Không | Render `templates/index.html` và lịch sử gần nhất |
| `GET` | `/history` | Query `limit` tùy chọn | JSON `{ success, items, history }` |
| `POST` | `/analyze` | JSON: `content`, `text`, `contract_text` hoặc `message` | Phân tích tổng quát, tự nhận diện contract/message |
| `POST` | `/check-message` | JSON: `content` hoặc `message` | Phân tích tin nhắn/link |
| `POST` | `/check-contract` | JSON: `contract_text` hoặc `content` | Phân tích hợp đồng |
| `POST` | `/api/extract-file` | Multipart: field `file`; TXT/MD/PDF/DOCX | JSON `{ success, text }` |
| `POST` | `/api/ocr` | Multipart: field `file` hoặc `image`; PNG/JPG/JPEG/WEBP | JSON `{ success, text }` |

Các endpoint phân tích lưu kết quả vào SQLite. `/history` mặc định trả tối đa 15 bản ghi theo `limit`; `database.py` giới hạn số bản ghi tối đa 500.

## Kiểm thử

Repository dùng `unittest`. Chạy toàn bộ test từ thư mục gốc:

```powershell
python -m unittest discover -v
```

Chạy từng file test:

```powershell
python -m unittest test_main.py -v
python -m unittest test_history.py -v
python -m unittest test_app.py -v
```

Có thể dùng pytest nếu đã cài riêng:

```powershell
python -m pip install pytest
python -m pytest -v
```

Các test hiện có bao gồm:

- `test_main.py`: quy tắc hợp đồng, tin nhắn, link, edge cases và roundtrip schema/history.
- `test_app.py`: input rỗng, history, payload sai, text dài, ký tự đặc biệt, limit, trích xuất TXT và PDF lỗi.
- `test_history.py`: save/get, filter, wildcard escape, limit/order, input rỗng và recovery khi thiếu bảng.

## Database và `.gitignore`

`database.py` dùng SQLite:

- DB mặc định: `safeguard_history.db`.
- Có thể đổi bằng biến môi trường `SAFEGUARD_DB_PATH`.
- Schema được khởi tạo tự động với bảng `check_history`.
- Không commit dữ liệu cá nhân, nội dung kiểm tra nhạy cảm hoặc database thật.

`.gitignore` hiện đã loại trừ `*.db`, `database.db`, `safeguard_ai.db` và `__pycache__/`. Khi dự án tạo thêm thư mục hoặc file tạm cho upload/OCR, hãy bổ sung pattern phù hợp, ví dụ:

```gitignore
*.db-journal
*.db-wal
*.db-shm
*.tmp
temp/
tmp/
uploads/
```

Không xóa database hoặc file tạm khi chưa sao lưu; trước khi merge cần kiểm tra schema, dữ liệu test và các file được tạo trong quá trình chạy app.

## Khắc phục lỗi thường gặp

### `python` hoặc `py` không được nhận diện

Cài Python từ python.org, bật **Add Python to PATH**, sau đó mở lại terminal.

### `pip` không được nhận diện

```powershell
python -m pip install -r requirements.txt
```

### Không thể kích hoạt môi trường ảo

Chạy trực tiếp bằng:

```powershell
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe app.py
```

### Port 5000 đã được sử dụng

Sửa dòng `app.run(...)` trong `app.py` để đổi sang cổng khác, ví dụ `5001`, rồi mở:

```text
[http://127.0.0.1:5001](http://127.0.0.1:5001)
```

### OCR báo thiếu Tesseract

Cài Tesseract OCR, kiểm tra `tesseract` trong `PATH`, hoặc đặt `TESSERACT_CMD` như phần OCR ở trên.

## Ghi chú bàn giao

- Nhánh bàn giao chính: `main`.
- N2SA-17–N2SA-37 đã `Done`.
- Trước khi bàn giao, chạy `python -m unittest discover -v` hoặc `python -m pytest -v`.
- Chạy `python app.py`, mở `http://127.0.0.1:5000`, rồi kiểm tra luồng tin nhắn, link, hợp đồng, upload/OCR và lịch sử.
- Kiểm tra `database.py`, schema SQLite và file database trước khi merge.
- Không commit secret, API key, dữ liệu cá nhân, database thật hoặc file tạm.