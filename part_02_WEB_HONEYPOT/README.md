# Part 02 — Web Honeypot

Trang dịch vụ công **hư cấu** bằng Flask + Bootstrap, dùng để thu hút và ghi nhận hành vi thử khai thác trong môi trường được cấp phép. Website luôn hiển thị nhãn `LAB HONEYPOT — KHÔNG PHẢI WEBSITE CHÍNH PHỦ` và không dùng tên, biểu trưng hay dữ liệu của cơ quan thật.

## 10 bề mặt tương tác

| # | Kịch bản | Endpoint | Cách containment |
|---:|---|---|---|
| 1 | SQL Injection | `/auth/login` | Nhận diện chuỗi và trả tài khoản mồi; không ghép SQL |
| 2 | Weak credential / Brute-force | `/auth/login` | Tài khoản giả, đếm lần thử theo IP |
| 3 | Reflected XSS | `/tra-cuu` | Payload chỉ chạy trong iframe có CSP `sandbox`, không có mạng |
| 4 | Stored XSS | `/gop-y` | Trang chính escape HTML; bản raw chỉ ở iframe sandbox |
| 5 | Path traversal / LFI | `/download` | Trả tệp mồi trong bộ nhớ; không đọc filesystem |
| 6 | IDOR | `/ho-so/1003` | Chỉ lộ hồ sơ và secret giả |
| 7 | RFI | `/tich-hop` | Trả fixture cố định; không gửi request ra ngoài |
| 8 | Unrestricted upload | `/upload` | Đổi tên UUID `.bin`, lưu quarantine, không phục vụ/thực thi |
| 9 | Command injection | `/diagnostics` | Trả output shell giả; không gọi subprocess |
| 10 | XXE | `/xml/import` | Nhận diện trước khi parse và trả entity giả; không đọc tài nguyên ngoài |

Mỗi request công khai được lưu trong SQLite. Khi detector khớp, hệ thống ghi thêm attack event gồm thời gian UTC, IP, phương thức, đường dẫn, payload, tín hiệu và kết quả mô phỏng. Mật khẩu đăng nhập không được lưu raw; chỉ lưu SHA-256 và độ dài.

## Chạy bằng UV

Yêu cầu cài [UV](https://docs.astral.sh/uv/) và Python 3.11+.

```powershell
cd part_02_WEB_HONEYPOT
uv sync
$env:HONEYPOT_ADMIN_USER = "observer"
$env:HONEYPOT_ADMIN_PASSWORD = "doi-mat-khau-nay"
uv run python -m honeypot
```

Mặc định ứng dụng nghe tại `http://127.0.0.1:8080`:

- Trang công khai: `http://127.0.0.1:8080/`
- Hướng dẫn 10 kịch bản: `http://127.0.0.1:8080/lab/guide`
- Nhật ký quan sát: `http://127.0.0.1:8080/lab/events`
- Health check: `http://127.0.0.1:8080/healthz`

Hai đường dẫn `/lab/*` dùng HTTP Basic Auth với tài khoản từ biến môi trường. Dữ liệu runtime nằm trong `runtime/honeypot.sqlite3` và `runtime/quarantine/`, đều được Git bỏ qua.

## Kiểm thử

```powershell
uv run pytest
```

Các test kiểm tra đủ 10 kịch bản, quyền truy cập trang quản trị, header an toàn, và các ranh giới containment.

## Nguyên tắc triển khai

Mặc định chỉ bind vào loopback. Không đưa ứng dụng thẳng lên Internet hoặc nối với dữ liệu thật. Nếu cần triển khai thu thập thực tế, hãy đặt trong VLAN/container cô lập, chặn egress, dùng reverse proxy, rate limit, TLS, xoay thông tin đăng nhập quan sát và đẩy log sang kho chỉ-ghi trước.
