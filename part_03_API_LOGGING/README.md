# Part 03 — Backend API & Centralized Logging

Part 3 là lớp trung gian giữa Web/SSH Honeypot và các phần phân tích/giám sát tiếp theo. Dịch vụ nhận telemetry từ một hoặc nhiều sensor, chuẩn hóa dữ liệu, chống ghi trùng, lưu vào SQLite hoặc PostgreSQL, rồi cung cấp API cho dashboard và báo cáo.

```text
Part 02 Web Honeypot ──┐
Cowrie SSH Honeypot ───┼──> Part 03 FastAPI ──> SQLite/PostgreSQL
Sensor bổ sung ────────┘          ├──> PostgreSQL
                                  ├──> Redis cache thống kê
                                  ├──> API tra cứu / CSV
                                  └──> /metrics cho Prometheus
```

## Thành phần đã xây dựng

- FastAPI với OpenAPI/Swagger tự động tại `/docs`.
- Ingest API key riêng cho sensor; analyst dùng Keycloak OIDC Bearer token. Analyst API key cũ được giữ để tương thích script nội bộ.
- Hai phạm vi API key tương thích:
  - `PART3_INGEST_API_KEY`: sensor chỉ được gửi sự kiện;
  - `PART3_ANALYST_API_KEY`: người phân tích được đọc dữ liệu và thống kê.
- SQLAlchemy 2, mặc định SQLite; đổi sang PostgreSQL bằng một biến môi trường.
- Dedup theo cặp `(sensor_id, source_event_id)`, cho phép forwarder chạy lại an toàn.
- SHA-256 của toàn bộ sự kiện chuẩn hóa để kiểm tra tính nhất quán.
- Bộ lọc theo loại sự kiện, lỗ hổng, mức độ, sensor, IP, từ khóa và thời gian.
- Thống kê theo lỗ hổng, severity, IP nguồn, endpoint và timeline theo giờ.
- Redis cache thống kê với TTL 30 giây và tự invalidate sau ingest; lỗi Redis không làm API ngừng phục vụ.
- JWT được kiểm tra chữ ký qua JWKS, issuer, audience và realm role. `viewer`, `analyst`, `operator`, `admin` được đọc; chỉ `analyst`, `operator`, `admin` hoặc quyền bổ sung `report-export` được xuất CSV.
- Prometheus metric tại `/metrics` với route label có cardinality giới hạn.
- Export tối đa 10.000 dòng CSV cho báo cáo.
- Forwarder đọc database SQLite của Part 2 ở chế độ read-only.
- Forwarder Cowrie đọc JSON audit ở chế độ read-only, băm mật khẩu bằng SHA-256 và chỉ gửi hash/độ dài sang API.

## Khởi chạy bằng UV

```powershell
cd part_03_API_LOGGING
uv sync

$env:PART3_INGEST_API_KEY = "sensor-key-can-thay-doi"
$env:PART3_ANALYST_API_KEY = "analyst-key-can-thay-doi"

uv run uvicorn app.main:app --host 127.0.0.1 --port 8090
```

Các địa chỉ chính:

- Swagger UI: `http://127.0.0.1:8090/docs`
- Health check: `http://127.0.0.1:8090/healthz`
- Ingest: `POST /api/v1/events`
- Tra cứu: `GET /api/v1/events`
- Chi tiết: `GET /api/v1/events/{event_id}`
- Export: `GET /api/v1/events/export.csv`
- Thống kê: `GET /api/v1/stats/summary?hours=24`

## Đồng bộ dữ liệu từ Part 2

Khởi chạy Part 3 trước, sau đó mở terminal khác:

```powershell
cd part_03_API_LOGGING
$env:PART3_INGEST_API_KEY = "sensor-key-can-thay-doi"
uv run python -m scripts.forward_part2
```

Lệnh mặc định chuyển toàn bộ event hiện có rồi thoát. Theo dõi liên tục:

```powershell
uv run python -m scripts.forward_part2 --follow --interval 2
```

Kiểm tra dữ liệu mà không gửi:

```powershell
uv run python -m scripts.forward_part2 --dry-run
```

## Ví dụ gọi API

Gửi một batch sự kiện:

```powershell
$headers = @{ "X-API-Key" = $env:PART3_INGEST_API_KEY }
$body = @{
  sensor_id = "web-honeypot-01"
  events = @(
    @{
      source_event_id = "demo-001"
      event_type = "attack"
      vulnerability = "sql_injection"
      severity = "critical"
      source_ip = "203.0.113.10"
      method = "POST"
      path = "/auth/login"
      payload = "demo payload"
      signals = @("sqli:1")
      outcome = "simulated_authentication_bypass"
    }
  )
} | ConvertTo-Json -Depth 6

Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:8090/api/v1/events" `
  -Headers $headers -ContentType "application/json" -Body $body
```

Đọc thống kê:

```powershell
$headers = @{ "X-API-Key" = $env:PART3_ANALYST_API_KEY }
Invoke-RestMethod `
  -Uri "http://127.0.0.1:8090/api/v1/stats/summary?hours=24" `
  -Headers $headers
```

## Dùng PostgreSQL

```powershell
uv sync --extra postgres
$env:PART3_DATABASE_URL = "postgresql+psycopg://honeypot:password@127.0.0.1:5432/honeypot"
uv run uvicorn app.main:app --host 127.0.0.1 --port 8090
```

Trong môi trường thật, không dùng khóa mặc định, không đưa PostgreSQL ra Internet và đặt API sau TLS/reverse proxy.

## Kiểm thử

```powershell
uv run pytest
```

Test bao phủ xác thực, ingest, dedup, schema, bộ lọc, chi tiết event, thống kê, CSV và chuyển đổi schema từ Part 2.
