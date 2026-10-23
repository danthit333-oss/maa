# Demo khai thác và trình diễn toàn bộ hệ thống

Kịch bản này dành riêng cho stack Honeypot trong repository và chỉ chạy trên `http://127.0.0.1:8088`. Payload đều đi vào cơ chế containment/decoy, không thực thi lệnh hệ điều hành, không đọc file host, không truy cập URL RFI và không phân giải external entity thật.

## 1. Mục tiêu trình diễn

```text
10 thao tác mô phỏng
        |
        v
Nginx + ModSecurity -> Flask Honeypot -> SQLite sensor
                                           |
                                      Part 2 forwarder
                                           |
                                           v
                         FastAPI -> PostgreSQL -> Redis
                            |             |
                            |             +-> Dashboard Tailwind/ECharts
                            +-> Prometheus -> Grafana

Container log / EVE -> Filebeat -> Elasticsearch -> Kibana
SSH client -> HAProxy TCP -> Cowrie -> Part 3 + Filebeat
Suricata EVE -> IDS bridge -> XGBoost original -> FastAPI
Analyst login -> Keycloak OIDC -> JWT role -> FastAPI
```

## 2. Chuẩn bị

Khởi động core, monitoring và SIEM:

```powershell
cd part_08_DOCKER_DEPLOYMENT
.\local-up.ps1
docker compose --profile monitoring up -d
docker compose --profile siem up -d elasticsearch kibana filebeat
docker compose --profile network build ids-ml-bridge
docker compose --profile siem --profile monitoring ps
```

Không bật container Suricata trên Docker Desktop. Trên Linux, nếu muốn Suricata quan sát chính traffic demo, chọn NIC lab trước khi chạy script:

```bash
export SURICATA_INTERFACE=eth1
docker compose --profile network up -d --build suricata ids-ml-bridge
```

Không chọn NIC sản xuất hoặc interface ngoài phạm vi được cấp phép.

## 3. Chuẩn bị tài khoản Keycloak

Nếu chưa có user:

1. Mở `http://127.0.0.1:8180/admin/`.
2. Đăng nhập `admin`; password nằm trong `secrets/keycloak_admin_password.txt`.
3. Chọn realm `honeypot`, tạo user demo, điền email và bật Email verified.
4. Đặt password trong Credentials.
5. Gán realm role `honeypot-analyst` trong Role mapping. Role này phù hợp để demo Dashboard, Grafana, Kibana và xuất CSV; Prometheus dành cho `honeypot-operator` hoặc `honeypot-admin`.
6. Đăng nhập Dashboard, Grafana và Kibana bằng cùng user. Ma trận đầy đủ nằm trong `KEYCLOAK_RBAC.md`.

Giữ dashboard mở để sau khi chạy có thể nhấn Làm mới và trình bày biểu đồ.

## 4. Chạy demo tự động có kiểm soát

Chạy không có `-Execute` chỉ in cảnh báo và dừng. Khi đã xác nhận stack local:

```powershell
.\demo-all.ps1 -Execute
```

Nếu Windows chặn script theo Execution Policy, chỉ bypass cho tiến trình demo hiện tại:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\demo-all.ps1 -Execute
```

Muốn tự mở dashboard, Grafana và Kibana sau khi hoàn tất:

```powershell
.\demo-all.ps1 -Execute -OpenBrowser
```

Script thực hiện:

1. SQL Injection: đăng nhập bằng biểu thức SQL, nhận trang tài khoản giả.
2. Weak credentials và brute-force: dùng cặp decoy rồi gửi năm lần sai trong 60 giây.
3. Reflected XSS: payload chỉ được render trong iframe sandbox.
4. Stored XSS: payload được lưu nhưng trang chính escape; bản raw chỉ ở sandbox.
5. Path traversal: nhận nội dung `/etc/passwd` ảo từ dictionary, không đọc filesystem.
6. IDOR: nhận hồ sơ hạn chế decoy `DECOY-SECRET-7F3A`.
7. RFI: nhận module fixture, không có outbound request.
8. Upload: `shell.php` được đổi thành UUID `.bin` trong quarantine không thực thi.
9. Command injection: nhận output `id` giả, không gọi subprocess.
10. XXE: nhận passwd ảo, parser không mở external entity.

Brute-force surface tạo hai nhãn riêng nên Part 3 phải thấy tổng cộng 11 vulnerability label.
Script không tự đăng nhập SSH. Để trình diễn SSH mà không sinh traffic ngoài ý muốn, sau khi script hoàn tất hãy tự làm theo `SSH_DEMO.md`.

## 5. Những gì script tự kiểm chứng

- Mỗi response có HTTP 200 và chứa bằng chứng decoy/containment mong đợi.
- Forwarder chuyển đủ 11 nhãn attack sang Part 3 trong tối đa 40 giây.
- Dashboard, Keycloak và Grafana trả health/status; hai OIDC gateway của Prometheus/Kibana trả `/ping` nếu profile đang bật.
- Redis có key cache thống kê.
- Elasticsearch trả tổng document Filebeat và số log khớp User-Agent `Honeypot-Full-System-Demo`.
- Image IDS bridge load được đúng `xgboost_original`, 46 feature và 7 lớp.
- Báo cáo máy đọc được ghi tại `report/full_demo_latest.json`.

## 6. Cách thuyết trình trực tiếp

Sau khi script báo thành công:

1. Dashboard: nhấn Làm mới, chọn 24 giờ, trình bày tổng event, attack event, top nguồn `127.0.0.1`, phân bố vulnerability và mở chi tiết từng event.
2. FastAPI Swagger: mở `http://127.0.0.1:8088/api-docs/docs`, giải thích ingest API key khác với analyst OIDC.
3. Keycloak: mở user demo và role `honeypot-analyst`; giải thích SSO bảo vệ Dashboard, Grafana, Kibana và Prometheus bằng Authorization Code + PKCE.
4. Grafana: mở dashboard `Honeypot Operations`, trình bày request rate, event counter và p95 latency.
5. Kibana: mở dashboard `Tổng quan Honeypot` đã được import tự động; trình bày bảng log chung, hoạt động SSH Cowrie và nhóm cần chú ý.
6. Terminal: mở `report/full_demo_latest.json` để chốt bằng chứng 10 scenario, 11 nhãn và contract XGBoost.
7. SSH Honeypot: chạy `ssh -p 2222 admin@127.0.0.1`, nhập credential mồi trong `SSH_DEMO.md`, thực hiện vài lệnh vô hại rồi lọc sensor `ssh-honeypot-01` trên Dashboard và `event.dataset: "cowrie.ssh"` trong Kibana.

## 7. Dọn sau demo

```powershell
docker compose stop filebeat kibana-oauth2-proxy kibana elasticsearch grafana prometheus-oauth2-proxy prometheus
.\local-down.ps1
```

Các named volume và báo cáo vẫn được giữ. Upload demo nằm trong volume quarantine, không phải file thực thi trên host.
