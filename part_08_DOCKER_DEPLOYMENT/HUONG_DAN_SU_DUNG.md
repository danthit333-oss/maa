# Hướng dẫn sử dụng toàn bộ Honeypot

Tutorial này chỉ dựng dịch vụ và kiểm tra trạng thái. Nó không tự tạo request tấn công, traffic kiểm mẫu hay dữ liệu demo. Chỉ thử nghiệm trên máy và mạng bạn sở hữu hoặc được cấp phép.

## Chạy nhanh trên Windows

Tại thư mục gốc dự án, double-click `run.bat` hoặc chạy:

```bat
run.bat
```

Script tự xin quyền Administrator, mở Docker Desktop nếu cần, khởi động core, monitoring, SIEM, Suricata Windows và XGBoost live trên card mạng có default gateway. Web Honeypot được mở cho `LocalSubnet` ở cổng `8080`; sensor chỉ giữ TCP đi vào Web Honeypot `8080` hoặc SSH mồi `2222`. Control plane `8088` không nằm trong capture filter.

```bat
run.bat
```

Không chạy Part 5 hoặc không tự mở trình duyệt:

```bat
run.bat -NoSensor -NoBrowser
```

Lệnh PowerShell cũ vẫn có thể dùng nếu chỉ muốn Docker stack:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\part_08_DOCKER_DEPLOYMENT\start-system.ps1
```

Đợi lệnh hoàn tất. Trên máy chạy hệ thống dùng `http://127.0.0.1:8088/`; máy kiểm thử cùng LAN dùng `http://<IP-LAN-MÁY-HONEYPOT>:8080/`. Script sẽ in URL LAN thực tế. Muốn chạy luôn toàn bộ demo containment local:

Nếu chỉ chạy `local-up.ps1` thay vì `run.bat`, bật rule firewall LAN một lần bằng:

```powershell
.\part_08_DOCKER_DEPLOYMENT\enable-lan-firewall.ps1
```

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\part_08_DOCKER_DEPLOYMENT\demo-all.ps1 -Execute -OpenBrowser
```

Dừng toàn bộ nhưng giữ dữ liệu:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\part_08_DOCKER_DEPLOYMENT\local-down.ps1
```

Nếu máy yếu và chỉ cần Honeypot, API, Dashboard, Redis và Keycloak, thêm `-CoreOnly` vào lệnh `start-system.ps1`.

## 1. Sơ đồ triển khai

```text
Máy kiểm thử LAN -> <IP-Honeypot>:8080 -> LAN Edge + ModSecurity -> Flask Honeypot
Máy quản trị     -> 127.0.0.1:8088    -> Control Edge
                                             |-> Flask Honeypot local
                                             |-> React Dashboard -> Keycloak OIDC
                                                                  -> FastAPI
SSH client -> 127.0.0.1:2222 -> HAProxy TCP -> Cowrie -> Cowrie forwarder -> FastAPI
FastAPI -> PostgreSQL
        -> Redis cache
        -> /metrics -> Prometheus -> Grafana

NIC lab -> Suricata -> eve.json -> IDS/ML bridge -> FastAPI
                              \-> Filebeat -> Elasticsearch -> Kibana
```

LAN Edge chỉ tham gia `lan_ingress` và `lure`, không tham gia `control`. Honeypot ở `lure`; API/control, database, auth và SIEM nằm trên các network nội bộ riêng. Cổng `8080` chỉ cho nguồn thuộc Windows `LocalSubnet`; mọi giao diện quản trị vẫn bind `127.0.0.1`.

## 2. Điều kiện cần

- Linux Server 64-bit, Docker Engine và Docker Compose plugin.
- Khuyến nghị tối thiểu 8 GB RAM cho core; 12–16 GB khi bật Elastic, Grafana và Suricata.
- `openssl` để sinh secret.
- Suricata profile chỉ dùng trên Linux. Xác định NIC lab bằng `ip -brief link`; không chọn interface chứa traffic ngoài phạm vi được cấp phép.

## 3. Khởi động core

```bash
cd part_08_DOCKER_DEPLOYMENT
chmod +x linux-up.sh linux-down.sh
./linux-up.sh
docker compose ps
```

Trên Windows/Docker Desktop:

```powershell
cd part_08_DOCKER_DEPLOYMENT
.\local-up.ps1
docker compose ps
```

Đợi `postgres`, `redis`, `keycloak-db`, `keycloak`, `part3-api`, `part2-web`, `part2-forwarder`, `cowrie`, `ssh-edge`, `cowrie-forwarder`, `part4-dashboard` và `edge` ở trạng thái healthy.

## 4. Tạo tài khoản giám sát trong Keycloak

1. Mở `http://127.0.0.1:8180/admin/`.
2. Username là `admin`. Lấy password bằng `cat secrets/keycloak_admin_password.txt` (PowerShell: `Get-Content secrets/keycloak_admin_password.txt`).
3. Chọn realm `honeypot`, vào Users, Create new user.
4. Đặt username và email, bật Email verified, rồi Save. Email là bắt buộc để đăng nhập Kibana và Prometheus qua OAuth2 Proxy.
5. Trong Credentials, đặt password và tắt Temporary nếu không muốn đổi ở lần đăng nhập đầu.
6. Trong Role mapping, chọn Assign role và gán một realm role: `honeypot-viewer`, `honeypot-analyst`, `honeypot-operator` hoặc `honeypot-admin`.
7. Mở một trong các trang giám sát và đăng nhập. Tất cả dùng chung phiên Keycloak; Dashboard dùng Authorization Code Flow với PKCE và chỉ giữ access token trong bộ nhớ tab.

Không tạo user trực tiếp trong realm JSON để tránh commit mật khẩu mẫu vào source.
Ma trận quyền, cách thu hồi session và kiểm thử từng role nằm trong `KEYCLOAK_RBAC.md`.

## 5. Các địa chỉ sử dụng

| Chức năng | URL | Ghi chú |
|---|---|---|
| Web Honeypot từ máy LAN | `http://<IP-LAN-MÁY-HONEYPOT>:8080/` | LAN Edge chỉ nối lure; firewall giới hạn LocalSubnet |
| Web Honeypot local | `http://127.0.0.1:8088/` | Dùng trên máy quản trị |
| SSH Honeypot | `127.0.0.1:2222` | Cowrie qua TCP gateway; không phải SSH host |
| Dashboard | `http://127.0.0.1:8088/dashboard/` | Keycloak: viewer trở lên |
| FastAPI Swagger | `http://127.0.0.1:8088/api-docs/docs` | API management |
| Keycloak Admin | `http://127.0.0.1:8180/admin/` | Chỉ loopback |
| Grafana | `http://127.0.0.1:3000/` | Keycloak: viewer trở lên; profile monitoring |
| Prometheus | `http://127.0.0.1:9090/` | Keycloak: operator/admin; profile monitoring |
| Kibana | `http://127.0.0.1:5601/app/dashboards#/view/honeypot-overview` | Keycloak: analyst trở lên; profile siem |

## 6. Bật Prometheus và Grafana

```bash
docker compose --profile monitoring up -d
docker compose ps
```

Mở Grafana và đăng nhập bằng tài khoản Keycloak. Realm role tự được ánh xạ thành Grafana Viewer, Editor hoặc GrafanaAdmin. Datasource Prometheus và dashboard `Honeypot Operations` đã được provisioning. Prometheus không còn publish trực tiếp; URL `9090` đi qua Keycloak và chỉ operator/admin được vào.

## 7. Bật Elasticsearch, Kibana và Filebeat

Profile này dành cho Linux vì Filebeat mount Docker socket và thư mục container log của host:

```bash
docker compose --profile siem up -d
docker compose ps
```

Mở dashboard `Tổng quan Honeypot` và đăng nhập bằng Keycloak với role analyst, operator hoặc admin. Service `kibana-setup` tự import lại dashboard và data view `Honeypot Logs` (`honeypot-filebeat-*`) mỗi khi dựng profile SIEM. Cổng Kibana thật chỉ nằm trong mạng `siem`; URL `5601` là OAuth2 Proxy. Dashboard có ba bảng: hoạt động gần đây, hoạt động SSH Cowrie và hoạt động cần chú ý. Filebeat thu EVE JSON của Suricata, JSON của Cowrie và stdout/stderr của các container thuộc project. Trường mật khẩu SSH được loại trước khi gửi Elasticsearch.

## 8. Bật Suricata và cầu nối XGBoost

### Windows: phương án khuyến nghị

Suricata chạy native bằng Npcap; XGBoost live sensor chạy bằng UV. Không chạy container `suricata` trên Docker Desktop vì container không nhìn trực tiếp được NIC Windows ở packet layer.

1. Mở PowerShell bằng **Run as administrator**.
2. Liệt kê interface:

```powershell
cd ..\part_05_IDS_ML_DETECTION
$env:UV_CACHE_DIR = (Resolve-Path "..\.uv-cache").Path
uv sync
uv run --no-sync python -m ids_bridge.live_sensor --list-interfaces
```

3. Với cấu hình local hiện tại, chạy sensor trên loopback:

```powershell
.\run-windows-live.ps1 -Interface "Ethernet"
```

Nếu sau này publish Honeypot trên card mạng thật, truyền đúng adapter nhưng vẫn giữ capture filter theo cổng Honeypot:

```powershell
.\run-windows-live.ps1 -Interface "Ethernet" -CaptureFilter "tcp and (port 8080 or port 2222)"
```

4. Mở `http://127.0.0.1:8088/dashboard/`, xem mục **Mạng và AI**. Dashboard tự cập nhật mỗi 3 giây.
5. Nhấn `Ctrl+C` tại terminal sensor để dừng AI sensor, EVE forwarder và tiến trình Suricata do script khởi động.

Log Suricata Windows nằm tại:

```text
part_05_IDS_ML_DETECTION\runtime\suricata-windows\eve.json
part_05_IDS_ML_DETECTION\runtime\suricata-windows\suricata.log
```

Script không tự tạo traffic. Mặc định chỉ quan sát LAN Web Honeypot `8080` và SSH mồi `2222`; traffic Dashboard, API, Grafana, Kibana và Keycloak không được đưa vào kết quả Part 5. Telemetry của sensor đi qua ingest gateway `127.0.0.1:8090`, chỉ nhận `POST /api/v1/events` và nằm ngoài capture filter, nên không tạo vòng lặp. Part 3 vẫn chỉ nằm trong mạng Docker nội bộ.

### Linux

Chỉ làm trên Linux và chỉ trên NIC lab đã được phê duyệt:

```bash
export SURICATA_INTERFACE=eth1
docker compose --profile network up -d --build
docker compose ps suricata ids-ml-bridge
docker compose logs -f suricata ids-ml-bridge
```

Suricata cần `NET_ADMIN`, `NET_RAW`, `SYS_NICE` và host networking để quan sát NIC. Nó ghi `/var/log/suricata/eve.json` vào named volume. Cầu nối chuẩn hóa event rồi gửi Part 3 bằng ingest key.

Model `xgboost_original.ubj` chỉ chạy khi record có đủ map `ciciot_features` gồm đúng 46 feature trong manifest. EVE JSON cơ bản vẫn được thu nhận theo rule/signature nhưng không bị ép suy luận ML nếu thiếu feature. Trong triển khai thu packet thực, hãy đặt flow feature extractor tương thích CICIoT trước bridge nếu muốn mọi flow được XGBoost phân loại.

## 9. Kịch bản demo thủ công

1. Mở dashboard và xác nhận trạng thái `OIDC LIVE`.
2. Mở Honeypot trong tab khác.
3. Tự thực hiện đúng các thao tác được mô tả trong `LOCAL_DEMO.md`; hệ thống không tự sinh chúng.
4. Chờ forwarder khoảng 2 giây, nhấn Làm mới trên dashboard.
5. Xem chi tiết event, bộ lọc, biểu đồ ECharts và xuất CSV.
6. Nếu bật monitoring, xem request/event metric trong Grafana.
7. Thực hiện demo SSH thủ công theo `SSH_DEMO.md`; dùng duy nhất tài khoản mồi, không dùng mật khẩu thật.
8. Nếu bật SIEM/network, xem log Filebeat trong Kibana và trạng thái bridge bằng `docker compose logs`.

## 10. Kiểm tra và xử lý lỗi

```bash
docker compose config --quiet
docker compose ps
docker compose logs --tail=100 part3-api keycloak redis edge
docker compose logs --tail=100 cowrie cowrie-forwarder ssh-edge
curl -fsS http://127.0.0.1:8088/api-health
curl -fsS http://127.0.0.1:8180/realms/honeypot/.well-known/openid-configuration
```

- Trang giám sát quay lại login liên tục: kiểm tra URL dùng đúng `127.0.0.1`, user có email đã xác nhận và realm role phù hợp theo `KEYCLOAK_RBAC.md`.
- API trả 403: token hợp lệ nhưng thiếu role.
- API trả 401: issuer/audience không khớp hoặc phiên đăng nhập hết hạn.
- Dashboard có số liệu cũ tối đa 30 giây: đó là Redis TTL; ingest mới sẽ chủ động xóa cache.
- Kibana chưa có log: kiểm tra `docker compose logs filebeat` và quyền đọc `/var/lib/docker/containers`.
- SSH không kết nối: kiểm tra `docker compose ps cowrie ssh-edge`; cổng chỉ nghe trên `127.0.0.1:2222`.
- Suricata không start: xác minh tên NIC và capability của Docker host; profile này không hỗ trợ tương đương trên Docker Desktop.

## 11. Dừng và sao lưu

```bash
./linux-down.sh
```

Lệnh trên giữ named volume. Không dùng `docker compose down -v` nếu muốn giữ PostgreSQL, Redis, Keycloak, Elastic và Grafana. Dùng `backup.ps1` trên Windows hoặc sao lưu named volumes/database theo quy trình vận hành Linux của bạn.
