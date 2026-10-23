# Part 08 — Docker Deployment

Part 8 ghép Part 2–7 thành một hệ thống có health check, Keycloak, Redis, Prometheus/Grafana, Filebeat, file secret cục bộ được Git bỏ qua, persistent volume và network tách vùng.

## Kiến trúc mạng

```text
LAN client -> host:8080 -> lan-web-edge -> lure -> Part 2

Host 127.0.0.1:8088
          |
     control edge
       /    \
    lure    control
     |       |    \
  Part 2   Part 3  Part 4
              |
        data/auth
          |      |
     PostgreSQL  Keycloak

Part 3 -> Redis
Part 3/Keycloak -> Prometheus -> Grafana

SIEM profile: container/EVE log -> Filebeat -> Elasticsearch -> Kibana
Network profile (Linux): NIC -> Suricata -> EVE -> XGBoost bridge -> Part 3
```

- `lure`, `control`, `data`, `auth` và `siem` là internal network. UI quản trị chỉ tham gia thêm `public` để Docker publish cổng loopback.
- Part 2 không tham gia `data` network và không có Internet egress.
- PostgreSQL và Elasticsearch không publish cổng host.
- LAN Web Edge bind TCP `8080`, chỉ nối `lan_ingress + lure`; Windows Firewall giới hạn nguồn `LocalSubnet`. Control Edge và Kibana chỉ bind loopback.
- Các Python image build bằng UV lockfile.
- Core container có health check, `no-new-privileges`; app container chạy read-only và drop Linux capabilities.

## Triển khai local

Trên Windows, cách đầy đủ và ngắn nhất là chạy file tại thư mục gốc:

```bat
run.bat
```

Lệnh này khởi động core, monitoring, SIEM, mở TCP `8080` cho `LocalSubnet` và chạy Suricata + XGBoost native Windows trên card có default gateway. Sensor mặc định chỉ quan sát các cổng mồi `8080` và `2222`; có thể truyền interface cụ thể, ví dụ `run.bat "Ethernet"`.

Chạy riêng core bằng PowerShell:

```powershell
cd part_08_DOCKER_DEPLOYMENT
.\local-up.ps1
```

Script tạo các secret ngẫu nhiên trong `secrets/`, kiểm tra Compose, build và khởi động core stack. Chạy lại không đổi secret hiện có. Tutorial và quy trình tạo analyst nằm trong `HUONG_DAN_SU_DUNG.md`.

```powershell
.\local-status.ps1
.\local-down.ps1
```

Kịch bản demo thủ công nằm trong `LOCAL_DEMO.md`. Demo end-to-end có kiểm soát nằm trong `FULL_SYSTEM_DEMO.md` và chỉ tạo traffic khi người vận hành chủ động chạy `demo-all.ps1 -Execute`; script khóa cứng target vào loopback.

## Kiểm tra và chạy core

```powershell
uv sync
uv run python validate_compose.py
docker compose config --quiet
docker compose up --build -d
docker compose ps
```

- Honeypot từ máy cùng LAN: `http://<IP-LAN-MÁY-HONEYPOT>:8080/`
- Honeypot local: `http://127.0.0.1:8088/`
- Dashboard: `http://127.0.0.1:8088/dashboard/`
- Part 3 docs: `http://127.0.0.1:8088/api-docs/docs`
- Keycloak: `http://127.0.0.1:8180/admin/`

## Bật SIEM profile

Elastic Stack cần nhiều RAM hơn core stack:

```powershell
docker compose --profile siem up --build -d
```

Kibana: `http://127.0.0.1:5601`.

Monitoring: `docker compose --profile monitoring up -d`. Network IDS trên Linux: đặt `SURICATA_INTERFACE` rồi chạy `docker compose --profile network up -d --build`.

`ELASTIC_VERSION` được tham số hóa. Trước khi triển khai, chọn cùng một phiên bản Elasticsearch/Kibana còn được hỗ trợ và kiểm tra release notes chính thức.

## Backup

```powershell
.\backup.ps1 -Destination .\backups
```

Không dùng backup chưa mã hóa cho dữ liệu thu thập thật. Thử restore định kỳ thay vì chỉ kiểm tra file có tồn tại.

## Nguồn tham khảo

- Docker Compose networking: <https://docs.docker.com/compose/how-tos/networking/>
- Compose internal networks: <https://docs.docker.com/reference/compose-file/networks/>
- Compose secrets: <https://docs.docker.com/reference/compose-file/secrets/>
- UV in Docker: <https://docs.astral.sh/uv/guides/integration/docker/>
- T-Pot container architecture: <https://github.com/telekom-security/tpotce>
