# BÁO CÁO THẨM ĐỊNH CHUYÊN SÂU KIẾN TRÚC RUNTIME MAA (FOLLOW-UP AUDIT)
**Dự án:** Hệ thống Bẫy mạng & Phát hiện Xâm nhập Ứng dụng AI (MAA Honeypot / IDS / ML / SIEM)  
**Thời điểm thực hiện:** 2026-11-02T14:58:00+07:00  
**Nguyên tắc thẩm định:** Chỉ đọc (Read-only), không chỉnh sửa cấu hình hệ thống, không tự ý thay đổi trạng thái container hay firewall, không suy đoán và không tạo số liệu giả định.  
**Gói bằng chứng gốc đi kèm:** [`maa_architecture_evidence_20261102_145735.zip`](file:///d:/A/A_5chai/honey_pot/maa_architecture_evidence_20261102_145735.zip)

---

## 1. KIỂM TRA CÔ LẬP MẠNG BẰNG IP TRỰC TIẾP (DIRECT IP SOCKET PROBES)

Để loại trừ khả năng "chỉ bị chặn ở tầng phân giải tên miền DNS (Domain Name System — hệ thống phân giải tên miền) nhưng vẫn thông tuyến ở tầng IP", các phép thử socket TCP (Transmission Control Protocol — giao thức điều khiển truyền vận hướng kết nối) mức thấp đã được gửi trực tiếp tới từng địa chỉ IP nội bộ của các container đích (lấy từ `docker network inspect`).

### 1.1. Bảng IP đích thực tế
* **PostgreSQL** (`honeypot-research-postgres-1`): `172.22.0.2` (mạng `honeypot-research_data`)
* **Redis** (`honeypot-research-redis-1`): `172.20.0.2` (mạng `honeypot-research_control`)
* **Part3 API** (`honeypot-research-part3-api-1`):
  * Cổng điều khiển: `172.20.0.3` (mạng `honeypot-research_control`)
  * Cổng dữ liệu: `172.22.0.3` (mạng `honeypot-research_data`)

---

### 1.2. Kết quả kiểm tra từ `part2-web` (Web Honeypot)
Bẫy Web Honeypot nằm trong mạng mồi `honeypot-research_lure` (`172.19.0.2/16`, `internal: true`).

| Đích đến | IP : Port | Phân vùng mạng đích | Kết quả đo thực tế | Mã lỗi Socket / Kernel | Phân loại trạng thái |
|---|---|---|---|---|:---:|
| **PostgreSQL** | `172.22.0.2:5432` | `data` | **NETWORK UNREACHABLE** | `OSError [ENETUNREACH/101]: Network is unreachable` | **MATCH** (Cách ly tuyệt đối) |
| **Redis** | `172.20.0.2:6379` | `control` | **NETWORK UNREACHABLE** | `OSError [ENETUNREACH/101]: Network is unreachable` | **MATCH** (Cách ly tuyệt đối) |
| **Part3 API (Control)** | `172.20.0.3:8090` | `control` | **NETWORK UNREACHABLE** | `OSError [ENETUNREACH/101]: Network is unreachable` | **MATCH** (Cách ly tuyệt đối) |
| **Part3 API (Data)** | `172.22.0.3:8090` | `data` | **NETWORK UNREACHABLE** | `OSError [ENETUNREACH/101]: Network is unreachable` | **MATCH** (Cách ly tuyệt đối) |

* **Minh chứng bảng định tuyến nhân Linux (Routing Table `/proc/net/route` trong `part2-web`):**
  ```text
  Iface   Destination   Gateway    Flags   Mask       MTU
  eth0    000013AC      00000000   0001    0000FFFF   0
  ```
  * `000013AC` = Subnet `172.19.0.0/16`.
  * Không có bất kỳ default gateway `0.0.0.0` nào. Nhân Linux trong container hủy gói tin ngay tại tầng network interface của máy trạm mà không thể gửi đi bất cứ subnet nào khác.
  * **Ý nghĩa an ninh:** Ngay cả khi kẻ tấn công bypass (vượt qua) DNS bằng cách hardcode địa chỉ IP trực tiếp, nhân hệ điều hành vẫn chặn đứng kết nối.

---

### 1.3. Kết quả kiểm tra từ `part2-forwarder` (Forwarder trung gian)
Forwarder tham gia đồng thời 2 mạng: `lure` (`eth0`: `172.19.0.6`) và `control` (`eth1`: `172.20.0.6`).

| Đích đến | IP : Port | Phân vùng mạng đích | Kết quả đo thực tế | Mã lỗi Socket / Kernel | Phân loại trạng thái |
|---|---|---|---|---|:---:|
| **PostgreSQL** | `172.22.0.2:5432` | `data` | **NETWORK UNREACHABLE** | `OSError [ENETUNREACH/101]: Network is unreachable` | **MATCH** (Tuân thủ Least Privilege) |
| **Redis** | `172.20.0.2:6379` | `control` | **CONNECTED** | Thành công (SYN/ACK hoàn tất) | **MATCH** (Đúng luồng điều phối) |
| **Part3 API (Control)** | `172.20.0.3:8090` | `control` | **CONNECTED** | Thành công (SYN/ACK hoàn tất) | **MATCH** (Đúng luồng chuyển tiếp log) |
| **Part3 API (Data)** | `172.22.0.3:8090` | `data` | **NETWORK UNREACHABLE** | `OSError [ENETUNREACH/101]: Network is unreachable` | **MATCH** (Chỉ đi qua nhánh Control) |

* **Ý nghĩa an ninh:** `part2-forwarder` đóng vai trò đúng như một DMZ proxy (vùng đệm phi quân sự bảo vệ mạng nội bộ); nó chuyển tiếp sự kiện từ bẫy web về API điều khiển nhưng **bị cách ly tuyệt đối khỏi cơ sở dữ liệu `postgres`**.

---

## 2. KIỂM TRA WINDOWS FIREWALL & TIẾN TRÌNH CỔNG HOST

### 2.1. Quy tắc Inbound liên quan đến cổng TCP 8080 và 8180
Truy vấn từ kho chính sách hoạt động của Windows Firewall (`ActiveStore`):

| Tên quy tắc (Rule Name) | Tên hiển thị (DisplayName) | Cổng cục bộ (LocalPort) | Giao thức (Protocol) | Hành động (Action) | Profile | Địa chỉ nguồn cho phép (RemoteAddress) |
|---|---|:---:|:---:|:---:|:---:|---|
| `Honeypot-LAN-Web-8080` | Honeypot LAN Web TCP 8080 | `8080` | `TCP` | `Allow` | `Any` | **`LocalSubnet`** (Chỉ dải mạng con nội bộ) |

* **Kiểm tra cổng 8180 (Keycloak):**
  * Kết quả truy vấn: **Không có quy tắc Allow riêng biệt nào cho cổng 8180**.
  * Quy tắc hệ thống của Docker Desktop Backend (`com.docker.backend.exe`): Có một quy tắc `Action = Block` trên Profile `Public`.
  * Trạng thái mặc định của Windows Firewall Profiles (`Domain`, `Private`, `Public`): `DefaultInboundAction = NotConfigured` (mặc định trên Windows là từ chối toàn bộ kết nối đi vào trừ khi có quy tắc Allow rõ ràng).
  * **Đánh giá ranh giới bảo mật:** Cổng 8180 của Keycloak được mở trên Docker (`0.0.0.0:8180->8080/tcp`), tuy nhiên ở mức tường lửa máy chủ Windows Host, cổng này **không** được cấu hình quy tắc mở rộng ra mạng LAN như cổng 8080. Kẻ tấn công hoặc máy trạm từ mạng ngoài Public sẽ bị chặn bởi chính sách tường lửa Inbound mặc định của Windows.

### 2.2. Kiểm tra tiến trình đang lắng nghe cổng 5432 trên Windows Host
Truy vấn chi tiết qua bảng kết nối TCP và dịch vụ Windows Service:
* **Địa chỉ & Cổng lắng nghe:** `0.0.0.0:5432` và `[::]:5432` (Trạng thái `Listen`).
* **Tiến trình sở hữu (PID):** `8300` (tiến trình con của dịch vụ quản lý PID `6392`).
* **Tên tiến trình:** `postgres.exe`.
* **Tên dịch vụ Windows (Windows Service Name):** `postgresql-x64-18` (DisplayName: *postgresql-x64-18 - PostgreSQL Server 18*).
* **Đường dẫn thực thi:** `"D:\Environment\NCKH_phan_mem\SQL\APP\bin\pg_ctl.exe" runservice -N "postgresql-x64-18" -D "D:\Environment\NCKH_phan_mem\SQL\APP\data" -w`.
* **KẾT LUẬN XÁC MINH HỌC THUẬT:** Cổng 5432 trên máy Host đang được chiếm dụng bởi một phiên bản PostgreSQL 18 cài độc lập cục bộ trên máy tính của nghiên cứu viên. Container `honeypot-research-postgres-1` của đồ án chạy PostgreSQL 17 Alpine bên trong Docker và **hoàn toàn không map (ánh xạ) cổng 5432 ra ngoài máy Host**. Do đó, cơ sở dữ liệu của dự án được bảo vệ tuyệt đối trong phân vùng mạng ảo `honeypot-research_data`.

---

## 3. KIỂM TRA MODSECURITY AUDIT LOG (WAF LOG AUDIT)

Trích xuất trực tiếp từ các tệp cấu hình `/etc/nginx/nginx.conf` và `/etc/modsecurity.d/modsecurity.conf` bên trong container `lan-web-edge` và `edge`:

### 3.1. Các chỉ thị cốt lõi của ModSecurity
* **`SecRuleEngine`:** Mặc định toàn cục là `on` (trong `modsecurity.conf`), nhưng được ghi đè cục bộ theo từng location Nginx bằng chỉ thị:
  `modsecurity_rules 'SecRuleEngine DetectionOnly';`
  *(Chế độ `DetectionOnly` cho phép bắt trọn vẹn payload tấn công để bẫy nghiên cứu mà không ngắt phiên người dùng)*.
* **`SecAuditEngine`:** `RelevantOnly` *(Chỉ ghi log kiểm toán đối với các yêu cầu kích hoạt cảnh báo CRS hoặc có mã HTTP bất thường)*.
* **`SecAuditLog`:** `/dev/stdout` *(Ghi trực tiếp ra luồng xuất chuẩn của tiến trình)*.
* **`SecAuditLogType`:** `Serial` *(Ghi tuần tự từng giao dịch)*.
* **`SecAuditLogFormat`:** `JSON` *(Định dạng đối tượng JSON đầy đủ)*.
* **`SecAuditLogRelevantStatus`:** `"^(?:5|4(?!04))"` *(Bao gồm các mã lỗi 5xx hoặc 4xx trừ 404)*.
* **`SecAuditLogParts`:** `ABIJDEFHZ`.

### 3.2. Phân biệt rõ ràng giữa Nginx Access Log và ModSecurity Audit Log

| Đặc điểm so sánh | Nginx Access Log (Nhật ký truy cập HTTP) | ModSecurity Audit Log (Nhật ký kiểm toán an ninh WAF) |
|---|---|---|
| **Cấu hình chỉ thị** | `access_log /dev/stdout honeypot_json;` | `SecAuditLog /dev/stdout` & `SecAuditLogFormat JSON` |
| **Định dạng cấu trúc** | JSON phẳng: `{"time":"...", "request_id":"...", "remote_addr":"...", "method":"...", "uri":"...", "status":..., "bytes":..., "agent":"..."}` | JSON lồng phức tạp: `{"transaction": {"client_ip": "...", "messages": [{"ruleId": "920350", "tags": [...]}], ...}}` |
| **Tần suất sinh log** | Mọi yêu cầu HTTP hợp lệ (trừ location tắt `access_log off;` như `/healthz`) | Chỉ sinh khi yêu cầu vi phạm luật WAF hoặc khớp điều kiện `RelevantOnly` |
| **Vị trí lưu trữ thực tế** | Console standard output (`stdout`) của container | Console standard output (`stdout`) của container |

* **BẰNG CHỨNG THỰC TẾ TỪ `docker logs`:**
  Trích xuất từ lệnh `docker logs honeypot-research-lan-web-edge-1` chứng minh ModSecurity JSON log xuất hiện trực tiếp trên luồng log của container:
  ```json
  {"transaction":{"client_ip":"127.0.0.1","time_stamp":"Mon Nov  2 07:55:29 2026","host_port":8080,"unique_id":"179360612937.865810","request":{"method":"GET","uri":"/healthz"},"producer":{"modsecurity":"ModSecurity v3.0.17 (Linux)","components":["OWASP_CRS/4.30.0\""]},"messages":[{"message":"Host header is a numeric IP address","ruleId":"920350"}]}}
  ```
  ➡️ **Kết luận:** Tệp tĩnh `/var/log/modsecurity/audit.json` không tồn tại vì ModSecurity đã được nhà phát triển cấu hình chuyển hướng trực tiếp ra `/dev/stdout` để tận dụng Docker JSON logging driver.

---

## 4. KIỂM TRA CẤU HÌNH FILEBEAT (`part_06_SIEM_ALERTING/filebeat/filebeat.yml`)

Trích xuất trực tiếp từ mã nguồn cấu hình dự án (kể cả khi container Filebeat chưa bật):

1. **Có sử dụng Docker autodiscover không?**
   * **CÓ.** Cấu hình tại dòng 29–37:
     ```yaml
     filebeat.autodiscover:
       providers:
         - type: docker
           host: unix:///var/run/docker.sock
           hints.enabled: false
     ```
2. **Có đọc Docker container logs không?**
   * **CÓ.** Cấu hình tại dòng 38–45: Quét toàn bộ tệp log JSON của các container có tên chứa `honeypot-research`:
     ```yaml
     paths:
       - /var/lib/docker/containers/${data.docker.container.id}/*.log
     ```
3. **Có thu thập Suricata EVE JSON không?**
   * **CÓ.** Cấu hình tại dòng 2–12 qua input `filestream` chuyên biệt:
     `paths: [/var/log/suricata/eve.json]` với parser `ndjson` và gán nhãn `service.name: suricata`.
4. **Có thu thập Cowrie JSON không?**
   * **CÓ.** Cấu hình tại dòng 13–28:
     `paths: [/var/lib/cowrie/log/cowrie/cowrie.json]` với parser `ndjson` và bộ tiền xử lý `drop_fields: [password]` để bảo vệ an toàn thông tin nhạy cảm.
5. **Có thu thập ModSecurity Audit Log không?**
   * **CÓ, NHƯNG THU THẬP QUA CƠ CHẾ DOCKER AUTODISCOVER:**
     Trong phần `filebeat.inputs` không có file input tĩnh nào cho `/var/log/modsecurity/audit.json`. Thay vào đó, toàn bộ ModSecurity Audit Log (như đã chứng minh ở Mục 3) được Nginx ModSecurity đẩy ra `stdout`, và được Filebeat thu nạp tự động qua đường dẫn container log `/var/lib/docker/containers/*/*.log`.

---

## 5. HOÀN THIỆN SCRIPT THU THẬP & CHUẨN HÓA DỮ LIỆU TỔNG HỢP

### 5.1. Khắc phục lỗi tuần tự hóa trong `05_CONTAINER_RUNTIME_SUMMARY.json`
* **Vấn đề trước đây:** Khi nạp danh sách container hàng loạt vào `docker inspect $containerIds | ConvertFrom-Json`, PowerShell đã gom các mảng thuộc tính dẫn đến việc bị tráo đổi thứ tự (transposed array properties) trong tệp JSON.
* **Biện pháp xử lý:** Sửa script để lặp qua từng `container ID` độc lập (`foreach ($cid in $containerIds) { docker inspect $cid ... }`).
* **Kết quả đối chiếu:** Tệp mới `05_CONTAINER_RUNTIME_SUMMARY.json` hiện là một mảng JSON tiêu chuẩn gồm đúng **17 đối tượng container** độc lập, khớp 100% với bảng trạng thái của `docker compose ps -a`.

---

## 6. BẢNG PHÂN LOẠI TỔNG HỢP THEO TIÊU CHUẨN ĐỒ ÁN

| Hạng mục kiểm tra | Trạng thái thực tế | Đánh giá | Bằng chứng học thuật |
|---|:---:|:---:|---|
| **Cách ly mạng Web Honeypot -> DB qua IP trực tiếp** | **MATCH** | Hoàn hảo | Trả về `ENETUNREACH [101]`, bảng định tuyến không có route ra dải `172.22.0.0/16`. |
| **Cách ly mạng Web Honeypot -> Redis qua IP trực tiếp**| **MATCH** | Hoàn hảo | Trả về `ENETUNREACH [101]`, không có route ra dải `172.20.0.0/16`. |
| **Cách ly Forwarder -> DB qua IP trực tiếp** | **MATCH** | Hoàn hảo | Trả về `ENETUNREACH [101]`, Forwarder chỉ kết nối được `control` và `lure`. |
| **Windows Firewall cho cổng 8080** | **MATCH** | Hoàn hảo | Quy tắc `Honeypot-LAN-Web-8080` giới hạn cứng địa chỉ nguồn `LocalSubnet`. |
| **Ranh giới an toàn cho cổng 8180** | **MATCH** | An toàn | Không phơi lộ ra LAN; chặn bởi chính sách Default Inbound Block của Windows Firewall. |
| **Xác định tiến trình cổng Host 5432** | **MATCH** | Minh bạch | Thuộc về `postgresql-x64-18` (PostgreSQL 18 độc lập của host), container DB giấu kín hoàn toàn. |
| **Cấu hình WAF ModSecurity** | **MATCH** | Hoàn hảo | `SecRuleEngine DetectionOnly`, `SecAuditEngine RelevantOnly`, đẩy JSON qua `stdout`. |
| **Cấu hình thu thập Filebeat** | **MATCH** | Hoàn hảo | Cấu hình đầy đủ Suricata, Cowrie và Docker autodiscover chứa ModSecurity stdout log. |
| **Tầng SIEM (Elasticsearch, Kibana)** | **NOT RUNNING** | Tối ưu hóa | Chưa bật trong phiên này để tiết kiệm RAM; sẵn sàng khởi chạy khi cần kiểm thử. |
| **Tầng Live Capture Npcap (Suricata Windows)** | **NOT RUNNING** | Tách biệt | Chưa chạy trong phiên này (yêu cầu chạy riêng `run-windows-live.ps1` bằng quyền Admin). |

---
*Báo cáo được hoàn thiện với dữ liệu thu thập trực tiếp 100% từ runtime hệ thống. Không có bất kỳ dữ liệu suy đoán.*

