# BÁO CÁO TỔNG KẾT BẰNG CHỨNG THỰC NGHIỆM ĐỒ ÁN MAA (FINAL ARCHITECTURE AUDIT)
**Dự án:** Hệ thống Bẫy mạng & Phát hiện Xâm nhập Ứng dụng AI (MAA Honeypot / IDS / ML / SIEM)  
**Thời điểm thực hiện:** 2026-11-02T15:24:00+07:00  
**Nguyên tắc thẩm định:** Chỉ đọc (Read-only), giữ nguyên mã nguồn và cấu hình, không thay đổi trạng thái Firewall/container, không suy đoán và không tạo số liệu giả.  
**Tệp nén bằng chứng gốc hoàn chỉnh:** [`final_architecture_evidence_20261102.zip`](file:///d:/A/A_5chai/honey_pot/final_architecture_evidence_20261102.zip)  
**Thư mục chứa dữ liệu thô:** [`final_architecture_evidence_20261102/`](file:///d:/A/A_5chai/honey_pot/final_architecture_evidence_20261102/)

---

## MỤC 1: MODSECURITY WAF — CẤU HÌNH VÀ BẰNG CHỨNG AUDIT LOG

### 1.1. Cấu hình thực tế trích xuất từ container runtime (`lan-web-edge` và `edge`)
* **Tệp `/etc/modsecurity.d/setup.conf`:** Nạp các cấu hình nền tảng, bao gồm `modsecurity.conf`, `crs-setup.conf` và toàn bộ các tệp luật `rules/*.conf` thuộc bộ luật OWASP CRS (Core Rule Set — bộ quy tắc an ninh cốt lõi) phiên bản `4.30.0`.
* **Tệp `/etc/modsecurity.d/modsecurity.conf` (Các chỉ thị kiểm toán và phát hiện):**
  * `SecRuleEngine on`: Bật engine ModSecurity ở mức cấu hình toàn cục.
  * `SecAuditEngine RelevantOnly`: Chỉ kích hoạt ghi nhật ký kiểm toán đối với các giao dịch kích hoạt cảnh báo luật an ninh hoặc trả về mã lỗi HTTP bất thường.
  * `SecAuditLogRelevantStatus "^(?:5|4(?!04))"`: Phạm vi mã trạng thái HTTP kích hoạt audit log (mã 5xx hoặc 4xx, trừ 404).
  * `SecAuditLogParts ABIJDEFHZ`: Cấu hình các phần của thông điệp kiểm toán cần lưu giữ (bao gồm headers, request body, thông tin lỗi và metadata).
  * `SecAuditLogType Serial`: Kiểu ghi nhật ký tuần tự từng giao dịch.
  * `SecAuditLog /dev/stdout`: **Đường dẫn ghi nhật ký trỏ trực tiếp vào luồng xuất chuẩn (`stdout`) của tiến trình**.
  * `SecAuditLogFormat JSON`: Định dạng bản ghi nhật ký kiểm toán là đối tượng JSON (JavaScript Object Notation — định dạng trao đổi dữ liệu dạng văn bản nhẹ).
  * `SecAuditLogStorageDir /var/log/modsecurity/audit/`: Thư mục lưu trữ dự phòng (không sử dụng khi dùng chế độ `Serial` vào `/dev/stdout`).
* **Chỉ thị ghi đè tại `/etc/nginx/conf.d/honeypot.conf`:**
  * Tại các location phục vụ bẫy mồi (location `/` trên `lan-web-edge` và `edge`), hệ thống cấu hình:
    ```nginx
    modsecurity_rules 'SecRuleEngine DetectionOnly';
    ```
  * **Mục đích khoa học:** Chế độ `DetectionOnly` (chỉ phát hiện mà không ngắt phiên) đảm bảo bẫy Honeypot duy trì trọn vẹn tương tác với kẻ tấn công để thu thập đầy đủ chuỗi hành vi xâm nhập, đồng thời ModSecurity vẫn đối chiếu và ghi nhận toàn bộ vi phạm.

---

### 1.2. Bản ghi ModSecurity JSON Audit Log thực tế trích xuất từ `docker logs`
Trích xuất từ luồng log của container `honeypot-research-lan-web-edge-1`:

```json
{
  "transaction": {
    "client_ip": "127.0.0.1",
    "time_stamp": "Mon Nov  2 08:22:13 2026",
    "server_id": "b29c8b8cf8f6633cafce7dcb4d60a3b043398445",
    "client_port": 33910,
    "host_ip": "127.0.0.1",
    "host_port": 8080,
    "unique_id": "179360773359.350522",
    "is_interrupted": false,
    "request": {
      "method": "GET",
      "http_version": "1.1",
      "hostname": "127.0.0.1",
      "uri": "/healthz",
      "headers": {
        "Host": "127.0.0.1:8080",
        "User-Agent": "Wget",
        "Accept": "*/*",
        "Connection": "close"
      }
    },
    "response": {
      "body": "",
      "http_code": 200,
      "headers": {
        "X-Frame-Options": "SAMEORIGIN",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": "default-src 'self' ...",
        "Connection": "close",
        "X-Request-Id": "58fc8e26-3216-410c-b62e-94badf3c38bb",
        "Server": "nginx",
        "Content-Type": "application/json"
      }
    },
    "producer": {
      "modsecurity": "ModSecurity v3.0.17 (Linux)",
      "connector": "ModSecurity-nginx v1.0.4",
      "secrules_engine": "Enabled",
      "components": [
        "OWASP_CRS/4.30.0\""
      ]
    },
    "messages": [
      {
        "message": "Host header is a numeric IP address",
        "details": {
          "match": "Matched \"Operator `Rx' with parameter `(?:^([\\d.]+|\\[[\\da-f:]+\\]|[\\da-f:]+)(:[\\d]+)?$)' against variable `REQUEST_HEADERS:Host' (Value: `127.0.0.1:8080' )",
          "reference": "o0,14o0,9o9,5v28,14",
          "ruleId": "920350",
          "file": "/etc/modsecurity.d/owasp-crs/rules/REQUEST-920-PROTOCOL-ENFORCEMENT.conf",
          "lineNumber": "756",
          "data": "127.0.0.1:8080",
          "severity": "4",
          "ver": "OWASP_CRS/4.30.0",
          "tags": [
            "modsecurity",
            "attack-protocol",
            "paranoia-level/1",
            "OWASP_CRS",
            "OWASP_CRS/PROTOCOL-ENFORCEMENT"
          ]
        }
      }
    ]
  }
}
```

---

### 1.3. Phân biệt bản chất: Audit Log vs. Access Log

| Tiêu chí so sánh | Nginx Access Log | ModSecurity Audit Log |
|---|---|---|
| **Nguồn gốc phát sinh** | Nginx HTTP Core Module | ModSecurity WAF Engine |
| **Cấu hình kích hoạt** | Chỉ thị `access_log /dev/stdout honeypot_json;` | Chỉ thị `SecAuditLog /dev/stdout` & `SecAuditLogFormat JSON` |
| **Cấu trúc JSON** | **JSON phẳng:** Khóa gốc gồm `time`, `request_id`, `remote_addr`, `method`, `uri`, `status`, `bytes`, `agent`. | **JSON lồng:** Khóa gốc là `transaction`, bên trong có `producer`, `messages`, `ruleId`, `match`, `severity`, `tags`. |
| **Bản chất nghiệp vụ** | Ghi nhận lưu lượng HTTP thông thường | Ghi nhận chi tiết vi phạm luật an ninh mạng và phân tích mối đe dọa |
| **Vị trí tệp tin** | Không tạo tệp riêng; xuất thẳng qua `stdout` | Không tạo tệp riêng; xuất thẳng qua `stdout` |

* **Khẳng định đối chiếu:** Bản ghi JSON có khóa gốc `"transaction"` và trường `"producer"` chứa `"ModSecurity v3.0.17"` **100% là do ModSecurity sinh ra**, không phải Nginx access log thông thường. Cả hai luồng log đều hội tụ tại stdout của container và được Docker logging driver thu nạp.

---

## MỤC 2: FILEBEAT — CẤU HÌNH, VOLUME MOUNT VÀ TRẠNG THÁI RUNTIME

### 2.1. Cấu hình thực tế tệp `filebeat.yml` (Đã che thông tin nhạy cảm)
Nguồn: `part_06_SIEM_ALERTING/filebeat/filebeat.yml`

```yaml
filebeat.inputs:
  - type: filestream
    id: suricata-eve
    paths: [/var/log/suricata/eve.json]
    parsers:
      - ndjson:
          target: ""
          add_error_key: true
    fields:
      service.name: suricata
      event.dataset: suricata.eve
    fields_under_root: true
  - type: filestream
    id: cowrie-json
    paths: [/var/lib/cowrie/log/cowrie/cowrie.json]
    parsers:
      - ndjson:
          target: ""
          add_error_key: true
    fields:
      service.name: cowrie
      event.dataset: cowrie.ssh
    fields_under_root: true
    processors:
      - drop_fields:
          fields: [password]
          ignore_missing: true

filebeat.autodiscover:
  providers:
    - type: docker
      host: unix:///var/run/docker.sock
      hints.enabled: false
      templates:
        - condition.or:
            - contains.docker.container.name: honeypot-research
          config:
            - type: filestream
              id: container-${data.docker.container.id}
              prospector.scanner.symlinks: true
              close.on_state_change.removed: false
              parsers:
                - container: ~
              paths:
                - /var/lib/docker/containers/${data.docker.container.id}/*.log

processors:
  - add_host_metadata: ~
  - add_docker_metadata:
      host: unix:///var/run/docker.sock

setup.kibana.host: http://kibana:5601
output.elasticsearch:
  hosts: [http://elasticsearch:9200]
  index: honeypot-filebeat-%{+yyyy.MM.dd}
setup.template.name: honeypot-filebeat
setup.template.pattern: honeypot-filebeat-*
```

### 2.2. Volume Mounts khai báo trong `compose.yaml` cho Filebeat
```yaml
    volumes:
      - ../part_06_SIEM_ALERTING/filebeat/filebeat.yml:/usr/share/filebeat/filebeat.yml:ro
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - /var/lib/docker/containers:/var/lib/docker/containers:ro
      - suricata_logs:/var/log/suricata:ro
      - cowrie_state:/var/lib/cowrie:ro
      - filebeat_data:/usr/share/filebeat/data
```

### 2.3. Cơ chế thu thập dữ liệu nhật ký
1. **Docker Autodiscover & Container Logs:** Filebeat kết nối qua socket `/var/run/docker.sock`, lắng nghe các sự kiện vòng đời container và tự động quét các tệp `*.log` trong thư mục `/var/lib/docker/containers/<container_id>/`.
2. **Suricata EVE Log:** Đọc tệp `/var/log/suricata/eve.json` thông qua named volume `suricata_logs`.
3. **Cowrie SSH Log:** Đọc tệp `/var/lib/cowrie/log/cowrie/cowrie.json` thông qua named volume `cowrie_state`, tự động lọc bỏ trường mật khẩu (`drop_fields: [password]`).
4. **ModSecurity Audit Log:** Được thu thập gián tiếp qua cơ chế **Docker Autodiscover** (do ModSecurity ghi vào `stdout`, Docker lưu vào file log container `*.log`).

> **XÁC MINH TRẠNG THÁI RUNTIME (BẮT BUỘC):**  
> Dịch vụ `filebeat` hiện tại là **`NOT RUNNING`**. Service này thuộc profile `siem` và không được khởi động trong phiên chạy tối ưu hóa RAM hiện tại. Hệ thống **không** tuyên bố Filebeat đang hoạt động thu thập log ở thời điểm này khi profile chưa được nạp.

---

## MỤC 3: WINDOWS FIREWALL — QUY TẮC HIỆU LỰC VÀ BẢO VỆ CỔNG

### 3.1. Danh sách toàn bộ quy tắc Inbound hiệu lực liên quan đến TCP 8080 và 8180

| Tên quy tắc (Name) | Tên hiển thị (DisplayName) | Cổng cục bộ | Giao thức | Hành động (Action) | Profile | Địa chỉ nguồn cho phép (RemoteAddress) |
|---|---|:---:|:---:|:---:|:---:|---|
| `Honeypot-LAN-Web-8080` | Honeypot LAN Web TCP 8080 | `8080` | `TCP` | **`Allow`** | `Any` | **`LocalSubnet`** (Chỉ thiết bị cùng mạng con LAN) |

* **Kiểm tra riêng cho cổng 8180 (Keycloak):**
  * Trong danh sách quy tắc tường lửa Inbound (cả Allow và Block), **hoàn toàn không có quy tắc nào khớp với LocalPort 8180**.
* **Kiểm tra quy tắc Block của tiến trình Docker Backend:**
  * `TCP Query User{4786BEA1...com.docker.backend.exe}`: Hành động **`Block`**, áp dụng trên profile **`Public`**.
* **Phân tích khách quan (không suy diễn):**
  * Cổng 8080 có quy tắc Allow rõ ràng với ràng buộc RemoteAddress cứng là `LocalSubnet`.
  * Cổng 8180 không có quy tắc Allow mở cổng ra mạng LAN. Docker Backend có quy tắc Block trên profile Public.

### 3.2. Hướng dẫn thực nghiệm kiểm tra cổng 8180 từ máy khác cùng mạng LAN
Để kiểm chứng thực tế cổng 8180 có bị chặn từ bên ngoài hay không mà không dựa vào suy đoán lý thuyết:
1. Xác định địa chỉ IPv4 LAN của máy chủ Honeypot (ví dụ: `192.168.1.50`).
2. Từ một máy tính/thiết bị khác nằm trong cùng mạng Wi-Fi/LAN, mở Terminal/PowerShell và chạy:
   * **Qua PowerShell:**
     ```powershell
     Test-NetConnection -ComputerName <IP_LAN_MAY_HONEYPOT> -Port 8180
     ```
     *Nếu bị chặn, kết quả sẽ là:* `TcpTestSucceeded : False`.
   * **Qua curl:**
     ```bash
     curl -I --connect-timeout 5 http://<IP_LAN_MAY_HONEYPOT>:8180/
     ```
     *Nếu bị chặn, lệnh sẽ trả về lỗi:* `Connection timed out` hoặc `Connection refused`.

---

## MỤC 4: BẢNG ĐỊNH TUYẾN KERNEL & ĐỐI CHIẾU ENETUNREACH

### 4.1. Bảng định tuyến thực tế `/proc/net/route` trong container

#### A. Trong container `part2-web` (Web Honeypot):
```text
Iface    Destination    Gateway     Flags    RefCnt    Use    Metric    Mask        MTU
eth0     000013AC       00000000    0001     0         0      0         0000FFFF    0
```
* **Phân tích kỹ thuật:**
  * `eth0`: Kết nối duy nhất vào mạng ảo Docker `honeypot-research_lure`.
  * `Destination: 000013AC`: Biểu diễn Hex little-endian của IP `172.19.0.0` (dải subnet `172.19.0.0/16`).
  * `Gateway: 00000000`: Giao tiếp trực tiếp nội bộ dải mạng, không thông qua Gateway.
  * **Đặc điểm trọng yếu:** Bảng định tuyến **hoàn toàn không có tuyến mặc định (Default Route `0.0.0.0` với Gateway)**. Container không có bất kỳ cấu hình định tuyến nào để chuyển tiếp gói tin ra ngoài subnet `172.19.0.0/16`.

#### B. Trong container `part2-forwarder`:
```text
Iface    Destination    Gateway     Flags    RefCnt    Use    Metric    Mask        MTU
eth0     000013AC       00000000    0001     0         0      0         0000FFFF    0
eth1     000014AC       00000000    0001     0         0      0         0000FFFF    0
```
* `eth0`: Dải `172.19.0.0/16` (mạng `lure`).
* `eth1`: Dải `172.20.0.0/16` (mạng `control`).
* Không có tuyến định tuyến nào tới dải `172.22.0.0/16` (mạng `data` chứa PostgreSQL).

---

### 4.2. Đối chiếu với kết quả socket probe thực nghiệm

| Phép thử socket TCP trực tiếp | Địa chỉ IP : Port đích | Tuyến định tuyến tương ứng | Kết quả đo thực tế |
|---|---|---|---|
| Từ `part2-web` tới PostgreSQL | `172.22.0.2:5432` | Không có trong `/proc/net/route` | **`OSError [ENETUNREACH/101]: Network is unreachable`** |
| Từ `part2-web` tới Redis | `172.20.0.2:6379` | Không có trong `/proc/net/route` | **`OSError [ENETUNREACH/101]: Network is unreachable`** |
| Từ `part2-web` tới Part3 API | `172.20.0.3:8090` | Không có trong `/proc/net/route` | **`OSError [ENETUNREACH/101]: Network is unreachable`** |
| Từ `part2-forwarder` tới PostgreSQL | `172.22.0.2:5432` | Không có trong `/proc/net/route` | **`OSError [ENETUNREACH/101]: Network is unreachable`** |

> **KẾT LUẬN KHOA HỌC:**  
> Kết quả đo `ENETUNREACH` được chứng minh và giải thích hoàn toàn bởi bảng định tuyến kernel của container.  
> **Không kết luận "cách ly tuyệt đối"**, mà kết luận chính xác theo chuẩn học thuật:  
> *"Trong phạm vi cấu hình bảng định tuyến và không gian mạng container hiện tại, Web Honeypot không có tuyến đường mạng (routing path) tới các dải IP nội bộ của cơ sở dữ liệu backend và hệ thống điều phối, ngăn chặn hiệu quả nguy cơ tấn công di chuyển ngang (Lateral Movement) ở tầng IP."*

---

## MỤC 5: DANH MỤC CÁC TỆP BẰNG CHỨNG GỐC TRONG TỆP NÉN ZIP

Toàn bộ các tệp dữ liệu thô được đóng gói nguyên trạng vào [`final_architecture_evidence_20261102.zip`](file:///d:/A/A_5chai/honey_pot/final_architecture_evidence_20261102.zip):
1. `01_MODSECURITY_AUDIT_VS_ACCESS_LOGS.txt`: Toàn văn các dòng cấu hình ModSecurity, Nginx location và mẫu bản ghi JSON thực tế.
2. `02_FILEBEAT_CONFIG_AND_VOLUME_MOUNTS.txt`: Toàn văn tệp cấu hình `filebeat.yml` (đã che credential) và phân tích 4 cơ chế log.
3. `02B_COMPOSE_FILEBEAT_SERVICE.txt`: Trích xuất định nghĩa dịch vụ `filebeat` và các volume mounts từ `compose.yaml`.
4. `03_WINDOWS_FIREWALL_EVIDENCE.txt`: Toàn bộ các quy tắc Inbound liên quan đến cổng 8080, 8180, quy tắc của Docker và thông số profile tường lửa.
5. `04_ROUTING_TABLE_EVIDENCE.txt`: Bảng định tuyến chi tiết `/proc/net/route` từ `part2-web` và `part2-forwarder`.
6. `05_CONTAINER_RUNTIME_SUMMARY.json`: Tệp JSON chuẩn mực 17 container (đã khắc phục hoàn toàn lỗi tuần tự hóa mảng).
7. `06_CONTAINER_SOCKET_PROBES.txt`: Kết quả thăm dò socket TCP qua cả DNS và IP trực tiếp.
8. `07_DOCKER_NETWORK_INSPECT.txt`: Kết quả lệnh `docker network inspect` cho toàn bộ 7 phân vùng mạng Docker.
9. `SUMMARY_FINAL_EVIDENCE.md`: Báo cáo tổng hợp đối chiếu học thuật.

