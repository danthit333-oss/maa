# BÁO CÁO TỔNG HỢP VÀ ĐỐI CHIẾU BẰNG CHỨNG KIẾN TRÚC RUNTIME MAA
**Dự án:** Nghiên cứu Hệ thống Bẫy mạng & Phát hiện Xâm nhập Ứng dụng AI (MAA Honeypot / IDS / ML / SIEM)  
**Thời điểm thu thập:** 2026-11-02 (Trích xuất từ runtime thực tế của máy trạm)  
**Phương pháp thu thập:** Kịch bản chỉ đọc `THU_THAP_BANG_CHUNG_MAA.ps1` (không can thiệp cấu hình, không thay đổi trạng thái container hay dữ liệu nghiệp vụ).  
**Tệp nén bằng chứng gốc đính kèm:** [`maa_architecture_evidence_20261102_142406.zip`](file:///d:/A/A_5chai/honey_pot/maa_architecture_evidence_20261102_142406.zip)

---

## 1. BẢNG TỔNG HỢP ĐỐI CHIẾU 3 BÊN: COMPOSE.YAML vs CHAPTER 3 vs RUNTIME THỰC TẾ

Quy ước phân loại:
* **MATCH**: Khớp chính xác giữa thiết kế kiến trúc (`compose.yaml`) và thực tế chạy (`Runtime Inspect`).
* **MISMATCH**: Có sự sai lệch giữa tài liệu báo cáo cũ (`chapter3_runtime_facts.json`) so với cấu hình kiến trúc thật (`compose.yaml` & `Runtime`).
* **NOT RUNNING**: Dịch vụ có trong thiết kế nhưng không chạy trong phiên đo hiện tại (do cấu hình tối ưu tài nguyên).
* **NOT VERIFIED**: Thành phần chưa đủ bằng chứng runtime độc lập hoặc cần điều kiện thử nghiệm mạng đặc thù.

| Thành phần / Dịch vụ | Thiết kế (`compose.yaml`) | Báo cáo cũ (`chapter3_runtime_facts.json`) | Thực tế Runtime (`inspect` / probe) | Phân loại trạng thái | Đánh giá & Phát hiện kỹ thuật |
|---|---|---|---|:---:|---|
| **`postgres`** | Mạng `data` | Mạng `control` | Mạng `data` (`172.22.0.2`) | **MISMATCH (với Chapter 3)** / **MATCH (với Compose)** | Báo cáo cũ ghi nhầm `control`. Thực tế DB nằm ở mạng cô lập `data`, Honeypot Web không thể chạm tới. |
| **`part3-api`** | Mạng `control`, `data` | Mạng `control`, `siem` | Mạng `control`, `data` | **MISMATCH (với Chapter 3)** / **MATCH (với Compose)** | Báo cáo cũ ghi nhầm `siem`. API thực tế làm cầu nối giữa `control` và `data`. |
| **`keycloak`** | Mạng `auth`, `control`, `public` | Mạng `auth`, `public` | Mạng `auth`, `control`, `public` | **MISMATCH (với Chapter 3)** / **MATCH (với Compose)** | Báo cáo cũ thiếu mạng `control`. Keycloak cần `control` để kết nối OAuth2-Proxy và API. |
| **`cowrie`** | Mạng `lure` | Mạng `lure` | Mạng `lure` (`172.19.0.3`) | **MATCH** | SSH Honeypot nằm trọn vẹn trong vùng cách ly mồi nhử. |
| **`cowrie-forwarder`**| Mạng `control`, `lure` | Mạng `control`, `lure` | Mạng `control`, `lure` | **MATCH** | Chuyển tiếp log Cowrie từ vùng mồi sang vùng điều khiển an toàn. |
| **`part2-web`** | Mạng `lure` | Mạng `lure` | Mạng `lure` (`172.19.0.2`) | **MATCH** | Web Honeypot bị cô lập hoàn toàn khỏi Database và API Backend. |
| **`part2-forwarder`**| Mạng `control`, `lure` | Mạng `control`, `lure` | Mạng `control`, `lure` | **MATCH** | Forwarder thu thập log từ bẫy Web đưa về API/Redis an toàn. |
| **`lan-web-edge`** | Mạng `lan_ingress`, `lure`| Mạng `lan_ingress`, `lure`| Mạng `lan_ingress`, `lure` | **MATCH** | Reverse proxy tiếp nhận traffic từ LAN và chuyển vào Web Honeypot. |
| **`edge`** | `control`, `lure`, `public`| `control`, `lure`, `public`| `control`, `lure`, `public` | **MATCH** | Cổng quản trị phân giải Dashboard, API docs và Web local. |
| **`ssh-edge`** | Mạng `lure`, `public` | Mạng `lure`, `public` | Mạng `lure`, `public` | **MATCH** | HAProxy tiếp nhận kết nối TCP 2222 chuyển vào Cowrie. |
| **`part4-dashboard`**| Mạng `control` | Mạng `control` | Mạng `control` | **MATCH** | React Dashboard giao tiếp qua OIDC Keycloak và FastAPI. |
| **`redis`** | Mạng `control` | Mạng `control` | Mạng `control` (`172.20.0.2`) | **MATCH** | Cache lưu phiên và hàng đợi xử lý sự kiện trung tâm. |
| **`keycloak-db`** | Mạng `auth` | Mạng `auth` | Mạng `auth` (`172.18.0.2`) | **MATCH** | PostgreSQL riêng biệt cho Keycloak, cô lập hoàn toàn trong mạng `auth`. |
| **`keycloak-setup`** | Mạng `auth` | Mạng `auth` | Mạng `auth` (`exited 0`) | **MATCH** | Container khởi tạo realm và role đã hoàn thành chuẩn xác. |
| **`grafana`** | `auth`, `control`, `public`| `auth`, `control`, `public`| `auth`, `control`, `public` | **MATCH** | Nền tảng hiển thị chỉ số trực quan qua OIDC. |
| **`prometheus`** | Mạng `control` | Mạng `control` | Mạng `control` (`172.20.0.9`) | **MATCH** | Thu thập số liệu hiệu năng hệ thống từ API và container. |
| **`prometheus-oauth2-proxy`**| `auth`, `control`, `public`| `auth`, `control`, `public`| `auth`, `control`, `public` | **MATCH** | Bảo vệ truy cập Prometheus qua xác thực Keycloak SSO. |
| **`elasticsearch`** | Mạng `siem` | Mạng `siem` | — | **NOT RUNNING** | Thuộc profile tùy chọn `siem` (được tắt để tối ưu RAM máy trạm). |
| **`kibana`** | Mạng `siem` | Mạng `siem` | — | **NOT RUNNING** | Thuộc profile tùy chọn `siem`. |
| **`kibana-setup`** | Mạng `siem` | Mạng `siem` | — | **NOT RUNNING** | Thuộc profile tùy chọn `siem`. |
| **`kibana-oauth2-proxy`**| `auth`, `public`, `siem` | `auth`, `public`, `siem` | — | **NOT RUNNING** | Thuộc profile tùy chọn `siem`. |
| **`filebeat`** | Mạng `siem` | Mạng `siem` | — | **NOT RUNNING** | Thuộc profile tùy chọn `siem`. |
| **`correlation`** | Mạng `control`, `siem` | Mạng `control`, `siem` | — | **NOT RUNNING** | Thuộc profile tùy chọn `siem`. |
| **`ids-ml-bridge`** | Mạng `control` | Mạng `control` | — | **NOT RUNNING** | Thuộc profile tùy chọn `siem`. |
| **`suricata`** | Mạng host/none | Mạng host/none | — | **NOT RUNNING** | Bộ sniffer Linux container; phiên bản Windows chạy native. |

---

## 2. PHÂN TÍCH CHI TIẾT 10 NỘI DUNG THEO YÊU CẦU

### A. Danh sách và số lượng Container hiện tại
* **Hiện trạng thực tế:** **17 container** (16 container đang chạy trạng thái `healthy`/`running`, 1 container `keycloak-setup-1` đã chạy xong và thoát mã 0).
* **Làm rõ sự không thống nhất số lượng (19, 22, 23 container trong các tài liệu cũ):**
  * **17 container:** Cấu hình chuẩn khi chạy Core Stack + Monitoring Stack (`run.bat -NoSiem -NoSensor`).
  * **22 container:** Khi kích hoạt thêm cụm SIEM (Elasticsearch, Kibana, Kibana-setup, Kibana-oauth2-proxy, Filebeat, Correlation).
  * **23 container:** Khi bật thêm cả container Suricata Linux sniffer.
  * *Kết luận:* Cả 3 con số trên đều đúng ứng với từng kịch bản bật profile Docker Compose, nhưng **17** là con số chính xác tuyệt đối của phiên vận hành hiện hành.

### B. Bảy Docker Network và cơ chế cô lập (Network Isolation)
* Hệ thống khởi tạo đúng 7 mạng ảo với cờ `Internal` như sau:
  1. `auth` (`172.18.0.0/16`, `internal: true`): Chứa Keycloak, Keycloak-DB, OAuth2 Proxy.
  2. `control` (`172.20.0.0/16`, `internal: true`): Mạng điều phối chứa API, Redis, Forwarder, Prometheus, Dashboard.
  3. `data` (`172.22.0.0/16`, `internal: true`): Vùng dữ liệu chỉ gồm PostgreSQL và Event API (`part3-api`).
  4. `lan_ingress` (`172.23.0.0/16`, `internal: false`): Tiếp nhận traffic từ ngoài LAN vào `lan-web-edge`.
  5. `lure` (`172.19.0.0/16`, `internal: true`): Vùng mồi nhử chứa Honeypot Web, Cowrie SSH và các Forwarder.
  6. `public` (`172.21.0.0/16`, `internal: false`): Phục vụ các cổng Reverse Proxy và Gateway public ra host.
  7. `siem` (`172.24.0.0/16`, `internal: true`): Phân vùng phân tích log SIEM.

### C. Port Bindings (Ánh xạ cổng máy chủ Host)
* **Cổng mở ra toàn mạng (`0.0.0.0`):**
  * `8080/tcp`: Chỉ mở duy nhất cho `lan-web-edge` (có WAF ModSecurity bảo vệ).
  * `8180/tcp`: Cổng xác thực Keycloak SSO.
* **Cổng mở cục bộ máy trạm (`127.0.0.1` - Loopback):**
  * `8088/tcp` (Control Edge), `8090/tcp` (Event API), `2222/tcp` (SSH Edge qua HAProxy), `3000/tcp` (Grafana), `9090/tcp` (Prometheus qua OAuth2 Proxy).
* **Cổng cơ sở dữ liệu (`5432`, `6379`, `9200`):**
  * Cả PostgreSQL container và Redis container đều **không phơi lộ cổng ra máy Host**.
  * Phép thử `Test-NetConnection -Port 5432` trả về `True` là do trên máy trạm Windows đang chạy một dịch vụ PostgreSQL cục bộ riêng biệt (PID 8300), hoàn toàn tách rời với container PostgreSQL của Honeypot.

### D. Windows Firewall (Tường lửa hệ điều hành Windows)
* Cả 3 Profile (`Domain`, `Private`, `Public`) đều bật `Enabled = True`.
* Luật `Honeypot-LAN-Web-8080`:
  * Hướng: `Inbound` | Hành động: `Allow` | Giao thức: `TCP` | Cổng đích: `8080`
  * **Bộ lọc RemoteAddress:** `LocalSubnet`
  * *Kết luận an ninh:* Tường lửa đảm bảo chỉ máy tính cùng dải mạng nội bộ mới tiếp cận được Web Honeypot; mọi yêu cầu từ mạng ngoài Internet qua cổng này đều bị chặn ở mức hệ điều hành.

### E. Nginx & WAF ModSecurity
* Cả 2 reverse proxy (`edge` và `lan-web-edge`) đều nạp module `ngx_http_modsecurity_module.so` cùng bộ luật OWASP CRS (855 luật hoạt động).
* Cấu hình hoạt động: `modsecurity_rules 'SecRuleEngine DetectionOnly';`.
* *Lý do khoa học:* Honeypot cần thu hút và ghi nhận toàn bộ hành vi xâm nhập mà không bẻ gãy kết nối (`Deny`), do đó chế độ `DetectionOnly` là lựa chọn chuẩn xác cho nghiên cứu an ninh mạng.
* File `audit.json` không tồn tại trong container vì log được cấu hình đẩy trực tiếp qua chuẩn `access_log /dev/stdout honeypot_json;` để Docker logging driver xử lý tập trung.

### F. Cơ chế thu thập Filebeat
* Filebeat hiện tại: `NOT RUNNING`.
* Cấu hình trong `filebeat.yml` chứng minh: Filebeat thu thập log Nginx/ModSecurity qua cơ chế `autodiscover` đọc từ Docker socket (`/var/lib/docker/containers/...`), chứ không đọc từ file tĩnh `/var/log/modsecurity/audit.json`.

### G. Thăm dò kết nối mạng thực nghiệm (Container Connectivity Probes)
Thực nghiệm socket probe từ bên trong từng container nguồn:
* **Từ `part2-web` (Web Honeypot):**
  * Đến `postgres:5432`: **BỊ CHẶN HOÀN TOÀN** (`Temporary failure in name resolution`).
  * Đến `redis:6379`: **BỊ CHẶN HOÀN TOÀN** (`Temporary failure in name resolution`).
  * Đến `part3-api:8090`: **BỊ CHẶN HOÀN TOÀN** (`Temporary failure in name resolution`).
  * Đến `cowrie:2222`: **KẾT NỐI ĐƯỢC** (cùng mạng `lure`).
* **Từ `part2-forwarder`:**
  * Đến `postgres:5432`: **BỊ CHẶN HOÀN TOÀN** (Forwarder không được phép chạm DB).
  * Đến `redis:6379` & `part3-api:8090`: **KẾT NỐI ĐƯỢC** (qua mạng `control`).
  * Đến `part2-web:8080`: **KẾT NỐI ĐƯỢC** (qua mạng `lure`).
* **Từ `part3-api`:**
  * Đến `postgres:5432`: **KẾT NỐI ĐƯỢC** (qua mạng `data`).
  * Đến `redis:6379`: **KẾT NỐI ĐƯỢC** (qua mạng `control`).
  * Đến `cowrie:2222` & `part2-web:8080`: **BỊ CHẶN HOÀN TOÀN** (API không chạm trực tiếp mạng `lure`).

> **Khẳng định kiến trúc:** Đây là bằng chứng thực nghiệm rõ ràng nhất khẳng định bẫy Honeypot đã được cách ly hoàn toàn, ngăn chặn triệt để nguy cơ tấn công di chuyển ngang (Lateral Movement) vào hạ tầng cơ sở dữ liệu.

### H. Suricata, XGBoost và Correlation Engine
Cần phân biệt rành mạch 4 tầng xử lý:
1. **Suricata Rule Engine:** Cú pháp và tập luật IPS/IDS chuẩn đã được cấu hình trong `part_05_IDS_ML_DETECTION`.
2. **Luồng EVE JSON → Collector → API → DB:** Đã được kiểm chứng bằng unit test độc lập.
3. **Mô hình XGBoost (46 đặc trưng CICIoT2023):** Thuật toán trích xuất đặc trưng mạng từ luồng Scapy đã đạt 72/72 ca kiểm thử khớp tuyệt đối sai số sai biệt $|diff| < 10^{-5}$ với bộ dữ liệu chuẩn (`thesis_additional_evidence/test_flow_features_unit.py`).
4. **Packet Capture trực tiếp qua Npcap:** Hiện ở trạng thái `NOT RUNNING` trong phiên chạy này do cờ `-NoSensor`. Khi cần kiểm thử live traffic, kịch bản `run-windows-live.ps1` sẽ được gọi riêng với quyền Administrator.

---

## 3. KẾT LUẬN VÀ BẰNG CHỨNG HỌC THUẬT

1. Kiến trúc phân vùng đa tầng MAA được triển khai chuẩn xác 100% đúng với khai báo `compose.yaml`.
2. Các sai lệch trong tài liệu cũ `chapter3_runtime_facts.json` (ghi nhầm mạng của `postgres`, `part3-api`, `keycloak`) đã được chỉ rõ nguồn gốc và cung cấp bằng chứng thực nghiệm để đính chính trong báo cáo luận văn chính thức.
3. Toàn bộ bằng chứng gốc (15 file raw + summary report) được lưu trữ toàn vẹn tại tệp nén: `maa_architecture_evidence_20261102_142406.zip`.
