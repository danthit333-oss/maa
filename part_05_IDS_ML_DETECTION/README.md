# Part 05 — IDS và ML Detection

Part 5 chuẩn hóa log Suricata EVE và Zeek `conn.log`, gửi về Part 3, đồng thời tích hợp có kiểm soát với XGBoost của Part 1.

## Nguyên tắc quan trọng

Model Part 1 học 46 feature CICIoT2023. Zeek `conn.log` và Suricata `flow` chỉ có một phần các feature đó; đặc biệt không đủ phân bố packet size, IAT, covariance và flag statistics theo đúng pipeline gốc. Part 5 vì vậy:

- dùng rule Suricata cho SQLi, XSS, traversal, XXE, RFI, upload, command injection, brute-force và IDOR;
- lưu Zeek/Suricata flow làm network telemetry;
- chỉ gọi XGBoost khi sensor cung cấp object `ciciot_features` đủ đúng 46 giá trị;
- từ chối vector thiếu, thừa, không phải số hoặc chứa NaN/infinity;
- không tự điền `0` cho feature còn thiếu.

## Chạy collector

```powershell
cd part_05_IDS_ML_DETECTION
uv sync

$env:PART5_INGEST_API_KEY = "sensor-key-cua-part-3"
uv run python -m ids_bridge.collector C:\logs\suricata\eve.json --type suricata
```

Zeek:

```powershell
uv run python -m ids_bridge.collector C:\logs\zeek\conn.log --type zeek
```

Khi đã chạy lại Part 1 để sinh artifact:

```powershell
$env:PART5_MODEL_MANIFEST = "..\part_01_AI_ML\artifacts\manifest.json"
uv run python -m ids_bridge.collector C:\logs\sensor.json --type suricata
```

## Chạy Suricata và XGBoost trên traffic live của Windows

Suricata EVE chỉ có thống kê flow tổng quát, không có đủ packet size, IAT và TCP flag của từng packet để tái tạo 46 feature CICIoT2023. Part 5 vì vậy có thêm `ids_bridge.live_sensor`: Scapy dùng Npcap quan sát packet trên cùng interface với Suricata, gom flow hai chiều, tạo đủ vector 46 feature theo đúng thứ tự manifest và gọi trực tiếp model `xgboost_original`.

Mở PowerShell bằng **Run as administrator**. Liệt kê interface:

```powershell
cd part_05_IDS_ML_DETECTION
$env:UV_CACHE_DIR = (Resolve-Path "..\.uv-cache").Path
uv sync
uv run --no-sync python -m ids_bridge.live_sensor --list-interfaces
```

Chạy cả Suricata Windows và XGBoost live cho LAN Honeypot:

```powershell
.\run-windows-live.ps1 -Interface "Ethernet"
```

Mặc định capture filter là `tcp and (port 8080 or port 2222)`. Cổng `8080` là LAN edge chỉ phục vụ Web Honeypot; control plane vẫn ở loopback `8088` và không được đưa vào inference. EVE forwarder chỉ chuyển `alert` và `anomaly`, không chuyển mọi flow nền.

Khi Honeypot được publish trên card mạng thật:

```powershell
.\run-windows-live.ps1 -Interface "Ethernet"
```

Có thể giới hạn thêm theo IP của Honeypot:

```powershell
.\run-windows-live.ps1 -Interface "Ethernet" -CaptureFilter "tcp and host 192.0.2.10 and (port 8080 or port 2222)"
```

Script thêm thư mục Npcap vào `PATH` chỉ trong tiến trình hiện tại, chạy Suricata và EVE forwarder ở nền, giữ AI sensor ở foreground, rồi tự dừng cả ba khi nhấn `Ctrl+C`. Không có traffic kiểm thử nào được tự sinh.

Sensor gửi event qua ingest gateway `http://127.0.0.1:8090`; cổng này chỉ bind loopback, chỉ nhận `POST /api/v1/events` và nằm ngoài capture filter. Part 3 vẫn ở mạng Docker nội bộ, còn request ingest không bị sensor bắt lại.

Dashboard chính hiển thị:

- số flow mạng từ Suricata và Npcap;
- cảnh báo rule của Suricata;
- số flow đã chạy đủ 46 feature qua XGBoost;
- số cảnh báo AI và confidence trung bình;
- phân bố 7 lớp và giao thức mạng;
- chi tiết probability, packet count, flow key và vector feature của từng event.

Lưu ý mô hình chỉ đáng tin cậy trong phạm vi phân bố CICIoT2023. Sensor gắn `feature_profile=ciciot2023-live-pcap-v1` vào từng event để có thể phân biệt dữ liệu live với CSV huấn luyện và phục vụ hiệu chỉnh/retrain sau này.

## Cấu hình IDS

- `config/suricata/eve-output.yaml`: EVE JSON output.
- `config/suricata/honeypot.rules`: 10 rule local detection-only.
- `config/zeek/local.zeek`: JSON logs và Community ID.

## Nguồn tham khảo

- Suricata EVE JSON: <https://docs.suricata.io/en/suricata-8.0.0/output/eve/eve-json-output.html>
- Zeek conn.log: <https://docs.zeek.org/en/current/reference/logs/conn.html>
- MITRE ATT&CK: <https://attack.mitre.org/techniques/>
- T-Pot: <https://github.com/telekom-security/tpotce>
