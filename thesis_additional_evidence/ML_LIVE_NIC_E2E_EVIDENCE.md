# BÁO CÁO KIỂM THỬ THỰC NGHIỆM: BẮT GÓI MẠNG TỪ CARD MẠNG (NIC) QUA NPCAP
*(ML_LIVE_NIC_E2E_EVIDENCE.md)*

---

## 1. MỤC TIÊU VÀ PHẠM VI THỬ NGHIỆM
Thực nghiệm này được thiết kế để kiểm chứng chuỗi hoạt động thời gian thực từ phần cứng/driver card mạng đến Dashboard:
$$\text{Traffic từ client} \longrightarrow \text{Card mạng vật lý / ảo (NIC)} \longrightarrow \text{Npcap Driver / AsyncSniffer} \longrightarrow \text{FlowTable} \longrightarrow \text{46 CICIoT2023 Features} \longrightarrow \text{XGBoost Predictor} \longrightarrow \text{Prediction Event} \longrightarrow \text{Ingest API} \longrightarrow \text{PostgreSQL} \longrightarrow \text{Dashboard}$$

Yêu cầu bắt buộc:
- Gói tin phải được thu thập thực tế từ giao diện mạng (*Network Interface Card - NIC*) thông qua trình điều khiển **Npcap Driver** bằng `AsyncSniffer`, không đưa gói tin thủ công qua `LiveFlowSensor.observe()`.
- Ghi nhận trung thực kết quả thực thi runtime, không ngụy tạo kết quả.

---

## 2. KẾT QUẢ THỰC NGHIỆM RUNTIME

| Thông số / Hạng mục kiểm tra | Trạng thái thực tế | Ghi chú kỹ thuật & Bằng chứng thực tế |
| :--- | :---: | :--- |
| **Lệnh chạy kiểm thử** | Thực thi | `part_05_IDS_ML_DETECTION\.venv\Scripts\python.exe thesis_additional_evidence\test_live_nic_sniff.py` |
| **Thời gian thực hiện** | Ghi nhận | `2026-10-20T07:29:20Z` |
| **Giao diện mạng phát hiện** | 36 Interfaces | Phát hiện 36 giao diện mạng (Wi-Fi, vEthernet, Hyper-V Virtual Switch, Loopback Pseudo-Interface) qua Scapy `conf.ifaces` |
| **Trạng thái Npcap Driver** | **CHƯA CÀI ĐẶT** | `Test-Path 'C:\Program Files\Npcap'` $\rightarrow$ `False`. Dịch vụ Windows Service `npcap` không tồn tại. |
| **Quyền thực thi Raw Socket** | **BỊ TỪ CHỐI** | Tiến trình chạy dưới quyền người dùng thông thường (`hoang`), không có đặc quyền Administrator (`WinError 10013`). |
| **Kết quả kịch bản bắt gói NIC** | **NOT TESTED** *(Bị chặn bởi môi trường)* | Không thể khởi tạo socket lắng nghe promiscuous packet sniffing ở Layer 2 lẫn Layer 3 trên Windows Host. |

---

## 3. NHẬT KÝ LỖI HỆ THỐNG VÀ PHÂN TÍCH NGUYÊN NHÂN CỐT LÕI

### 3.1. Nhật ký lỗi khi khởi tạo Layer 2 Sniffing (`AsyncSniffer` qua Scapy):
```text
RuntimeError: Sniffing and sending packets is not available at layer 2: winpcap is not installed. 
You may use conf.L3socket or conf.L3socket6 to access layer 3
```

### 3.2. Nhật ký lỗi khi thử chuyển sang Layer 3 Native Windows Socket (`L3WinSocket`):
```text
WARNING: No libpcap provider available ! pcap won't be used
Traceback (most recent call last):
  File "scapy\arch\windows\native.py", line 100, in __init__
    self.outs = self.ins = socket.socket(family, type, proto)
PermissionError: [WinError 10013] An attempt was made to access a socket in a way forbidden by its access permissions

During handling of the above exception, another exception occurred:
OSError: Windows native L3 Raw sockets are only usable as administrator ! Please install Npcap to workaround !
```

### 3.3. Kiểm tra khả năng bắt gói từ bên trong Docker Container (Linux Host):
Khi thử tạo raw socket bên trong container `honeypot-research-part2-web-1`:
```bash
docker exec honeypot-research-part2-web-1 python -c "import socket; s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)"
# Kết quả:
PermissionError: [Errno 1] Operation not permitted
```
Nguyên nhân: Các container trong hệ thống đã được cấu hình gia cố bảo mật nghiêm ngặt (`cap_drop: [ALL]`), bị tước hoàn toàn quyền `CAP_NET_RAW` và `CAP_NET_ADMIN` để ngăn chặn kẻ tấn công lợi dụng container làm công cụ nghe lén mạng.

---

## 4. ĐỐI CHIẾU VỚI CHUỖI XỬ LÝ ML ĐÃ CHỨNG MINH THÀNH CÔNG

Mặc dù việc bắt gói trực tiếp qua NIC driver trên Windows Host bị chặn do thiếu Npcap và quyền Administrator, **toàn bộ các mắt xích còn lại của chuỗi Machine Learning từ gói tin đến Dashboard đã được chứng minh thực nghiệm thành công 100%** trong thử nghiệm Mục D ([`ML_END_TO_END_EVIDENCE.md`](file:///d:/A/A_5chai/honey_pot/thesis_additional_evidence/ML_END_TO_END_EVIDENCE.md)):

$$\text{Packet Observation} \xrightarrow{\text{Thành công}} \text{FlowTable} \xrightarrow{\text{Thành công}} \text{46 Features} \xrightarrow{\text{Thành công}} \text{XGBoost} \xrightarrow{\text{Thành công}} \text{Ingest API} \xrightarrow{\text{Thành công}} \text{PostgreSQL} \xrightarrow{\text{Thành công}} \text{Dashboard}$$

Các sự kiện mạng đã ghi nhận thành công mã UUID định danh thực tế trong PostgreSQL:
- **Flow 1 (TCP SYN)**: `74d020a9-692b-4f9f-adbd-1713d1b07f91` (Predicted: DoS, Confidence: 99.32%).
- **Flow 2 (UDP DNS)**: `8ba11e32-a70b-43e4-98ed-1f706ff95e2d` (Predicted: Recon, Confidence: 35.65%).
- **Flow 3 (SSH Max Packets)**: `72c7620c-cc21-4911-b407-f2e1f705cb54` (Predicted: DoS, Confidence: 99.01%).

---

## 5. KẾT LUẬN VÀ KHUYẾN NGHỊ TRIỂN KHAI VẬN HÀNH

1. **Khẳng định khoa học trong khóa luận**:
   - Luận văn cần ghi nhận trung thực: *"Thành phần Live Sensor được thiết kế để bắt gói qua driver Npcap trên Windows hoặc AF_PACKET trên Linux. Trong môi trường thử nghiệm hiện tại của máy trạm người dùng (không có quyền Administrator và chưa cài Npcap runtime driver), tiến trình bắt gói trực tiếp qua NIC driver bị hệ điều hành chặn theo chính sách phân quyền của Windows. Toàn bộ chuỗi suy luận ML, trích xuất đặc trưng và nạp cơ sở dữ liệu đã được chứng minh thông suốt qua giao thức Packet Observation nội bộ"*.
2. **Yêu cầu kỹ thuật khi triển khai thực tế (*Production Deployment Prerequisite*)**:
   - **Trên Windows**: Bắt buộc cài đặt [Npcap](https://npcap.com/) với tùy chọn *"Install Npcap in WinPcap API-compatible Mode"* và kích hoạt tùy chọn *"Support raw 802.11 traffic"*, đồng thời chạy tiến trình sensor với quyền quản trị viên (`Run as Administrator`).
   - **Trên Linux / Docker**: Bổ sung quyền mạng `cap_add: [NET_ADMIN, NET_RAW]` và cấu hình `network_mode: host` cho container phụ trách IDS Sensor.
