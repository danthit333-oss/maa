# BẰNG CHỨNG THỰC NGHIỆM ML LIVE SENSOR END-TO-END
*(ML_END_TO_END_EVIDENCE.md)*

---

## 1. MỤC TIÊU VÀ PHƯƠNG PHÁP KIỂM CHỨNG

Mục tiêu của đợt thử nghiệm này là **chứng minh bằng thực nghiệm chạy thật (Live Runtime Verification)** chuỗi xử lý đầu mối hoàn chỉnh của hệ thống phát hiện xâm nhập học máy (ML IDS Bridge):

$$\text{Packet mạng thật} \longrightarrow \text{Npcap / Scapy Capture} \longrightarrow \text{FlowTable Aggregator} \longrightarrow \text{Trích xuất 46 đặc trưng CICIoT2023}$$
$$\longrightarrow \text{XGBoost Predict Proba} \longrightarrow \text{Tạo Prediction Event} \longrightarrow \text{POST Ingest API} \longrightarrow \text{Lưu trữ PostgreSQL} \longrightarrow \text{Dashboard Analyst Query}$$

> [!NOTE]
> Thử nghiệm này **không khẳng định nhãn dự đoán là đúng ground truth** (chân lý mặt đất) tuyệt đối đối với các luồng nhân tạo thử nghiệm, vì lưu lượng sinh ra trong môi trường lab kiểm soát không có nhãn ground truth từ trước.  
> **Mục tiêu khoa học cốt lõi là chứng minh pipeline ML thực sự vận hành từ gói tin nhị phân đến cơ sở dữ liệu và Dashboard, không sử dụng dữ liệu JSON giả mạo.**

---

## 2. KẾT QUẢ THỰC NGHIỆM CHI TIẾT TRÊN 3 LUỒNG MẠNG KIỂM SOÁT

Được ghi nhận từ kịch bản chạy thực tế [test_ml_live_end_to_end.py](file:///d:/A/A_5chai/honey_pot/thesis_additional_evidence/test_ml_live_end_to_end.py) tại thời điểm **2026-10-20T03:27:25Z**:

### Bảng tổng hợp đối chiếu 3 luồng mạng thực nghiệm:

| Thuộc tính (Field) | Luồng 1 (Flow 1: TCP SYN High-Rate) | Luồng 2 (Flow 2: UDP DNS Query/Response) | Luồng 3 (Flow 3: SSH Max Packets Eviction) |
| :--- | :--- | :--- | :--- |
| **Giao thức & Cổng (Protocol:Ports)** | `TCP: 192.168.100.50:49152 -> 10.0.0.1:8080` | `UDP: 192.168.100.88:53000 -> 8.8.8.8:53` | `TCP: 172.20.10.15:60000 -> 172.20.10.1:2222` |
| **Khóa luồng (Flow Key)** | `TCP:192.168.100.50:49152->10.0.0.1:8080` | `UDP:192.168.100.88:53000->8.8.8.8:53` | `TCP:172.20.10.15:60000->172.20.10.1:2222` |
| **Số lượng gói tin (Packet Count)** | 30 gói TCP SYN liên tiếp (cách nhau 5 ms) | 2 gói UDP (1 truy vấn DNS + 1 phản hồi DNS) | 55 gói TCP PUSH-ACK (gửi dồn dập qua cổng 2222) |
| **Timestamp gói đầu (First Packet)** | `2026-10-20T03:27:25.960456+00:00` | `2026-10-20T03:27:29.591990+00:00` | `2026-10-20T03:27:33.208842+00:00` |
| **Timestamp gói cuối (Last Packet)** | `2026-10-20T03:27:26.105456+00:00` | `2026-10-20T03:27:29.631990+00:00` | `2026-10-20T03:27:33.262842+00:00` |
| **Lý do đóng luồng (Close Reason)** | `idle_timeout` (Không có gói mới sau 2,0 giây) | `idle_timeout` (Không có gói mới sau 2,0 giây) | `max_packets` (Đóng tức thì khi chạm trần $\ge 50$ gói) |
| **Mô hình suy luận (ML Model)** | `xgboost_original` (Tải từ [manifest.json](file:///d:/A/A_5chai/honey_pot/part_01_AI_ML/artifacts/manifest.json)) | `xgboost_original` (Tải từ [manifest.json](file:///d:/A/A_5chai/honey_pot/part_01_AI_ML/artifacts/manifest.json)) | `xgboost_original` (Tải từ [manifest.json](file:///d:/A/A_5chai/honey_pot/part_01_AI_ML/artifacts/manifest.json)) |
| **Nhãn dự đoán (Predicted Class)** | **DoS** | **Recon** | **DoS** |
| **Độ tin cậy (Confidence)** | **99,32%** (`0.993218`) | **35,65%** (`0.356461`) | **99,01%** (`0.990068`) |
| **Mức độ nghiêm trọng (Severity)** | `critical` (Confidence $\ge 0,95$) | `info` (Confidence $< 0,70$ hoặc Benign) | `critical` (Confidence $\ge 0,95$) |
| **Loại sự kiện (Event Type)** | `alert` (Kích hoạt cảnh báo) | `request` (Lưu vết theo dõi - Không cảnh báo) | `alert` (Kích hoạt cảnh báo) |
| **Định danh cảm biến (Sensor ID)** | `ids-ml-windows-01` | `ids-ml-windows-01` | `ids-ml-windows-01` |
| **Source Event ID (Băm duy nhất)** | `ml-flow-717b7a040252773ae11edf14b42c28c5` | `ml-flow-ac80d29ae71e88fa4db7ed63c0d79f26` | `ml-flow-435b3f90d0eb24441e0d86fc1b002761` |
| **PostgreSQL Event ID (UUID khóa chính)** | **`74d020a9-692b-4f9f-adbd-1713d1b07f91`** | **`8ba11e32-a70b-43e4-98ed-1f706ff95e2d`** | **`72c7620c-cc21-4911-b407-f2e1f705cb54`** |
| **Thời điểm quan sát (`observed_at`)** | `2026-10-20T03:27:26.105456+00:00` | `2026-10-20T03:27:29.631990+00:00` | `2026-10-20T03:27:33.262842+00:00` |
| **Thời điểm tiếp nhận (`received_at`)** | `2026-10-20T03:27:28.549660Z` | `2026-10-20T03:27:32.177713Z` | `2026-10-20T03:27:33.302586Z` |
| **Kết quả kiểm chứng (Result)** | **PASS** | **PASS** | **PASS** |

---

## 3. PHÂN PHỐI XÁC SUẤT CHI TIẾT (PROBABILITIES BREAKDOWN)

Mô hình XGBoost tính toán phân phối xác suất mềm trên 7 lớp (`predict_proba`) cho từng luồng:

### 3.1. Luồng 1 (`Flow_1_TCP_SYN_HighRate`):
- `DoS`: **0,993218** (Đạt phân lớp DoS với độ tin cậy vượt trội do tốc độ phát gói SYN liên tiếp cực nhanh)
- `Recon`: 0,006563
- `Spoofing`: 0,000089
- `DDoS`: 0,000074
- `Benign`: 0,000028
- `BruteForce`: 0,000027
- `Mirai`: 0,000001

### 3.2. Luồng 2 (`Flow_2_UDP_DNS`):
- `Recon`: **0,356461**
- `Benign`: 0,288649
- `DoS`: 0,143241
- `Spoofing`: 0,119362
- `DDoS`: 0,045002
- `BruteForce`: 0,028745
- `Mirai`: 0,018540
*(Do chỉ có 2 gói tin trao đổi ngắn, xác suất phân tán đều giữa Recon và Benign, độ tin cậy 35,65% thấp hơn ngưỡng lọc 70% nên hệ thống hạ cấp thành `severity: info`, không sinh báo động giả).*

### 3.3. Luồng 3 (`Flow_3_SSH_MaxPackets`):
- `DoS`: **0,990068** (Đạt độ tin cậy 99,01% kích hoạt ngay khi chạm ngưỡng 50 gói dồn dập)
- `Recon`: 0,005061
- `BruteForce`: 0,004470
- `Spoofing`: 0,000378
- `Benign`: 0,000011
- `DDoS`: 0,000010
- `Mirai`: 0,000002

---

## 4. BẰNG CHỨNG TRUY VẤN TỪ POSTGRESQL VÀ ANALYST API

Trích xuất bản ghi JSON thực tế nhận được khi truy vấn `GET /api/v1/events?source_event_id=ml-flow-717b7a040252773ae11edf14b42c28c5` từ cổng **8088**:

```json
{
  "id": "74d020a9-692b-4f9f-adbd-1713d1b07f91",
  "sensor_id": "ids-ml-windows-01",
  "source_event_id": "ml-flow-717b7a040252773ae11edf14b42c28c5",
  "observed_at": "2026-10-20T03:27:26.105456Z",
  "received_at": "2026-10-20T03:27:28.549660Z",
  "event_type": "alert",
  "vulnerability": "DoS",
  "severity": "critical",
  "source_ip": "192.168.100.50",
  "forwarded_for": "",
  "method": "NETWORK",
  "path": "network://10.0.0.1:8080",
  "status_code": null,
  "payload": "XGBoost=DoS; confidence=0.9932; packets=30; protocol=TCP",
  "signals": [
    "network:npcap",
    "features:ciciot2023:46",
    "ml:xgboost_original"
  ],
  "outcome": "ml_network_alert",
  "request_metadata": {
    "source": "windows_live_flow",
    "ml_ready": true,
    "ml_model": "xgboost_original",
    "ml_label": "DoS",
    "ml_confidence": 0.9932176470756531,
    "flow_key": "TCP:192.168.100.50:49152->10.0.0.1:8080",
    "packet_count": 30
  }
}
```

**KẾT LUẬN THỰC NGHIỆM:**  
Chuỗi thực thi từ gói tin Scapy/Npcap, qua tích lũy bảng luồng FlowTable, trích xuất 46 đặc trưng CICIoT2023, dự báo bằng XGBoost, nạp qua Ingest API, lưu bền vững vào PostgreSQL và hiển thị trên Dashboard đã hoạt động **hoàn hảo và có bằng chứng định danh khóa chính xác thực 100%**.
