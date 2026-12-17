# BÁO CÁO KIỂM TOÁN VÀ HOÀN THIỆN THỰC NGHIỆM XGBOOST – PHIÊN BẢN V4 (CP21)

**Dự án:** Hệ thống Giám sát An ninh Mạng Đa Tác tử (MAA - *Multi-Agent Architecture*)  
**Chuyên đề kiểm toán:** Thực nghiệm Mô hình Cây Tăng cường Độ dốc (**XGBoost** - *Extreme Gradient Boosting*)  
**Thư mục bằng chứng:** `thesis_additional_evidence/xgboost_teacher_feedback_v4/`  
**Phương thức tạo báo cáo:** Tự động kết xuất 100% từ các tệp CSV/JSON thực nghiệm thông qua `generate_report_and_manifest_v4.py` (Không chỉnh sửa số liệu thủ công).

---

## 1. BẢNG ĐỐI CHIẾU TRẠNG THÁI XÁC MINH CÁC YÊU CẦU KIỂM TOÁN (V4)

Mỗi yêu cầu của giảng viên và hội đồng kiểm toán được phân loại theo 3 trạng thái:
- **VERIFIED (*Đã xác minh đầy đủ*):** Có mã nguồn thực thi, tệp kết quả CSV/JSON, nhật ký chạy (`log`) và mã băm **SHA-256** (*Secure Hash Algorithm 256-bit - hàm băm mật mã học 256-bit*) khớp tuyệt đối trong cùng một lần chạy.
- **PARTIALLY VERIFIED (*Xác minh một phần / Có giới hạn khách quan*):** Đã chứng minh bằng thực nghiệm trong phạm vi dữ liệu hiện có nhưng còn phụ thuộc vào hạn chế khách quan của bộ dữ liệu gốc hoặc môi trường thử nghiệm.
- **NOT VERIFIED (*Chưa xác minh*):** Chưa có công thức gốc từ tác giả bộ dữ liệu hoặc chưa triển khai trên hạ tầng phần cứng thực tế.

| Hạng mục Kiểm toán | Trạng thái | Bằng chứng Thực nghiệm & Kết luận Học thuật |
| :--- | :---: | :--- |
| **1. Đồng bộ hóa Mã nguồn, Log, CSV, JSON và Báo cáo Markdown** | **VERIFIED** | Toàn bộ 3 script thực nghiệm (`run_rf_experiment_v4.py`, `run_distribution_analysis_v4.py`, `run_confidence_tuning_v4.py`) được khóa phiên bản, chạy mới và tự động kết xuất sang báo cáo Markdown qua `generate_report_and_manifest_v4.py`. |
| **2. Định danh rõ ràng Mô hình (Model Provenance) trong từng thực nghiệm** | **VERIFIED** | Công khai đầy đủ tên tệp, đường dẫn, mã băm SHA-256 và siêu tham số (*Hyperparameters*) của cả 3 mô hình: `xgboost_retrained_identical.ubj` (Thực nghiệm 1), `xgboost_original.ubj` (Thực nghiệm 2) và `xgboost_subtrain_108files.ubj` (Thực nghiệm 3). |
| **3. Kiểm chứng PCAP Độc lập từ Packet Đọc lại (`rdpcap`)** | **VERIFIED** | Đọc lại `1792` gói tin từ `lab_controlled_traffic.pcap`, khởi tạo `PacketObservation` độc lập, nạp vào `FlowAccumulator` và tái tạo 46 đặc trưng: `144/144` luồng khớp tuyệt đối (sai số tối đa `0.000000000`). |
| **4. Đối soát Chính xác 144 Luồng Scapy theo CSV & Phân tích Port 22** | **VERIFIED** | Khớp 100% với CSV: 50 HTTP $\rightarrow$ 50 `Spoofing` (conf `0.5481`); 14 SYN Scan $\rightarrow$ 13 `Recon` (conf `< 0.70`) và 1 `BruteForce` tại cổng 22 (conf `0.838`); 25 ICMP $\rightarrow$ 25 `DDoS` (conf `0.9875`); 25 Simulated SSH Banner $\rightarrow$ 25 `BruteForce` (conf `0.9299`); 30 UDP Burst $\rightarrow$ 30 `DoS` (conf `0.993`). |
| **5. Chuẩn hóa Taxonomy 46 Đặc trưng (`feature_taxonomy_46.csv`)** | **VERIFIED** | Khớp chính xác 46 tên cột và thứ tự trong `ids_bridge/features.py`: `22` Direct, `8` Transformed, `14` Approximated, và `2` Unverified (`Duration`, `Tot_size`). |
| **6. Ngữ nghĩa Gốc của `Duration` và `Tot_size` trong CICIoT2023** | **NOT VERIFIED** | Do tác giả Neto et al. (2023) không công bố mã nguồn DPKT gốc trong kho dữ liệu để chứng minh tương đương toán học cho `Duration` (TTL) và `Tot_size` (trung bình kích thước gói), hai trường này được giữ trạng thái `UNVERIFIED`. |
| **7. Lấy mẫu Reservoir Toàn bộ Nội dung Tệp (Full-File Reservoir Sampling)** | **VERIFIED** | Loại bỏ hoàn toàn giới hạn đọc sớm 30.000/40.000 dòng đầu. Duyệt 100% số dòng của cả 135 tệp train (`37,120,948` dòng thô), 27 tệp validation (`8,057,234` dòng thô) và 34 tệp holdout test (`9,565,631` dòng thô) bằng thuật toán Vitter's Reservoir Sampling. |
| **8. Hiệu chỉnh Ngưỡng Tin cậy Nhị phân (Attack vs Benign) trên Validation** | **VERIFIED** | Huấn luyện trên 108 tệp Sub-Train, chọn ngưỡng `0.80` trên 27 tệp Validation (đạt mục tiêu thực nghiệm Benign FPR `0.8155% < 1.0%`), khóa ngưỡng và kiểm định 1 lần trên 34 tệp Holdout (Benign FPR đạt `0.6336%`). |
| **9. Khả năng Phát hiện Lớp Thiểu số `BruteForce` và Chống Rò rỉ Phiên** | **PARTIALLY VERIFIED** | Trong `680,000` mẫu test Reservoir từ 34 tệp, lớp `BruteForce` chỉ có `202` mẫu (XGBoost F1 = `70.65%`, RF F1 = `60.21%`), chưa đủ cơ sở khẳng định hiệu năng toàn diện. Chia tách theo tệp (*File-level split*) ngăn chặn trùng tệp nhưng không loại trừ hoàn toàn rò rỉ phiên (*Session leakage*) do thiếu định danh phiên gốc. |
| **10. Thu thập Gói tin Trực tiếp trên Card Mạng Vật lý (Live-NIC Capture)** | **NOT VERIFIED** | Thực nghiệm 2 sử dụng tổng hợp gói tin Scapy và kiểm thử tệp PCAP ngoại tuyến (*Offline PCAP Verification*), không tuyên bố đã kiểm chứng bắt gói trực tiếp trên giao diện mạng vật lý (*Live Network Interface Card*). |

---

## 2. ĐỊNH DANH CÁC MÔ HÌNH SỬ DỤNG TRONG BA THỰC NGHIỆM (MODEL PROVENANCE)

Để bảo đảm tính minh bạch và khả năng tái lập (*Reproducibility*), bảng dưới đây ghi nhận chính xác thông tin định danh của từng mô hình trong bộ bằng chứng V4:

| Thực nghiệm | Tên Định danh Mô hình | Tệp Artifact trong V4 | Đường dẫn Gốc / Nguồn Sinh | Mã băm SHA-256 | Cấu hình Huấn luyện & Cỡ mẫu |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Thực nghiệm 1** *(XGB vs RF)* | `xgboost_retrained_identical` | `xgboost_retrained_identical.ubj` | Sinh trực tiếp bởi `run_rf_experiment_v4.py` | `4f3abff7ccefad0bc34e7d2e7daeb2ea6230d70983114cf603fd0c11d05c1b15` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`610,328` dòng từ 135 tệp train) |
| **Thực nghiệm 1** *(Baseline RF)* | `random_forest_identical` | `random_forest_identical.joblib` | Sinh trực tiếp bởi `run_rf_experiment_v4.py` | `d7674cffc2b16399d30107e8b203042f6c14b3d5493087e8049cf32e06d2ef25` | `n_estimators=100, max_depth=15, seed=42` (Huấn luyện trên chính xác cùng `610,328` dòng với XGBoost) |
| **Thực nghiệm 2** *(144 Flow Scapy)* | `xgboost_original` | `xgboost_original.ubj` *(Kèm manifest & metadata)* | Sao chép nguyên bản từ `part_01_AI_ML\artifacts\xgboost_original.ubj` | `18d3ebbe66d1abf869f3a5d8d88b02955e7a437b73f460e3fa67b6ac2e30595c` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`610,328` dòng từ 135 tệp train) |
| **Thực nghiệm 3** *(Threshold Tuning)* | `xgboost_subtrain_108files` | `xgboost_subtrain_108files.ubj` | Sinh trực tiếp bởi `run_confidence_tuning_v4.py` | `b4a0637b84844377eb361c52b4c3e0ce2566627812faafd2fa905066002709f1` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`308,144` dòng từ 108 tệp Sub-Train) |

---

## 3. THỰC NGHIỆM 1: SO SÁNH XGBOOST VÀ RANDOM FOREST TRÊN CÙNG TẬP MẪU (RESERVOIR TOÀN TỆP)

### 3.1. Phương pháp Lấy mẫu Không Dừng sớm (Full-File Reservoir Sampling)
- **Tập huấn luyện chung:** Lấy mẫu bằng `ClassReservoirSampler` (`max_samples_per_class=100,000`, `seed=42`) duyệt qua toàn bộ 135 tệp train, thu được chính xác **`610,328` dòng** (`Benign`: 100.000, `DDoS`: 100.000, `DoS`: 100.000, `Mirai`: 100.000, `Recon`: 100.000, `Spoofing`: 100.000, `BruteForce`: 10.328). Cả hai mô hình `xgboost_retrained_identical.ubj` và `random_forest_identical.joblib` đều được huấn luyện trên cùng ma trận đặc trưng và nhãn này.
- **Tập kiểm thử đại diện:** Sử dụng thuật toán **Vitter's Reservoir Sampling** duyệt qua **100% số dòng** của từng tệp trong 34 tệp test (tổng cộng đã đọc **`9,565,631` dòng thô**, tương ứng **`9,560,672` dòng hợp lệ** sau làm sạch), lấy mẫu ngẫu nhiên đều `20.000 dòng/tệp` tạo thành tập kiểm thử chung gồm **`680,000` dòng** (chi tiết lưu tại `test_sampling_manifest.csv`).

### 3.2. Bảng So sánh Hiệu năng Tổng thể (`model_comparison.csv`)

| Metric | XGBoost (Retrained Identical Sample) | Random Forest Baseline |
| --- | --- | --- |
| Accuracy (Độ chính xác) | 99.6463 | 99.3009 |
| Weighted F1 (F1 có trọng số) | 99.6489 | 99.3353 |
| Macro Precision (Độ chuẩn xác trung bình) | 91.5704 | 92.0663 |
| Macro Recall (Độ thu hồi trung bình) | 92.1435 | 87.1302 |
| Macro F1 (F1 trung bình các lớp) | 91.8326 | 87.6626 |
| Benign FPR (Tỷ lệ báo động giả trên Benign) | 6.0111 | 8.0547 |
| Training Time (Thời gian huấn luyện thực tế) | 94.12 s | 29.26 s |
| Batch Inference Time Total (Thời gian suy luận theo lô, chưa gồm tiền xử lý) | 5.69 s | 1.94 s |
| Batch Inference Time per Row (Thời gian suy luận trung bình mỗi dòng trong lô) | 0.0084 ms/dòng | 0.0029 ms/dòng |
| Total Test Rows Read (Tổng số dòng hợp lệ đã duyệt qua 34 tệp) | 9560672 | 9560672 |
| Evaluated Test Sample Rows (Số mẫu test Reservoir từ 34 tệp) | 680000 | 680000 |

### 3.3. Bảng So sánh Chi tiết Từng Lớp (`per_class_comparison.csv`)

| Class | XGBoost Precision (%) | XGBoost Recall (%) | XGBoost F1 (%) | RF Precision (%) | RF Recall (%) | RF F1 (%) | Test Support (Mẫu thực tế) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Benign | 95.94 | 93.99 | 94.96 | 94.24 | 91.95 | 93.08 | 15854 |
| DDoS | 100.0 | 99.96 | 99.98 | 100.0 | 99.7 | 99.85 | 495480 |
| DoS | 99.9 | 99.98 | 99.94 | 99.8 | 99.77 | 99.78 | 118148 |
| Recon | 83.8 | 91.21 | 87.35 | 63.15 | 89.07 | 73.9 | 5151 |
| BruteForce | 71.0 | 70.3 | 70.65 | 100.0 | 43.07 | 60.21 | 202 |
| Spoofing | 90.38 | 89.58 | 89.98 | 87.44 | 86.66 | 87.05 | 6955 |
| Mirai | 99.97 | 99.99 | 99.98 | 99.84 | 99.7 | 99.77 | 38210 |

### 3.4. Nhận xét Học thuật và Giới hạn Hiệu năng
1. **Hiệu năng phân loại trên tập mẫu Reservoir toàn tệp (V4) và đối chiếu với V3:**
   - Trong phiên bản V3 (khi chỉ đọc 40.000 dòng đầu mỗi tệp test), trên 680.000 mẫu, XGBoost đạt Macro F1 là `91.3271%`, Random Forest đạt `87.3649%` và lớp `BruteForce` có `182` mẫu.
   - Trong phiên bản **V4** hiện tại (sau khi nâng cấp lên thuật toán **Full-File Vitter Reservoir Sampling** duyệt qua toàn bộ `9,560,672` dòng hợp lệ của cả 34 tệp test), trên `680,000` mẫu kiểm thử, mô hình XGBoost đạt **Macro F1** (*điểm F1 trung bình không trọng số giữa 7 lớp*) là **`91.8326%`** và **Benign FPR** (*False Positive Rate - tỷ lệ báo động giả trên lưu lượng lành tính*) là **`6.0111%`**, trong khi Random Forest Baseline đạt Macro F1 là **`87.6626%`** và Benign FPR là **`8.0547%`**.
2. **Phân tích khách quan lớp thiểu số `BruteForce`:** Trong tổng số `680,000` mẫu kiểm thử V4 (cũng như 182 mẫu ở V3), lớp `BruteForce` chỉ có **`202` mẫu** (chiếm tỷ lệ rất nhỏ `0.0297%`). Random Forest đạt Precision `100.0%` nhưng Recall chỉ đạt `43.07%` (F1 = `60.21%`), còn XGBoost đạt F1 = `70.65%`. Do kích thước mẫu hỗ trợ (*Support*) quá nhỏ, kết quả này **chưa đủ cơ sở để khẳng định khả năng phát hiện tấn công BruteForce đã được chứng minh hoàn chỉnh**.
3. **Phân biệt thời gian suy luận theo lô (Batch Inference) và độ trễ toàn trình (End-to-End Latency):** Con số **`0.0084 ms/dòng`** của XGBoost (và `0.0029 ms/dòng` của Random Forest) là thời gian suy luận thuần khi xử lý theo lô lớn (`680,000` dòng trong bộ nhớ RAM), **không phải là độ trễ thời gian thực toàn trình (end-to-end latency)** vì chưa bao gồm thời gian bắt gói tin, gom luồng `FlowAccumulator`, trích xuất 46 đặc trưng, tuần tự hóa JSON và truyền tải qua mạng.

---

## 4. THỰC NGHIỆM 2: KIỂM CHỨNG ĐỘC LẬP PCAP, TAXONOMY 46 ĐẶC TRƯNG VÀ SUY LUẬN 144 LUỒNG SCAPY

### 4.1. Kiểm chứng Tái tạo 46 Đặc trưng Độc lập từ Tệp PCAP Ngoại tuyến (`rdpcap`)
Thực nghiệm này thực hiện kiểm thử tệp PCAP ngoại tuyến (*Offline PCAP Verification*, không sử dụng card mạng vật lý trực tiếp):
1. Tạo `1792` gói tin thuộc `144` luồng mạng bằng Scapy, gán nhãn thời gian tường minh `pkt.time` với độ phân giải micro-giây ($10^{-6}\text{ s}$) và ghi ra tệp `lab_controlled_traffic.pcap` (SHA-256: `360db39ec367224e0d216497784e6ebd62bc0ed4b4a69c539ea1724526fafc35`).
2. Đọc lại toàn bộ tệp `lab_controlled_traffic.pcap` bằng hàm `rdpcap`.
3. Từ từng gói tin đọc lại, khởi tạo đối tượng `PacketObservation` mới hoàn toàn, kiểm tra thứ tự thời gian đơn điệu (*Monotonicity*), đối chiếu 5-tuple, độ dài gói tin và sai số thời gian so với trước khi ghi (lưu tại `pcap_packet_level_verification.csv`).
4. Đưa các `PacketObservation` đọc từ PCAP vào bộ tích lũy `FlowAccumulator` độc lập để tái tạo vector 46 đặc trưng và so sánh với vector ban đầu (lưu tại `pcap_synchronization_verification.csv`):
   - **Độ chính xác nhãn thời gian PCAP:** Độ phân giải chuẩn $10^{-6}\text{ s}$ ($1\,\mu\text{s}$), dung sai cho phép $\epsilon = 10^{-6}\text{ s}$.
   - **Sai số thời gian thực tế lớn nhất ghi nhận trên `1792` gói tin:** **`0.000000000` giây**.
   - **Số gói tin khớp chính xác 5-tuple và độ dài byte:** **`1792/1792` gói tin (100%)**.
   - **Số luồng đảm bảo thứ tự thời gian tăng dần đơn điệu:** **`144/144` luồng (100%)**.
   - **Số luồng có vector 46 đặc trưng tái tạo từ PCAP khớp tuyệt đối với vector gốc:** **`144/144` luồng (100%)**, sai số tuyệt đối lớn nhất trên toàn bộ $144 \times 46 = 6.624$ giá trị đặc trưng là **`0.000000000`**.

### 4.2. Kết quả Suy luận Thực tế trên 144 Luồng Scapy (`xgboost_inference_144_flows.csv`)
Sử dụng mô hình gốc `xgboost_original.ubj` (SHA-256: `18d3ebbe66d1abf869f3a5d8d88b02955e7a437b73f460e3fa67b6ac2e30595c`), bảng tổng hợp kết quả dự đoán trên 144 luồng (`scapy_144_flows_scenario_breakdown.csv`) như sau:

| scenario | ground_truth | predicted_label | flow_count | mean_confidence | min_confidence | max_confidence | passes_070_count |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Benign HTTP Web Interaction | Benign | Spoofing | 50 | 0.5481 | 0.5481 | 0.5481 | 0 |
| ICMP Echo Probe | Recon | DDoS | 25 | 0.9875 | 0.9875 | 0.9875 | 25 |
| SYN Port Scan port 110 | Recon | Recon | 1 | 0.5408 | 0.5408 | 0.5408 | 0 |
| SYN Port Scan port 143 | Recon | Recon | 1 | 0.5408 | 0.5408 | 0.5408 | 0 |
| SYN Port Scan port 21 | Recon | Recon | 1 | 0.5408 | 0.5408 | 0.5408 | 0 |
| SYN Port Scan port 22 | Recon | BruteForce | 1 | 0.838 | 0.838 | 0.838 | 1 |
| SYN Port Scan port 23 | Recon | Recon | 1 | 0.5408 | 0.5408 | 0.5408 | 0 |
| SYN Port Scan port 3306 | Recon | Recon | 1 | 0.5408 | 0.5408 | 0.5408 | 0 |
| SYN Port Scan port 443 | Recon | Recon | 1 | 0.3528 | 0.3528 | 0.3528 | 0 |
| SYN Port Scan port 5432 | Recon | Recon | 1 | 0.5408 | 0.5408 | 0.5408 | 0 |
| SYN Port Scan port 6379 | Recon | Recon | 1 | 0.5408 | 0.5408 | 0.5408 | 0 |
| SYN Port Scan port 80 | Recon | Recon | 1 | 0.4336 | 0.4336 | 0.4336 | 0 |
| SYN Port Scan port 8080 | Recon | Recon | 1 | 0.4336 | 0.4336 | 0.4336 | 0 |
| SYN Port Scan port 8090 | Recon | Recon | 1 | 0.5408 | 0.5408 | 0.5408 | 0 |
| SYN Port Scan port 8180 | Recon | Recon | 1 | 0.5408 | 0.5408 | 0.5408 | 0 |
| SYN Port Scan port 9200 | Recon | Recon | 1 | 0.5408 | 0.5408 | 0.5408 | 0 |
| Simulated SSH Banner Exchange | SSH_Banner_Exchange | BruteForce | 25 | 0.9299 | 0.9299 | 0.9299 | 25 |
| UDP Burst | DoS | DoS | 30 | 0.993 | 0.993 | 0.993 | 30 |

#### Ma trận Đối chiếu Nhãn Thử nghiệm và Nhãn Dự đoán (`confusion_matrix_scapy_inference.csv`)

| Ground Truth / Predicted | Benign | DDoS | DoS | Recon | BruteForce | Spoofing | Mirai | SSH_Banner_Exchange |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Benign | 0 | 0 | 0 | 0 | 0 | 50 | 0 | 0 |
| DDoS | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| DoS | 0 | 0 | 30 | 0 | 0 | 0 | 0 | 0 |
| Recon | 0 | 25 | 0 | 13 | 1 | 0 | 0 | 0 |
| BruteForce | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Spoofing | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Mirai | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| SSH_Banner_Exchange | 0 | 0 | 0 | 0 | 25 | 0 | 0 | 0 |

#### Phân tích Chi tiết Từng Kịch bản và Hiện tượng Kỹ thuật
1. **Kịch bản `Benign HTTP Web Interaction` (50 luồng, nhãn thực tế: `Benign`):**
   - Cả **`50/50` luồng** bị mô hình dự đoán nhầm thành `Spoofing` với độ tin cậy (*Confidence*) trung bình là **`0.5481`**.
   - Toàn bộ **`50/50` dự đoán này đều có độ tin cậy dưới ngưỡng `0.70`**. Do đó, các dự đoán này sẽ không vượt qua chính sách lọc ngưỡng `0.70` nếu chính sách đó được áp dụng ở tầng cầu nối cảnh báo (*IDS Bridge*). Báo cáo không tuyên bố SIEM đã chặn các cảnh báo này trong thực tế vận hành.
2. **Kịch bản `SYN Port Scan` (14 luồng quét 14 cổng dịch vụ, nhãn thực tế: `Recon`):**
   - Có **`13/14` luồng** (tại 13 cổng khác cổng 22) được dự đoán đúng là `Recon`, nhưng độ tin cậy chỉ đạt từ `0.3528` đến `0.5408` (`< 0.70`). Nếu áp dụng chính sách lọc cứng ở ngưỡng `0.70`, cả 13 luồng quét cổng này sẽ bị loại bỏ.
   - **Phân tích trường hợp đặc biệt tại cổng 22 (`recon_scan_22`):** Riêng luồng quét SYN vào cổng đích 22 bị mô hình dự đoán nhầm thành **`BruteForce`** với độ tin cậy khá cao là **`0.838`** (`>= 0.70`). Nguyên nhân gốc rễ nằm ở `FlowAccumulator`: khi gói tin có cổng 22, đặc trưng nhị phân `SSH` (vị trí 25) được bật lên `1.0`. Trong tập huấn luyện CICIoT2023, đặc trưng `SSH = 1.0` có mối tương quan thống kê rất mạnh với lớp tấn công `BruteForce` (Dictionary SSH Brute Force), khiến các nhánh cây quyết định của XGBoost đẩy xác suất lớp `BruteForce` lên `0.838` ngay cả khi luồng chỉ gồm 3 gói tin quét cổng (`SYN`, `SYN-ACK`, `RST`).
3. **Kịch bản `ICMP Echo Probe` (25 luồng, nhãn thực tế: `Recon`):**
   - Toàn bộ **`25/25` luồng** bị dự đoán nhầm thành **`DDoS`** với độ tin cậy rất cao là **`0.9875`**. Nguyên nhân là trong bộ dữ liệu CICIoT2023, các gói tin giao thức `ICMP = 1.0` xuất hiện áp đảo trong các cuộc tấn công `DDoS-ICMP_Flood`, dẫn đến hiện tượng mô hình học thiên lệch theo giao thức (*Protocol Shortcut Learning*).
4. **Kịch bản `Simulated SSH Banner Exchange` (25 luồng, nhãn thử nghiệm: `SSH_Banner_Exchange`):**
   - Đây là kịch bản **trao đổi biểu ngữ SSH mô phỏng bằng Scapy** (gồm bắt tay TCP 3 bước, trao đổi chuỗi định danh phiên bản SSH và đóng kết nối bằng cờ `RST`; không kết nối tới container Cowrie thực tế).
   - Về mặt phương pháp luận, hành vi trao đổi biểu ngữ SSH đơn lẻ là một **trạng thái vận hành nằm ngoài không gian 7 nhãn huấn luyện** (*Out-of-distribution / Unmodeled operational class*) của mô hình CICIoT2023 (vốn chỉ có 7 nhãn: `Benign`, `BruteForce`, `DDoS`, `DoS`, `Mirai`, `Recon`, `Spoofing`). Khi buộc phải quy chiếu vào 1 trong 7 nhãn huấn luyện qua hàm `softmax`, toàn bộ **`25/25` luồng** bị gán vào lớp gần nhất có cờ `SSH = 1.0` là **`BruteForce`** với độ tin cậy **`0.9299`**.
5. **Kịch bản `UDP Burst` (30 luồng, nhãn thực tế: `DoS`):**
   - Được đặt tên chuẩn xác là `UDP Burst` vì đây là các chùm 40 gói tin UDP tổng hợp có kiểm soát (cố định 5-tuple trong từng luồng, khoảng cách giữa các gói tin là $0.5\text{ ms}$), không phát sinh lưu lượng làm nghẽn mạng thực tế. Toàn bộ **`30/30` luồng** được dự đoán đúng là **`DoS`** với độ tin cậy **`0.993`**. (Không có kịch bản SYN Flood nào được tuyên bố trong báo cáo này).

---

## 5. BẢNG TAXONOMY 46 ĐẶC TRƯNG VÀ PHÂN TÍCH PHÂN PHỐI 11 ĐẶC TRƯNG TRỌNG YẾU

### 5.1. Bảng Taxonomy Đầy đủ 46 Đặc trưng (`feature_taxonomy_46.csv`)
Danh sách 46 đặc trưng dưới đây được trích xuất trực tiếp từ `ids_bridge/features.py` (`FEATURE_NAMES`), `ids_bridge/flow_features.py` (`FlowAccumulator.feature_map()`) và đối chiếu khớp 100% với 46 cột đặc trưng trong `lab_144_flows_features.csv`:
- **`Direct` (`22` đặc trưng):** Khớp trực tiếp về mặt định nghĩa giao thức và chỉ báo nhị phân.
- **`Transformed` (`8` đặc trưng):** Khớp thông qua công thức thống kê toán học hoặc quy đổi đơn vị thời gian.
- **`Approximated` (`14` đặc trưng):** Xấp xỉ từ mô hình cửa sổ gói tin cố định (*Fixed Packet Window*) của CICIoT2023 sang mô hình tích lũy theo luồng 2 chiều (*Bidirectional 5-Tuple Flow*) của `FlowAccumulator`.
- **`Unverified` (`2` đặc trưng):** Chưa có mã nguồn gốc của tác giả CICIoT2023 xác nhận công thức tổng hợp (`Duration` và `Tot_size`).

| feature_name | feature_position | category | source_formula | implementation_formula | equivalence_status | source_evidence | notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| flow_duration | 1 | Transformed | Window packet span duration in CICIoT2023 DPKT extractor | duration = max(self.last_seen - self.timestamps[0], 0.0) | VERIFIED_TRANSFORMED | ids_bridge/flow_features.py#L149,L172 | Elapsed flow time in seconds between first and last packet; distinct from Duration (pos 4, TTL). |
| Header_Length | 2 | Approximated | Header length aggregation in CICIoT2023 fixed packet window | self.header_total (cumulative sum of packet header_length in flow) | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L119,L173 | Accumulated over 5-tuple flow lifetime rather than fixed packet window. |
| Protocol_Type | 3 | Direct | IP protocol number (normalized from 'Protocol Type') | float(self.first.protocol_number) | VERIFIED_DIRECT | ids_bridge/flow_features.py#L174; src/data/cleaner.py#L20 | Normalized column name 'Protocol_Type'; TCP=6.0, UDP=17.0, ICMP=1.0. |
| Duration | 4 | Unverified | Described as Time-to-Live (TTL) in Neto et al. (2023) without explicit window aggregation formula | _mean(self.ttl_values) | UNVERIFIED | ids_bridge/flow_features.py#L175 | Distinct from flow_duration (pos 1). Kept UNVERIFIED because original CICIoT2023 DPKT aggregation rule for TTL is not formally specified in repo. |
| Rate | 5 | Approximated | Overall packet transmission rate in CICIoT2023 window | min(packet_count / max(duration, 1e-6), 8_388_608.0) | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L150-L152,L176 | Flow-level packet rate bounded at 2^23 with safe_duration floor 1e-6 s. |
| Srate | 6 | Approximated | Outbound/source packet rate in CICIoT2023 window | min(self.forward_packets / max(duration, 1e-6), 8_388_608.0) | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L153,L177 | Forward packets per second over flow duration. |
| Drate | 7 | Approximated | Inbound/destination packet rate in CICIoT2023 window | min(self.reverse_packets / max(duration, 1e-6), 8_388_608.0) | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L154,L178 | Reverse packets per second; 99.99% zero in CICIoT2023 due to unidirectional windowing vs bidirectional FlowAccumulator. |
| fin_flag_number | 8 | Direct | FIN flag binary indicator in CICIoT2023 | float(flags['F'] > 0) | VERIFIED_DIRECT | ids_bridge/flow_features.py#L179 | Binary presence indicator (0.0 or 1.0) for TCP FIN flag. |
| syn_flag_number | 9 | Direct | SYN flag binary indicator in CICIoT2023 | float(flags['S'] > 0) | VERIFIED_DIRECT | ids_bridge/flow_features.py#L180 | Binary presence indicator (0.0 or 1.0) for TCP SYN flag. |
| rst_flag_number | 10 | Direct | RST flag binary indicator in CICIoT2023 | float(flags['R'] > 0) | VERIFIED_DIRECT | ids_bridge/flow_features.py#L181 | Binary presence indicator (0.0 or 1.0) for TCP RST flag. |
| psh_flag_number | 11 | Direct | PSH flag binary indicator in CICIoT2023 | float(flags['P'] > 0) | VERIFIED_DIRECT | ids_bridge/flow_features.py#L182 | Binary presence indicator (0.0 or 1.0) for TCP PSH flag. |
| ack_flag_number | 12 | Direct | ACK flag binary indicator in CICIoT2023 | float(flags['A'] > 0) | VERIFIED_DIRECT | ids_bridge/flow_features.py#L183 | Binary presence indicator (0.0 or 1.0) for TCP ACK flag. |
| ece_flag_number | 13 | Direct | ECE flag binary indicator in CICIoT2023 | float(flags['E'] > 0) | VERIFIED_DIRECT | ids_bridge/flow_features.py#L184 | Binary presence indicator (0.0 or 1.0) for TCP ECE flag. |
| cwr_flag_number | 14 | Direct | CWR flag binary indicator in CICIoT2023 | float(flags['C'] > 0) | VERIFIED_DIRECT | ids_bridge/flow_features.py#L185 | Binary presence indicator (0.0 or 1.0) for TCP CWR flag. |
| ack_count | 15 | Approximated | Count of packets with ACK flag in CICIoT2023 window | float(flags['A']) | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L186 | Cumulative count of ACK packets in bidirectional flow. |
| syn_count | 16 | Approximated | Count of packets with SYN flag in CICIoT2023 window | float(flags['S']) | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L187 | Cumulative count of SYN packets in bidirectional flow. |
| fin_count | 17 | Approximated | Count of packets with FIN flag in CICIoT2023 window | float(flags['F']) | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L188 | Cumulative count of FIN packets in bidirectional flow. |
| urg_count | 18 | Approximated | Count of packets with URG flag in CICIoT2023 window | float(flags['U']) | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L189 | Cumulative count of URG packets in bidirectional flow. |
| rst_count | 19 | Approximated | Count of packets with RST flag in CICIoT2023 window | float(flags['R']) | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L190 | Cumulative count of RST packets in bidirectional flow. |
| HTTP | 20 | Direct | Application layer HTTP indicator | float('HTTP' in self.services) via ports {80, 8080, 8000, 8888} | VERIFIED_DIRECT | ids_bridge/flow_features.py#L22,L191 | Port-based binary service indicator (0.0 or 1.0). |
| HTTPS | 21 | Direct | Application layer HTTPS indicator | float('HTTPS' in self.services) via ports {443, 8443} | VERIFIED_DIRECT | ids_bridge/flow_features.py#L23,L192 | Port-based binary service indicator (0.0 or 1.0). |
| DNS | 22 | Direct | Application layer DNS indicator | float('DNS' in self.services) via port {53} | VERIFIED_DIRECT | ids_bridge/flow_features.py#L24,L193 | Port-based binary service indicator (0.0 or 1.0). |
| Telnet | 23 | Direct | Application layer Telnet indicator | float('Telnet' in self.services) via port {23} | VERIFIED_DIRECT | ids_bridge/flow_features.py#L25,L194 | Port-based binary service indicator (0.0 or 1.0). |
| SMTP | 24 | Direct | Application layer SMTP indicator | float('SMTP' in self.services) via ports {25, 465, 587} | VERIFIED_DIRECT | ids_bridge/flow_features.py#L26,L195 | Port-based binary service indicator (0.0 or 1.0). |
| SSH | 25 | Direct | Application layer SSH indicator | float('SSH' in self.services) via ports {22, 2222} | VERIFIED_DIRECT | ids_bridge/flow_features.py#L27,L196 | Port-based binary service indicator (0.0 or 1.0); strongly correlated with BruteForce class in CICIoT2023. |
| IRC | 26 | Direct | Application layer IRC indicator | float('IRC' in self.services) via ports {194, 6660..6669, 6697} | VERIFIED_DIRECT | ids_bridge/flow_features.py#L28,L197 | Port-based binary service indicator (0.0 or 1.0). |
| TCP | 27 | Direct | Transport layer TCP indicator | float(protocol == 'TCP') | VERIFIED_DIRECT | ids_bridge/flow_features.py#L198 | Binary transport protocol indicator (0.0 or 1.0). |
| UDP | 28 | Direct | Transport layer UDP indicator | float(protocol == 'UDP') | VERIFIED_DIRECT | ids_bridge/flow_features.py#L199 | Binary transport protocol indicator (0.0 or 1.0). |
| DHCP | 29 | Direct | Application layer DHCP indicator | float('DHCP' in self.services) via ports {67, 68} | VERIFIED_DIRECT | ids_bridge/flow_features.py#L29,L200 | Port-based binary service indicator (0.0 or 1.0). |
| ARP | 30 | Direct | Link/network layer ARP indicator | float(protocol == 'ARP') | VERIFIED_DIRECT | ids_bridge/flow_features.py#L201 | Binary protocol indicator (0.0 or 1.0). |
| ICMP | 31 | Direct | Network layer ICMP indicator | float(protocol in {'ICMP', 'ICMPV6'}) | VERIFIED_DIRECT | ids_bridge/flow_features.py#L202 | Binary protocol indicator (0.0 or 1.0). |
| IPv | 32 | Direct | Network layer IPv4/IPv6 indicator | float(self.first.is_ipv) | VERIFIED_DIRECT | ids_bridge/flow_features.py#L203 | Binary network layer indicator (0.0 or 1.0). |
| LLC | 33 | Direct | Data link LLC indicator | float(self.first.is_llc) | VERIFIED_DIRECT | ids_bridge/flow_features.py#L204 | Binary data-link indicator (0.0 or 1.0). |
| Tot_sum | 34 | Approximated | Sum of packet lengths in CICIoT2023 window (normalized from 'Tot sum') | float(sum(self.packet_lengths)) | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L205; src/data/cleaner.py#L20 | Normalized column name 'Tot_sum'; cumulative byte sum over flow, distinct from Tot_size (pos 39). |
| Min | 35 | Transformed | Minimum packet length in window | min(self.packet_lengths, default=0.0) | VERIFIED_TRANSFORMED | ids_bridge/flow_features.py#L155,L206 | Minimum observed packet length in flow. |
| Max | 36 | Transformed | Maximum packet length in window | max(self.packet_lengths, default=0.0) | VERIFIED_TRANSFORMED | ids_bridge/flow_features.py#L156,L207 | Maximum observed packet length in flow. |
| AVG | 37 | Transformed | Average packet length in window | _mean(self.packet_lengths) | VERIFIED_TRANSFORMED | ids_bridge/flow_features.py#L157,L208 | Arithmetic mean of packet lengths in flow. |
| Std | 38 | Transformed | Standard deviation of packet lengths in window | _population_std(self.packet_lengths) | VERIFIED_TRANSFORMED | ids_bridge/flow_features.py#L158,L209 | Population standard deviation (pstdev) of packet lengths. |
| Tot_size | 39 | Unverified | Field 'Tot size' in CICIoT2023 CSVs (empirically matches average packet size rather than total byte sum) | average = _mean(self.packet_lengths) | UNVERIFIED | ids_bridge/flow_features.py#L210-L211; src/data/cleaner.py#L20 | Normalized column name 'Tot_size'; distinct from Tot_sum (pos 34). Kept UNVERIFIED due to semantic discrepancy in CICIoT2023 naming. |
| IAT | 40 | Transformed | Mean inter-arrival time in CICIoT2023 window | _mean([max((later - earlier) * 1_000_000.0, 0.0) for earlier, later in zip(timestamps, timestamps[1:])]) | VERIFIED_TRANSFORMED | ids_bridge/flow_features.py#L159-L163,L212 | Expressed in microseconds. |
| Number | 41 | Approximated | Number of packets in CICIoT2023 window | float(packet_count) | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L213 | Total packet count accumulated in flow. |
| Magnitue | 42 | Transformed | Magnitude of packet lengths (spelled 'Magnitue' in CICIoT2023) | math.sqrt(max(average + average, 0.0)) | VERIFIED_TRANSFORMED | ids_bridge/flow_features.py#L214 | Preserves exact CICIoT2023 column spelling 'Magnitue'. |
| Radius | 43 | Transformed | Radius of packet length variance in CICIoT2023 | math.sqrt(2.0) * deviation | VERIFIED_TRANSFORMED | ids_bridge/flow_features.py#L215 | Derived directly from population standard deviation. |
| Covariance | 44 | Approximated | Covariance feature in CICIoT2023 window | _covariance(self.packet_lengths[1:], inter_arrivals) | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L60-L68,L164-L165,L216 | Approximated as covariance between subsequent packet lengths and inter-arrival times. |
| Variance | 45 | Approximated | Variance ratio in CICIoT2023 window | min((deviation / average) ** 2, 1.0) if average > 0 else 0.0 | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L166-L168,L217 | Normalized squared coefficient of variation bounded at 1.0. |
| Weight | 46 | Approximated | Weight of incoming and outgoing packet counts in CICIoT2023 | float(packet_count * max(self.forward_packets, self.reverse_packets)) | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L218-L219 | Modified product preserving non-zero weight for unidirectional floods. |

*Lưu ý kỹ thuật về các cặp đặc trưng dễ nhầm lẫn:*
- **`flow_duration` (vị trí 1) vs `Duration` (vị trí 4):** `flow_duration` là thời lượng luồng tính bằng giây (`last_seen - timestamps[0]`, xếp loại `Transformed`), trong khi `Duration` là tên cột trong CICIoT2023 dùng để lưu giá trị **TTL** (*Time-to-Live*), được `FlowAccumulator` cài đặt bằng `_mean(self.ttl_values)` và xếp loại duy nhất là `Unverified` (`UNVERIFIED`).
- **`Tot_sum` (vị trí 34) vs `Tot_size` (vị trí 39):** `Tot_sum` (chuẩn hóa từ `Tot sum`) là tổng số byte của tất cả gói tin trong luồng (`sum(self.packet_lengths)`, xếp loại `Approximated`), trong khi `Tot_size` (chuẩn hóa từ `Tot size`) trong CSV gốc của CICIoT2023 có giá trị thực nghiệm tương ứng với kích thước gói tin trung bình (`_mean(self.packet_lengths)`), nên được xếp loại duy nhất là `Unverified` (`UNVERIFIED`).

### 5.2. Phân tích Phân phối 11 Đặc trưng Trọng yếu (`feature_distribution_comparison.csv`)
Tập dữ liệu tham chiếu CICIoT2023 được thu thập bằng thuật toán **Full-File Vitter Reservoir Sampling** lấy đều `500 dòng/tệp` trên **toàn bộ 100% nội dung của cả 135 tệp train** (đã đọc tổng cộng **`37,120,948` dòng thô**, tương ứng **`37,101,078` dòng hợp lệ**, thu được **`67,500` mẫu**, chi tiết lưu tại `ciciot2023_fullbody_sampling_manifest.csv`). Bảng dưới đây xuất trực tiếp từ `feature_distribution_comparison.csv` cho đúng 11 đặc trưng trong `CRITICAL_11_FEATURES`:

| Feature | Taxonomy Category | Equivalence Status | CICIoT2023 Median | CICIoT2023 IQR | Lab Scapy Median | Lab Scapy IQR | KS Statistic | KS p-value | PSI | Shift Assessment | Detailed Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| flow_duration | Transformed | VERIFIED_TRANSFORMED | 0.0 | 0.1029 | 0.09 | 0.08 | 0.5774 | 4.7237e-46 | 3.4113 | Lệch phân phối mạnh (Significant shift, PSI >= 0.25) | Elapsed flow time in seconds between first and last packet; distinct from Duration (pos 4, TTL). (KS=0.5774, p=4.7237e-46, PSI=3.4113) |
| Rate | Approximated | APPROXIMATED_WINDOW_TO_FLOW | 16.2299 | 119.7243 | 77.7779 | 422.2286 | 0.7003 | 2.5611e-71 | 11.0125 | Lệch phân phối mạnh (Significant shift, PSI >= 0.25) | Flow-level packet rate bounded at 2^23 with safe_duration floor 1e-6 s. (KS=0.7003, p=2.5611e-71, PSI=11.0125) |
| Srate | Approximated | APPROXIMATED_WINDOW_TO_FLOW | 16.2299 | 119.7243 | 44.4445 | 205.5587 | 0.6571 | 1.7466e-61 | 9.2584 | Lệch phân phối mạnh (Significant shift, PSI >= 0.25) | Forward packets per second over flow duration. (KS=0.6571, p=1.7466e-61, PSI=9.2584) |
| Drate | Approximated | APPROXIMATED_WINDOW_TO_FLOW | 0.0 | 0.0 | 33.3334 | 80.0001 | 0.7917 | 6.1463e-97 | NOT ESTIMABLE (Degenerate Bins) | Phân phối nền suy biến (67496/67500 mẫu = 0, chiếm 99.99%); đánh giá qua KS=0.7917 | CICIoT2023 có 67496/67500 dòng bằng 0 (99.99%); Lab có 114/144 luồng Drate > 0. KS=0.7917 (p=6.1463e-97), PSI=NOT ESTIMABLE (Degenerate Bins). |
| Magnitue | Transformed | VERIFIED_TRANSFORMED | 10.3923 | 0.3965 | 11.4642 | 1.6493 | 0.41 | 2.0711e-22 | 11.2981 | Lệch phân phối mạnh (Significant shift, PSI >= 0.25) | Preserves exact CICIoT2023 column spelling 'Magnitue'. (KS=0.4100, p=2.0711e-22, PSI=11.2981) |
| Radius | Transformed | VERIFIED_TRANSFORMED | 0.0 | 0.5059 | 16.3792 | 68.8091 | 0.4173 | 3.1412e-23 | 1.6248 | Lệch phân phối mạnh (Significant shift, PSI >= 0.25) | Derived directly from population standard deviation. (KS=0.4173, p=3.1412e-23, PSI=1.6248) |
| Covariance | Approximated | APPROXIMATED_WINDOW_TO_FLOW | 0.0 | 1.3289 | 0.0 | 1.9868 | 0.3472 | 5.1247e-16 | 3.6733 | Lệch phân phối mạnh (Significant shift, PSI >= 0.25) | Approximated as covariance between subsequent packet lengths and inter-arrival times. (KS=0.3472, p=5.1247e-16, PSI=3.6733) |
| Variance | Approximated | APPROXIMATED_WINDOW_TO_FLOW | 0.0 | 0.08 | 0.0578 | 0.5482 | 0.2825 | 1.1574e-10 | 1.6235 | Lệch phân phối mạnh (Significant shift, PSI >= 0.25) | Normalized squared coefficient of variation bounded at 1.0. (KS=0.2825, p=1.1574e-10, PSI=1.6235) |
| Weight | Approximated | APPROXIMATED_WINDOW_TO_FLOW | 141.55 | 0.0 | 28.0 | 22.0 | 0.7916 | 6.3556e-97 | 3.9413 | Lệch phân phối mạnh (Significant shift, PSI >= 0.25) | Modified product preserving non-zero weight for unidirectional floods. (KS=0.7916, p=6.3556e-97, PSI=3.9413) |
| Duration | Unverified | UNVERIFIED | 64.0 | 0.0 | 64.0 | 0.0 | 0.1958 | 2.5922e-05 | 0.1108 | Biến động vừa (Moderate shift, 0.1 <= PSI < 0.25) | Báo cáo đồng thời KS=0.1958 (p=2.5922e-05) và PSI=0.1108. Phản ánh khác biệt phân phối TTL giữa thiết bị IoT và Lab (UNVERIFIED). |
| Tot_size | Unverified | UNVERIFIED | 54.0 | 4.06 | 65.7143 | 17.5476 | 0.4073 | 4.2248e-22 | 10.4915 | Lệch phân phối mạnh (Significant shift, PSI >= 0.25) | Normalized column name 'Tot_size'; distinct from Tot_sum (pos 34). Kept UNVERIFIED due to semantic discrepancy in CICIoT2023 naming. (KS=0.4073, p=4.2248e-22, PSI=10.4915) |

#### Phân tích Chuyên sâu về `Drate`, `Duration` và Nguồn gốc Khác biệt Phân phối
1. **Đặc trưng `Drate`:** Trong `67,500` mẫu lấy từ toàn bộ 135 tệp train của CICIoT2023, có **`67496/67500` dòng có giá trị bằng `0.0`**. Do hơn 99,99% phân phối tham chiếu tập trung tại điểm `0.0`, các điểm chia phân vị thập phân (*Decile Bin Edges*) bị suy biến hoàn toàn, khiến chỉ số **PSI** (*Population Stability Index - chỉ số ổn định quần thể*) không thể ước lượng được (`NOT ESTIMABLE (Degenerate Bins)`). Tuy nhiên, kiểm định phi tham số **Kolmogorov-Smirnov (KS)** ghi nhận thống kê **`KS = 0.7917`** với **`p-value = 6.1463e-97`**, chứng minh sự khác biệt rõ rệt khi `FlowAccumulator` gom cả các gói tin phản hồi chiều về trong luồng 2 chiều.
2. **Đặc trưng `Duration` (TTL):** Báo cáo đồng thời cả hai thước đo: **`KS = 0.1958` (`p-value = 2.5922e-05`)** và **`PSI = 0.1108`** (`Biến động vừa (Moderate shift, 0.1 <= PSI < 0.25)`). Giá trị trung vị (*Median*) của cả hai tập đều là `64.0`, dẫn đến chỉ số PSI ở mức `0.1108`, nhưng kiểm định KS vẫn phát hiện sự khác biệt có ý nghĩa thống kê ở phần đuôi phân phối TTL.
3. **Phân biệt hai nguồn gốc gây lệch phân phối:**
   - *Khác biệt do dịch chuyển miền dữ liệu (Domain Shift):* Lưu lượng trong CICIoT2023 phát sinh từ hệ sinh thái thiết bị IoT với tỷ trọng lớn các cuộc tấn công tràn ngập 1 chiều, trong khi 144 luồng Scapy là các kịch bản kiểm thử tổng hợp có kiểm soát. (Lưu ý: 144 luồng Scapy chỉ dùng để kiểm thử hành vi bộ trích xuất và phản ứng của mô hình đối với từng mẫu giao thức cụ thể, **không đại diện cho phân phối lưu lượng Web/SSH thực tế trên môi trường mạng sản xuất**).
   - *Khác biệt do công thức trích xuất (Extractor Formula Shift):* CICIoT2023 tính toán đặc trưng trên các cửa sổ gói tin cố định bằng DPKT, trong khi `FlowAccumulator` tích lũy toàn bộ gói tin hai chiều của một phiên 5-tuple.

### 5.3. Tách biệt Chỉ báo Nhị phân (0/1) và Bộ đếm Cờ TCP Đa giá trị (`binary_features_comparison.csv`)

| Category | Field | Metric_Type | CICIoT2023_Value | Lab_Scapy_Value | Delta |
| --- | --- | --- | --- | --- | --- |
| Binary Protocol Indicator (0/1) | HTTP | Presence Percentage (%) | 4.83 | 56.94 | 52.11 |
| Binary Protocol Indicator (0/1) | HTTPS | Presence Percentage (%) | 5.6 | 0.69 | -4.91 |
| Binary Protocol Indicator (0/1) | DNS | Presence Percentage (%) | 0.01 | 0.0 | -0.01 |
| Binary Protocol Indicator (0/1) | Telnet | Presence Percentage (%) | 0.0 | 0.69 | 0.69 |
| Binary Protocol Indicator (0/1) | SMTP | Presence Percentage (%) | 0.0 | 0.0 | 0.0 |
| Binary Protocol Indicator (0/1) | SSH | Presence Percentage (%) | 0.0 | 18.06 | 18.05 |
| Binary Protocol Indicator (0/1) | IRC | Presence Percentage (%) | 0.0 | 0.0 | 0.0 |
| Binary Protocol Indicator (0/1) | TCP | Presence Percentage (%) | 57.35 | 61.81 | 4.46 |
| Binary Protocol Indicator (0/1) | UDP | Presence Percentage (%) | 21.23 | 20.83 | -0.39 |
| Binary Protocol Indicator (0/1) | DHCP | Presence Percentage (%) | 0.0 | 0.0 | 0.0 |
| Binary Protocol Indicator (0/1) | ARP | Presence Percentage (%) | 0.01 | 0.0 | -0.01 |
| Binary Protocol Indicator (0/1) | ICMP | Presence Percentage (%) | 16.34 | 17.36 | 1.02 |
| Binary Protocol Indicator (0/1) | IPv | Presence Percentage (%) | 99.99 | 100.0 | 0.01 |
| Binary Protocol Indicator (0/1) | LLC | Presence Percentage (%) | 99.99 | 100.0 | 0.01 |
| Binary TCP Flag Indicator (0/1) | fin_flag_number | Presence Percentage (%) | 8.66 | 34.72 | 26.06 |
| Binary TCP Flag Indicator (0/1) | syn_flag_number | Presence Percentage (%) | 20.56 | 61.81 | 41.25 |
| Binary TCP Flag Indicator (0/1) | rst_flag_number | Presence Percentage (%) | 9.03 | 27.08 | 18.06 |
| Binary TCP Flag Indicator (0/1) | psh_flag_number | Presence Percentage (%) | 8.86 | 52.08 | 43.22 |
| Binary TCP Flag Indicator (0/1) | ack_flag_number | Presence Percentage (%) | 12.43 | 61.81 | 49.38 |
| Binary TCP Flag Indicator (0/1) | ece_flag_number | Presence Percentage (%) | 0.0 | 0.0 | -0.0 |
| Binary TCP Flag Indicator (0/1) | cwr_flag_number | Presence Percentage (%) | 0.0 | 0.0 | -0.0 |
| Multi-valued TCP Flag Count | ack_count | Mean Packet Count | 0.09 | 2.88 | 2.78 |
| Multi-valued TCP Flag Count | syn_count | Mean Packet Count | 0.33 | 1.24 | 0.91 |
| Multi-valued TCP Flag Count | fin_count | Mean Packet Count | 0.1 | 0.69 | 0.6 |
| Multi-valued TCP Flag Count | urg_count | Mean Packet Count | 6.45 | 0.0 | -6.45 |
| Multi-valued TCP Flag Count | rst_count | Mean Packet Count | 39.2 | 0.27 | -38.93 |

---

## 6. THỰC NGHIỆM 3: HIỆU CHỈNH NGƯỠNG TIN CẬY NHỊ PHÂN (ATTACK VS BENIGN) TRÊN VALIDATION VÀ KIỂM ĐỊNH HOLDOUT

### 6.1. Thiết kế Chia tách 3 Tập Độc lập và Lấy mẫu Reservoir Toàn tệp
Quy trình tuân thủ nghiêm ngặt nguyên tắc cô lập tập kiểm thử:
- **108 tệp Sub-Train:** Lấy mẫu bằng `ClassReservoirSampler` (`50.000 mẫu/lớp`, `seed=42`) thu được **`308,144` dòng** để huấn luyện mô hình thực nghiệm riêng `xgboost_subtrain_108files.ubj` (SHA-256: `b4a0637b84844377eb361c52b4c3e0ce2566627812faafd2fa905066002709f1`).
- **27 tệp Validation:** Duyệt 100% số dòng của cả 27 tệp (`8,057,234` dòng thô $\rightarrow$ `8,052,938` dòng hợp lệ) bằng thuật toán **Full-File Vitter Reservoir Sampling** (`15.000 dòng/tệp`), thu được **`405,000` mẫu** dùng để dò tìm ngưỡng tin cậy.
- **34 tệp Holdout Test:** Duyệt 100% số dòng của cả 34 tệp (`9,565,631` dòng thô $\rightarrow$ `9,560,672` dòng hợp lệ) bằng **Full-File Vitter Reservoir Sampling** (`15.000 dòng/tệp`), thu được **`510,000` mẫu** để kiểm định một lần duy nhất sau khi đã khóa ngưỡng.
- **Phạm vi đánh giá (Evaluation Scope):** Đây là bài toán đánh giá cảnh báo **nhị phân Attack vs Benign** (tất cả 6 lớp độc hại được gộp chung thành nhóm `Attack` đối chiếu với lớp `Benign`), **không phải là chỉ số Macro F1 của bài toán phân loại 7 lớp**.
- **Mục tiêu chọn ngưỡng:** Mốc **Benign FPR < 1,0%** trên tập Validation là mục tiêu thực nghiệm do nhóm nghiên cứu lựa chọn để giảm thiểu cảnh báo giả trên lưu lượng lành tính, không phải là quy chuẩn bắt buộc chung cho mọi trung tâm SOC.

### 6.2. Bảng Dò tìm Ngưỡng trên Tập Validation (`validation_threshold_tuning.csv`)

| Evaluation Scope | Mode / Filter | Confidence Threshold | Binary Attack Precision (%) | Binary Attack Recall (%) | Binary Attack F1 (%) | Benign FPR (%) | Low-confidence sample rate (%) | Alert Count |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Binary (Attack vs Benign) | Pure Argmax (No Filter) | 0.0 | 99.84 | 99.899 | 99.87 | 6.6074 | 0.0 | 395667 |
| Binary (Attack vs Benign) | Argmax + Threshold >= 0.50 | 0.5 | 99.887 | 99.831 | 99.859 | 4.6837 | 0.16 | 395214 |
| Binary (Attack vs Benign) | Argmax + Threshold >= 0.55 | 0.55 | 99.908 | 99.78 | 99.844 | 3.7951 | 0.28 | 394929 |
| Binary (Attack vs Benign) | Argmax + Threshold >= 0.60 | 0.6 | 99.927 | 99.74 | 99.833 | 3.011 | 0.38 | 394693 |
| Binary (Attack vs Benign) | Argmax + Threshold >= 0.65 | 0.65 | 99.944 | 99.701 | 99.823 | 2.2896 | 0.48 | 394471 |
| Binary (Attack vs Benign) | Argmax + Threshold >= 0.70 | 0.7 | 99.958 | 99.667 | 99.812 | 1.7146 | 0.58 | 394281 |
| Binary (Attack vs Benign) | Argmax + Threshold >= 0.75 | 0.75 | 99.972 | 99.632 | 99.802 | 1.1396 | 0.69 | 394088 |
| Binary (Attack vs Benign) | Argmax + Threshold >= 0.80 | 0.8 | 99.98 | 99.586 | 99.783 | 0.8155 | 0.82 | 393875 |
| Binary (Attack vs Benign) | Argmax + Threshold >= 0.85 | 0.85 | 99.989 | 99.549 | 99.769 | 0.4496 | 0.96 | 393696 |
| Binary (Attack vs Benign) | Argmax + Threshold >= 0.90 | 0.9 | 99.995 | 99.508 | 99.751 | 0.2196 | 1.12 | 393509 |
| Binary (Attack vs Benign) | Argmax + Threshold >= 0.95 | 0.95 | 99.997 | 99.457 | 99.726 | 0.115 | 1.34 | 393298 |

### 6.3. Bảng Kiểm định Một lần Duy nhất trên Tập Holdout Test (`holdout_test_verification.csv`)

| Evaluation Scope | Mode / Filter | Confidence Threshold | Binary Attack Precision (%) | Binary Attack Recall (%) | Binary Attack F1 (%) | Benign FPR (%) | Low-confidence sample rate (%) | Alert Count |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Binary (Attack vs Benign) | Pure Argmax (No Filter) | 0.0 | 99.856 | 99.901 | 99.879 | 5.9775 | 0.0 | 498230 |
| Binary (Attack vs Benign) | Argmax + Threshold >= 0.70 | 0.7 | 99.966 | 99.67 | 99.818 | 1.3922 | 0.57 | 496531 |
| Binary (Attack vs Benign) | Argmax + Threshold >= 0.80 | 0.8 | 99.985 | 99.6 | 99.792 | 0.6336 | 0.8 | 496091 |

### 6.4. Bảng Đối chiếu Độ ổn định giữa Validation và Holdout Test (`validation_vs_holdout_comparison.csv`)

| Metric (Binary Attack vs Benign Scope) | Validation Set (27 tệp - Hiệu chỉnh) | Holdout Test Set (34 tệp - Kiểm định độc lập) |
| --- | --- | --- |
| Total Valid Rows Read Across Split Files | 8052938.0 | 9560672.0 |
| Evaluated Reservoir Sample Size | 405000.0 | 510000.0 |
| Pure Argmax Benign FPR (%) | 6.6074 | 5.9775 |
| Threshold = 0.70 (Mốc cũ): Benign FPR (%) | 1.7146 | 1.3922 |
| Threshold = 0.70 (Mốc cũ): Binary Attack Precision (%) | 99.958 | 99.966 |
| Threshold = 0.70 (Mốc cũ): Binary Attack Recall (%) | 99.667 | 99.67 |
| Locked Threshold = 0.80: Benign FPR (%) | 0.8155 | 0.6336 |
| Locked Threshold = 0.80: Binary Attack Precision (%) | 99.98 | 99.985 |
| Locked Threshold = 0.80: Binary Attack Recall (%) | 99.586 | 99.6 |
| Locked Threshold = 0.80: Binary Attack F1 (%) | 99.783 | 99.792 |
| Locked Threshold = 0.80: Low-confidence sample rate (%) | 0.82 | 0.8 |

### 6.5. Nhận xét và Các Lưu ý Phương pháp luận Quan trọng
1. **Kết quả tại ngưỡng khóa `0.80`:** Trên tập Validation (27 tệp), mốc ngưỡng cũ `0.70` có Benign FPR là **`1.7146%`** (`> 1.0%`), trong khi ngưỡng **`0.80`** giảm Benign FPR xuống còn **`0.8155%`** (`< 1.0%`), đạt Binary Attack Precision **`99.98%`** và Binary Attack Recall **`99.586%`**. Khi khóa ngưỡng `0.80` và đánh giá một lần trên tập Holdout Test độc lập (34 tệp), Benign FPR đạt **`0.6336%`**, Binary Attack Precision đạt **`99.985%`** và Binary Attack Recall đạt **`99.6%`**.
2. **Ý nghĩa của chỉ số `Low-confidence sample rate (%)`:** Tại ngưỡng `0.80`, có **`0.82%`** số mẫu trên tập Validation và **`0.8%`** số mẫu trên tập Holdout có xác suất dự đoán tối đa thấp hơn `0.80`. Con số này chỉ biểu thị tỷ lệ mẫu có độ tin cậy thấp bị lọc bỏ nếu áp dụng ngưỡng; báo cáo **không tuyên bố hệ thống thực tế đã triển khai hàng đợi xử lý thứ cấp (secondary inspection queue)**.
3. **Không chuyển giao ngang ngưỡng giữa các mô hình:** Ngưỡng `0.80` được hiệu chỉnh riêng cho mô hình thực nghiệm `xgboost_subtrain_108files.ubj` (huấn luyện trên 108 tệp). Không được tự động áp dụng ngưỡng này sang mô hình gốc `xgboost_original.ubj` nếu chưa thực hiện quy trình hiệu chỉnh độc lập tương ứng cho mô hình đó.
4. **Giới hạn của chỉ số Recall trên tập dữ liệu chuẩn:** Chỉ số Binary Attack Recall `99.6%` phản ánh khả năng thu hồi các mẫu tấn công trong tập kiểm thử tĩnh CICIoT2023, **không được đồng nhất với tỷ lệ phát hiện tấn công trên hạ tầng mạng thực tế** (nơi tồn tại hiện tượng lệch phân phối đặc trưng như đã chứng minh ở Thực nghiệm 2).

---

## 7. DANH MỤC TỆP BẰNG CHỨNG VÀ MÃ BĂM TOÀN VẸN SHA-256 (`ARTIFACTS_MANIFEST_SHA256.csv`)

Toàn bộ `49` tệp trong thư mục `thesis_additional_evidence/xgboost_teacher_feedback_v4/` thuộc cùng một thế hệ thực nghiệm V4 và được kiểm chứng toàn vẹn bằng mã băm SHA-256 dưới đây:

| RelativePath | SizeBytes | SHA256 |
| --- | --- | --- |
| REPORT_XGBOOST_TEACHER_FEEDBACK.md | 51539 | e9d17a65d0fbec09944e4604cb2041090f0afa87123859a65e7e8d8ccad23807 |
| binary_features_comparison.csv | 2128 | 9d27220d42cdf1cb6561eb6f5b289f45698bb1d021596b5f3144cddb48def51c |
| ciciot2023_fullbody_sampling_manifest.csv | 28862 | 6d46d6838eff11f4a498af8e79f4de8e14e8c46d4d2fdfe08301b5b22d74f5d6 |
| comparison_barchart.png | 111745 | ba864261ea9bb2ae1c1fa7a9ad0b8f42c07d254c8297cee52d533ae4d0ae013a |
| comparison_metrics.json | 7465 | a356b88bf622b73e7b8ad19be8455ad49b59731e6f3336b97c6ce85593abc395 |
| confidence_threshold_tradeoff.png | 133151 | 6e2e36e3ec3d8584c6d6b76d9b0a71c0f45f92f9513494c09a098f30bacbcd24 |
| confidence_tuning_summary.json | 3182 | 63fa996c968d46f746d44b00c362209b99dc9d7a97156d47f1e70c6b4a7ab32b |
| confusion_matrix_rf.csv | 257 | 13269e23b7f0966cd4ca1c532507c8cf0c92de669f8b53162e16cd3333b05022 |
| confusion_matrix_rf.png | 121114 | 2df70c46f6c63753f3fba1ca010ebcd3612e38d892136684494c08f5944e349a |
| confusion_matrix_scapy_inference.csv | 279 | 2f17d6386f146e70f605f9901b775af7b55698eabb0070a653cd1e83df9ba4d8 |
| confusion_matrix_xgboost.csv | 253 | 5b7ce7b8291a11362e934cbb7dfb1d134a655d45ff56545928aa2756105ca3c5 |
| confusion_matrix_xgboost.png | 118348 | 62490007b7c25d488b944c038a52a1fcb31dc93059c46e423c6cc23fe4126057 |
| distribution_11_features.png | 457830 | 71f51c2d087b80f87fcdabd745470f6fbc06e8c9b0cf322689286a0406452a29 |
| exp2_scapy_distribution_summary.json | 2413 | 90ce64bee221e7f86cacda16eb7921b54b36885632793f96f2cdcede9b84ce3f |
| experiment_1_rf_vs_xgb_retrained.log | 7463 | c48d056138cd2402457f46cd120ee9ef9fafefbc4631f153794415cebe00e524 |
| experiment_2_scapy_pcap_distribution.log | 6209 | 2f9477ed4009364badec080db1efef5d257635426e57f608e0eaa7d3909f3174 |
| experiment_3_confidence_validation.log | 10114 | e3c4ff2f52e04a7d0a8d8152f5884afd96b3d19c9ad504e873c952fca26f87e3 |
| feature_distribution_comparison.csv | 3302 | 649c41b92495d299f915cc3a1adedca350dd7d2e8c8233f953555ecb25c42df5 |
| feature_taxonomy_46.csv | 10527 | d40fcd37894e12284b2e02787f91362ec17852e7e246d521494199b1ce0f951b |
| generate_report_and_manifest_v4.py | 36223 | c5d411b8f4068700f6056319b4e56e5f519f27e2f0506623a2fcf24e2c71dd7e |
| holdout_sampling_manifest.csv | 8416 | 971bf8c5ea4f505b7b8b75e13f70a214c4cb6affc389d1a21431f66a6cb8dda7 |
| holdout_test_verification.csv | 471 | 87cbb2b226f111c5dc3d8fb4c2c6b9bc8f6884569912a5eb06b71429088a2226 |
| lab_144_flows_features.csv | 54413 | 0c28088acc5f1bf8dc238d5ddcbadb4df8e846f6ec5032d275dc98caf0ca02c5 |
| lab_controlled_traffic.pcap | 176051 | 360db39ec367224e0d216497784e6ebd62bc0ed4b4a69c539ea1724526fafc35 |
| model_comparison.csv | 894 | 2d2bdd45ba91efced7a710c3fe540e54da5ce56522dbc3b2d99912d7da8b0529 |
| pcap_packet_level_verification.csv | 254970 | 962cf8b322b132193179b89eee74d4b479750aabc8f650be56430e444d079636 |
| pcap_synchronization_verification.csv | 11086 | 94cb83a29f0a8e05c07259a4c2998e8332bde68025dba1bca5d092c86ec56518 |
| per_class_comparison.csv | 476 | ae2321cef282929fd8868d5a06a8a518d7648b7da758be7c16c7251d29290bb3 |
| per_class_f1_comparison.png | 102698 | bdc449e987ee88dc77ba47765a58e2fb6760ca118edda3308a58d08b42df728b |
| random_forest_identical.joblib | 81022433 | d7674cffc2b16399d30107e8b203042f6c14b3d5493087e8049cf32e06d2ef25 |
| run_confidence_tuning_v4.py | 25295 | 5e234a282e02c889b6a3d0aadabfca5e4e1dec10dcf40419883524e8ceaf7d76 |
| run_distribution_analysis_v4.py | 52062 | 07642f4acb9eceb3705443b866417d675d39fcc6caeae508afd7a40ee624bd96 |
| run_rf_experiment_v4.py | 20883 | ed9d49ee70ee140707cf51f7d97bca700df1c85486a6656a8bac20ae0b416a49 |
| scapy_144_flows_scenario_breakdown.csv | 1230 | a35e51ff554dc71efad214f1e0857d4d4ed365f2d1e89112914925b4b17b3964 |
| split_holdout_34_files.txt | 1970 | 2bb4a5d20cf5aadbed4e5e129a3863f6750c23fdf0718439ab15c08dce3a1d66 |
| split_subtrain_108_files.txt | 6262 | 96d964fdc86ce138095f475c73163fbc257e40adb11df6c225103f67e832adaa |
| split_validation_27_files.txt | 1564 | 3076df7e5ff65b783e1c8b6c90c056c878bf388ae31db3137c4f206e7e53d2e3 |
| test_files_list.txt | 1970 | 2bb4a5d20cf5aadbed4e5e129a3863f6750c23fdf0718439ab15c08dce3a1d66 |
| test_sampling_manifest.csv | 8394 | ee7176fe0ef400d157422325a61b82d7242213d39a6318aae6402f4ac8b97e3a |
| train_files_list.txt | 7828 | 24064b773b02a7638fd30742fb9c28cd383ff378a757b9840349019380b9dd71 |
| validation_sampling_manifest.csv | 6657 | 3687ba42503fc668de69f203babbe303780ce86d336c1ebd9a1ef80bedff7797 |
| validation_threshold_tuning.csv | 1257 | 4f48665c0b77ca165e673bbd78ab7682bd3fd054ea6fa9120204e28e5f690f80 |
| validation_vs_holdout_comparison.csv | 810 | d69b8833c859af2c5da0885cab4c64b05dc1c4b603822f26f027696e5de3d993 |
| xgboost_inference_144_flows.csv | 19035 | 003d15bdd656ded7705a6d4c40883ddfa3f2647b3539b351c03830a7d0881519 |
| xgboost_original.ubj | 25788428 | 18d3ebbe66d1abf869f3a5d8d88b02955e7a437b73f460e3fa67b6ac2e30595c |
| xgboost_original_manifest.json | 1198 | fa46aad46d48bdcb08e6a2233d54fb224def0ca3cad7302ecaee3489b6627d2d |
| xgboost_original_run_metadata.json | 14161 | 97f53d0e9d35a743af40a1c5a1cd2117cfe16348076d6fe34cdf14d8fb55f6dc |
| xgboost_retrained_identical.ubj | 25700349 | 4f3abff7ccefad0bc34e7d2e7daeb2ea6230d70983114cf603fd0c11d05c1b15 |
| xgboost_subtrain_108files.ubj | 21655610 | b4a0637b84844377eb361c52b4c3e0ce2566627812faafd2fa905066002709f1 |
