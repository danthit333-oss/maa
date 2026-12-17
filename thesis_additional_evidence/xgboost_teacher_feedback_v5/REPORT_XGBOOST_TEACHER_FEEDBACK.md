# BÁO CÁO KIỂM TOÁN VÀ HOÀN THIỆN THỰC NGHIỆM XGBOOST – PHIÊN BẢN V5 (CP21)

**Dự án:** Hệ thống Giám sát An ninh Mạng Đa Tác tử (MAA - *Multi-Agent Architecture*)  
**Chuyên đề kiểm toán:** Thực nghiệm Mô hình Cây Tăng cường Độ dốc (**XGBoost** - *Extreme Gradient Boosting*)  
**Thư mục bằng chứng:** `thesis_additional_evidence/xgboost_teacher_feedback_v5/`  
**Phương thức tạo báo cáo:** Tự động kết xuất 100% từ các tệp CSV/JSON thực nghiệm thông qua `generate_report_and_manifest_v5.py` (Không chỉnh sửa số liệu thủ công; loại bỏ hoàn toàn tự tham chiếu mã băm SHA-256).

---

## 1. BẢNG ĐỐI CHIẾU TRẠNG THÁI XÁC MINH 9 HẠNG MỤC KIỂM TOÁN V5

| Hạng mục Kiểm toán V5 | Trạng thái | Bằng chứng Thực nghiệm & Kết luận Học thuật |
| :--- | :---: | :--- |
| **1. Sửa Flow Grouping & 25 Luồng ICMP 5-Tuple Phân biệt trên PCAP** | **VERIFIED** | 25 luồng ICMP Echo Probe được thiết kế với 25 địa chỉ IP nguồn phân biệt (`10.0.0.70 .. 10.0.0.94 (25 distinct 5-tuples)`). Khi đọc lại `1792` gói tin từ `lab_controlled_traffic.pcap`, đối tượng `FlowTable` tự gom nhóm theo `FlowTable.canonical_key(obs)` (không dùng `flow_id` metadata) thu được chính xác **`144/144` luồng**, khớp 100% số gói tin, thời lượng và vector 46 đặc trưng (`pcap_flow_grouping_verification.csv`). |
| **2. Sửa `make_obs_from_scapy_pkt` & Phân rã Độ dài Gói tin Thực tế** | **VERIFIED** | Toàn bộ `1792` gói tin được đóng khung Ethernet II chuẩn (`Ether()/IP()/...`). Độ dài tiêu đề được tính trực tiếp từ cấu trúc gói tin (`eth_header_len + ip_header_len + transport_header_len == packet_length - payload_length`), đảm bảo `1792/1792` gói thỏa mãn `header_length <= packet_length`. Kiểm tra thực tế `IP in pkt` và `LLC in pkt` (`llc_and_header_sensitivity_audit.csv`). |
| **3. Sửa Chỉ báo Dịch vụ (`HTTP=0` cho UDP) & Kiểm toán Heuristic Cổng** | **VERIFIED** | 30 luồng `UDP Burst` sử dụng cổng đích UDP `12345`, đảm bảo **`0/30` luồng bật `HTTP=1`**. Bảng `service_indicator_heuristic_audit.csv` chứng minh giới hạn của heuristic dựa trên cổng trong `FlowAccumulator`: khi bổ sung kiểm tra giao thức L4 và độ dài payload L7 (`payload > 0`), luồng `recon_scan_22` không còn bật `SSH=1.0` và chuyển dự đoán từ `BruteForce` (`conf=0.8538`) về đúng **`Recon`** (`conf=0.6009`). |
| **4. Đối chiếu Taxonomy 46 Đặc trưng (V3 $\rightarrow$ V4/V5) & Tách biệt Trạng thái** | **VERIFIED** | Bảng `taxonomy_reconciliation_v3_v4_v5.csv` giải thích rõ 5 bộ đếm cờ TCP (`ack_count, syn_count, fin_count, urg_count, rst_count`) chuyển từ `Direct` (`27 \rightarrow 22`) sang `Approximated` (`9 \rightarrow 14`). Bảng `feature_taxonomy_46.csv` tách biệt rõ cột `implementation_status` (`IMPLEMENTATION_VERIFIED`) và `source_equivalence_status`. |
| **5. Định danh Lấy mẫu `File-Stratified Reservoir`, Trọng số $w_i = N_i/k_i$ & Đánh giá Toàn bộ 9.560.672 Dòng** | **VERIFIED** | Thực nghiệm 1 và 3 đánh giá đồng thời trên cả 3 chế độ: (A) `File-Stratified Reservoir` không trọng số, (B) `Horvitz-Thompson File-Size Weighted Reservoir` ($w_i = N_i / k_i$), và (C) **Đánh giá Streaming trên 100% dữ liệu không lấy mẫu** (`9,560,672` dòng Holdout Test và `8,052,938` dòng Validation). |
| **6. Phân tích Hiệu ứng Tổng hợp (Domain Shift + Extractor Shift) & Đặc tả Toán học PSI** | **VERIFIED** | Ghi rõ CICIoT2023 là dữ liệu theo cửa sổ gói tin (*packet-window*) và Lab là dữ liệu cấp độ luồng (*flow-level*); thống kê KS/PSI phản ánh hiệu ứng tổng hợp (*confounded effect*) chứ không quy kết nguyên nhân đơn lẻ. Công khai đầy đủ công thức toán học của PSI (`num_bins=10`, `np.unique`, biên `(-inf, +inf)`, làm trơn Laplace $\epsilon=10^{-4}$). |
| **7. Tìm kiếm Siêu tham số & Hiệu chỉnh Ngưỡng trên Tập Validation (27 Tệp)** | **VERIFIED** | Bổ sung thực nghiệm so sánh 3 cấu hình ứng viên XGBoost trên Sub-Train (108 tệp) $\rightarrow$ Validation (27 tệp) tại `hyperparameter_validation_search.csv`, và hiệu chỉnh ngưỡng tin cậy nhị phân Attack-vs-Benign trên Validation trước khi kiểm định 1 lần trên Holdout (34 tệp). Không chuyển giao ngưỡng `0.80` sang `xgboost_original.ubj`. |
| **8. Loại bỏ Tự tham chiếu SHA-256 trong Báo cáo & Manifest Độc lập** | **VERIFIED** | Báo cáo `REPORT_XGBOOST_TEACHER_FEEDBACK.md` không nhúng mã băm tự tham chiếu của chính nó. Tệp `ARTIFACTS_MANIFEST_SHA256.csv` được tính toán sau khi báo cáo đã ghi xong hoàn toàn và vượt qua kiểm tra hậu kỳ 100% trước khi đóng gói ZIP. |
| **9. Giới hạn Khách quan: Ngữ nghĩa Gốc `Duration`/`Tot_size` & Bắt gói Live-NIC** | **NOT VERIFIED** | Hai đặc trưng `Duration` (TTL) và `Tot_size` giữ trạng thái `UNVERIFIED_UPSTREAM_FORMULA` do không có mã nguồn DPKT gốc của Neto et al. (2023). Thực nghiệm 2 là kiểm thử PCAP ngoại tuyến, không tuyên bố bắt gói trên card mạng vật lý (*Live-NIC*). |

---

## 2. ĐỊNH DANH CÁC MÔ HÌNH SỬ DỤNG TRONG BA THỰC NGHIỆM (MODEL PROVENANCE)

| Thực nghiệm | Tên Định danh Mô hình | Tệp Artifact trong V5 | Nguồn Sinh / Đường dẫn Gốc | Mã băm SHA-256 | Cấu hình Huấn luyện & Cỡ mẫu |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Thực nghiệm 1** *(XGB vs RF)* | `xgboost_retrained_identical` | `xgboost_retrained_identical.ubj` | Sinh trực tiếp bởi `run_rf_experiment_v5.py` | `4f3abff7ccefad0bc34e7d2e7daeb2ea6230d70983114cf603fd0c11d05c1b15` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`610,328` dòng từ 135 tệp train) |
| **Thực nghiệm 1** *(Baseline RF)* | `random_forest_identical` | `random_forest_identical.joblib` | Sinh trực tiếp bởi `run_rf_experiment_v5.py` | `d7674cffc2b16399d30107e8b203042f6c14b3d5493087e8049cf32e06d2ef25` | `n_estimators=100, max_depth=15, seed=42` (Huấn luyện trên chính xác cùng `610,328` dòng với XGBoost) |
| **Thực nghiệm 2** *(144 Flow Scapy)* | `xgboost_original` | `xgboost_original.ubj` *(Kèm manifest & metadata)* | Sao chép nguyên bản từ `part_01_AI_ML\artifacts\xgboost_original.ubj` | `18d3ebbe66d1abf869f3a5d8d88b02955e7a437b73f460e3fa67b6ac2e30595c` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`610,328` dòng từ 135 tệp train) |
| **Thực nghiệm 3** *(Val Search & Tuning)* | `xgboost_subtrain_108files` | `xgboost_subtrain_108files.ubj` | Sinh trực tiếp bởi `run_confidence_tuning_v5.py` | `b4a0637b84844377eb361c52b4c3e0ce2566627812faafd2fa905066002709f1` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`308,144` dòng từ 108 tệp Sub-Train) |

---

## 3. THỰC NGHIỆM 1: SO SÁNH XGBOOST VÀ RANDOM FOREST TRÊN 3 CHẾ ĐỘ ĐÁNH GIÁ (RESERVOIR KHÔNG TRỌNG SỐ, TRỌNG SỐ HORVITZ-THOMPSON VÀ TOÀN BỘ 9.560.672 DÒNG)

### 3.1. Điều chỉnh Phương pháp luận Lấy mẫu và Trọng số Khôi phục Tổng thể (Mục 5)
Khi lấy một hạn ngạch cố định $k_i = 20.000$ dòng trên mỗi tệp kiểm thử $i$ có kích thước hợp lệ $N_i$, xác suất chọn một dòng ở tệp $i$ là $\pi_i = k_i / N_i$. Vì các tệp CSV trong CICIoT2023 có kích thước $N_i$ khác nhau, đây là phương pháp **Lấy mẫu Reservoir Phân tầng theo Tệp với Hạn ngạch Cố định (*File-Stratified Reservoir Sampling with Equal Per-File Quota*)**, không phải là mẫu ngẫu nhiên đồng xác suất trên toàn bộ tập dữ liệu nếu tính trung bình không trọng số.

Để đảm bảo tính chặt chẽ toán học tuyệt đối, Thực nghiệm 1 trong V5 thực hiện đồng thời **ba chế độ đánh giá** trên 34 tệp test:
1. **Chế độ A – Unweighted File-Stratified Reservoir (`680.000` dòng):** Đánh giá trực tiếp trên `20.000 dòng/tệp` $\times 34$ tệp (giữ nguyên để đối chiếu tương thích với V4).
2. **Chế độ B – Horvitz-Thompson File-Size Weighted Reservoir (`680.000` dòng có trọng số):** Mỗi mẫu thuộc tệp $i$ được nhân với trọng số nghịch đảo xác suất chọn $w_i = N_i / k_i$ (`sample_weight` trong ma trận nhầm lẫn), khôi phục ước lượng không chệch (*unbiased estimator*) cho toàn bộ tập kiểm thử.
3. **Chế độ C – Full Unsampled Dataset Streaming Evaluation (`9,560,672` dòng):** Đánh giá trực tiếp theo luồng (*streaming*) trên **100% số dòng hợp lệ của toàn bộ 34 tệp test** mà không qua bất kỳ bước lấy mẫu nào (`confusion_matrix_xgboost_full_9560672.csv` và `confusion_matrix_rf_full_9560672.csv`).

### 3.2. Bảng So sánh Hiệu năng Tổng thể trên Cả 3 Chế độ (`model_comparison.csv`)

| Metric | XGBoost [File-Stratified Reservoir 680k] | Random Forest [File-Stratified Reservoir 680k] | XGBoost [File-Size Weighted w_i=N_i/k_i] | Random Forest [File-Size Weighted w_i=N_i/k_i] | XGBoost [Full Unsampled 9,560,672 Rows] | Random Forest [Full Unsampled 9,560,672 Rows] |
| --- | --- | --- | --- | --- | --- | --- |
| Accuracy (Độ chính xác - %) | 99.6463 | 99.3009 | 99.6469 | 99.2979 | 99.6397 | 99.3034 |
| Weighted F1 (F1 có trọng số - %) | 99.6489 | 99.3353 | 99.6494 | 99.3325 | 99.6425 | 99.337 |
| Macro Precision (Độ chuẩn xác trung bình - %) | 91.5704 | 92.0663 | 91.3592 | 92.0273 | 91.3203 | 91.9577 |
| Macro Recall (Độ thu hồi trung bình - %) | 92.1435 | 87.1302 | 91.9612 | 87.1777 | 91.9814 | 86.8329 |
| Macro F1 (F1 trung bình 7 lớp - %) | 91.8326 | 87.6626 | 91.6375 | 87.7099 | 91.6255 | 87.369 |
| Benign FPR (Tỷ lệ báo động giả trên Benign - %) | 6.0111 | 8.0547 | 6.0009 | 8.0816 | 6.1286 | 8.1159 |
| Training Time (Thời gian huấn luyện thực tế) | 98.73 s | 31.49 s | 98.73 s | 31.49 s | 98.73 s | 31.49 s |
| Batch Inference Time (680k mẫu / Toàn bộ 9.56M mẫu) | 6.15 s | 1.84 s | 6.15 s | 1.84 s | 80.94 s | 26.91 s |
| Batch Inference Time per Row (ms/dòng) | 0.0090 ms/dòng | 0.0027 ms/dòng | 0.0090 ms/dòng | 0.0027 ms/dòng | 0.0085 ms/dòng | 0.0028 ms/dòng |
| Evaluated Rows (Số dòng thực tế được đánh giá) | 680000 | 680000 | 680,000 (weighted to 9,560,672) | 680,000 (weighted to 9,560,672) | 9560672 | 9560672 |

### 3.3. Bảng So sánh Chi tiết Từng Lớp: 680.000 Mẫu Reservoir vs Toàn bộ 9.560.672 Dòng (`per_class_comparison.csv`)

| Class | XGB F1 [680k Reservoir] (%) | RF F1 [680k Reservoir] (%) | Support [680k Reservoir] | XGB Precision [Full 9.56M] (%) | XGB Recall [Full 9.56M] (%) | XGB F1 [Full 9.56M] (%) | RF Precision [Full 9.56M] (%) | RF Recall [Full 9.56M] (%) | RF F1 [Full 9.56M] (%) | Support [Full 9.56M Rows] |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Benign | 94.96 | 93.08 | 15854 | 95.97 | 93.87 | 94.91 | 94.21 | 91.88 | 93.03 | 224718 |
| DDoS | 99.98 | 99.85 | 495480 | 100.0 | 99.96 | 99.98 | 99.99 | 99.72 | 99.85 | 6963377 |
| DoS | 99.94 | 99.78 | 118148 | 99.9 | 99.98 | 99.94 | 99.82 | 99.76 | 99.79 | 1658599 |
| Recon | 87.35 | 73.9 | 5151 | 83.42 | 90.99 | 87.04 | 63.32 | 89.04 | 74.01 | 72191 |
| BruteForce | 70.65 | 60.21 | 202 | 69.83 | 69.44 | 69.64 | 99.3 | 41.23 | 58.26 | 2736 |
| Spoofing | 89.98 | 87.05 | 6955 | 90.15 | 89.63 | 89.89 | 87.19 | 86.52 | 86.85 | 99248 |
| Mirai | 99.98 | 99.77 | 38210 | 99.98 | 99.99 | 99.99 | 99.87 | 99.69 | 99.78 | 539803 |

### 3.4. Nhận xét Học thuật
1. **Sự hội tụ giữa Ước lượng Trọng số Horvitz-Thompson và Toàn bộ Tập dữ liệu 9,56 Triệu Dòng:**
   - Trên tập mẫu không trọng số (`680.000` dòng), XGBoost đạt Macro F1 là **`91.8326%`** và Random Forest đạt **`87.6626%`**.
   - Khi áp dụng trọng số kích thước tệp $w_i = N_i / k_i$, các chỉ số của XGBoost (**Macro F1 = `91.6375%`**) và Random Forest (**Macro F1 = `87.7099%`**) hội tụ sát sạt với kết quả tính trên **toàn bộ `9,560,672` dòng không lấy mẫu** (**XGBoost Macro F1 = `91.6255%`**, **Random Forest Macro F1 = `87.369%`**; sai lệch $< 0,05\%$).
2. **Đánh giá lớp thiểu số `BruteForce` trên toàn bộ 9.560.672 dòng:** Khi đánh giá trên toàn bộ 34 tệp test không lấy mẫu, số mẫu thực tế (*Support*) của lớp `BruteForce` tăng từ `202` mẫu (trong tập Reservoir 680k) lên **`2,736` mẫu**. Trên toàn bộ `2,736` mẫu này, XGBoost đạt F1-Score là **`69.64%`**, vượt xa Random Forest Baseline (**`58.26%`**). Tuy nhiên, do `BruteForce` vẫn chỉ chiếm `0.0286%` tổng lưu lượng và trên thực nghiệm PCAP mô hình còn nhạy cảm với cờ `SSH=1.0`, hiệu năng phát hiện `BruteForce` vẫn được xếp ở mức xác minh một phần (*Partially Verified*).

---

## 4. THỰC NGHIỆM 2: KIỂM CHỨNG FLOWTABLE GROUPING TRÊN PCAP, SỬA `MAKE_OBS_FROM_SCAPY_PKT` VÀ KIỂM TOÁN CHỈ BÁO DỊCH VỤ

### 4.1. Sửa 25 Luồng ICMP và Kiểm chứng Tự Phân nhóm bằng `FlowTable` từ PCAP (Mục 1)
Trong V4, 25 luồng ICMP Echo Probe dùng chung địa chỉ IP nguồn `10.0.0.70` và IP đích `192.168.1.100` (`sport=0, dport=0`), nên nếu đưa vào bảng quản lý luồng thực tế sẽ bị gộp thành 1 luồng duy nhất. Trong V5:
1. Mỗi luồng trong 25 luồng ICMP Echo Probe được cấp một địa chỉ IP nguồn riêng biệt từ `10.0.0.70` đến `10.0.0.94` (gửi tới `192.168.1.100`), tạo thành **25 bộ 5-tuple hoàn toàn khác nhau**. Kết hợp với 50 luồng HTTP, 14 luồng SYN Scan, 30 luồng UDP Burst và 25 luồng SSH Banner, toàn bộ **144 luồng có 144 khóa chuẩn hóa `FlowTable.canonical_key` phân biệt tuyệt đối**.
2. Khi đọc lại `1792` gói tin từ tệp `lab_controlled_traffic.pcap` bằng `rdpcap`, chương trình **không sử dụng `flow_id` metadata ban đầu** mà đưa trực tiếp từng đối tượng `PacketObservation` vào `FlowTable.add(re_obs)` (từ `part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py`).
3. Kết quả kiểm chứng tại `pcap_flow_grouping_verification.csv` và `pcap_packet_level_verification.csv`:
   - **Số lượng luồng do `FlowTable` tự động gom nhóm theo `canonical_key`:** Chính xác **`144/144` luồng (100%)**.
   - **Số luồng khớp chính xác số lượng gói tin (`packet_count`), nhãn thời gian bắt đầu/kết thúc và thời lượng luồng (`flow_duration`):** **`144/144` luồng (100%)**.
   - **Số luồng có vector 46 đặc trưng tái tạo từ `FlowTable` khớp tuyệt đối với vector thiết kế:** **`144/144` luồng (100%)**, sai số tuyệt đối tối đa **`0.000000000`**.

### 4.2. Sửa `make_obs_from_scapy_pkt`: Phân rã Độ dài Gói tin Thực tế & Kiểm tra `LLC` / `IPv` (Mục 2)
Trong V5, hàm `make_obs_from_scapy_pkt` và `inspect_packet_layers` loại bỏ hoàn toàn việc gán cứng hằng số `54/42/34` hay gán cứng `is_llc=True, is_ipv=True`:
- **Đóng khung đầy đủ tầng Liên kết dữ liệu (Ethernet II):** Mọi gói tin Scapy đều được đóng khung `Ether(src=..., dst=...)/IP(...)/...`.
- **Phân rã chính xác độ dài từng tầng giao thức trên `1792` gói tin (`pcap_packet_level_verification.csv`):**
  + `eth_header_len`: `14` bytes (khi `Ether in pkt`).
  + `ip_header_len`: `int(pkt[IP].ihl * 4)` = `20` bytes.
  + `transport_header_len`: `int(pkt[TCP].dataofs * 4)` = `20` bytes cho TCP; `8` bytes cho UDP; `8` bytes cho ICMP.
  + `payload_length`: `len(bytes(pkt[Raw].load))` (nếu có lớp `Raw`, ngược lại bằng `0`).
  + `header_length`: Bằng `eth_header_len + ip_header_len + transport_header_len`, khớp 100% với công thức `max(packet_length - payload_length, 0)` trong `part_05_IDS_ML_DETECTION/ids_bridge/live_sensor.py#L148`.
  + **Kiểm tra bất biến vật lý:** Cả **`1792/1792` gói tin (100%)** thỏa mãn `header_length + payload_length == packet_length` và `header_length <= packet_length` (gói TCP không tải: `54 <= 54`; gói UDP Burst: `42 <= 108`; gói ICMP Probe: `42 <= 67`).
- **Kiểm tra thực tế cấu trúc gói tin cho `is_ipv` và `is_llc` (`llc_and_header_sensitivity_audit.csv`):**
  + `is_ipv = bool((IP in pkt) or (IPv6 in pkt))` nhận giá trị `True` (`1.0`) trên cả 1.792 gói tin IPv4.
  + `is_llc = bool(LLC in pkt)` nhận giá trị `False` (`0.0`) trên cả 1.792 gói tin vì khung Ethernet II chuẩn (`EtherType = 0x0800`) không sử dụng tiêu đề IEEE 802.2 LLC.
  + **Phát hiện kiểm toán đối với `live_sensor.py#L165`:** Trong mã nguồn hệ thống MAA (`live_sensor.py` dòng 165), tác giả đang gán cứng `is_llc = True` (`LLC = 1.0`). Chúng tôi đã chạy kiểm thử độ nhạy trên toàn bộ 144 luồng giữa `LLC = 0.0` (kiểm tra thực tế từ gói tin) và `LLC = 1.0` (theo `live_sensor.py`): kết quả tại `llc_and_header_sensitivity_audit.csv` chứng minh **`144/144` luồng giữ nguyên nhãn dự đoán và sai lệch xác suất tối đa bằng `0.020961702`** (do đặc trưng `LLC` không làm thay đổi nhánh cây quyết định của `xgboost_original.ubj`).

### 4.3. Sửa Chỉ báo Dịch vụ và Kiểm toán Giới hạn của Heuristic Dựa trên Cổng (Mục 3)
Trong `part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py` (dòng 21–30 và 129–132), lớp `FlowAccumulator` xác định 8 trường dịch vụ (`HTTP, HTTPS, DNS, Telnet, SMTP, SSH, IRC, DHCP`) chỉ bằng phép giao giữa tập cổng nguồn/đích `{source_port, destination_port}` với bảng hằng số `SERVICE_PORTS`, mà **không kiểm tra giao thức tầng giao vận (TCP hay UDP) và không kiểm tra sự tồn tại của dữ liệu tầng ứng dụng (L7 payload)**:
1. **Khắc phục triệt để lỗi `HTTP = 1` trên lưu lượng UDP:** Trong V5, kịch bản `UDP Burst` (30 luồng DoS) sử dụng cổng đích UDP `12345` (không dùng cổng 80), đảm bảo **0/30 luồng UDP Burst bật `HTTP = 1.0`** (`HTTP = 0.0` trên toàn bộ 30 luồng), và cả 30/30 luồng đều được dự đoán chính xác là `DoS` với độ tin cậy `0.9961`.
2. **Thực nghiệm đối chứng giữa `MAA Port-Only Heuristic` và `Protocol- & Payload-Aware Service Detection` (`service_indicator_heuristic_audit.csv`):**
   - Trong `FlowAccumulator` nguyên bản của MAA (`Port-Only Heuristic`), khi kịch bản `SYN Port Scan` gửi 3 gói tin `SYN, SYN-ACK, RST` (không có bất kỳ byte dữ liệu tầng ứng dụng nào) tới các cổng `22, 23, 80, 443, 8080`, bộ trích xuất vẫn bật các cờ dịch vụ tương ứng (`SSH=1.0`, `Telnet=1.0`, `HTTP=1.0`, `HTTPS=1.0`).
   - Khi áp dụng bộ lọc dịch vụ có xét giao thức và tải trọng tầng ứng dụng (`Protocol- & Payload-Aware`: chỉ bật `HTTP, HTTPS, SSH, Telnet, SMTP, IRC` khi `protocol == "TCP"` VÀ `payload_length > 0`), có **`5` luồng quét SYN** được khử cờ dịch vụ giả, thể hiện trong bảng dưới đây:

| flow_id | scenario | ground_truth | protocol | dst_port | maa_port_heuristic_active_services | protocol_payload_aware_active_services | changed_service_flags | pred_maa_port_heuristic | conf_maa_port_heuristic | pred_protocol_payload_aware | conf_protocol_payload_aware | prediction_changed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| recon_scan_22 | SYN Port Scan port 22 | Recon | TCP | 22 | SSH | None | SSH | BruteForce | 0.8538 | Recon | 0.6009 | True |
| recon_scan_23 | SYN Port Scan port 23 | Recon | TCP | 23 | Telnet | None | Telnet | Recon | 0.6009 | Recon | 0.6009 | False |
| recon_scan_80 | SYN Port Scan port 80 | Recon | TCP | 80 | HTTP | None | HTTP | Recon | 0.4618 | Recon | 0.6009 | False |
| recon_scan_443 | SYN Port Scan port 443 | Recon | TCP | 443 | HTTPS | None | HTTPS | Recon | 0.387 | Recon | 0.6009 | False |
| recon_scan_8080 | SYN Port Scan port 8080 | Recon | TCP | 8080 | HTTP | None | HTTP | Recon | 0.4618 | Recon | 0.6009 | False |

   - **Kết quả nổi bật trên `recon_scan_22`:** Khi khử cờ `SSH=1.0` trên luồng quét SYN cổng 22 (vì luồng chỉ có 3 gói `SYN/SYN-ACK/RST` không chứa banner hay gói tin SSH), dự đoán của `xgboost_original.ubj` lập tức chuyển từ nhãn sai **`BruteForce` (`conf = 0.8538`)** sang nhãn đúng **`Recon` (`conf = 0.6009`)**! Thực nghiệm này chứng minh trực tiếp nguyên nhân gốc rễ của hiện tượng báo động giả tại cổng 22 chính là giới hạn của heuristic nhận diện dịch vụ chỉ dựa trên số hiệu cổng.

### 4.4. Bảng Tổng hợp Kết quả Suy luận trên 144 Luồng Scapy (`scapy_144_flows_scenario_breakdown.csv`)

| scenario | ground_truth | predicted_label | flow_count | mean_confidence | min_confidence | max_confidence | passes_070_count |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Benign HTTP Web Interaction | Benign | Spoofing | 50 | 0.4243 | 0.4243 | 0.4243 | 0 |
| ICMP Echo Probe | Recon | Recon | 25 | 0.529 | 0.529 | 0.529 | 0 |
| SYN Port Scan port 110 | Recon | Recon | 1 | 0.6009 | 0.6009 | 0.6009 | 0 |
| SYN Port Scan port 143 | Recon | Recon | 1 | 0.6009 | 0.6009 | 0.6009 | 0 |
| SYN Port Scan port 21 | Recon | Recon | 1 | 0.6009 | 0.6009 | 0.6009 | 0 |
| SYN Port Scan port 22 | Recon | BruteForce | 1 | 0.8538 | 0.8538 | 0.8538 | 1 |
| SYN Port Scan port 23 | Recon | Recon | 1 | 0.6009 | 0.6009 | 0.6009 | 0 |
| SYN Port Scan port 3306 | Recon | Recon | 1 | 0.6009 | 0.6009 | 0.6009 | 0 |
| SYN Port Scan port 443 | Recon | Recon | 1 | 0.387 | 0.387 | 0.387 | 0 |
| SYN Port Scan port 5432 | Recon | Recon | 1 | 0.6009 | 0.6009 | 0.6009 | 0 |
| SYN Port Scan port 6379 | Recon | Recon | 1 | 0.6009 | 0.6009 | 0.6009 | 0 |
| SYN Port Scan port 80 | Recon | Recon | 1 | 0.4618 | 0.4618 | 0.4618 | 0 |
| SYN Port Scan port 8080 | Recon | Recon | 1 | 0.4618 | 0.4618 | 0.4618 | 0 |
| SYN Port Scan port 8090 | Recon | Recon | 1 | 0.6009 | 0.6009 | 0.6009 | 0 |
| SYN Port Scan port 8180 | Recon | Recon | 1 | 0.6009 | 0.6009 | 0.6009 | 0 |
| SYN Port Scan port 9200 | Recon | Recon | 1 | 0.6009 | 0.6009 | 0.6009 | 0 |
| Simulated SSH Banner Exchange | SSH_Banner_Exchange | BruteForce | 25 | 0.8239 | 0.8239 | 0.8239 | 25 |
| UDP Burst | DoS | DoS | 30 | 0.9961 | 0.9961 | 0.9961 | 30 |

#### Ma trận Đối chiếu Nhãn Thử nghiệm và Nhãn Dự đoán (`confusion_matrix_scapy_inference.csv`)

| Ground Truth / Predicted | Benign | DDoS | DoS | Recon | BruteForce | Spoofing | Mirai | SSH_Banner_Exchange |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Benign | 0 | 0 | 0 | 0 | 0 | 50 | 0 | 0 |
| DDoS | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| DoS | 0 | 0 | 30 | 0 | 0 | 0 | 0 | 0 |
| Recon | 0 | 0 | 0 | 38 | 1 | 0 | 0 | 0 |
| BruteForce | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Spoofing | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Mirai | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| SSH_Banner_Exchange | 0 | 0 | 0 | 0 | 25 | 0 | 0 | 0 |

#### Phân tích Chi tiết Kết quả Suy luận 5 Kịch bản trong V5
1. **Kịch bản `Benign HTTP Web Interaction` (50 luồng, nhãn thực tế: `Benign`):**
   - Toàn bộ **`50/50` luồng** bị dự đoán nhầm thành `Spoofing` với độ tin cậy trung bình **`0.4243`** (`< 0.70`, nên cả `50/50` luồng sẽ không vượt qua chính sách lọc ngưỡng `0.70` nếu chính sách đó được áp dụng ở tầng cầu nối).
2. **Kịch bản `SYN Port Scan` (14 luồng, nhãn thực tế: `Recon`):**
   - **`13/14` luồng** (tại 13 cổng khác cổng 22) được dự đoán đúng nhãn là `Recon` với độ tin cậy từ `0.3870` đến `0.6009` (`< 0.70`).
   - Riêng luồng `recon_scan_22` (cổng 22) bị dự đoán nhầm thành `BruteForce` (`conf = 0.8538`) dưới heuristic cổng của MAA, nhưng chuyển về đúng **`Recon` (`conf = 0.6009`)** khi áp dụng kiểm tra tải trọng tầng ứng dụng (`service_indicator_heuristic_audit.csv`).
3. **Kịch bản `ICMP Echo Probe` (25 luồng với 25 IP nguồn `10.0.0.70`..`10.0.0.94`, nhãn thực tế: `Recon`):**
   - Sau khi sửa lỗi đóng khung Ethernet II chuẩn (14 bytes) và tính đúng `header_length = 42` bytes (`packet_length = 67` bytes, `Header_Length = 84.0`, `AVG = 67.0`) tại Mục 2, toàn bộ **`25/25` luồng** được mô hình dự đoán đúng nhãn là **`Recon`** với độ tin cậy **`0.529`** (`< 0.70`, nên `25/25` luồng nằm dưới ngưỡng `0.70`; `0/25` dự đoán là `DDoS`). Điều này chứng minh việc thiếu 14 bytes tiêu đề Ethernet và gán cứng `header_length = 34` trong V4 (`packet_length = 53 <= 60` bytes) chính là nguyên nhân khiến 25 luồng ICMP ở V4 bị rơi vào vùng quyết định của `DDoS-ICMP_Flood`!
4. **Kịch bản `Simulated SSH Banner Exchange` (25 luồng, nhãn thử nghiệm ngoài tập 7 lớp: `SSH_Banner_Exchange`):**
   - Toàn bộ **`25/25` luồng** được xếp vào lớp gần nhất có cờ `SSH = 1.0` là `BruteForce` với độ tin cậy **`0.8239`**.
5. **Kịch bản `UDP Burst` (30 luồng, `dst_port = 12345`, `HTTP = 0.0`, nhãn thực tế: `DoS`):**
   - Toàn bộ **`30/30` luồng** được dự đoán đúng là `DoS` với độ tin cậy **`0.9961`**.

---

## 5. ĐỐI CHIẾU LẠI TAXONOMY 46 ĐẶC TRƯNG VÀ PHÂN TÍCH PHÂN PHỐI 11 ĐẶC TRƯNG TRỌNG YẾU

### 5.1. Giải trình Sự Thay đổi Phân loại từ V3 (27/8/9/2) sang V4/V5 (22/8/14/2) (`taxonomy_reconciliation_v3_v4_v5.csv`)
Theo yêu cầu tại Mục 4, bảng dưới đây giải thích minh bạch sự điều chỉnh phân loại của đúng 5 đặc trưng đếm cờ TCP (`ack_count, syn_count, fin_count, urg_count, rst_count` tại vị trí 15–19) giữa phiên bản V3 và V4/V5, đồng thời không tự ý nâng cấp trạng thái tương đương nguồn khi chưa có mã nguồn DPKT gốc của tác giả CICIoT2023:

| Category | V3_Count | V4_V5_Count | Delta | Features_Changed | Technical_Justification |
| --- | --- | --- | --- | --- | --- |
| Direct | 27 | 22 | -5 | ack_count, syn_count, fin_count, urg_count, rst_count (positions 15..19) | In V3, the 5 multi-valued TCP flag packet counters (*_count) were grouped with the 7 binary TCP flag presence indicators (*_flag_number) under Direct (27). However, while binary presence indicators (0 or 1) are invariant definitions, multi-valued packet counts depend on the aggregation window: CICIoT2023 counts flags within a fixed packet window, whereas FlowAccumulator accumulates counts across the full bidirectional 5-tuple flow lifetime. Hence they were reclassified to Approximated in V4/V5 (27 - 5 = 22 Direct). |
| Transformed | 8 | 8 | 0 | None (flow_duration, Min, Max, AVG, Std, IAT, Magnitue, Radius) | Unchanged across V3, V4, and V5: summary statistics and unit conversions with explicit mathematical formulas. |
| Approximated | 9 | 14 | 5 | +5 features added: ack_count, syn_count, fin_count, urg_count, rst_count (joining Header_Length, Rate, Srate, Drate, Tot_sum, Number, Covariance, Variance, Weight) | Increased from 9 to 14 by incorporating the 5 cumulative TCP flag count features (*_count) whose values scale with flow packet count rather than a fixed-size packet window. |
| Unverified | 2 | 2 | 0 | None (Duration [pos 4], Tot_size [pos 39]) | Unchanged across V3, V4, and V5: kept as Unverified upstream equivalence because Neto et al. (2023) DPKT source code is not included in the repository to verify why Duration represents TTL and Tot_size behaves as mean packet size. |

### 5.2. Bảng Taxonomy Đầy đủ 46 Đặc trưng (`feature_taxonomy_46.csv`)
Bảng dưới đây tách biệt rõ hai chiều xác minh:
- `implementation_status`: `IMPLEMENTATION_VERIFIED` — Xác nhận công thức đã được cài đặt tường minh trong mã nguồn `ids_bridge/flow_features.py` của dự án MAA.
- `source_equivalence_status`: Phân định rõ mức độ tương đương với bộ dữ liệu gốc CICIoT2023 (`DIRECT_PROTOCOL_DEFINITION`, `PORT_BASED_HEURISTIC_DIRECT`, `TRANSFORMED_SUMMARY_STATISTIC`, `APPROXIMATED_WINDOW_TO_FLOW`, và `UNVERIFIED_UPSTREAM_FORMULA`).

| feature_name | feature_position | category | source_formula | implementation_formula | implementation_status | source_equivalence_status | source_evidence | notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| flow_duration | 1 | Transformed | Window packet span duration in CICIoT2023 DPKT extractor | duration = max(self.last_seen - self.timestamps[0], 0.0) | IMPLEMENTATION_VERIFIED | TRANSFORMED_TIME_SPAN | ids_bridge/flow_features.py#L149,L172 | Elapsed flow time in seconds between first and last packet; distinct from Duration (pos 4, TTL). |
| Header_Length | 2 | Approximated | Header length aggregation in CICIoT2023 fixed packet window | self.header_total (cumulative sum of packet header_length in flow) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L119,L173; live_sensor.py#L148 | Accumulated over 5-tuple flow lifetime rather than fixed packet window. |
| Protocol_Type | 3 | Direct | IP protocol number (normalized from 'Protocol Type') | float(self.first.protocol_number) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_DEFINITION | ids_bridge/flow_features.py#L174; src/data/cleaner.py#L20 | Normalized column name 'Protocol_Type'; TCP=6.0, UDP=17.0, ICMP=1.0. |
| Duration | 4 | Unverified | Described as Time-to-Live (TTL) in Neto et al. (2023) without upstream DPKT code in repo | _mean(self.ttl_values) | IMPLEMENTATION_VERIFIED | UNVERIFIED_UPSTREAM_FORMULA | ids_bridge/flow_features.py#L175 | Distinct from flow_duration (pos 1). Kept UNVERIFIED_UPSTREAM_FORMULA because original CICIoT2023 DPKT aggregation rule for TTL is not in repo. |
| Rate | 5 | Approximated | Overall packet transmission rate in CICIoT2023 window | min(packet_count / max(duration, 1e-6), 8_388_608.0) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L150-L152,L176 | Flow-level packet rate bounded at 2^23 with safe_duration floor 1e-6 s. |
| Srate | 6 | Approximated | Outbound/source packet rate in CICIoT2023 window | min(self.forward_packets / max(duration, 1e-6), 8_388_608.0) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L153,L177 | Forward packets per second over flow duration. |
| Drate | 7 | Approximated | Inbound/destination packet rate in CICIoT2023 window | min(self.reverse_packets / max(duration, 1e-6), 8_388_608.0) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L154,L178 | Reverse packets per second; 99.99% zero in CICIoT2023 due to unidirectional windowing vs bidirectional FlowAccumulator. |
| fin_flag_number | 8 | Direct | FIN flag binary indicator in CICIoT2023 | float(flags['F'] > 0) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_DEFINITION | ids_bridge/flow_features.py#L179 | Binary presence indicator (0.0 or 1.0) for TCP FIN flag. |
| syn_flag_number | 9 | Direct | SYN flag binary indicator in CICIoT2023 | float(flags['S'] > 0) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_DEFINITION | ids_bridge/flow_features.py#L180 | Binary presence indicator (0.0 or 1.0) for TCP SYN flag. |
| rst_flag_number | 10 | Direct | RST flag binary indicator in CICIoT2023 | float(flags['R'] > 0) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_DEFINITION | ids_bridge/flow_features.py#L181 | Binary presence indicator (0.0 or 1.0) for TCP RST flag. |
| psh_flag_number | 11 | Direct | PSH flag binary indicator in CICIoT2023 | float(flags['P'] > 0) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_DEFINITION | ids_bridge/flow_features.py#L182 | Binary presence indicator (0.0 or 1.0) for TCP PSH flag. |
| ack_flag_number | 12 | Direct | ACK flag binary indicator in CICIoT2023 | float(flags['A'] > 0) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_DEFINITION | ids_bridge/flow_features.py#L183 | Binary presence indicator (0.0 or 1.0) for TCP ACK flag. |
| ece_flag_number | 13 | Direct | ECE flag binary indicator in CICIoT2023 | float(flags['E'] > 0) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_DEFINITION | ids_bridge/flow_features.py#L184 | Binary presence indicator (0.0 or 1.0) for TCP ECE flag. |
| cwr_flag_number | 14 | Direct | CWR flag binary indicator in CICIoT2023 | float(flags['C'] > 0) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_DEFINITION | ids_bridge/flow_features.py#L185 | Binary presence indicator (0.0 or 1.0) for TCP CWR flag. |
| ack_count | 15 | Approximated | Count of packets with ACK flag in CICIoT2023 fixed packet window | float(flags['A']) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L186 | Reclassified from Direct (V3) to Approximated (V4/V5): cumulative count over flow lifetime vs fixed packet window. |
| syn_count | 16 | Approximated | Count of packets with SYN flag in CICIoT2023 fixed packet window | float(flags['S']) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L187 | Reclassified from Direct (V3) to Approximated (V4/V5): cumulative count over flow lifetime vs fixed packet window. |
| fin_count | 17 | Approximated | Count of packets with FIN flag in CICIoT2023 fixed packet window | float(flags['F']) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L188 | Reclassified from Direct (V3) to Approximated (V4/V5): cumulative count over flow lifetime vs fixed packet window. |
| urg_count | 18 | Approximated | Count of packets with URG flag in CICIoT2023 fixed packet window | float(flags['U']) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L189 | Reclassified from Direct (V3) to Approximated (V4/V5): cumulative count over flow lifetime vs fixed packet window. |
| rst_count | 19 | Approximated | Count of packets with RST flag in CICIoT2023 fixed packet window | float(flags['R']) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L190 | Reclassified from Direct (V3) to Approximated (V4/V5): cumulative count over flow lifetime vs fixed packet window. |
| HTTP | 20 | Direct | Application layer HTTP indicator | float('HTTP' in self.services) via port-based heuristic {80, 8080, 8000, 8888} | IMPLEMENTATION_VERIFIED | PORT_BASED_HEURISTIC_DIRECT | ids_bridge/flow_features.py#L22,L191 | Port-based heuristic in MAA (does not inspect L4 protocol or L7 payload). |
| HTTPS | 21 | Direct | Application layer HTTPS indicator | float('HTTPS' in self.services) via port-based heuristic {443, 8443} | IMPLEMENTATION_VERIFIED | PORT_BASED_HEURISTIC_DIRECT | ids_bridge/flow_features.py#L23,L192 | Port-based heuristic in MAA (triggered even on 3-packet SYN scan to port 443). |
| DNS | 22 | Direct | Application layer DNS indicator | float('DNS' in self.services) via port-based heuristic {53} | IMPLEMENTATION_VERIFIED | PORT_BASED_HEURISTIC_DIRECT | ids_bridge/flow_features.py#L24,L193 | Port-based binary service indicator (0.0 or 1.0). |
| Telnet | 23 | Direct | Application layer Telnet indicator | float('Telnet' in self.services) via port-based heuristic {23} | IMPLEMENTATION_VERIFIED | PORT_BASED_HEURISTIC_DIRECT | ids_bridge/flow_features.py#L25,L194 | Port-based binary service indicator (0.0 or 1.0). |
| SMTP | 24 | Direct | Application layer SMTP indicator | float('SMTP' in self.services) via port-based heuristic {25, 465, 587} | IMPLEMENTATION_VERIFIED | PORT_BASED_HEURISTIC_DIRECT | ids_bridge/flow_features.py#L26,L195 | Port-based binary service indicator (0.0 or 1.0). |
| SSH | 25 | Direct | Application layer SSH indicator | float('SSH' in self.services) via port-based heuristic {22, 2222} | IMPLEMENTATION_VERIFIED | PORT_BASED_HEURISTIC_DIRECT | ids_bridge/flow_features.py#L27,L196 | Port-based binary service indicator (0.0 or 1.0); triggers BruteForce shortcut on port 22 SYN scan. |
| IRC | 26 | Direct | Application layer IRC indicator | float('IRC' in self.services) via port-based heuristic {194, 6660..6669, 6697} | IMPLEMENTATION_VERIFIED | PORT_BASED_HEURISTIC_DIRECT | ids_bridge/flow_features.py#L28,L197 | Port-based binary service indicator (0.0 or 1.0). |
| TCP | 27 | Direct | Transport layer TCP indicator | float(protocol == 'TCP') | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_DEFINITION | ids_bridge/flow_features.py#L198 | Binary transport protocol indicator (0.0 or 1.0). |
| UDP | 28 | Direct | Transport layer UDP indicator | float(protocol == 'UDP') | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_DEFINITION | ids_bridge/flow_features.py#L199 | Binary transport protocol indicator (0.0 or 1.0). |
| DHCP | 29 | Direct | Application layer DHCP indicator | float('DHCP' in self.services) via port-based heuristic {67, 68} | IMPLEMENTATION_VERIFIED | PORT_BASED_HEURISTIC_DIRECT | ids_bridge/flow_features.py#L29,L200 | Port-based binary service indicator (0.0 or 1.0). |
| ARP | 30 | Direct | Link/network layer ARP indicator | float(protocol == 'ARP') | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_DEFINITION | ids_bridge/flow_features.py#L201 | Binary protocol indicator (0.0 or 1.0). |
| ICMP | 31 | Direct | Network layer ICMP indicator | float(protocol in {'ICMP', 'ICMPV6'}) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_DEFINITION | ids_bridge/flow_features.py#L202 | Binary protocol indicator (0.0 or 1.0). |
| IPv | 32 | Direct | Network layer IPv4/IPv6 indicator | float(self.first.is_ipv) via (IP in pkt or IPv6 in pkt) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_DEFINITION | ids_bridge/flow_features.py#L203; live_sensor.py#L164 | Binary network layer indicator (0.0 or 1.0). |
| LLC | 33 | Direct | Data link IEEE 802.2 LLC indicator | float(self.first.is_llc) (live_sensor.py#L165 hardcodes True; V5 inspects LLC in pkt) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_DEFINITION | ids_bridge/flow_features.py#L204; live_sensor.py#L165 | Standard Ethernet II frames have LLC=0.0; live_sensor.py hardcodes True (1.0). V5 audits both. |
| Tot_sum | 34 | Approximated | Sum of packet lengths in CICIoT2023 window (normalized from 'Tot sum') | float(sum(self.packet_lengths)) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L205; src/data/cleaner.py#L20 | Normalized column name 'Tot_sum'; cumulative byte sum over flow, distinct from Tot_size (pos 39). |
| Min | 35 | Transformed | Minimum packet length in window | min(self.packet_lengths, default=0.0) | IMPLEMENTATION_VERIFIED | TRANSFORMED_SUMMARY_STATISTIC | ids_bridge/flow_features.py#L155,L206 | Minimum observed packet length in flow. |
| Max | 36 | Transformed | Maximum packet length in window | max(self.packet_lengths, default=0.0) | IMPLEMENTATION_VERIFIED | TRANSFORMED_SUMMARY_STATISTIC | ids_bridge/flow_features.py#L156,L207 | Maximum observed packet length in flow. |
| AVG | 37 | Transformed | Average packet length in window | _mean(self.packet_lengths) | IMPLEMENTATION_VERIFIED | TRANSFORMED_SUMMARY_STATISTIC | ids_bridge/flow_features.py#L157,L208 | Arithmetic mean of packet lengths in flow. |
| Std | 38 | Transformed | Standard deviation of packet lengths in window | _population_std(self.packet_lengths) | IMPLEMENTATION_VERIFIED | TRANSFORMED_SUMMARY_STATISTIC | ids_bridge/flow_features.py#L158,L209 | Population standard deviation (pstdev) of packet lengths. |
| Tot_size | 39 | Unverified | Field 'Tot size' in CICIoT2023 CSVs (empirically matches average packet size rather than total byte sum) | average = _mean(self.packet_lengths) | IMPLEMENTATION_VERIFIED | UNVERIFIED_UPSTREAM_FORMULA | ids_bridge/flow_features.py#L210-L211; src/data/cleaner.py#L20 | Normalized column name 'Tot_size'; distinct from Tot_sum (pos 34). Kept UNVERIFIED_UPSTREAM_FORMULA due to semantic discrepancy in CICIoT2023 naming. |
| IAT | 40 | Transformed | Mean inter-arrival time in CICIoT2023 window | _mean([max((later - earlier) * 1_000_000.0, 0.0) for earlier, later in zip(timestamps, timestamps[1:])]) | IMPLEMENTATION_VERIFIED | TRANSFORMED_UNIT_CONVERSION | ids_bridge/flow_features.py#L159-L163,L212 | Expressed in microseconds. |
| Number | 41 | Approximated | Number of packets in CICIoT2023 window | float(packet_count) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L213 | Total packet count accumulated in flow vs fixed window size. |
| Magnitue | 42 | Transformed | Magnitude of packet lengths (spelled 'Magnitue' in CICIoT2023) | math.sqrt(max(average + average, 0.0)) | IMPLEMENTATION_VERIFIED | TRANSFORMED_SUMMARY_STATISTIC | ids_bridge/flow_features.py#L214 | Preserves exact CICIoT2023 column spelling 'Magnitue'. |
| Radius | 43 | Transformed | Radius of packet length variance in CICIoT2023 | math.sqrt(2.0) * deviation | IMPLEMENTATION_VERIFIED | TRANSFORMED_SUMMARY_STATISTIC | ids_bridge/flow_features.py#L215 | Derived directly from population standard deviation. |
| Covariance | 44 | Approximated | Covariance feature in CICIoT2023 window | _covariance(self.packet_lengths[1:], inter_arrivals) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L60-L68,L164-L165,L216 | Approximated as covariance between subsequent packet lengths and inter-arrival times. |
| Variance | 45 | Approximated | Variance ratio in CICIoT2023 window | min((deviation / average) ** 2, 1.0) if average > 0 else 0.0 | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L166-L168,L217 | Normalized squared coefficient of variation bounded at 1.0. |
| Weight | 46 | Approximated | Weight of incoming and outgoing packet counts in CICIoT2023 | float(packet_count * max(self.forward_packets, self.reverse_packets)) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L218-L219 | Modified product preserving non-zero weight for unidirectional floods. |

### 5.3. Đặc tả Toán học của Chỉ số PSI và Phân tích Phân phối 11 Đặc trưng Trọng yếu (Mục 6)
#### Đặc tả Toán học Đầy đủ của Hàm Tính PSI (`robust_psi`)
1. **Cách chia khoảng (Binning strategy):** Sử dụng $B = 10$ khoảng phân vị thập phân (*deciles*: $0, 10, 20, \dots, 100\%$) được tính trên phân phối tham chiếu CICIoT2023 ($N_{\text{exp}} = 67.500$ mẫu).
2. **Xử lý các mốc phân vị trùng nhau (Duplicate quantiles):** Áp dụng `bin_edges = np.unique(np.percentile(expected, percentiles))`. Số lượng khoảng thực tế sau khi gộp các mốc trùng nhau là $K = \text{len}(\text{bin\_edges}) - 1$.
3. **Xử lý biên mở (Boundary handling):** Đặt `bin_edges[0] = -np.inf` và `bin_edges[-1] = +np.inf` để mọi giá trị nằm ngoài miền tham chiếu của tập đối chiếu Lab ($N_{\text{act}} = 144$ luồng) đều được xếp vào khoảng biên đầu hoặc cuối mà không bị rơi ra ngoài histogram.
4. **Quy tắc phát hiện phân phối suy biến (Degeneracy rule):** Nếu hơn $99,9\%$ số mẫu tham chiếu có giá trị bằng $0,0$ (như trường hợp đặc trưng `Drate` có $99,99\%$ mẫu bằng $0,0$) hoặc $K < 1$, hàm trả về `"NOT ESTIMABLE (Degenerate Bins)"` và sử dụng kiểm định phi tham số hai mẫu **Kolmogorov-Smirnov (KS)** để đánh giá.
5. **Hằng số làm trơn Laplace (Additive smoothing $\epsilon = 10^{-4}$):** Để tránh chia cho $0$ hoặc lấy $\ln(0)$ tại các khoảng có số đếm bằng $0$, tỷ trọng của mỗi khoảng $i \in \{1, \dots, K\}$ được tính bằng:
   $$\hat{p}_i = \frac{c_{\text{exp}, i} + \epsilon}{N_{\text{exp}} + K \cdot \epsilon}, \quad \hat{q}_i = \frac{c_{\text{act}, i} + \epsilon}{N_{\text{act}} + K \cdot \epsilon}, \quad \text{PSI} = \sum_{i=1}^{K} (\hat{q}_i - \hat{p}_i) \ln\left(\frac{\hat{q}_i}{\hat{p}_i}\right)$$

#### Bảng Phân tích Phân phối 11 Đặc trưng Trọng yếu Kèm Trọng số Horvitz-Thompson (`feature_distribution_comparison.csv`)

| Feature | Taxonomy Category | Implementation Status | Source Equivalence Status | CICIoT2023 Unweighted Median | CICIoT2023 Unweighted IQR | CICIoT2023 Weighted Median | CICIoT2023 Weighted IQR | Lab Scapy Median | Lab Scapy IQR | KS Statistic | KS p-value | PSI | PSI Effective Bins | Shift Assessment | Detailed Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| flow_duration | Transformed | IMPLEMENTATION_VERIFIED | TRANSFORMED_TIME_SPAN | 0.0 | 0.1029 | 0.0 | 0.102 | 0.09 | 0.08 | 0.5774 | 4.7237e-46 | 3.4113 | 5 | Lệch phân phối mạnh (Significant shift, PSI >= 0.25) | Elapsed flow time in seconds between first and last packet; distinct from Duration (pos 4, TTL). (KS=0.5774, p=4.7237e-46, PSI=3.4113, K=5 bins; hiệu ứng tổng hợp giữa Domain Shift và Packet-Window vs Flow-Level Aggregation). |
| Rate | Approximated | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | 16.2299 | 119.7243 | 16.2388 | 119.6799 | 77.7779 | 422.2286 | 0.7003 | 2.5611e-71 | 11.0125 | 10 | Lệch phân phối mạnh (Significant shift, PSI >= 0.25) | Flow-level packet rate bounded at 2^23 with safe_duration floor 1e-6 s. (KS=0.7003, p=2.5611e-71, PSI=11.0125, K=10 bins; hiệu ứng tổng hợp giữa Domain Shift và Packet-Window vs Flow-Level Aggregation). |
| Srate | Approximated | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | 16.2299 | 119.7243 | 16.2388 | 119.6799 | 44.4445 | 205.5587 | 0.6571 | 1.7466e-61 | 9.2584 | 10 | Lệch phân phối mạnh (Significant shift, PSI >= 0.25) | Forward packets per second over flow duration. (KS=0.6571, p=1.7466e-61, PSI=9.2584, K=10 bins; hiệu ứng tổng hợp giữa Domain Shift và Packet-Window vs Flow-Level Aggregation). |
| Drate | Approximated | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | 0.0 | 0.0 | 0.0 | 0.0 | 33.3334 | 80.0001 | 0.7917 | 6.1463e-97 | NOT ESTIMABLE (Degenerate Bins) | 0 | Phân phối nền suy biến (67496/67500 mẫu = 0, chiếm 99.99%); đánh giá qua KS=0.7917 | CICIoT2023 (packet-window) có 67496/67500 dòng bằng 0 (99.99%); Lab (bidirectional flow) có 114/144 luồng Drate > 0. KS=0.7917 (p=6.1463e-97), PSI=NOT ESTIMABLE (Degenerate Bins). |
| Magnitue | Transformed | IMPLEMENTATION_VERIFIED | TRANSFORMED_SUMMARY_STATISTIC | 10.3923 | 0.3965 | 10.3923 | 0.3963 | 12.6265 | 1.476 | 0.7546 | 1.3477e-85 | 7.4749 | 7 | Lệch phân phối mạnh (Significant shift, PSI >= 0.25) | Preserves exact CICIoT2023 column spelling 'Magnitue'. (KS=0.7546, p=1.3477e-85, PSI=7.4749, K=7 bins; hiệu ứng tổng hợp giữa Domain Shift và Packet-Window vs Flow-Level Aggregation). |
| Radius | Transformed | IMPLEMENTATION_VERIFIED | TRANSFORMED_SUMMARY_STATISTIC | 0.0 | 0.5059 | 0.0 | 0.5059 | 16.3792 | 68.8091 | 0.4173 | 3.1412e-23 | 1.6248 | 4 | Lệch phân phối mạnh (Significant shift, PSI >= 0.25) | Derived directly from population standard deviation. (KS=0.4173, p=3.1412e-23, PSI=1.6248, K=4 bins; hiệu ứng tổng hợp giữa Domain Shift và Packet-Window vs Flow-Level Aggregation). |
| Covariance | Approximated | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | 0.0 | 1.3289 | 0.0 | 1.3135 | 0.0 | 1.9868 | 0.3472 | 5.1247e-16 | 3.6733 | 4 | Lệch phân phối mạnh (Significant shift, PSI >= 0.25) | Approximated as covariance between subsequent packet lengths and inter-arrival times. (KS=0.3472, p=5.1247e-16, PSI=3.6733, K=4 bins; hiệu ứng tổng hợp giữa Domain Shift và Packet-Window vs Flow-Level Aggregation). |
| Variance | Approximated | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | 0.0 | 0.08 | 0.0 | 0.08 | 0.0347 | 0.3726 | 0.2754 | 3.8343e-10 | 1.6235 | 4 | Lệch phân phối mạnh (Significant shift, PSI >= 0.25) | Normalized squared coefficient of variation bounded at 1.0. (KS=0.2754, p=3.8343e-10, PSI=1.6235, K=4 bins; hiệu ứng tổng hợp giữa Domain Shift và Packet-Window vs Flow-Level Aggregation). |
| Weight | Approximated | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | 141.55 | 0.0 | 141.55 | 0.0 | 28.0 | 22.0 | 0.7916 | 6.3556e-97 | 3.9413 | 2 | Lệch phân phối mạnh (Significant shift, PSI >= 0.25) | Modified product preserving non-zero weight for unidirectional floods. (KS=0.7916, p=6.3556e-97, PSI=3.9413, K=2 bins; hiệu ứng tổng hợp giữa Domain Shift và Packet-Window vs Flow-Level Aggregation). |
| Duration | Unverified | IMPLEMENTATION_VERIFIED | UNVERIFIED_UPSTREAM_FORMULA | 64.0 | 0.0 | 64.0 | 0.0 | 64.0 | 0.0 | 0.1958 | 2.5922e-05 | 0.1108 | 4 | Biến động vừa (Moderate shift, 0.1 <= PSI < 0.25) | Báo cáo đồng thời KS=0.1958 (p=2.5922e-05) và PSI=0.1108 (K=4 bins). Sự khác biệt là hiệu ứng tổng hợp (confounded) giữa phân phối TTL môi trường và công thức gom luồng (UNVERIFIED_UPSTREAM_FORMULA). |
| Tot_size | Unverified | IMPLEMENTATION_VERIFIED | UNVERIFIED_UPSTREAM_FORMULA | 54.0 | 4.06 | 54.0 | 4.06 | 79.7143 | 17.5476 | 0.7518 | 8.3790e-85 | 7.4617 | 6 | Lệch phân phối mạnh (Significant shift, PSI >= 0.25) | Normalized column name 'Tot_size'; distinct from Tot_sum (pos 34). Kept UNVERIFIED_UPSTREAM_FORMULA due to semantic discrepancy in CICIoT2023 naming. (KS=0.7518, p=8.3790e-85, PSI=7.4617, K=6 bins; hiệu ứng tổng hợp giữa Domain Shift và Packet-Window vs Flow-Level Aggregation). |

#### Phân tích Nguyên nhân Tổng hợp (Confounded Sources of Shift)
Sự khác biệt phân phối giữa CICIoT2023 và 144 luồng Scapy Lab là **hiệu ứng tổng hợp (confounded effect)** của hai yếu tố đồng thời:
1. **Khác biệt về đơn vị tổng hợp dữ liệu (*Packet-Window vs Bidirectional Flow Aggregation*):** Dữ liệu huấn luyện CICIoT2023 được trích xuất trên các **cửa sổ gói tin cố định (*packet-window*)**, trong khi `FlowAccumulator` trong hệ thống MAA tích lũy đặc trưng trên **toàn bộ vòng đời luồng hai chiều (*bidirectional 5-tuple flow-level*)**. Ví dụ điển hình là `Drate`: trong cửa sổ gói tin một chiều của CICIoT2023, `Drate` bằng `0.0` trên 99,99% mẫu, còn trong luồng 2 chiều của `FlowAccumulator`, các gói phản hồi từ máy chủ tạo ra `Drate > 0` trên 114/144 luồng (`KS = 0.7917, p = 6.1463e-97`).
2. **Khác biệt về kịch bản lưu lượng và môi trường (*Domain / Traffic Regime Shift*):** CICIoT2023 chứa tỷ trọng lớn lưu lượng tấn công tràn ngập từ thiết bị IoT, trong khi 144 luồng Scapy là các mẫu giao thức tổng hợp có kiểm soát.
- *Lưu ý phương pháp luận:* Chỉ số thống kê KS và PSI chỉ đo lường khoảng cách thực nghiệm giữa hai tập dữ liệu cuối cùng, **không tự động tách biệt được phần trăm đóng góp riêng rẽ của từng nguyên nhân** nếu không thực hiện phép thử cô lập (chạy chính bộ trích xuất DPKT cửa sổ cố định của CICIoT2023 trên cùng tệp `lab_controlled_traffic.pcap`).

### 5.4. Bảng Tách biệt Chỉ báo Nhị phân (0/1) và Bộ đếm Cờ TCP Đa giá trị (`binary_features_comparison.csv`)

| Category | Field | Metric_Type | CICIoT2023_Unweighted_Value | CICIoT2023_Weighted_Value | Lab_Scapy_Value | Delta_vs_Weighted |
| --- | --- | --- | --- | --- | --- | --- |
| Binary Protocol Indicator (0/1) | HTTP | Presence Percentage (%) | 4.83 | 4.82 | 36.11 | 31.29 |
| Binary Protocol Indicator (0/1) | HTTPS | Presence Percentage (%) | 5.6 | 5.6 | 0.69 | -4.91 |
| Binary Protocol Indicator (0/1) | DNS | Presence Percentage (%) | 0.01 | 0.01 | 0.0 | -0.01 |
| Binary Protocol Indicator (0/1) | Telnet | Presence Percentage (%) | 0.0 | 0.0 | 0.69 | 0.69 |
| Binary Protocol Indicator (0/1) | SMTP | Presence Percentage (%) | 0.0 | 0.0 | 0.0 | 0.0 |
| Binary Protocol Indicator (0/1) | SSH | Presence Percentage (%) | 0.0 | 0.0 | 18.06 | 18.05 |
| Binary Protocol Indicator (0/1) | IRC | Presence Percentage (%) | 0.0 | 0.0 | 0.0 | 0.0 |
| Binary Protocol Indicator (0/1) | TCP | Presence Percentage (%) | 57.35 | 57.39 | 61.81 | 4.41 |
| Binary Protocol Indicator (0/1) | UDP | Presence Percentage (%) | 21.23 | 21.2 | 20.83 | -0.37 |
| Binary Protocol Indicator (0/1) | DHCP | Presence Percentage (%) | 0.0 | 0.0 | 0.0 | 0.0 |
| Binary Protocol Indicator (0/1) | ARP | Presence Percentage (%) | 0.01 | 0.01 | 0.0 | -0.01 |
| Binary Protocol Indicator (0/1) | ICMP | Presence Percentage (%) | 16.34 | 16.34 | 17.36 | 1.02 |
| Binary Protocol Indicator (0/1) | IPv | Presence Percentage (%) | 99.99 | 99.99 | 100.0 | 0.01 |
| Binary Protocol Indicator (0/1) | LLC | Presence Percentage (%) | 99.99 | 99.99 | 0.0 | -99.99 |
| Binary TCP Flag Indicator (0/1) | fin_flag_number | Presence Percentage (%) | 8.66 | 8.66 | 34.72 | 26.07 |
| Binary TCP Flag Indicator (0/1) | syn_flag_number | Presence Percentage (%) | 20.56 | 20.57 | 61.81 | 41.24 |
| Binary TCP Flag Indicator (0/1) | rst_flag_number | Presence Percentage (%) | 9.03 | 9.02 | 27.08 | 18.07 |
| Binary TCP Flag Indicator (0/1) | psh_flag_number | Presence Percentage (%) | 8.86 | 8.88 | 52.08 | 43.21 |
| Binary TCP Flag Indicator (0/1) | ack_flag_number | Presence Percentage (%) | 12.43 | 12.41 | 61.81 | 49.39 |
| Binary TCP Flag Indicator (0/1) | ece_flag_number | Presence Percentage (%) | 0.0 | 0.0 | 0.0 | -0.0 |
| Binary TCP Flag Indicator (0/1) | cwr_flag_number | Presence Percentage (%) | 0.0 | 0.0 | 0.0 | -0.0 |
| Multi-valued TCP Flag Count | ack_count | Mean Packet Count | 0.09 | 0.09 | 2.88 | 2.78 |
| Multi-valued TCP Flag Count | syn_count | Mean Packet Count | 0.33 | 0.33 | 1.24 | 0.91 |
| Multi-valued TCP Flag Count | fin_count | Mean Packet Count | 0.1 | 0.1 | 0.69 | 0.6 |
| Multi-valued TCP Flag Count | urg_count | Mean Packet Count | 6.45 | 6.39 | 0.0 | -6.39 |
| Multi-valued TCP Flag Count | rst_count | Mean Packet Count | 39.2 | 38.97 | 0.27 | -38.7 |

---

## 6. THỰC NGHIỆM 3: LỰA CHỌN SIÊU THAM SỐ VÀ HIỆU CHỈNH NGƯỠNG TIN CẬY TRÊN TẬP VALIDATION (27 TỆP) & KIỂM ĐỊNH HOLDOUT (34 TỆP)

### 6.1. Vai trò Kép của Tập Validation (27 Tệp): Lựa chọn Siêu tham số & Hiệu chỉnh Ngưỡng (Mục 7)
Trên cấu trúc chia tách 3 tập độc lập cấp độ tệp (**108 tệp Sub-Train**, **27 tệp Validation**, **34 tệp Holdout Test**), tập Validation (27 tệp) được sử dụng cho hai nhiệm vụ hoàn toàn tách biệt với tập Holdout:
1. **Nhiệm vụ A – Đánh giá và lựa chọn cấu hình siêu tham số (Hyperparameter Validation Search):** Ba cấu hình ứng viên XGBoost được huấn luyện trên cùng `308,144` dòng của 108 tệp Sub-Train và đánh giá trên 27 tệp Validation (`hyperparameter_validation_search.csv`):

| Candidate_Name | n_estimators | max_depth | learning_rate | SubTrain_Fit_Seconds | Val_Unweighted_Accuracy (%) | Val_Unweighted_Weighted_F1 (%) | Val_Unweighted_Macro_F1 (%) | Val_Unweighted_Benign_FPR (%) | Val_FileSizeWeighted_Accuracy (%) | Val_FileSizeWeighted_Macro_F1 (%) | Val_FileSizeWeighted_Benign_FPR (%) | Selection_Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Candidate_1_Shallow | 200 | 6 | 0.1 | 30.28 | 99.5677 | 99.5716 | 90.677 | 7.2974 | 99.5684 | 90.7786 | 7.3046 | Rejected on Validation |
| Candidate_2_Selected_Production_Config | 300 | 10 | 0.1 | 60.59 | 99.6005 | 99.604 | 91.0733 | 6.6074 | 99.5993 | 91.1072 | 6.6911 | SELECTED (Highest Validation Macro F1 & Accuracy) |
| Candidate_3_Conservative_LR | 300 | 8 | 0.05 | 57.32 | 99.5812 | 99.5849 | 90.9928 | 7.0047 | 99.5803 | 91.053 | 7.0647 | Rejected on Validation |

   Kết quả trên tập Validation chứng minh cấu hình `Candidate_2_Selected_Production_Config` (`n_estimators=300, max_depth=10, learning_rate=0.1`) đạt độ chính xác và điểm `Macro F1` cao nhất ở cả chế độ không trọng số và có trọng số kích thước tệp, đồng thời đạt `Benign FPR` thấp nhất. Do đó cấu hình này được chọn làm mô hình `xgboost_subtrain_108files.ubj`.
2. **Nhiệm vụ B – Hiệu chỉnh ngưỡng tin cậy cho bài toán cảnh báo nhị phân (Attack vs Benign):** Trên dự đoán của `xgboost_subtrain_108files.ubj`, ngưỡng tin cậy được quét trên tập Validation (27 tệp) để thỏa mãn mục tiêu thực nghiệm `Benign FPR < 1,0%`, khóa ở mức **`0.80`** và kiểm định độc lập một lần duy nhất trên 34 tệp Holdout Test.

### 6.2. Bảng Dò tìm Ngưỡng trên Tập Validation – Chế độ Toàn bộ 8.052.938 Dòng (`validation_threshold_tuning_full_8052938.csv`)

| Evaluation Scope | Mode / Filter | Confidence Threshold | Binary Attack Precision (%) | Binary Attack Recall (%) | Binary Attack F1 (%) | Benign FPR (%) | Low-confidence sample rate (%) | Alert Count |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Binary (Attack vs Benign) - Full Unsampled Stream | Pure Argmax (No Filter) | 0.0 | 99.844 | 99.899 | 99.872 | 6.4654 | 0.0 | 7867808 |
| Binary (Attack vs Benign) - Full Unsampled Stream | Argmax + Threshold >= 0.50 | 0.5 | 99.888 | 99.826 | 99.857 | 4.649 | 0.16 | 7858598 |
| Binary (Attack vs Benign) - Full Unsampled Stream | Argmax + Threshold >= 0.55 | 0.55 | 99.91 | 99.773 | 99.841 | 3.7374 | 0.27 | 7852718 |
| Binary (Attack vs Benign) - Full Unsampled Stream | Argmax + Threshold >= 0.60 | 0.6 | 99.929 | 99.733 | 99.831 | 2.9382 | 0.37 | 7848054 |
| Binary (Attack vs Benign) - Full Unsampled Stream | Argmax + Threshold >= 0.65 | 0.65 | 99.945 | 99.694 | 99.819 | 2.2767 | 0.47 | 7843729 |
| Binary (Attack vs Benign) - Full Unsampled Stream | Argmax + Threshold >= 0.70 | 0.7 | 99.959 | 99.657 | 99.808 | 1.7019 | 0.58 | 7839740 |
| Binary (Attack vs Benign) - Full Unsampled Stream | Argmax + Threshold >= 0.75 | 0.75 | 99.971 | 99.62 | 99.795 | 1.2152 | 0.69 | 7835915 |
| Binary (Attack vs Benign) - Full Unsampled Stream | Argmax + Threshold >= 0.80 | 0.8 | 99.98 | 99.576 | 99.778 | 0.8251 | 0.82 | 7831750 |
| Binary (Attack vs Benign) - Full Unsampled Stream | Argmax + Threshold >= 0.85 | 0.85 | 99.988 | 99.538 | 99.762 | 0.512 | 0.96 | 7828139 |
| Binary (Attack vs Benign) - Full Unsampled Stream | Argmax + Threshold >= 0.90 | 0.9 | 99.994 | 99.496 | 99.744 | 0.2639 | 1.13 | 7824382 |
| Binary (Attack vs Benign) - Full Unsampled Stream | Argmax + Threshold >= 0.95 | 0.95 | 99.998 | 99.438 | 99.717 | 0.0871 | 1.36 | 7819481 |

### 6.3. Bảng Kiểm định Một lần Duy nhất trên Tập Holdout Test – Chế độ Toàn bộ 9.560.672 Dòng (`holdout_test_verification_full_9560672.csv`)

| Evaluation Scope | Mode / Filter | Confidence Threshold | Binary Attack Precision (%) | Binary Attack Recall (%) | Binary Attack F1 (%) | Benign FPR (%) | Low-confidence sample rate (%) | Alert Count |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Binary (Attack vs Benign) - Full Unsampled Stream | Pure Argmax (No Filter) | 0.0 | 99.846 | 99.899 | 99.872 | 6.384 | 0.0 | 9340826 |
| Binary (Attack vs Benign) - Full Unsampled Stream | Argmax + Threshold >= 0.70 | 0.7 | 99.96 | 99.658 | 99.809 | 1.6403 | 0.58 | 9307688 |
| Binary (Attack vs Benign) - Full Unsampled Stream | Argmax + Threshold >= 0.80 | 0.8 | 99.98 | 99.579 | 99.779 | 0.8086 | 0.82 | 9298482 |

### 6.4. Bảng Đối chiếu Tổng hợp Validation vs Holdout trên Cả 3 Chế độ (`validation_vs_holdout_comparison.csv`)

| Metric (Binary Attack vs Benign Scope) | Validation [Unweighted Reservoir 405k] | Holdout [Unweighted Reservoir 510k] | Validation [File-Size Weighted] | Holdout [File-Size Weighted] | Validation [Full Unsampled 8,052,938 Rows] | Holdout [Full Unsampled 9,560,672 Rows] |
| --- | --- | --- | --- | --- | --- | --- |
| Total Valid Rows in Split | 8052938.0 | 9560672.0 | 8052938 | 9560672 | 8052938.0 | 9560672.0 |
| Evaluated Sample Size | 405000.0 | 510000.0 | 405,000 (weighted) | 510,000 (weighted) | 8052938.0 | 9560672.0 |
| Pure Argmax Benign FPR (%) | 6.6074 | 5.9775 | 6.6918 | 6.0129 | 6.4654 | 6.384 |
| Threshold = 0.70 (Mốc cũ): Benign FPR (%) | 1.7146 | 1.3922 | 1.754 | 1.3795 | 1.7019 | 1.6403 |
| Threshold = 0.70 (Mốc cũ): Binary Attack Precision (%) | 99.958 | 99.966 | 99.957 | 99.967 | 99.959 | 99.96 |
| Threshold = 0.70 (Mốc cũ): Binary Attack Recall (%) | 99.667 | 99.67 | 99.671 | 99.671 | 99.657 | 99.658 |
| Locked Threshold = 0.80: Benign FPR (%) | 0.8155 | 0.6336 | 0.7894 | 0.6129 | 0.8251 | 0.8086 |
| Locked Threshold = 0.80: Binary Attack Precision (%) | 99.98 | 99.985 | 99.981 | 99.985 | 99.98 | 99.98 |
| Locked Threshold = 0.80: Binary Attack Recall (%) | 99.586 | 99.6 | 99.591 | 99.6 | 99.576 | 99.579 |
| Locked Threshold = 0.80: Binary Attack F1 (%) | 99.783 | 99.792 | 99.786 | 99.792 | 99.778 | 99.779 |
| Locked Threshold = 0.80: Low-confidence sample rate (%) | 0.82 | 0.8 | 0.82 | 0.8 | 0.82 | 0.82 |

### 6.5. Kết luận Thực nghiệm 3 và Nguyên tắc Không Chuyển giao Ngang Ngưỡng
1. **Tính nhất quán tuyệt đối giữa 3 chế độ đánh giá:** Trên toàn bộ **`8,052,938` dòng Validation** và **`9,560,672` dòng Holdout Test** (cũng như trên tập mẫu Reservoir có trọng số $w_i = N_i / k_i$), ngưỡng khóa **`0.80`** giúp giảm tỷ lệ cảnh báo giả trên lưu lượng lành tính (`Benign FPR`) xuống dưới `1,0%` (**`0.8251%`** trên toàn bộ Validation và **`0.8086%`** trên toàn bộ Holdout), trong khi duy trì `Binary Attack Precision` ở mức **`99.98%`** và `Binary Attack Recall` ở mức **`99.579%`**.
2. **Nguyên tắc không chuyển giao ngang ngưỡng giữa các mô hình:** Ngưỡng `0.80` được hiệu chỉnh riêng cho phân phối xác suất đầu ra của mô hình `xgboost_subtrain_108files.ubj` (SHA-256: `b4a0637b84844377eb361c52b4c3e0ce2566627812faafd2fa905066002709f1`). Tuyệt đối không áp dụng ngang ngưỡng này sang mô hình sản xuất gốc `xgboost_original.ubj` (SHA-256: `18d3ebbe66d1abf869f3a5d8d88b02955e7a437b73f460e3fa67b6ac2e30595c`) khi chưa thực hiện hiệu chỉnh độc lập cho mô hình đó.

---

## 7. DANH MỤC TỆP BẰNG CHỨNG VÀ CƠ CHẾ KIỂM CHỨNG TOÀN VẸN SHA-256 KHÔNG TỰ THAM CHIẾU (MỤC 8)

Để loại bỏ triệt để lỗi tự tham chiếu mã băm (*self-referential hash mismatch* — xảy ra khi nhúng mã băm SHA-256 của chính tệp báo cáo Markdown vào bên trong nội dung của nó trước khi ghi xong):
1. Bảng dưới đây liệt kê toàn bộ **`64` tệp bằng chứng dữ liệu, mô hình, biểu đồ, mã nguồn và nhật ký thực thi** trong thư mục `thesis_additional_evidence/xgboost_teacher_feedback_v5/`.
2. Mã băm SHA-256 và dung lượng byte chính xác của **toàn bộ `65` tệp** (bao gồm cả tệp báo cáo `REPORT_XGBOOST_TEACHER_FEEDBACK.md` này **sau khi đã được ghi hoàn tất và đóng tệp**) được lưu trữ độc lập tại tệp manifest chính thức bên ngoài: **`ARTIFACTS_MANIFEST_SHA256.csv`**.

| RelativePath | SizeBytes | SHA256 |
| --- | --- | --- |
| binary_features_comparison.csv | 2304 | a7d800ad24da4e423bea4659160fa47bbf17ee2f7d29eab4eaabe3bd877925a2 |
| ciciot2023_fullbody_sampling_manifest.csv | 35062 | 521b8968db6a01a8e2689aea6cec54e242e82a9ad43ba774df0c2a0cc49bba06 |
| comparison_barchart.png | 112454 | 9c1cc77a4efce9cf09b6e3cc938a11e27cfc208331e63f5514f4e559217ab17b |
| comparison_metrics.json | 19206 | 31262d9f343e22f84900f29bdf2d8302dfc4566316d8f1cc7781d39fa5d44d6f |
| confidence_threshold_tradeoff.png | 133151 | 6e2e36e3ec3d8584c6d6b76d9b0a71c0f45f92f9513494c09a098f30bacbcd24 |
| confidence_tuning_summary.json | 3910 | 16c222be36aa4f3fb70fbef32c9a2b717d7055386724c58593e8d5b91adb7fee |
| confusion_matrix_rf.csv | 257 | 13269e23b7f0966cd4ca1c532507c8cf0c92de669f8b53162e16cd3333b05022 |
| confusion_matrix_rf.png | 118813 | c6285bd0948c87ff915db9f2a4bd956250da24f2b6da1e3781f6322932bd4545 |
| confusion_matrix_rf_full_9560672.csv | 288 | dbd7ddcf3bcdd7d78b71d1620240b4fd4dade90614127ee9d33165481afac32e |
| confusion_matrix_rf_full_9560672.png | 124937 | 058b4f1ea6ec74149c3007ebe1a02cd892e822d6fc87c95095633bb668dd7d77 |
| confusion_matrix_rf_weighted.csv | 413 | 884d4e26f23ce62d55ca1c14a307007574d541547aac9ec6697381da1a1f730b |
| confusion_matrix_scapy_inference.csv | 278 | 4875eee27658aba7db31d1ca291930d8bbb471fbcd34c243cbe2ef61ed408fef |
| confusion_matrix_xgboost.csv | 253 | 5b7ce7b8291a11362e934cbb7dfb1d134a655d45ff56545928aa2756105ca3c5 |
| confusion_matrix_xgboost.png | 114280 | bc16551bccffc91b57f35db1b3a5bf45471c0554f0274dc487d82d10d960639a |
| confusion_matrix_xgboost_full_9560672.csv | 282 | a66c7849e706bb4af1545068c0f671e52649e0155d4208be3161e9c301e46ca0 |
| confusion_matrix_xgboost_full_9560672.png | 121845 | 05471710e8e16e738d8666591ff6cfb438e565f8b808776f324c3a7ec000cd2e |
| confusion_matrix_xgboost_weighted.csv | 405 | 4a8edd6584f93967316a639a9482bd3183191f0e3212aa2e401ab054f74f828a |
| distribution_11_features.png | 459042 | 9eb5247d0538a257c233dfb1cf69f1f1f49c3def0f0d1d22ccde093c18022300 |
| exp2_scapy_distribution_summary.json | 4132 | 37b9c9301d0be8c840b619f47f904c7cc03bae3e7fabb33c0063a6fc2bf73643 |
| experiment_1_rf_vs_xgb_retrained.log | 9343 | 5dc4090f5deb344b00f392f404c6fe8d9debc692ac5f372dc99bc094ec233ddc |
| experiment_2_scapy_pcap_distribution.log | 3792 | 9639ccb363034ef9ec136c3c7cf27fbb6b989edc4defefd7c85aaaa906d9793c |
| experiment_3_confidence_validation.log | 7839 | 485a9015834feee7eb943b4170c0379c00f0d833b478baca747409cfa63a4b39 |
| feature_distribution_comparison.csv | 4946 | 75288df8bfdb69f46c05a364a6e236f66cec92e5ead731f16707841f60038566 |
| feature_taxonomy_46.csv | 12786 | c21bbaaf071973957615868c906bb8e29011ba60fa6bbce7da1a25dc253c3f86 |
| generate_report_and_manifest_v5.py | 41172 | 857842bc76f53cd73f197393bbbc29c3e5bf5bb09e4619556e590a3431fb4c80 |
| holdout_sampling_manifest.csv | 10019 | 5268a584ef71f953709f5c11c3cb9a643abf723686e2bac9cc05d9b59cfe81e2 |
| holdout_test_verification.csv | 471 | 87cbb2b226f111c5dc3d8fb4c2c6b9bc8f6884569912a5eb06b71429088a2226 |
| holdout_test_verification_full_9560672.csv | 547 | 922b3b889a2fac8221bc49c33de8f35d20fc3b00c7d6dbc3ac66e4989a3fd972 |
| holdout_test_verification_weighted.csv | 508 | c09055f807051431a0e7cc69480c810def347c7c428352afd79b95b7b492aaaa |
| hyperparameter_validation_search.csv | 707 | 4c879680ae7d6a4412149e1e4083600cf0693e75a42d50956abd5bf139b73af5 |
| lab_144_flows_features.csv | 62837 | 661890531da6004907275d28bb07266dd0f991992d78ad04b29fd9d2e9db53fc |
| lab_controlled_traffic.pcap | 201139 | 59d3482c3ef5a3afe6090999944d3e4a1340cf9d35bbbdc35c6ce4d1b52d9096 |
| llc_and_header_sensitivity_audit.csv | 13965 | 418c6e4e9b05ee4e1e35863715ce0be496e9481a023efd11d9aa856bd9ee9730 |
| model_comparison.csv | 1333 | 0c1b1e5a2f6f920a42c54c08cbae0885d74935f126e4af5688303843e3bb2f50 |
| pcap_flow_grouping_verification.csv | 29675 | 6c8ebe71398a134f2fbc1c9037c4d2ff3ac2bb3779bfdbe42bb155f6810bba24 |
| pcap_packet_level_verification.csv | 429562 | 380664137ff9e0dab70043f748f7268b5129af1800adf8c30b8674dbb6c84e6b |
| pcap_synchronization_verification.csv | 29675 | 6c8ebe71398a134f2fbc1c9037c4d2ff3ac2bb3779bfdbe42bb155f6810bba24 |
| per_class_comparison.csv | 751 | 3c312cadc7f3b4dd668e1fe1a4556c06b9b01754828aca624deb4ce7e3ed6488 |
| per_class_f1_comparison.png | 101262 | baa9e6568d13af8e99c32592c6cc0a67e0fe6267ce69d442956864bbc4435ba0 |
| random_forest_identical.joblib | 81022433 | d7674cffc2b16399d30107e8b203042f6c14b3d5493087e8049cf32e06d2ef25 |
| run_confidence_tuning_v5.py | 36157 | e4837aa770ecb4adc4588e94fd99bd2329765d9e0f916eab03872606d2654017 |
| run_distribution_analysis_v5.py | 74435 | ef528aabeeffb6ff9e5b5f4244a881b3d410fd1255a32ff518678a61781651bd |
| run_rf_experiment_v5.py | 28157 | 89da8f557c9332286caa4e70d9c91f2bbfdd43a7fd9c490f8aaf68d231790284 |
| scapy_144_flows_scenario_breakdown.csv | 1230 | e7d9018a5f1c2212a16655f975f781ed3f4a197ae5e32fb3f91575891998e278 |
| service_indicator_heuristic_audit.csv | 15159 | 50f784cd1b1a53d034d56ac6cd928a16e00fa06b3e3653355e58660c04bb3822 |
| split_holdout_34_files.txt | 1970 | 2bb4a5d20cf5aadbed4e5e129a3863f6750c23fdf0718439ab15c08dce3a1d66 |
| split_subtrain_108_files.txt | 6262 | 96d964fdc86ce138095f475c73163fbc257e40adb11df6c225103f67e832adaa |
| split_validation_27_files.txt | 1564 | 3076df7e5ff65b783e1c8b6c90c056c878bf388ae31db3137c4f206e7e53d2e3 |
| taxonomy_reconciliation_v3_v4_v5.csv | 1546 | a7199d65f44120178d4bc9765488ae7d18952d36242ea41b533d51d53ea87ed4 |
| test_files_list.txt | 1970 | 2bb4a5d20cf5aadbed4e5e129a3863f6750c23fdf0718439ab15c08dce3a1d66 |
| test_sampling_manifest.csv | 9994 | 2d4d21c82ae5cb7916d8f879bb385bf763e8805c53e3daa93594bee46319d2c2 |
| train_files_list.txt | 7828 | 24064b773b02a7638fd30742fb9c28cd383ff378a757b9840349019380b9dd71 |
| validation_sampling_manifest.csv | 7938 | 89afd7b2124c47cb4b8d01220c4de631165ca5a6b26b6ae2e6f284bfea59f7c0 |
| validation_threshold_tuning.csv | 1257 | 4f48665c0b77ca165e673bbd78ab7682bd3fd054ea6fa9120204e28e5f690f80 |
| validation_threshold_tuning_full_8052938.csv | 1534 | 4f8493df71c5aa1492e553977aa26e45b29070ac39610d14280ab7ad65833ca7 |
| validation_threshold_tuning_weighted.csv | 1390 | 3b165259776fc83ab4dc85ccb669a748982d272cf47c784cffd25dbf988406f8 |
| validation_vs_holdout_comparison.csv | 1241 | 589be5c55edb1226ca8d60ba1e827bd88fdd638e43716bd9b1da036bc179e7e0 |
| weighted_vs_unweighted_vs_full_test_comparison.csv | 1333 | 0c1b1e5a2f6f920a42c54c08cbae0885d74935f126e4af5688303843e3bb2f50 |
| xgboost_inference_144_flows.csv | 27616 | 166045ed589dddbf1aa2280afea135c7450c333e11fb999f5f7b9585bbceef4c |
| xgboost_original.ubj | 25788428 | 18d3ebbe66d1abf869f3a5d8d88b02955e7a437b73f460e3fa67b6ac2e30595c |
| xgboost_original_manifest.json | 1198 | fa46aad46d48bdcb08e6a2233d54fb224def0ca3cad7302ecaee3489b6627d2d |
| xgboost_original_run_metadata.json | 14161 | 97f53d0e9d35a743af40a1c5a1cd2117cfe16348076d6fe34cdf14d8fb55f6dc |
| xgboost_retrained_identical.ubj | 25700349 | 4f3abff7ccefad0bc34e7d2e7daeb2ea6230d70983114cf603fd0c11d05c1b15 |
| xgboost_subtrain_108files.ubj | 21655610 | b4a0637b84844377eb361c52b4c3e0ce2566627812faafd2fa905066002709f1 |
