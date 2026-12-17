# BÁO CÁO KIỂM TOÁN VÀ HOÀN THIỆN BẰNG CHỨNG XGBOOST – BẢN VÁ CUỐI V5.1 (CP21)

**Dự án:** Hệ thống Giám sát An ninh Mạng Đa Tác tử (MAA - *Multi-Agent Architecture*)  
**Chuyên đề kiểm toán:** Thực nghiệm Mô hình Cây Tăng cường Độ dốc (**XGBoost** - *Extreme Gradient Boosting*)  
**Thư mục bằng chứng V5.1:** `thesis_additional_evidence/xgboost_teacher_feedback_v5_1/` (Giữ nguyên toàn vẹn thư mục `v5` và `v4`)  
**Nguyên tắc khoa học:** Toàn bộ bảng biểu và số liệu được kết xuất trực tiếp từ các tệp CSV/JSON thực nghiệm; phân định tường minh ba mức trạng thái xác minh **`VERIFIED`** (*Đã xác minh thực nghiệm đầy đủ*), **`PARTIALLY VERIFIED`** (*Xác minh một phần kèm điều kiện giới hạn*), và **`NOT VERIFIED`** (*Chưa có cơ sở xác minh trực tiếp*).

---

## 1. BẢNG ĐỐI CHIẾU TỪNG GÓP Ý GIÁO VIÊN TRONG FINAL PATCH V5.1 (`teacher_feedback_v5_1_checklist.csv`)

| Patch_Item | Verification_Status | Primary_Evidence_File | Scientific_Summary |
| --- | --- | --- | --- |
| 1. Thực nghiệm UDP Port 80 (udp_port80_heuristic_audit.csv) | VERIFIED | udp_port80_heuristic_audit.csv; udp_port80_test_traffic.pcap | Chứng minh trực tiếp trên gói tin Ethernet II / IPv4 / UDP (sport=50000 -> dport=80, có payload): FlowAccumulator nguyên bản của MAA (Mode A: Port-Only Heuristic) bật đồng thời HTTP=1.0 và UDP=1.0 (TCP=0.0). Trên luồng udp_port80_test_01 (5 gói, payload 36B), việc bật HTTP=1.0 làm xgboost_original.ubj dự đoán Spoofing (maximum predicted class probability = 0.629545), trong khi heuristic thử nghiệm độc lập Mode B (Protocol + Payload Presence: HTTP=0.0) dự đoán Recon (0.484441). Ghi rõ Mode B chỉ là phép thử kiểm toán độc lập, chưa triển khai production. |
| 2. Phép thử cô lập Header_Length trên 25 luồng ICMP & Kiểm toán LLC | VERIFIED | header_length_ablation_icmp_25flows.csv; llc_sensitivity_audit.csv | Tái tạo chính xác vector 46 đặc trưng V4 (Header_Length=68.0) và V5 (Header_Length=84.0) cho 25 luồng ICMP. Khi giữ nguyên 45 đặc trưng và chỉ thay đổi Header_Length (84.0 <-> 68.0), cả 25/25 luồng ICMP KHÔNG đổi nhãn dự đoán (trên nền V5 vẫn là Recon với max_prob 0.529004 -> 0.529599; trên nền V4 vẫn là DDoS với max_prob 0.987477 -> 0.981112). Bác bỏ giả thuyết Header_Length đơn lẻ làm đổi nhãn; chứng minh sự thay đổi từ DDoS (V4) sang Recon (V5) đến từ việc bổ sung khung Ethernet II 14B giữa hai phiên bản thực nghiệm (packet_length 53B -> 67B làm dịch chuyển nhóm Tot_sum, Min, Max, AVG, Tot_size, Magnitue). |
| 3. Sửa lý giải Weighted Metrics & Chốt Full-Stream 9.560.672 dòng làm Benchmark chính | VERIFIED | weighted_metrics_reconciliation_v5_1.csv; comparison_metrics.json | Khẳng định trọng số Horvitz-Thompson (w_i = N_i / k_i) chỉ không chệch đối với ước lượng tổng số đếm tuyến tính; các chỉ số tỷ số phi tuyến (Precision, Recall, F1, Macro F1, Benign FPR) là ước lượng có trọng số (weighted plug-in estimators), không mặc nhiên không chệch. Ghi chính xác độ lệch: XGBoost weighted Macro F1 91.6375% vs full 91.6255% (chênh 0.0120 điểm); Random Forest weighted Macro F1 87.7099% vs full 87.3690% (chênh 0.3409 điểm). Không ép kiểu float thành int trong JSON và sử dụng Full-Stream Evaluation (9.560.672 dòng) làm kết quả benchmark chính thức. |
| 4. Sửa diễn giải PSI và Phân tách 5 nhóm Taxonomy 46 đặc trưng (14/8/14/8/2) | VERIFIED | feature_taxonomy_46.csv; feature_distribution_comparison.csv | Nêu rõ Weighted Median/IQR có dùng trọng số, còn KS và PSI là phép tính không trọng số trên file-balanced reservoir sample; không coi PSI >= 0.25 là kiểm định ý nghĩa thống kê. Tách bạch 46 đặc trưng theo đúng thứ tự manifest thành 5 nhóm: 14 Direct_Protocol_Flag + 8 Service_Port_Heuristic + 14 Approximated + 8 Transformed + 2 Unverified = 46. Mô tả rõ HTTP, HTTPS, SSH, DNS, Telnet, SMTP, IRC, DHCP là service-port heuristic (chưa có phân tích L7). |
| 5. Chuẩn hóa tên cấu hình thực nghiệm Validation & Thuật ngữ xác suất | VERIFIED | hyperparameter_validation_search.csv; confidence_tuning_summary.json | Đổi tên thành Candidate_2_Selected_Experimental_Config (Selected Experimental Config). Nêu rõ 3 cấu hình ứng viên được so sánh trên 405.000 mẫu Validation Reservoir và ngưỡng 0.80 được chọn ban đầu trên 405.000 mẫu này; Full-stream Validation (8.052.938 dòng) là phép xác nhận độc lập bổ sung, và Full-stream Holdout (9.560.672 dòng) là phép kiểm định cuối cùng. Sử dụng nhất quán thuật ngữ maximum predicted class probability (không gọi là xác suất đã hiệu chuẩn) và không chuyển ngưỡng 0.80 sang xgboost_original.ubj. |
| 6. Bổ sung đầy đủ 11 Giới hạn Học thuật (Academic Limitations) | VERIFIED | REPORT_XGBOOST_TEACHER_FEEDBACK.md (Mục 7) | Công bố tường minh 11 giới hạn học thuật: tỷ lệ lớp Holdout (97.65% Attack / 2.35% Benign), hiệu ứng tỷ lệ nền lên Attack Precision 99.98%, BruteForce chỉ chiếm 0.0286% Holdout (PARTIALLY VERIFIED), RF chỉ là baseline cấu hình cụ thể, SSH Banner Exchange ngoài 7 lớp huấn luyện, Closed-set Classifier chưa có Unknown/OOD Detection, 144 luồng Scapy không đại diện toàn bộ lưu lượng thực tế, thiếu Live-NIC capture, thiếu xác thực SSH thực tế trên Cowrie, khác biệt LLC trong live_sensor.py, và giới hạn phạm vi ngưỡng 0.80. |
| 7. Truy nguyên nguồn gốc mã nguồn, môi trường và SHA256 của 169 tệp dữ liệu gốc | VERIFIED | source_and_environment_provenance.json; maa_source_files_sha256.csv; ciciot2023_raw_169_files_sha256.csv | Ghi đầy đủ Git commit SHA (1000533e24907079afeb8ac2463ea31f70231264), trạng thái working-tree, phiên bản Python 3.11.15, XGBoost 3.2.0, Scikit-learn 1.9.0, Scapy 2.7.0, NumPy 2.4.6, Pandas 3.0.5, mã băm SHA256 của 13 tệp nguồn MAA và toàn bộ 169 tệp CSV gốc CICIoT2023 (13,754,161,509 bytes). Khẳng định rõ gói ZIP độc lập không thể tự tái lập từ đầu nếu thiếu module nguồn MAA và 13.75 GB dữ liệu gốc. |
| 8. Hiệu năng lớp thiểu số BruteForce & Tương thích trích xuất đặc trưng thời gian thực | PARTIALLY VERIFIED | per_class_comparison.csv; service_indicator_heuristic_audit.csv | Trên toàn bộ 9.560.672 dòng Holdout, lớp BruteForce chỉ có 2.736 mẫu (0.0286%), đạt F1 = 69.64% (XGBoost) so với 58.26% (RF). Đồng thời trên thực nghiệm PCAP, mô hình nhạy cảm với cờ dịch vụ SSH=1.0 do heuristic cổng. Do đó năng lực phát hiện BruteForce được xếp loại PARTIALLY VERIFIED. |
| 9. Công thức DPKT gốc của Duration/Tot_size, Bắt gói Live-NIC & Xác thực SSH Cowrie thực tế | NOT VERIFIED | feature_taxonomy_46.csv; source_and_environment_provenance.json | Không có mã nguồn DPKT gốc của Neto et al. (2023) để xác minh công thức gốc của Duration (TTL) và Tot_size; không có bằng chứng bắt gói trên card mạng vật lý (Live-NIC) và không có phiên đăng nhập SSH thực tế qua Cowrie trong gói thực nghiệm XGBoost này. Xếp loại NOT VERIFIED. |

---

## 2. ĐỊNH DANH CÁC MÔ HÌNH SỬ DỤNG TRONG NHÓM THỰC NGHIỆM (MODEL PROVENANCE)

| Thực nghiệm | Tên Định danh Mô hình | Tệp Artifact trong V5.1 | Nguồn Sinh / Đường dẫn Gốc | Mã băm SHA-256 | Cấu hình & Cỡ mẫu Huấn luyện |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Thực nghiệm 1** *(XGB vs RF)* | `xgboost_retrained_identical` | `xgboost_retrained_identical.ubj` | Huấn luyện bởi `run_rf_experiment_v5.py` | `4f3abff7ccefad0bc34e7d2e7daeb2ea6230d70983114cf603fd0c11d05c1b15` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`610,328` dòng từ 135 tệp train) |
| **Thực nghiệm 1** *(Baseline RF)* | `random_forest_identical` | `random_forest_identical.joblib` | Huấn luyện bởi `run_rf_experiment_v5.py` | `d7674cffc2b16399d30107e8b203042f6c14b3d5493087e8049cf32e06d2ef25` | `n_estimators=100, max_depth=15, seed=42` (Cùng `610,328` dòng huấn luyện với XGBoost) |
| **Thực nghiệm 2** *(PCAP, UDP/80, Ablation)* | `xgboost_original` | `xgboost_original.ubj` | Sao chép nguyên bản từ `part_01_AI_ML/artifacts/xgboost_model.ubj` | `18d3ebbe66d1abf869f3a5d8d88b02955e7a437b73f460e3fa67b6ac2e30595c` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`610,328` dòng từ 135 tệp train) |
| **Thực nghiệm 3** *(Val Search & Tuning)* | `xgboost_subtrain_108files` | `xgboost_subtrain_108files.ubj` | Huấn luyện bởi `run_confidence_tuning_v5.py` | `b4a0637b84844377eb361c52b4c3e0ce2566627812faafd2fa905066002709f1` | Cấu hình `Candidate_2_Selected_Experimental_Config` (`308,144` dòng từ 108 tệp Sub-Train) |

*(Lưu ý: Mã băm SHA-256 chính xác của `random_forest_identical.joblib` là `d7674cffc2b16399d30107e8b203042f6c14b3d5493087e8049cf32e06d2ef25`, khớp 100% với `comparison_metrics.json` và `ARTIFACTS_MANIFEST_SHA256.csv`).*

---

## 3. NHIỆM VỤ 1 & 2: KIỂM TOÁN HEURISTIC UDP PORT 80, PHÉP THỬ CÔ LẬP `HEADER_LENGTH` (ABLATION) VÀ ĐỘ NHẠY `LLC`

### 3.1. Thực nghiệm Bổ sung UDP Port 80 (`udp_port80_heuristic_audit.csv` & `udp_port80_test_traffic.pcap`) — Trạng thái: `VERIFIED`
Để chứng minh trực tiếp hành vi của lớp `FlowAccumulator` nguyên bản trong `part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py` (dòng 21–30 và 129–132) khi gặp lưu lượng **UDP gửi tới cổng đích 80**, chúng tôi tạo 5 kịch bản gói tin **Ethernet II / IPv4 / UDP** có `source_port = 50000`, `destination_port = 80`, mang tải trọng (*payload*) không phải HTTP (`ground_truth = "UDP_Test_Traffic (Non-HTTP)"`), đưa qua `FlowAccumulator` thực tế của MAA và so sánh hai chế độ:
- **Chế độ A (`A_MAA_Port_Only_Heuristic` — Đang triển khai trong mã nguồn `flow_features.py` của MAA):** Chỉ kiểm tra tập cổng `{source_port, destination_port}` giao với `SERVICE_PORTS["HTTP"] = {80, 8080, 8000, 8888}` mà không kiểm tra giao thức tầng giao vận.
- **Chế độ B (`B_Protocol_Payload_Presence_Heuristic` — Phép thử kiểm toán độc lập):** Yêu cầu `protocol == "TCP"` và `payload_length > 0` mới bật cờ `HTTP = 1.0`. **Lưu ý quan trọng:** Chế độ B chỉ được chạy trong kịch bản kiểm toán độc lập (`build_v5_1.py`) để đối chứng khoa học, **chưa được triển khai vào mã nguồn production của hệ thống MAA**.

#### Bảng Kết quả Thực nghiệm UDP Port 80 (`udp_port80_heuristic_audit.csv`)

| flow_id | heuristic_mode | production_deployment_status | framing | src_port | dst_port | packet_count | payload_bytes_per_pkt | HTTP_feature | UDP_feature | TCP_feature | active_service_flags | predicted_label | max_predicted_class_probability | prediction_changed_A_vs_B |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| udp_port80_test_01 | A_MAA_Port_Only_Heuristic | DEPLOYED_IN_MAA_FLOW_FEATURES_PY | Ethernet_II/IPv4/UDP | 50000 | 80 | 5 | 36 | 1.0 | 1.0 | 0.0 | HTTP | Spoofing | 0.629545 | True |
| udp_port80_test_01 | B_Protocol_Payload_Presence_Heuristic | STANDALONE_EXPERIMENTAL_AUDIT_ONLY (Not deployed in production) | Ethernet_II/IPv4/UDP | 50000 | 80 | 5 | 36 | 0.0 | 1.0 | 0.0 | None | Recon | 0.484441 | True |
| udp_port80_test_02 | A_MAA_Port_Only_Heuristic | DEPLOYED_IN_MAA_FLOW_FEATURES_PY | Ethernet_II/IPv4/UDP | 50000 | 80 | 1 | 36 | 1.0 | 1.0 | 0.0 | HTTP | Recon | 0.292923 | False |
| udp_port80_test_02 | B_Protocol_Payload_Presence_Heuristic | STANDALONE_EXPERIMENTAL_AUDIT_ONLY (Not deployed in production) | Ethernet_II/IPv4/UDP | 50000 | 80 | 1 | 36 | 0.0 | 1.0 | 0.0 | None | Recon | 0.525807 | False |
| udp_port80_test_03 | A_MAA_Port_Only_Heuristic | DEPLOYED_IN_MAA_FLOW_FEATURES_PY | Ethernet_II/IPv4/UDP | 50000 | 80 | 10 | 64 | 1.0 | 1.0 | 0.0 | HTTP | DoS | 0.97406 | False |
| udp_port80_test_03 | B_Protocol_Payload_Presence_Heuristic | STANDALONE_EXPERIMENTAL_AUDIT_ONLY (Not deployed in production) | Ethernet_II/IPv4/UDP | 50000 | 80 | 10 | 64 | 0.0 | 1.0 | 0.0 | None | DoS | 0.972881 | False |
| udp_port80_test_04 | A_MAA_Port_Only_Heuristic | DEPLOYED_IN_MAA_FLOW_FEATURES_PY | Ethernet_II/IPv4/UDP | 50000 | 80 | 20 | 128 | 1.0 | 1.0 | 0.0 | HTTP | DoS | 0.998272 | False |
| udp_port80_test_04 | B_Protocol_Payload_Presence_Heuristic | STANDALONE_EXPERIMENTAL_AUDIT_ONLY (Not deployed in production) | Ethernet_II/IPv4/UDP | 50000 | 80 | 20 | 128 | 0.0 | 1.0 | 0.0 | None | DoS | 0.998101 | False |
| udp_port80_test_05_bidir | A_MAA_Port_Only_Heuristic | DEPLOYED_IN_MAA_FLOW_FEATURES_PY | Ethernet_II/IPv4/UDP | 50000 | 80 | 6 | 40 | 1.0 | 1.0 | 0.0 | HTTP | Spoofing | 0.684604 | False |
| udp_port80_test_05_bidir | B_Protocol_Payload_Presence_Heuristic | STANDALONE_EXPERIMENTAL_AUDIT_ONLY (Not deployed in production) | Ethernet_II/IPv4/UDP | 50000 | 80 | 6 | 40 | 0.0 | 1.0 | 0.0 | None | Spoofing | 0.592896 | False |

#### Phát hiện Thực nghiệm Trọng yếu từ Phép thử UDP Port 80
1. **Chứng minh trực tiếp lỗi bật đồng thời `HTTP = 1.0` và `UDP = 1.0` trong MAA nguyên bản:** Trên cả 5 kịch bản `udp_port80_test_01..05` (`Ethernet_II/IPv4/UDP`, `sport=50000`, `dport=80`), `FlowAccumulator` nguyên bản của MAA (Chế độ A) đều gán **`HTTP_feature = 1.0`**, **`UDP_feature = 1.0`**, **`TCP_feature = 0.0`**.
2. **Tác động làm đổi nhãn dự đoán của `xgboost_original.ubj`:** Trên luồng chuẩn `udp_port80_test_01` (5 gói tin UDP/80, mỗi gói mang 36 bytes payload, tổng 78 bytes/gói cả khung Ethernet II):
   - Khi dùng **MAA Port-Only Heuristic (Chế độ A, `HTTP = 1.0`)**: Mô hình `xgboost_original.ubj` dự đoán nhãn là **`Spoofing`** với xác suất lớp dự đoán cực đại (*maximum predicted class probability*) bằng **`0.629545`** (`Recon = 0.328235`).
   - Khi dùng **Protocol + Payload Presence Heuristic (Chế độ B, `HTTP = 0.0`)**: Giữ nguyên 45 đặc trưng còn lại và chỉ tắt cờ `HTTP` về `0.0`, dự đoán của `xgboost_original.ubj` lập tức chuyển từ **`Spoofing` (`0.629545`)** sang **`Recon` (`0.484441`)** (chênh lệch xác suất `0.145103`)!
   - Trên luồng 1 gói tin `udp_port80_test_02`, việc tắt cờ `HTTP = 1.0` giả làm tăng xác suất lớp dự đoán cực đại của nhãn `Recon` từ `0.292923` lên `0.525807` (`+0.232884`).
   - Toàn bộ 46 đặc trưng của từng dòng được lưu đầy đủ trong các cột `feat_flow_duration .. feat_Weight` và `feature_vector_46_json` của tệp `udp_port80_heuristic_audit.csv`.

---

### 3.2. Phép thử Cô lập `Header_Length` (Ablation Study) trên 25 Luồng ICMP (`header_length_ablation_icmp_25flows.csv`) — Trạng thái: `VERIFIED`
Trong V5, khi giải thích việc 25 luồng `ICMP Echo Probe` chuyển dự đoán từ `DDoS` (ở V4) sang `Recon` (ở V5), báo cáo V5 chưa tách biệt riêng tác động của `Header_Length` (`68.0` ở V4 so với `84.0` ở V5) với tác động của nhóm 6 đặc trưng kích thước gói tin (`Tot_sum, Min, Max, AVG, Tot_size, Magnitue` thay đổi do bổ sung 14 bytes tiêu đề Ethernet II: `53B` ở V4 lên `67B` ở V5).

Vì chúng tôi lưu trữ đầy đủ tệp `thesis_additional_evidence/xgboost_teacher_feedback_v4/lab_144_flows_features.csv` và `thesis_additional_evidence/xgboost_teacher_feedback_v5/lab_144_flows_features.csv`, trong V5.1 chúng tôi thực hiện **phép thử cô lập từng nhân tố (*single-factor & group ablation study*)** trên toàn bộ 25 luồng ICMP (`icmp_ping_01 .. icmp_ping_25`) bằng cùng mô hình `xgboost_original.ubj`:
1. **Cấu hình 1 (`V5 Baseline`):** Giữ nguyên 46 đặc trưng V5 (`Header_Length = 84.0`, `AVG = 67.0`, `LLC = 0.0`).
2. **Cấu hình 2 (`Ablation 1-Factor trên nền V5`):** Giữ nguyên **45 đặc trưng của V5**, chỉ thay thế duy nhất **`Header_Length = 68.0` (giá trị V4)**.
3. **Cấu hình 3 (`V4 Baseline`):** Giữ nguyên 46 đặc trưng V4 (`Header_Length = 68.0`, `AVG = 53.0`, `LLC = 1.0`).
4. **Cấu hình 4 (`Ablation 1-Factor trên nền V4`):** Giữ nguyên **45 đặc trưng của V4**, chỉ thay thế duy nhất **`Header_Length = 84.0` (giá trị V5)**.
5. **Cấu hình 5 (`Ablation Nhóm Kích thước Gói tin trên nền V5`):** Giữ nguyên `Header_Length = 84.0` và `LLC = 0.0` của V5, chỉ thay nhóm 6 đặc trưng kích thước gói (`Tot_sum=106.0, Min=53.0, Max=53.0, AVG=53.0, Tot_size=53.0, Magnitue=10.29563`) về giá trị gói 53 bytes không khung Ethernet của V4.

#### Bảng Kết quả Cô lập `Header_Length` trên 25 Luồng ICMP (Trích 5 luồng đầu từ `header_length_ablation_icmp_25flows.csv`; cả 25 luồng có kết quả đồng nhất 100%)

| flow_id | canonical_key_v5 | v5_Header_Length | v4_Header_Length | pred_V5_baseline_HL84_Pkt67_LLC0 | max_prob_V5_baseline_HL84_Pkt67_LLC0 | pred_ablation_45V5_plus_V4_HL68 | max_prob_ablation_45V5_plus_V4_HL68 | hl_only_ablation_on_v5_label_changed | pred_V4_baseline_HL68_Pkt53_LLC1 | max_prob_V4_baseline_HL68_Pkt53_LLC1 | pred_ablation_45V4_plus_V5_HL84 | max_prob_ablation_45V4_plus_V5_HL84 | hl_only_ablation_on_v4_label_changed | pred_ablation_V5_HL84_with_V4_PktSize53 | max_prob_ablation_V5_HL84_with_V4_PktSize53 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| icmp_ping_01 | ('ICMP', ('10.0.0.70', 0), ('192.168.1.100', 0)) | 84.0 | 68.0 | Recon | 0.529004 | Recon | 0.529599 | False | DDoS | 0.987477 | DDoS | 0.981112 | False | DDoS | 0.981167 |
| icmp_ping_02 | ('ICMP', ('10.0.0.71', 0), ('192.168.1.100', 0)) | 84.0 | 68.0 | Recon | 0.529004 | Recon | 0.529599 | False | DDoS | 0.987477 | DDoS | 0.981112 | False | DDoS | 0.981167 |
| icmp_ping_03 | ('ICMP', ('10.0.0.72', 0), ('192.168.1.100', 0)) | 84.0 | 68.0 | Recon | 0.529004 | Recon | 0.529599 | False | DDoS | 0.987477 | DDoS | 0.981112 | False | DDoS | 0.981167 |
| icmp_ping_04 | ('ICMP', ('10.0.0.73', 0), ('192.168.1.100', 0)) | 84.0 | 68.0 | Recon | 0.529004 | Recon | 0.529599 | False | DDoS | 0.987477 | DDoS | 0.981112 | False | DDoS | 0.981167 |
| icmp_ping_05 | ('ICMP', ('10.0.0.74', 0), ('192.168.1.100', 0)) | 84.0 | 68.0 | Recon | 0.529004 | Recon | 0.529599 | False | DDoS | 0.987477 | DDoS | 0.981112 | False | DDoS | 0.981167 |

#### Kết luận Khoa học từ Phép thử Cô lập `Header_Length`
1. **Cô lập riêng `Header_Length` (`84.0 <-> 68.0`) KHÔNG làm thay đổi nhãn dự đoán của 25 luồng ICMP:**
   - Khi giữ nguyên 45 đặc trưng của V5 và chỉ hạ `Header_Length` từ `84.0` xuống `68.0` (giá trị V4), cả **25/25 luồng ICMP vẫn được dự đoán là `Recon`**, với xác suất lớp dự đoán cực đại (*maximum predicted class probability*) chỉ thay đổi rất nhỏ từ **`0.529004`** lên **`0.529599`** (`+0.000595`, `hl_only_ablation_on_v5_label_changed = False`).
   - Ngược lại, khi giữ nguyên 45 đặc trưng của V4 và chỉ tăng `Header_Length` từ `68.0` lên `84.0` (giá trị V5), cả **25/25 luồng ICMP vẫn bị dự đoán là `DDoS`**, với xác suất cực đại từ **`0.987477`** sang **`0.981112`** (`-0.006365`, `hl_only_ablation_on_v4_label_changed = False`).
2. **Đính chính và hạ kết luận nhân quả một cách chuẩn xác:**
   - **Không khẳng định `Header_Length` là nguyên nhân duy nhất khiến 25 luồng ICMP chuyển từ `DDoS` sang `Recon`.**
   - Kết quả thực nghiệm ở Cấu hình 5 (`pred_ablation_V5_HL84_with_V4_PktSize53 = DDoS`, xác suất `0.981167`) chứng minh sự chuyển đổi kết quả dự đoán từ `DDoS` (ở V4) sang `Recon` (ở V5) là **hệ quả của sự thay đổi cách đóng gói khung Ethernet II 14 bytes giữa hai phiên bản thực nghiệm V4 và V5**: việc bổ sung lớp `Ether()` (14 bytes) làm tổng độ dài gói tin ICMP tăng từ `53` bytes lên `67` bytes, kéo theo sự dịch chuyển đồng thời của nhóm 6 đặc trưng kích thước gói tin (`Tot_sum: 106 -> 134`, `Min/Max/AVG/Tot_size: 53 -> 67`, `Magnitue: 10.2956 -> 11.5758`) cùng với `Header_Length` (`68 -> 84`) và `LLC` (`1 -> 0`).

---

### 3.3. Kiểm toán Độ nhạy `LLC` (`llc_sensitivity_audit.csv`) và Cờ Dịch vụ SYN Scan (`service_indicator_heuristic_audit.csv`) — Trạng thái: `VERIFIED`
- Tệp **`llc_sensitivity_audit.csv`** lưu kết quả kiểm tra độ nhạy của trường `LLC` (`0.0` khi kiểm tra thực tế `LLC in pkt` trên khung Ethernet II chuẩn so với `1.0` khi gán cứng `is_llc = True` trong `live_sensor.py#L165`) trên toàn bộ 144 luồng: **144/144 luồng giữ nguyên nhãn dự đoán**, độ lệch xác suất lớp cực đại lớn nhất là `0.020962`.
- Tệp **`service_indicator_heuristic_audit.csv`** đối chiếu 144 luồng giữa `MAA Port-Only Heuristic` và `Protocol + Payload Presence Heuristic` (5 luồng quét SYN không tải có thay đổi cờ dịch vụ):

| flow_id | scenario | ground_truth | protocol | dst_port | maa_port_heuristic_active_services | protocol_payload_aware_active_services | changed_service_flags | pred_maa_port_heuristic | conf_maa_port_heuristic | pred_protocol_payload_aware | conf_protocol_payload_aware | prediction_changed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| recon_scan_22 | SYN Port Scan port 22 | Recon | TCP | 22 | SSH | None | SSH | BruteForce | 0.8538 | Recon | 0.6009 | True |
| recon_scan_23 | SYN Port Scan port 23 | Recon | TCP | 23 | Telnet | None | Telnet | Recon | 0.6009 | Recon | 0.6009 | False |
| recon_scan_80 | SYN Port Scan port 80 | Recon | TCP | 80 | HTTP | None | HTTP | Recon | 0.4618 | Recon | 0.6009 | False |
| recon_scan_443 | SYN Port Scan port 443 | Recon | TCP | 443 | HTTPS | None | HTTPS | Recon | 0.387 | Recon | 0.6009 | False |
| recon_scan_8080 | SYN Port Scan port 8080 | Recon | TCP | 8080 | HTTP | None | HTTP | Recon | 0.4618 | Recon | 0.6009 | False |

---

### 3.4. Tổng hợp Kết quả Suy luận trên 144 Luồng Scapy (`scapy_144_flows_scenario_breakdown.csv` & `confusion_matrix_scapy_inference.csv`)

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

| Unnamed: 0 | Benign | DDoS | DoS | Recon | BruteForce | Spoofing | Mirai | SSH_Banner_Exchange |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Benign | 0 | 0 | 0 | 0 | 0 | 50 | 0 | 0 |
| DDoS | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| DoS | 0 | 0 | 30 | 0 | 0 | 0 | 0 | 0 |
| Recon | 0 | 0 | 0 | 38 | 1 | 0 | 0 | 0 |
| BruteForce | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Spoofing | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Mirai | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| SSH_Banner_Exchange | 0 | 0 | 0 | 0 | 25 | 0 | 0 | 0 |

---

## 4. NHIỆM VỤ 3: SỬA WEIGHTED METRICS VÀ ĐỐI CHIẾU VỚI FULL-STREAM BENCHMARK 9.560.672 DÒNG

### 4.1. Đính chính Bản chất Toán học của Trọng số Horvitz-Thompson và Các Chỉ số Tỷ số Phi tuyến — Trạng thái: `VERIFIED`
Trong lấy mẫu hạn ngạch cố định $k_i = 20.000$ dòng trên mỗi tệp kiểm thử $i$ có kích thước hợp lệ $N_i$ ($\pi_i = k_i / N_i$, trọng số nghịch đảo xác suất chọn $w_i = N_i / k_i$):
1. **Tính chất không chệch (*Unbiasedness*) chỉ áp dụng cho ước lượng tổng số đếm tuyến tính (*linear population totals/counts*):** Với biến chỉ báo nhị phân $I_{ij} \in \{0, 1\}$ (ví dụ một mẫu thuộc ô $(r, c)$ của ma trận nhầm lẫn), ước lượng Horvitz-Thompson cho tổng số đếm của ô đó trên toàn bộ tập kiểm thử $\hat{C}_{rc} = \sum_{i=1}^{34} \sum_{j=1}^{k_i} w_i I_{ij}$ là một ước lượng không chệch của tổng số đếm thực tế $C_{rc}$ theo thiết kế lấy mẫu.
2. **Các chỉ số đánh giá mô hình (`Precision`, `Recall`, `F1-Score`, `Macro F1`, `Weighted F1`, `Benign FPR`) KHÔNG mặc nhiên không chệch:** Vì `Precision`, `Recall` và `Benign FPR` là **tỷ số của hai đại lượng ngẫu nhiên** ($\hat{R} = \hat{Y} / \hat{Z}$), còn `F1` và `Macro F1` là **hàm trung bình điều hòa phi tuyến** của các tỷ số đó, nên theo bất đẳng thức Jensen và khai triển Taylor bậc hai, các chỉ số tính từ ma trận nhầm lẫn có trọng số là **các chỉ số ước lượng thế vào có trọng số (*weighted plug-in ratio estimators*)**. Chúng có tính chất **nhất quán tiệm cận (*asymptotically consistent*)** khi cỡ mẫu lớn nhưng **không mặc nhiên không chệch (*not inherently unbiased*)** trên mẫu hữu hạn.

### 4.2. Kiểm tra Ma trận Nhầm lẫn Có Trọng số (CSV vs JSON) và Hiện tượng Ép kiểu Số nguyên trong `evaluate.py`
Khi kiểm tra đối chiếu giữa CSV, JSON và mã nguồn `part_01_AI_ML/src/models/evaluate.py`:
- Hai tệp **`confusion_matrix_xgboost_weighted.csv`** và **`confusion_matrix_rf_weighted.csv`** lưu ma trận nhầm lẫn có trọng số ở dạng **số thực dấu phẩy động (*floating-point*)** với tổng trọng số bằng đúng **`9,560,671.99`** (xấp xỉ `9,560,672.0` do làm tròn 2 chữ số thập phân ở từng ô).
- Tuy nhiên, hàm `metrics_from_confusion_matrix(matrix)` trong module sản xuất `part_01_AI_ML/src/models/evaluate.py` (dòng 23: `matrix = np.asarray(matrix, dtype=np.int64)`) đã **ép kiểu phần nguyên (`int64`)** từng ô của ma trận trước khi tính chỉ số, làm tổng số dòng trong JSON bị cắt phần thập phân xuống `9,560,658`.
- Trong V5.1:
  1. Chúng tôi **không ép các weighted confusion matrix floating-point thành số nguyên** trong `comparison_metrics.json` (trường `confusion_matrix` trong `metrics_weighted_680k` lưu nguyên vẹn ma trận floating-point khớp 100% với CSV, đồng thời bổ sung trường `metrics_weighted_680k_float_exact` tính trực tiếp trên số thực không qua `np.int64`).
  2. Vì giữ nguyên không sửa đổi module sản xuất `part_01_AI_ML/src/models/evaluate.py`, chúng tôi **không sử dụng weighted metrics làm kết quả chính**, mà **sử dụng kết quả đánh giá luồng trên toàn bộ 100% dữ liệu không lấy mẫu (`Full-Stream Evaluation: 9,560,672 dòng`) làm Kết quả Benchmark Chính thức (*Official Primary Benchmark*)**.

### 4.3. Bảng Đối chiếu Đầy đủ Các Chế độ Đánh giá và Độ lệch Chính xác (`weighted_metrics_reconciliation_v5_1.csv`)

| Model | Regime | Matrix_Type | Matrix_Sum_Rows | Accuracy_pct | Weighted_F1_pct | Macro_Precision_pct | Macro_Recall_pct | Macro_F1_pct | Benign_FPR_pct | Macro_F1_Diff_vs_Full_pct_pts | Statistical_Property |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| XGBoost (xgboost_retrained_identical) | Official Primary Benchmark: Full-Stream Unsampled (9,560,672 rows) | Exact Integer Counts (confusion_matrix_xgboost_full_9560672.csv) | 9560672.0 | 99.6397 | 99.6425 | 91.3203 | 91.9814 | 91.6255 | 6.1286 | 0.0 | Exact population census on all 34 test files (Primary Benchmark) |
| XGBoost (xgboost_retrained_identical) | Weighted Reservoir (evaluate.py int64-cast matrix) | Truncated int64 from float weighted matrix (evaluate.py#L23) | 9560658.0 | 99.6469 | 99.6494 | 91.3592 | 91.9612 | 91.6375 | 6.0009 | 0.012 | Weighted plug-in ratio estimate (with evaluate.py int64 truncation; NOT inherently unbiased) |
| XGBoost (xgboost_retrained_identical) | Weighted Reservoir (Exact floating-point matrix) | Floating-point HT matrix (confusion_matrix_xgboost_weighted.csv) | 9560671.99 | 99.6468 | 99.6493 | 91.354 | 91.9561 | 91.6323 | 6.0013 | 0.0068 | Weighted plug-in ratio estimate from HT cell totals (NOT inherently unbiased for ratios) |
| XGBoost (xgboost_retrained_identical) | Unweighted File-Stratified Reservoir (680,000 rows) | Exact Integer Counts (confusion_matrix_xgboost.csv) | 680000.0 | 99.6463 | 99.6489 | 91.5704 | 92.1435 | 91.8326 | 6.0111 | 0.2071 | Unweighted sample statistic on equal-quota file-stratified reservoir |
| Random Forest Baseline (random_forest_identical) | Official Primary Benchmark: Full-Stream Unsampled (9,560,672 rows) | Exact Integer Counts (confusion_matrix_rf_full_9560672.csv) | 9560672.0 | 99.3034 | 99.337 | 91.9577 | 86.8329 | 87.369 | 8.1159 | 0.0 | Exact population census on all 34 test files (Primary Benchmark) |
| Random Forest Baseline (random_forest_identical) | Weighted Reservoir (evaluate.py int64-cast matrix) | Truncated int64 from float weighted matrix (evaluate.py#L23) | 9560656.0 | 99.2979 | 99.3325 | 92.0273 | 87.1777 | 87.7099 | 8.0816 | 0.3409 | Weighted plug-in ratio estimate (with evaluate.py int64 truncation; NOT inherently unbiased) |
| Random Forest Baseline (random_forest_identical) | Weighted Reservoir (Exact floating-point matrix) | Floating-point HT matrix (confusion_matrix_rf_weighted.csv) | 9560672.0 | 99.2977 | 99.3324 | 92.0265 | 87.1766 | 87.7086 | 8.0819 | 0.3396 | Weighted plug-in ratio estimate from HT cell totals (NOT inherently unbiased for ratios) |
| Random Forest Baseline (random_forest_identical) | Unweighted File-Stratified Reservoir (680,000 rows) | Exact Integer Counts (confusion_matrix_rf.csv) | 680000.0 | 99.3009 | 99.3353 | 92.0663 | 87.1302 | 87.6626 | 8.0547 | 0.2936 | Unweighted sample statistic on equal-quota file-stratified reservoir |

#### Ghi nhận Chính xác Độ lệch Số liệu (Theo Yêu cầu Mục 3)
- **Đối với XGBoost (`xgboost_retrained_identical`):**
  + Weighted Macro F1 (theo `evaluate.py`): **`91.6375%`** (theo ma trận float chính xác: **`91.6323%`**).
  + Full-Stream Macro F1 (trên toàn bộ `9,560,672` dòng): **`91.6255%`**.
  + Chênh lệch giữa Weighted (`91.6375%`) và Full-Stream (`91.6255%`): **`+0.0120` điểm phần trăm** (`0,012` điểm).
- **Đối với Random Forest Baseline (`random_forest_identical`):**
  + Weighted Macro F1 (theo `evaluate.py`): **`87.7099%`** (theo ma trận float chính xác: **`87.7086%`**).
  + Full-Stream Macro F1 (trên toàn bộ `9,560,672` dòng): **`87.3690%`**.
  + Chênh lệch giữa Weighted (`87.7099%`) và Full-Stream (`87.3690%`): **`+0.3409` điểm phần trăm** (`0,3409` điểm).

### 4.4. Bảng Kết quả Benchmark Chính thức trên Toàn bộ `9.560.672` Dòng (`per_class_comparison.csv`)

| Class | XGB F1 [680k Reservoir] (%) | RF F1 [680k Reservoir] (%) | Support [680k Reservoir] | XGB Precision [Full 9.56M] (%) | XGB Recall [Full 9.56M] (%) | XGB F1 [Full 9.56M] (%) | RF Precision [Full 9.56M] (%) | RF Recall [Full 9.56M] (%) | RF F1 [Full 9.56M] (%) | Support [Full 9.56M Rows] |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Benign | 94.96 | 93.08 | 15854 | 95.97 | 93.87 | 94.91 | 94.21 | 91.88 | 93.03 | 224718 |
| DDoS | 99.98 | 99.85 | 495480 | 100.0 | 99.96 | 99.98 | 99.99 | 99.72 | 99.85 | 6963377 |
| DoS | 99.94 | 99.78 | 118148 | 99.9 | 99.98 | 99.94 | 99.82 | 99.76 | 99.79 | 1658599 |
| Recon | 87.35 | 73.9 | 5151 | 83.42 | 90.99 | 87.04 | 63.32 | 89.04 | 74.01 | 72191 |
| BruteForce | 70.65 | 60.21 | 202 | 69.83 | 69.44 | 69.64 | 99.3 | 41.23 | 58.26 | 2736 |
| Spoofing | 89.98 | 87.05 | 6955 | 90.15 | 89.63 | 89.89 | 87.19 | 86.52 | 86.85 | 99248 |
| Mirai | 99.98 | 99.77 | 38210 | 99.98 | 99.99 | 99.99 | 99.87 | 99.69 | 99.78 | 539803 |

#### Ma trận Nhầm lẫn Benchmark Chính thức trên Toàn bộ `9.560.672` Dòng Test
- **XGBoost (`confusion_matrix_xgboost_full_9560672.csv`):**

| Unnamed: 0 | Benign | DDoS | DoS | Recon | BruteForce | Spoofing | Mirai |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Benign | 210946 | 0 | 0 | 6864 | 402 | 6506 | 0 |
| DDoS | 14 | 6960701 | 1651 | 781 | 0 | 126 | 104 |
| DoS | 4 | 211 | 1658266 | 38 | 0 | 58 | 22 |
| Recon | 3586 | 0 | 1 | 65686 | 182 | 2736 | 0 |
| BruteForce | 118 | 0 | 0 | 437 | 1900 | 281 | 0 |
| Spoofing | 5132 | 0 | 0 | 4924 | 237 | 88955 | 0 |
| Mirai | 0 | 5 | 1 | 15 | 0 | 9 | 539773 |

- **Random Forest Baseline (`confusion_matrix_rf_full_9560672.csv`):**

| Unnamed: 0 | Benign | DDoS | DoS | Recon | BruteForce | Spoofing | Mirai |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Benign | 206480 | 0 | 0 | 9753 | 3 | 8482 | 0 |
| DDoS | 674 | 6943576 | 2975 | 14947 | 0 | 627 | 578 |
| DoS | 171 | 373 | 1654614 | 3234 | 0 | 92 | 115 |
| Recon | 4838 | 2 | 0 | 64276 | 1 | 3071 | 3 |
| BruteForce | 503 | 0 | 0 | 817 | 1128 | 288 | 0 |
| Spoofing | 6420 | 0 | 0 | 6958 | 4 | 85866 | 0 |
| Mirai | 79 | 7 | 4 | 1528 | 0 | 53 | 538132 |

#### Ma trận Nhầm lẫn Ước lượng Trọng số Floating-Point (`confusion_matrix_xgboost_weighted.csv` & `confusion_matrix_rf_weighted.csv`)
- **XGBoost Floating-Point Weighted Matrix:**

| Unnamed: 0 | Benign | DDoS | DoS | Recon | BruteForce | Spoofing | Mirai |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Benign | 209666.61 | 0.0 | 0.0 | 6715.74 | 368.07 | 6302.29 | 0.0 |
| DDoS | 0.0 | 6966673.13 | 1583.42 | 706.48 | 0.0 | 141.64 | 186.96 |
| DoS | 34.07 | 276.72 | 1658837.86 | 34.11 | 0.0 | 0.0 | 34.24 |
| Recon | 3588.37 | 0.0 | 0.0 | 66062.74 | 163.0 | 2637.72 | 0.0 |
| BruteForce | 180.1 | 0.0 | 0.0 | 475.3 | 1930.22 | 213.97 | 0.0 |
| Spoofing | 5135.22 | 0.0 | 0.0 | 4642.84 | 322.25 | 87304.11 | 0.0 |
| Mirai | 0.0 | 0.0 | 0.0 | 11.55 | 0.0 | 12.36 | 536430.9 |

- **Random Forest Floating-Point Weighted Matrix:**

| Unnamed: 0 | Benign | DDoS | DoS | Recon | BruteForce | Spoofing | Mirai |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Benign | 205025.92 | 0.0 | 0.0 | 9729.61 | 0.0 | 8297.2 | 0.0 |
| DDoS | 688.4 | 6948320.84 | 3315.26 | 15796.92 | 0.0 | 404.13 | 766.07 |
| DoS | 173.61 | 314.8 | 1655358.99 | 3174.68 | 0.0 | 78.99 | 115.93 |
| Recon | 4795.23 | 0.0 | 0.0 | 64428.4 | 0.0 | 3228.21 | 0.0 |
| BruteForce | 439.11 | 0.0 | 0.0 | 830.86 | 1222.55 | 307.07 | 0.0 |
| Spoofing | 6459.32 | 0.0 | 0.0 | 6638.71 | 0.0 | 84306.39 | 0.0 |
| Mirai | 59.39 | 23.95 | 0.0 | 1491.95 | 0.0 | 12.36 | 534867.15 |

---

## 5. NHIỆM VỤ 4: SỬA DIỄN GIẢI PSI VÀ PHÂN TÁCH 5 NHÓM TAXONOMY 46 ĐẶC TRƯNG (14 / 8 / 14 / 8 / 2)

### 5.1. Phân tách Chuẩn xác 46 Đặc trưng thành 5 Nhóm (`taxonomy_reconciliation_v3_v4_v5.csv`) — Trạng thái: `VERIFIED`
Giữ nguyên 100% tên và thứ tự 46 đặc trưng từ `1..46` trong `xgboost_original_manifest.json`, phiên bản V5.1 tách bạch nhóm 22 trường `Direct` trước đây thành **14 trường giao thức/cờ nhị phân trực tiếp (`Direct_Protocol_Flag`)** và **8 trường heuristic dịch vụ dựa trên cổng (`Service_Port_Heuristic`)**, tạo thành 5 nhóm rõ ràng (`14 + 8 + 14 + 8 + 2 = 46`):
1. **`Direct_Protocol_Flag` (14 đặc trưng):** Gồm `Protocol_Type` (pos 3), 7 chỉ báo sự xuất hiện cờ TCP nhị phân `fin_flag_number, syn_flag_number, rst_flag_number, psh_flag_number, ack_flag_number, ece_flag_number, cwr_flag_number` (pos 8..14), và 6 chỉ báo giao thức tầng 2/3/4 `TCP, UDP, ARP, ICMP, IPv, LLC` (pos 27, 28, 30, 31, 32, 33).
   - *Lưu ý học thuật:* Chúng tôi **không tuyên bố cả 14 hay 22 trường này đã được chứng minh tương đương hoàn toàn với mã nguồn DPKT gốc của CICIoT2023** (vì mã nguồn DPKT gốc của Neto et al., 2023 không được công bố trong kho lưu trữ); sự phân loại ở đây phản ánh định nghĩa tiêu đề giao thức chuẩn và cài đặt thực tế trong `flow_features.py` (kèm ghi chú sự khác biệt của `LLC` trong `live_sensor.py`).
2. **`Service_Port_Heuristic` (8 đặc trưng):** Gồm `HTTP, HTTPS, DNS, Telnet, SMTP, SSH, IRC, DHCP` (pos 20..26, 29). Toàn bộ 8 trường này được mô tả chuẩn xác là **`service-port heuristic`** (chỉ đối chiếu số hiệu cổng nguồn/đích với bảng `SERVICE_PORTS` trong `flow_features.py` mà chưa có bộ phân tích giao thức tầng ứng dụng L7 thực sự, như đã chứng minh qua thực nghiệm UDP/80 và SYN Scan cổng 22).
3. **`Approximated` (14 đặc trưng):** Gồm `Header_Length, Rate, Srate, Drate, ack_count, syn_count, fin_count, urg_count, rst_count, Tot_sum, Number, Covariance, Variance, Weight` (các đại lượng phụ thuộc vào kích thước cửa sổ gộp: cửa sổ gói tin cố định trong CICIoT2023 so với toàn bộ vòng đời luồng 5-tuple hai chiều trong `FlowAccumulator`).
4. **`Transformed` (8 đặc trưng):** Gồm `flow_duration, Min, Max, AVG, Std, IAT, Magnitue, Radius` (các thống kê tóm tắt và quy đổi đơn vị thời gian/kích thước gói tin).
5. **`Unverified` (2 đặc trưng):** Gồm `Duration` (pos 4, đại diện TTL) và `Tot_size` (pos 39, mang giá trị trung bình kích thước gói tin thay vì tổng kích thước) — giữ nguyên trạng thái **`NOT VERIFIED`** đối với công thức DPKT gốc của tác giả bộ dữ liệu.

| Category_V5_1 | V3_Count | V4_V5_Count_Combined_Direct | V5_1_Count | Features_Included | Methodological_Justification |
| --- | --- | --- | --- | --- | --- |
| Direct_Protocol_Flag | 19 | 22 | 14 | Protocol_Type (pos 3); fin/syn/rst/psh/ack/ece/cwr_flag_number (pos 8..14); TCP, UDP, ARP, ICMP, IPv, LLC (pos 27, 28, 30, 31, 32, 33) | Separated the 14 direct L2/L3/L4 protocol and binary TCP flag indicators from the 8 port-based service heuristics. Clarified that even direct protocol/flag definitions are verified against standard RFC/header semantics rather than unreleased upstream DPKT source code, and noted the live_sensor.py LLC=True discrepancy. |
| Service_Port_Heuristic | 8 | 0 | 8 | HTTP, HTTPS, DNS, Telnet, SMTP, SSH, IRC, DHCP (pos 20..26, 29) | Split out from V4/V5's 22 Direct fields into a dedicated 8-feature Service_Port_Heuristic category because FlowAccumulator sets these flags strictly by checking port membership in SERVICE_PORTS without L4 protocol or L7 payload analysis (proven by UDP/80 setting HTTP=1.0 and SYN scan port 22 setting SSH=1.0). |
| Approximated | 9 | 14 | 14 | Header_Length, Rate, Srate, Drate, ack_count, syn_count, fin_count, urg_count, rst_count, Tot_sum, Number, Covariance, Variance, Weight | 14 features whose values depend on the aggregation window (accumulated over full bidirectional 5-tuple flow lifetime in MAA vs fixed-size packet windows in CICIoT2023). |
| Transformed | 8 | 8 | 8 | flow_duration, Min, Max, AVG, Std, IAT, Magnitue, Radius | 8 summary statistics and unit conversions with explicit mathematical formulas. |
| Unverified | 2 | 2 | 2 | Duration (pos 4, TTL), Tot_size (pos 39) | 2 features whose upstream CICIoT2023 DPKT extraction code is not available in the repository to verify why Duration represents TTL and Tot_size behaves as mean packet size. |

### 5.2. Bảng Taxonomy Chi tiết 46 Đặc trưng (`feature_taxonomy_46.csv`)

| feature_name | feature_position | category | source_formula | implementation_formula | implementation_status | source_equivalence_status | source_evidence | notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| flow_duration | 1 | Transformed | Window packet span duration in CICIoT2023 DPKT extractor | duration = max(self.last_seen - self.timestamps[0], 0.0) | IMPLEMENTATION_VERIFIED | TRANSFORMED_TIME_SPAN | ids_bridge/flow_features.py#L149,L172 | Elapsed flow time in seconds between first and last packet; distinct from Duration (pos 4, TTL). |
| Header_Length | 2 | Approximated | Header length aggregation in CICIoT2023 fixed packet window | self.header_total (cumulative sum of packet header_length in flow) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L119,L173; live_sensor.py#L148 | Accumulated over 5-tuple flow lifetime rather than fixed packet window. |
| Protocol_Type | 3 | Direct_Protocol_Flag | IP protocol number (normalized from 'Protocol Type') | float(self.first.protocol_number) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_OR_TCP_FLAG_INDICATOR (Not proven identical to unleased upstream DPKT script) | ids_bridge/flow_features.py#L174; src/data/cleaner.py#L20 | Normalized column name 'Protocol_Type'; TCP=6.0, UDP=17.0, ICMP=1.0. |
| Duration | 4 | Unverified | Described as Time-to-Live (TTL) in Neto et al. (2023) without upstream DPKT code in repo | _mean(self.ttl_values) | IMPLEMENTATION_VERIFIED | UNVERIFIED_UPSTREAM_FORMULA | ids_bridge/flow_features.py#L175 | Distinct from flow_duration (pos 1). Kept UNVERIFIED_UPSTREAM_FORMULA because original CICIoT2023 DPKT aggregation rule for TTL is not in repo. |
| Rate | 5 | Approximated | Overall packet transmission rate in CICIoT2023 window | min(packet_count / max(duration, 1e-6), 8_388_608.0) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L150-L152,L176 | Flow-level packet rate bounded at 2^23 with safe_duration floor 1e-6 s. |
| Srate | 6 | Approximated | Outbound/source packet rate in CICIoT2023 window | min(self.forward_packets / max(duration, 1e-6), 8_388_608.0) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L153,L177 | Forward packets per second over flow duration. |
| Drate | 7 | Approximated | Inbound/destination packet rate in CICIoT2023 window | min(self.reverse_packets / max(duration, 1e-6), 8_388_608.0) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L154,L178 | Reverse packets per second; 99.99% zero in CICIoT2023 due to unidirectional windowing vs bidirectional FlowAccumulator. |
| fin_flag_number | 8 | Direct_Protocol_Flag | FIN flag binary indicator in CICIoT2023 | float(flags['F'] > 0) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_OR_TCP_FLAG_INDICATOR (Not proven identical to unleased upstream DPKT script) | ids_bridge/flow_features.py#L179 | Binary presence indicator (0.0 or 1.0) for TCP FIN flag. |
| syn_flag_number | 9 | Direct_Protocol_Flag | SYN flag binary indicator in CICIoT2023 | float(flags['S'] > 0) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_OR_TCP_FLAG_INDICATOR (Not proven identical to unleased upstream DPKT script) | ids_bridge/flow_features.py#L180 | Binary presence indicator (0.0 or 1.0) for TCP SYN flag. |
| rst_flag_number | 10 | Direct_Protocol_Flag | RST flag binary indicator in CICIoT2023 | float(flags['R'] > 0) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_OR_TCP_FLAG_INDICATOR (Not proven identical to unleased upstream DPKT script) | ids_bridge/flow_features.py#L181 | Binary presence indicator (0.0 or 1.0) for TCP RST flag. |
| psh_flag_number | 11 | Direct_Protocol_Flag | PSH flag binary indicator in CICIoT2023 | float(flags['P'] > 0) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_OR_TCP_FLAG_INDICATOR (Not proven identical to unleased upstream DPKT script) | ids_bridge/flow_features.py#L182 | Binary presence indicator (0.0 or 1.0) for TCP PSH flag. |
| ack_flag_number | 12 | Direct_Protocol_Flag | ACK flag binary indicator in CICIoT2023 | float(flags['A'] > 0) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_OR_TCP_FLAG_INDICATOR (Not proven identical to unleased upstream DPKT script) | ids_bridge/flow_features.py#L183 | Binary presence indicator (0.0 or 1.0) for TCP ACK flag. |
| ece_flag_number | 13 | Direct_Protocol_Flag | ECE flag binary indicator in CICIoT2023 | float(flags['E'] > 0) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_OR_TCP_FLAG_INDICATOR (Not proven identical to unleased upstream DPKT script) | ids_bridge/flow_features.py#L184 | Binary presence indicator (0.0 or 1.0) for TCP ECE flag. |
| cwr_flag_number | 14 | Direct_Protocol_Flag | CWR flag binary indicator in CICIoT2023 | float(flags['C'] > 0) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_OR_TCP_FLAG_INDICATOR (Not proven identical to unleased upstream DPKT script) | ids_bridge/flow_features.py#L185 | Binary presence indicator (0.0 or 1.0) for TCP CWR flag. |
| ack_count | 15 | Approximated | Count of packets with ACK flag in CICIoT2023 fixed packet window | float(flags['A']) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L186 | Reclassified from Direct (V3) to Approximated (V4/V5): cumulative count over flow lifetime vs fixed packet window. |
| syn_count | 16 | Approximated | Count of packets with SYN flag in CICIoT2023 fixed packet window | float(flags['S']) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L187 | Reclassified from Direct (V3) to Approximated (V4/V5): cumulative count over flow lifetime vs fixed packet window. |
| fin_count | 17 | Approximated | Count of packets with FIN flag in CICIoT2023 fixed packet window | float(flags['F']) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L188 | Reclassified from Direct (V3) to Approximated (V4/V5): cumulative count over flow lifetime vs fixed packet window. |
| urg_count | 18 | Approximated | Count of packets with URG flag in CICIoT2023 fixed packet window | float(flags['U']) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L189 | Reclassified from Direct (V3) to Approximated (V4/V5): cumulative count over flow lifetime vs fixed packet window. |
| rst_count | 19 | Approximated | Count of packets with RST flag in CICIoT2023 fixed packet window | float(flags['R']) | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | ids_bridge/flow_features.py#L190 | Reclassified from Direct (V3) to Approximated (V4/V5): cumulative count over flow lifetime vs fixed packet window. |
| HTTP | 20 | Service_Port_Heuristic | Service-port heuristic indicator for HTTP in CICIoT2023 CSV schema (no L7 parser verified) | float('HTTP' in self.services) via port-based heuristic {80, 8080, 8000, 8888} | IMPLEMENTATION_VERIFIED | SERVICE_PORT_HEURISTIC_NO_L7_INSPECTION | ids_bridge/flow_features.py#L22,L191 | Service-port heuristic based solely on TCP/UDP port number membership in SERVICE_PORTS['HTTP']; does NOT inspect L4 transport protocol or L7 application payload (verified by UDP/80 and SYN-scan audits). |
| HTTPS | 21 | Service_Port_Heuristic | Service-port heuristic indicator for HTTPS in CICIoT2023 CSV schema (no L7 parser verified) | float('HTTPS' in self.services) via port-based heuristic {443, 8443} | IMPLEMENTATION_VERIFIED | SERVICE_PORT_HEURISTIC_NO_L7_INSPECTION | ids_bridge/flow_features.py#L23,L192 | Service-port heuristic based solely on TCP/UDP port number membership in SERVICE_PORTS['HTTPS']; does NOT inspect L4 transport protocol or L7 application payload (verified by UDP/80 and SYN-scan audits). |
| DNS | 22 | Service_Port_Heuristic | Service-port heuristic indicator for DNS in CICIoT2023 CSV schema (no L7 parser verified) | float('DNS' in self.services) via port-based heuristic {53} | IMPLEMENTATION_VERIFIED | SERVICE_PORT_HEURISTIC_NO_L7_INSPECTION | ids_bridge/flow_features.py#L24,L193 | Service-port heuristic based solely on TCP/UDP port number membership in SERVICE_PORTS['DNS']; does NOT inspect L4 transport protocol or L7 application payload (verified by UDP/80 and SYN-scan audits). |
| Telnet | 23 | Service_Port_Heuristic | Service-port heuristic indicator for Telnet in CICIoT2023 CSV schema (no L7 parser verified) | float('Telnet' in self.services) via port-based heuristic {23} | IMPLEMENTATION_VERIFIED | SERVICE_PORT_HEURISTIC_NO_L7_INSPECTION | ids_bridge/flow_features.py#L25,L194 | Service-port heuristic based solely on TCP/UDP port number membership in SERVICE_PORTS['Telnet']; does NOT inspect L4 transport protocol or L7 application payload (verified by UDP/80 and SYN-scan audits). |
| SMTP | 24 | Service_Port_Heuristic | Service-port heuristic indicator for SMTP in CICIoT2023 CSV schema (no L7 parser verified) | float('SMTP' in self.services) via port-based heuristic {25, 465, 587} | IMPLEMENTATION_VERIFIED | SERVICE_PORT_HEURISTIC_NO_L7_INSPECTION | ids_bridge/flow_features.py#L26,L195 | Service-port heuristic based solely on TCP/UDP port number membership in SERVICE_PORTS['SMTP']; does NOT inspect L4 transport protocol or L7 application payload (verified by UDP/80 and SYN-scan audits). |
| SSH | 25 | Service_Port_Heuristic | Service-port heuristic indicator for SSH in CICIoT2023 CSV schema (no L7 parser verified) | float('SSH' in self.services) via port-based heuristic {22, 2222} | IMPLEMENTATION_VERIFIED | SERVICE_PORT_HEURISTIC_NO_L7_INSPECTION | ids_bridge/flow_features.py#L27,L196 | Service-port heuristic based solely on TCP/UDP port number membership in SERVICE_PORTS['SSH']; does NOT inspect L4 transport protocol or L7 application payload (verified by UDP/80 and SYN-scan audits). |
| IRC | 26 | Service_Port_Heuristic | Service-port heuristic indicator for IRC in CICIoT2023 CSV schema (no L7 parser verified) | float('IRC' in self.services) via port-based heuristic {194, 6660..6669, 6697} | IMPLEMENTATION_VERIFIED | SERVICE_PORT_HEURISTIC_NO_L7_INSPECTION | ids_bridge/flow_features.py#L28,L197 | Service-port heuristic based solely on TCP/UDP port number membership in SERVICE_PORTS['IRC']; does NOT inspect L4 transport protocol or L7 application payload (verified by UDP/80 and SYN-scan audits). |
| TCP | 27 | Direct_Protocol_Flag | Transport layer TCP indicator | float(protocol == 'TCP') | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_OR_TCP_FLAG_INDICATOR (Not proven identical to unleased upstream DPKT script) | ids_bridge/flow_features.py#L198 | Binary transport protocol indicator (0.0 or 1.0). |
| UDP | 28 | Direct_Protocol_Flag | Transport layer UDP indicator | float(protocol == 'UDP') | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_OR_TCP_FLAG_INDICATOR (Not proven identical to unleased upstream DPKT script) | ids_bridge/flow_features.py#L199 | Binary transport protocol indicator (0.0 or 1.0). |
| DHCP | 29 | Service_Port_Heuristic | Service-port heuristic indicator for DHCP in CICIoT2023 CSV schema (no L7 parser verified) | float('DHCP' in self.services) via port-based heuristic {67, 68} | IMPLEMENTATION_VERIFIED | SERVICE_PORT_HEURISTIC_NO_L7_INSPECTION | ids_bridge/flow_features.py#L29,L200 | Service-port heuristic based solely on TCP/UDP port number membership in SERVICE_PORTS['DHCP']; does NOT inspect L4 transport protocol or L7 application payload (verified by UDP/80 and SYN-scan audits). |
| ARP | 30 | Direct_Protocol_Flag | Link/network layer ARP indicator | float(protocol == 'ARP') | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_OR_TCP_FLAG_INDICATOR (Not proven identical to unleased upstream DPKT script) | ids_bridge/flow_features.py#L201 | Binary protocol indicator (0.0 or 1.0). |
| ICMP | 31 | Direct_Protocol_Flag | Network layer ICMP indicator | float(protocol in {'ICMP', 'ICMPV6'}) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_OR_TCP_FLAG_INDICATOR (Not proven identical to unleased upstream DPKT script) | ids_bridge/flow_features.py#L202 | Binary protocol indicator (0.0 or 1.0). |
| IPv | 32 | Direct_Protocol_Flag | Network layer IPv4/IPv6 indicator | float(self.first.is_ipv) via (IP in pkt or IPv6 in pkt) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_OR_TCP_FLAG_INDICATOR (Not proven identical to unleased upstream DPKT script) | ids_bridge/flow_features.py#L203; live_sensor.py#L164 | Binary network layer indicator (0.0 or 1.0). |
| LLC | 33 | Direct_Protocol_Flag | Data link IEEE 802.2 LLC indicator | float(self.first.is_llc) (live_sensor.py#L165 hardcodes True; V5 inspects LLC in pkt) | IMPLEMENTATION_VERIFIED | DIRECT_PROTOCOL_OR_TCP_FLAG_INDICATOR (Not proven identical to unleased upstream DPKT script) | ids_bridge/flow_features.py#L204; live_sensor.py#L165 | Binary IEEE 802.2 LLC indicator: Ethernet II frames have LLC=0.0 upon actual packet inspection (LLC in pkt), whereas live_sensor.py#L165 hardcodes is_llc=True (1.0). Both audited in llc_sensitivity_audit.csv. |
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

### 5.3. Quy ước Phương pháp luận cho KS, PSI và Thống kê Phân phối (`feature_distribution_comparison.csv`)
Để đảm bảo tính chuẩn xác thống kê trong Mục 4 của yêu cầu V5.1:
1. **Phạm vi áp dụng trọng số:** Chỉ có hai cột **`CICIoT2023 Weighted Median`** và **`CICIoT2023 Weighted IQR`** sử dụng trọng số kích thước tệp $w_i = N_i / k_i$.
2. **Bản chất của KS và PSI:** Các cột **`KS Statistic`**, **`KS p-value`** và **`PSI`** hiện tại là **các phép tính không trọng số (*unweighted sample statistics*)** được tính trực tiếp trên tập mẫu **`file-balanced reservoir sample`** (`67,500` dòng chuẩn: `500` dòng/tệp $\times 135$ tệp train, đối chiếu với `340,000` dòng mở rộng trong biểu đồ).
3. **Giới hạn diễn giải của PSI:**
   - Giá trị PSI phản ánh độ lệch phân phối thực nghiệm giữa **mẫu `file-balanced reservoir sample` của CICIoT2023** và **144 luồng Scapy Lab**, **không đại diện chính xác tuyệt đối cho tham số quần thể của toàn bộ dữ liệu gốc**.
   - Ngưỡng quy ước `PSI >= 0.25` chỉ là **ngưỡng phân loại quy mô dịch chuyển theo kinh nghiệm thực hành (*heuristic magnitude rule-of-thumb*)**, **tuyệt đối không phải là một kiểm định ý nghĩa thống kê (*not a formal statistical significance test*)**.

| Feature | Taxonomy Category | Implementation Status | Source Equivalence Status | CICIoT2023 Unweighted Median | CICIoT2023 Unweighted IQR | CICIoT2023 Weighted Median | CICIoT2023 Weighted IQR | Lab Scapy Median | Lab Scapy IQR | KS Statistic | KS p-value | PSI | PSI Effective Bins | Shift Assessment | Detailed Notes | Weighting_Scope_Note |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| flow_duration | Transformed | IMPLEMENTATION_VERIFIED | TRANSFORMED_TIME_SPAN | 0.0 | 0.1029 | 0.0 | 0.102 | 0.09 | 0.08 | 0.5774 | 4.723699999999999e-46 | 3.4113 | 5 | Lệch thực nghiệm lớn trên mẫu file-balanced reservoir (Heuristic PSI >= 0.25; không phải kiểm định ý nghĩa thống kê) | Elapsed flow time in seconds between first and last packet; distinct from Duration (pos 4, TTL). (KS=0.5774, p=4.7237e-46, PSI=3.4113, K=5 bins; hiệu ứng tổng hợp giữa Domain Shift và Packet-Window vs Flow-Level Aggregation). | Weighted Median & Weighted IQR use Horvitz-Thompson file-size weights (w_i = N_i / k_i); KS and PSI are unweighted statistics computed on the file-balanced reservoir sample (not exact full-population parameters). |
| Rate | Approximated | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | 16.2299 | 119.7243 | 16.2388 | 119.6799 | 77.7779 | 422.2286 | 0.7003 | 2.5611e-71 | 11.0125 | 10 | Lệch thực nghiệm lớn trên mẫu file-balanced reservoir (Heuristic PSI >= 0.25; không phải kiểm định ý nghĩa thống kê) | Flow-level packet rate bounded at 2^23 with safe_duration floor 1e-6 s. (KS=0.7003, p=2.5611e-71, PSI=11.0125, K=10 bins; hiệu ứng tổng hợp giữa Domain Shift và Packet-Window vs Flow-Level Aggregation). | Weighted Median & Weighted IQR use Horvitz-Thompson file-size weights (w_i = N_i / k_i); KS and PSI are unweighted statistics computed on the file-balanced reservoir sample (not exact full-population parameters). |
| Srate | Approximated | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | 16.2299 | 119.7243 | 16.2388 | 119.6799 | 44.4445 | 205.5587 | 0.6571 | 1.7466e-61 | 9.2584 | 10 | Lệch thực nghiệm lớn trên mẫu file-balanced reservoir (Heuristic PSI >= 0.25; không phải kiểm định ý nghĩa thống kê) | Forward packets per second over flow duration. (KS=0.6571, p=1.7466e-61, PSI=9.2584, K=10 bins; hiệu ứng tổng hợp giữa Domain Shift và Packet-Window vs Flow-Level Aggregation). | Weighted Median & Weighted IQR use Horvitz-Thompson file-size weights (w_i = N_i / k_i); KS and PSI are unweighted statistics computed on the file-balanced reservoir sample (not exact full-population parameters). |
| Drate | Approximated | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | 0.0 | 0.0 | 0.0 | 0.0 | 33.3334 | 80.0001 | 0.7917 | 6.146300000000002e-97 | NOT ESTIMABLE (Degenerate Bins) | 0 | Phân phối nền suy biến (67496/67500 mẫu = 0, chiếm 99.99%); đánh giá qua KS=0.7917 | CICIoT2023 (packet-window) có 67496/67500 dòng bằng 0 (99.99%); Lab (bidirectional flow) có 114/144 luồng Drate > 0. KS=0.7917 (p=6.1463e-97), PSI=NOT ESTIMABLE (Degenerate Bins). | Weighted Median & Weighted IQR use Horvitz-Thompson file-size weights (w_i = N_i / k_i); KS and PSI are unweighted statistics computed on the file-balanced reservoir sample (not exact full-population parameters). |
| Magnitue | Transformed | IMPLEMENTATION_VERIFIED | TRANSFORMED_SUMMARY_STATISTIC | 10.3923 | 0.3965 | 10.3923 | 0.3963 | 12.6265 | 1.476 | 0.7546 | 1.3477e-85 | 7.4749 | 7 | Lệch thực nghiệm lớn trên mẫu file-balanced reservoir (Heuristic PSI >= 0.25; không phải kiểm định ý nghĩa thống kê) | Preserves exact CICIoT2023 column spelling 'Magnitue'. (KS=0.7546, p=1.3477e-85, PSI=7.4749, K=7 bins; hiệu ứng tổng hợp giữa Domain Shift và Packet-Window vs Flow-Level Aggregation). | Weighted Median & Weighted IQR use Horvitz-Thompson file-size weights (w_i = N_i / k_i); KS and PSI are unweighted statistics computed on the file-balanced reservoir sample (not exact full-population parameters). |
| Radius | Transformed | IMPLEMENTATION_VERIFIED | TRANSFORMED_SUMMARY_STATISTIC | 0.0 | 0.5059 | 0.0 | 0.5059 | 16.3792 | 68.8091 | 0.4173 | 3.1412e-23 | 1.6248 | 4 | Lệch thực nghiệm lớn trên mẫu file-balanced reservoir (Heuristic PSI >= 0.25; không phải kiểm định ý nghĩa thống kê) | Derived directly from population standard deviation. (KS=0.4173, p=3.1412e-23, PSI=1.6248, K=4 bins; hiệu ứng tổng hợp giữa Domain Shift và Packet-Window vs Flow-Level Aggregation). | Weighted Median & Weighted IQR use Horvitz-Thompson file-size weights (w_i = N_i / k_i); KS and PSI are unweighted statistics computed on the file-balanced reservoir sample (not exact full-population parameters). |
| Covariance | Approximated | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | 0.0 | 1.3289 | 0.0 | 1.3135 | 0.0 | 1.9868 | 0.3472 | 5.1247e-16 | 3.6733 | 4 | Lệch thực nghiệm lớn trên mẫu file-balanced reservoir (Heuristic PSI >= 0.25; không phải kiểm định ý nghĩa thống kê) | Approximated as covariance between subsequent packet lengths and inter-arrival times. (KS=0.3472, p=5.1247e-16, PSI=3.6733, K=4 bins; hiệu ứng tổng hợp giữa Domain Shift và Packet-Window vs Flow-Level Aggregation). | Weighted Median & Weighted IQR use Horvitz-Thompson file-size weights (w_i = N_i / k_i); KS and PSI are unweighted statistics computed on the file-balanced reservoir sample (not exact full-population parameters). |
| Variance | Approximated | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | 0.0 | 0.08 | 0.0 | 0.08 | 0.0347 | 0.3726 | 0.2754 | 3.8343e-10 | 1.6235 | 4 | Lệch thực nghiệm lớn trên mẫu file-balanced reservoir (Heuristic PSI >= 0.25; không phải kiểm định ý nghĩa thống kê) | Normalized squared coefficient of variation bounded at 1.0. (KS=0.2754, p=3.8343e-10, PSI=1.6235, K=4 bins; hiệu ứng tổng hợp giữa Domain Shift và Packet-Window vs Flow-Level Aggregation). | Weighted Median & Weighted IQR use Horvitz-Thompson file-size weights (w_i = N_i / k_i); KS and PSI are unweighted statistics computed on the file-balanced reservoir sample (not exact full-population parameters). |
| Weight | Approximated | IMPLEMENTATION_VERIFIED | APPROXIMATED_WINDOW_TO_FLOW | 141.55 | 0.0 | 141.55 | 0.0 | 28.0 | 22.0 | 0.7916 | 6.3556e-97 | 3.9413 | 2 | Lệch thực nghiệm lớn trên mẫu file-balanced reservoir (Heuristic PSI >= 0.25; không phải kiểm định ý nghĩa thống kê) | Modified product preserving non-zero weight for unidirectional floods. (KS=0.7916, p=6.3556e-97, PSI=3.9413, K=2 bins; hiệu ứng tổng hợp giữa Domain Shift và Packet-Window vs Flow-Level Aggregation). | Weighted Median & Weighted IQR use Horvitz-Thompson file-size weights (w_i = N_i / k_i); KS and PSI are unweighted statistics computed on the file-balanced reservoir sample (not exact full-population parameters). |
| Duration | Unverified | IMPLEMENTATION_VERIFIED | UNVERIFIED_UPSTREAM_FORMULA | 64.0 | 0.0 | 64.0 | 0.0 | 64.0 | 0.0 | 0.1958 | 2.5922e-05 | 0.1108 | 4 | Biến động thực nghiệm vừa trên mẫu file-balanced reservoir (Heuristic 0.10 <= PSI < 0.25; không phải kiểm định ý nghĩa thống kê) | Báo cáo đồng thời KS=0.1958 (p=2.5922e-05) và PSI=0.1108 (K=4 bins). Sự khác biệt là hiệu ứng tổng hợp (confounded) giữa phân phối TTL môi trường và công thức gom luồng (UNVERIFIED_UPSTREAM_FORMULA). | Weighted Median & Weighted IQR use Horvitz-Thompson file-size weights (w_i = N_i / k_i); KS and PSI are unweighted statistics computed on the file-balanced reservoir sample (not exact full-population parameters). |
| Tot_size | Unverified | IMPLEMENTATION_VERIFIED | UNVERIFIED_UPSTREAM_FORMULA | 54.0 | 4.06 | 54.0 | 4.06 | 79.7143 | 17.5476 | 0.7518 | 8.379e-85 | 7.4617 | 6 | Lệch thực nghiệm lớn trên mẫu file-balanced reservoir (Heuristic PSI >= 0.25; không phải kiểm định ý nghĩa thống kê) | Normalized column name 'Tot_size'; distinct from Tot_sum (pos 34). Kept UNVERIFIED_UPSTREAM_FORMULA due to semantic discrepancy in CICIoT2023 naming. (KS=0.7518, p=8.3790e-85, PSI=7.4617, K=6 bins; hiệu ứng tổng hợp giữa Domain Shift và Packet-Window vs Flow-Level Aggregation). | Weighted Median & Weighted IQR use Horvitz-Thompson file-size weights (w_i = N_i / k_i); KS and PSI are unweighted statistics computed on the file-balanced reservoir sample (not exact full-population parameters). |

### 5.4. Bảng So sánh Chỉ báo Nhị phân và Cờ Dịch vụ Heuristic (`binary_features_comparison.csv`)

| Category | Field | Metric_Type | CICIoT2023_Unweighted_Value | CICIoT2023_Weighted_Value | Lab_Scapy_Value | Delta_vs_Weighted |
| --- | --- | --- | --- | --- | --- | --- |
| Service-Port Heuristic Indicator (0/1, Port-Based without L7 Inspection) | HTTP | Presence Percentage (%) | 4.83 | 4.82 | 36.11 | 31.29 |
| Service-Port Heuristic Indicator (0/1, Port-Based without L7 Inspection) | HTTPS | Presence Percentage (%) | 5.6 | 5.6 | 0.69 | -4.91 |
| Service-Port Heuristic Indicator (0/1, Port-Based without L7 Inspection) | DNS | Presence Percentage (%) | 0.01 | 0.01 | 0.0 | -0.01 |
| Service-Port Heuristic Indicator (0/1, Port-Based without L7 Inspection) | Telnet | Presence Percentage (%) | 0.0 | 0.0 | 0.69 | 0.69 |
| Service-Port Heuristic Indicator (0/1, Port-Based without L7 Inspection) | SMTP | Presence Percentage (%) | 0.0 | 0.0 | 0.0 | 0.0 |
| Service-Port Heuristic Indicator (0/1, Port-Based without L7 Inspection) | SSH | Presence Percentage (%) | 0.0 | 0.0 | 18.06 | 18.05 |
| Service-Port Heuristic Indicator (0/1, Port-Based without L7 Inspection) | IRC | Presence Percentage (%) | 0.0 | 0.0 | 0.0 | 0.0 |
| Binary Protocol Indicator (0/1) | TCP | Presence Percentage (%) | 57.35 | 57.39 | 61.81 | 4.41 |
| Binary Protocol Indicator (0/1) | UDP | Presence Percentage (%) | 21.23 | 21.2 | 20.83 | -0.37 |
| Service-Port Heuristic Indicator (0/1, Port-Based without L7 Inspection) | DHCP | Presence Percentage (%) | 0.0 | 0.0 | 0.0 | 0.0 |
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

## 6. NHIỆM VỤ 5: SỬA QUY TRÌNH VALIDATION, HYPERPARAMETER VÀ THUẬT NGỮ XÁC SUẤT

### 6.1. Quy trình 4 Bước Tách biệt Giữa Validation Reservoir (`405.000` mẫu), Full-Stream Validation (`8.052.938` dòng) và Full-Stream Holdout (`9.560.672` dòng) — Trạng thái: `VERIFIED`
Trên cấu trúc chia tách độc lập cấp độ tệp (**108 tệp Sub-Train**, **27 tệp Validation**, **34 tệp Holdout Test**):
1. **Bước 1 – So sánh 3 cấu hình ứng viên trên `405.000` mẫu Validation Reservoir (`hyperparameter_validation_search.csv`):** Ba cấu hình XGBoost được huấn luyện trên cùng `308,144` mẫu của 108 tệp Sub-Train và được đánh giá so sánh trên tập mẫu **`405,000` dòng Validation Reservoir** (`15,000` dòng/tệp $\times 27$ tệp Validation). Cấu hình đạt Macro F1 và Accuracy cao nhất được đặt tên chuẩn xác là **`Candidate_2_Selected_Experimental_Config`** (*Cấu hình thực nghiệm được chọn*, thay vì gọi là cấu hình sản xuất).
2. **Bước 2 – Lựa chọn ngưỡng ban đầu trên `405.000` mẫu Validation Reservoir:** Sử dụng điểm số **`maximum predicted class probability`** (*xác suất lớp dự đoán cực đại từ hàm `multi:softprob` chưa qua hiệu chuẩn hậu kỳ Platt/Isotonic*) của mô hình `xgboost_subtrain_108files.ubj`, ngưỡng `0.80` được lựa chọn ban đầu trên tập `405,000` mẫu Validation Reservoir để đưa `Benign FPR` xuống dưới `1,0%` (`0.8155%`).
3. **Bước 3 – Xác nhận độc lập bổ sung trên Full-Stream Validation (`8.052.938` dòng):** Quét toàn bộ `8,052,938` dòng hợp lệ của 27 tệp Validation (`validation_threshold_tuning_full_8052938.csv`) để xác nhận độc lập rằng ngưỡng `0.80` giữ nguyên hiệu năng trên toàn bộ tập Validation không lấy mẫu (`Benign FPR = 0.8251% < 1.0%`).
4. **Bước 4 – Kiểm định cuối cùng một lần duy nhất trên Full-Stream Holdout (`9.560.672` dòng):** Áp dụng ngưỡng khóa `0.80` lên toàn bộ `9,560,672` dòng hợp lệ của 34 tệp Holdout (`holdout_test_verification_full_9560672.csv`), đạt `Benign FPR = 0.8086%`.
- **Nguyên tắc bắt buộc:** Điểm số đầu ra được gọi đúng là **`maximum predicted class probability`** (không gọi là xác suất đã hiệu chuẩn). Ngưỡng `0.80` chỉ thuộc về mô hình thực nghiệm `xgboost_subtrain_108files.ubj` và **tuyệt đối không chuyển giao ngang sang `xgboost_original.ubj`**.

#### Bảng So sánh 3 Cấu hình Ứng viên trên `405.000` Mẫu Validation Reservoir (`hyperparameter_validation_search.csv`)

| Candidate_Name | n_estimators | max_depth | learning_rate | SubTrain_Fit_Seconds | Val_Unweighted_Accuracy (%) | Val_Unweighted_Weighted_F1 (%) | Val_Unweighted_Macro_F1 (%) | Val_Unweighted_Benign_FPR (%) | Val_FileSizeWeighted_Accuracy (%) | Val_FileSizeWeighted_Macro_F1 (%) | Val_FileSizeWeighted_Benign_FPR (%) | Selection_Status | Selection_Scope_Note |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Candidate_1_Shallow | 200 | 6 | 0.1 | 30.28 | 99.5677 | 99.5716 | 90.677 | 7.2974 | 99.5684 | 90.7786 | 7.3046 | Rejected on Validation | Evaluated and compared on 405,000-row Validation Reservoir (27 files x 15,000 rows/file) after training on 308,144 Sub-Train rows (108 files). |
| Candidate_2_Selected_Experimental_Config | 300 | 10 | 0.1 | 60.59 | 99.6005 | 99.604 | 91.0733 | 6.6074 | 99.5993 | 91.1072 | 6.6911 | SELECTED (Highest Validation Macro F1 & Accuracy) | Evaluated and compared on 405,000-row Validation Reservoir (27 files x 15,000 rows/file) after training on 308,144 Sub-Train rows (108 files). |
| Candidate_3_Conservative_LR | 300 | 8 | 0.05 | 57.32 | 99.5812 | 99.5849 | 90.9928 | 7.0047 | 99.5803 | 91.053 | 7.0647 | Rejected on Validation | Evaluated and compared on 405,000-row Validation Reservoir (27 files x 15,000 rows/file) after training on 308,144 Sub-Train rows (108 files). |

#### Bảng Xác nhận Bổ sung trên Full-Stream Validation `8.052.938` Dòng (`validation_threshold_tuning_full_8052938.csv`)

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

#### Bảng Kiểm định Cuối cùng trên Full-Stream Holdout `9.560.672` Dòng (`holdout_test_verification_full_9560672.csv`)

| Evaluation Scope | Mode / Filter | Confidence Threshold | Binary Attack Precision (%) | Binary Attack Recall (%) | Binary Attack F1 (%) | Benign FPR (%) | Low-confidence sample rate (%) | Alert Count |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Binary (Attack vs Benign) - Full Unsampled Stream | Pure Argmax (No Filter) | 0.0 | 99.846 | 99.899 | 99.872 | 6.384 | 0.0 | 9340826 |
| Binary (Attack vs Benign) - Full Unsampled Stream | Argmax + Threshold >= 0.70 | 0.7 | 99.96 | 99.658 | 99.809 | 1.6403 | 0.58 | 9307688 |
| Binary (Attack vs Benign) - Full Unsampled Stream | Argmax + Threshold >= 0.80 | 0.8 | 99.98 | 99.579 | 99.779 | 0.8086 | 0.82 | 9298482 |

#### Bảng Tổng hợp Đối chiếu Validation vs Holdout (`validation_vs_holdout_comparison.csv`)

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

---

## 7. NHIỆM VỤ 6: CÁC GIỚI HẠN HỌC THUẬT VÀ ĐE DỌA ĐẾN HIỆU LỰC KẾT LUẬN (ACADEMIC LIMITATIONS & THREATS TO VALIDITY)

Để đảm bảo tính trung thực khoa học và khả năng bảo vệ chặt chẽ trước hội đồng chấm khóa luận, báo cáo công bố rõ **11 giới hạn học thuật** sau đây:

1. **Sự mất cân bằng lớp cực đoan trong tập Holdout (`97,65%` Attack vs `2,35%` Benign):**
   - Trong tổng số `9,560,672` dòng hợp lệ của 34 tệp Holdout Test, có tới **`9,335,954` dòng là lưu lượng tấn công (`97.6496%`)** và chỉ có **`224,718` dòng là lưu lượng lành tính `Benign` (`2.3504%`)**.
2. **Ảnh hưởng của tỷ lệ lớp nền (*Base-rate / Class-prevalence effect*) lên chỉ số `Binary Attack Precision = 99,98%`:**
   - Do lớp Attack chiếm tới `97,65%` tổng số mẫu, ngay cả khi không áp dụng bất kỳ bộ lọc ngưỡng nào (`Pure Argmax`, với `Benign FPR = 6.3840%` tức `14,346` mẫu Benign bị báo nhầm), chỉ số `Binary Attack Precision` đã đạt sẵn **`99.846%`**. Do đó, con số `Binary Attack Precision = 99.980%` tại ngưỡng `0.80` chịu ảnh hưởng rất lớn của tỷ lệ lớp ưu thế; thước đo phản ánh trung thực nhất hiệu quả của ngưỡng `0.80` phải là mức giảm **`Benign FPR` từ `6.3840%` xuống `0.8086%`** (giảm `87.3%` số lượng cảnh báo giả trên lưu lượng lành tính).
3. **Độ hiếm của lớp thiểu số `BruteForce` (`0,0286%` tập Holdout — Trạng thái: `PARTIALLY VERIFIED`):**
   - Trên toàn bộ `9,560,672` dòng Holdout, lớp `BruteForce` chỉ có **`2,736` mẫu**, chiếm **`0.0286%`** tổng lưu lượng kiểm thử. Mặc dù XGBoost đạt `F1 = 69.64%` (cao hơn Random Forest baseline `58.26%`), cỡ mẫu nhỏ và sự nhạy cảm với cờ dịch vụ `SSH = 1.0` khiến năng lực phát hiện `BruteForce` chỉ được xếp ở mức xác minh một phần (`PARTIALLY VERIFIED`).
4. **Giới hạn phạm vi kết luận khi so sánh với Random Forest Baseline:**
   - Mô hình Random Forest trong Thực nghiệm 1 là một **baseline với cấu hình cố định cụ thể** (`n_estimators=100, max_depth=15, max_features="sqrt", random_state=42`). Kết quả thực nghiệm chứng minh XGBoost vượt trội hơn cấu hình baseline cụ thể này trên cùng tập dữ liệu huấn luyện 610.328 dòng, nhưng **chưa chứng minh ưu thế tổng quát của thuật toán XGBoost so với mọi cấu hình Random Forest có thể có** (ví dụ khi Random Forest được mở rộng độ sâu cây không giới hạn hoặc tinh chỉnh lưới siêu tham số sâu).
5. **Bản chất ngoài tập nhãn huấn luyện của kịch bản `Simulated SSH Banner Exchange`:**
   - Kịch bản `Simulated SSH Banner Exchange` (25 luồng trao đổi banner SSH hợp lệ) là **kịch bản mô phỏng nằm ngoài không gian 7 lớp huấn luyện của CICIoT2023** (*Out-of-Scope / Out-of-Distribution benign protocol behavior*, vì lớp `Benign` của CICIoT2023 có `0.00%` mẫu mang `SSH = 1.0`).
6. **Giới hạn của Bộ phân loại tập đóng (*Closed-set Classifier*) — Chưa có cơ chế Unknown / OOD Detection:**
   - Mô hình XGBoost (`multi:softprob`) là một **Closed-set Classifier** bắt buộc phải phân bổ tổng xác suất bằng `1.0` vào đúng 7 lớp đã biết. Mô hình **chưa được tích hợp cơ chế phát hiện lớp chưa biết hoặc dữ liệu ngoại lai (*Unknown / Out-of-Distribution Detection*)**, dẫn đến việc gán các luồng trao đổi SSH banner hợp lệ vào lớp có đặc trưng `SSH = 1.0` duy nhất đã học là `BruteForce` (`maximum predicted class probability = 0.8239`).
7. **Tính đại diện có giới hạn của 144 luồng Scapy tổng hợp (và 5 luồng kiểm toán UDP/80):**
   - Bộ 144 luồng Scapy trong `lab_controlled_traffic.pcap` là các mẫu giao thức tổng hợp có kiểm soát trong phòng thí nghiệm nhằm kiểm tra tính đúng đắn của logic gom luồng và trích xuất đặc trưng, **không đại diện cho toàn bộ sự đa dạng của lưu lượng Web/SSH/UDP thực tế trên mạng sản xuất**.
8. **Không có bằng chứng bắt gói trực tiếp trên card mạng vật lý (*Live-NIC Capture*) — Trạng thái: `NOT VERIFIED`:**
   - Thực nghiệm 2 kiểm chứng việc tạo gói tin, ghi tệp PCAP và đọc lại từ tệp PCAP qua `FlowTable`, **chưa có bằng chứng bắt gói tin thời gian thực trên giao diện mạng vật lý (*Live-NIC*)** trong gói bằng chứng này.
9. **Không có bằng chứng xác thực SSH thực tế trên Cowrie Honeypot trong Thực nghiệm 2 — Trạng thái: `NOT VERIFIED`:**
   - Kịch bản SSH trong Thực nghiệm 2 chỉ dừng ở mức mô phỏng trao đổi chuỗi banner phiên bản SSH ở tầng gói tin Scapy, **không phải là phiên đăng nhập xác thực mật khẩu SSH thực tế đi qua dịch vụ Cowrie Honeypot**.
10. **Sự khác biệt còn tồn tại của trường `LLC` trong `live_sensor.py`:**
    - Trong mã nguồn sản xuất `part_05_IDS_ML_DETECTION/ids_bridge/live_sensor.py` (dòng 165), trường `is_llc` vẫn đang được gán cứng là `True` (`LLC = 1.0`), khác với kết quả kiểm tra thực tế `LLC in pkt` trên khung Ethernet II chuẩn (`LLC = 0.0`). Mặc dù phép thử độ nhạy (`llc_sensitivity_audit.csv`) xác nhận `144/144` luồng không bị đổi nhãn dự đoán, đây vẫn là một điểm lệch giữa mã nguồn cảm biến trực tiếp và cấu trúc khung Ethernet II thực tế.
11. **Giới hạn phạm vi áp dụng của ngưỡng `0.80`:**
    - Ngưỡng `0.80` trên `maximum predicted class probability` chỉ được hiệu chỉnh và kiểm định cho mô hình thực nghiệm **`xgboost_subtrain_108files.ubj`** (huấn luyện trên 108 tệp Sub-Train), **không áp dụng trực tiếp cho mô hình sản xuất `xgboost_original.ubj`**.

---

## 8. NHIỆM VỤ 7: TRUY NGUYÊN NGUỒN GỐC MÃ NGUỒN, MÔI TRƯỜNG THỰC THI VÀ TÍNH TÁI LẬP (`source_and_environment_provenance.json`)

### 8.1. Thông tin Git Repository và Phiên bản Môi trường Thực thi — Trạng thái: `VERIFIED`
- **Git Commit SHA (`HEAD`):** `1000533e24907079afeb8ac2463ea31f70231264` (Nhánh: `main`)
- **Trạng thái Git Working-Tree:** `working_tree_clean = False` (`25` mục không theo dõi/thư mục bằng chứng kiểm toán được ghi nhận chi tiết trong `source_and_environment_provenance.json`; toàn bộ các tệp mã nguồn cốt lõi của MAA hoàn toàn khớp mã băm SHA-256 trong bảng dưới).
- **Hệ điều hành:** `Windows-10-10.0.26200-SP0`
- **Python Version:** `3.11.15 (main, Jun 11 2026, 04:59:07) [MSC v.1944 64 bit (AMD64)]`
- **XGBoost Version:** `3.2.0`
- **Scikit-learn Version:** `1.9.0`
- **Scapy Version:** `2.7.0`
- **NumPy Version:** `2.4.6`
- **Pandas Version:** `3.0.5`
- **SciPy / Joblib / Matplotlib Versions:** `1.17.1` / `1.5.3` / `3.11.1`

### 8.2. Bảng Mã băm SHA-256 của Các Tệp Mã nguồn và Artifact Gốc Được Import (`maa_source_files_sha256.csv`)

| repository_relative_path | size_bytes | sha256 | included_in_standalone_zip |
| --- | --- | --- | --- |
| part_01_AI_ML/src/data/cleaner.py | 2840 | 5c7336113893a3ebd2f23bb419734ac213dd9222cdd144d9375ebb9540c7ef03 | False |
| part_01_AI_ML/src/data/labels.py | 2452 | d54cb78e8152a2a8b4456ee78dccc63423f9ab4302a93d0ef9cc37907be429e1 | False |
| part_01_AI_ML/src/data/loader.py | 2014 | 00b9b59b9051f7edba58d13cfa79d1312959c852ab2ccfbc1e9f83e1a8534306 | False |
| part_01_AI_ML/src/data/sampler.py | 2904 | 916cea06c7160777b3ad8a2934a1c13b648c4ff299ab63262efad9bb67e237e0 | False |
| part_01_AI_ML/src/models/evaluate.py | 5033 | 4deb979885a18af44711a339c4e52501bddf28bb49879ff92b4a9da634270482 | False |
| part_01_AI_ML/src/models/train.py | 8578 | eab818fc2b61fb0f8d5c3ba5219c427eaa510d5c011b55aa6088dae6c60680b1 | False |
| part_01_AI_ML/artifacts/manifest.json | 1198 | fa46aad46d48bdcb08e6a2233d54fb224def0ca3cad7302ecaee3489b6627d2d | True |
| part_01_AI_ML/report/run_metadata.json | 14161 | 97f53d0e9d35a743af40a1c5a1cd2117cfe16348076d6fe34cdf14d8fb55f6dc | True |
| part_05_IDS_ML_DETECTION/ids_bridge/features.py | 1617 | b82a25ee13aeb50d69f7fd26138fdecca941afcdf442b6811039c1374d0dd96d | False |
| part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py | 10088 | 170446a5b7b850ed6cf7f8fd0c595520d5398370f06359be1f43d399860ab64b | False |
| part_05_IDS_ML_DETECTION/ids_bridge/live_sensor.py | 12285 | 66d655f714aec02728c2c230c9af75e58b3bb5ff56b39c29959141c77942526d | False |

### 8.3. Truy nguyên SHA-256 của Toàn bộ 169 Tệp CSV Dữ liệu Gốc `CICIoT2023` (`ciciot2023_raw_169_files_sha256.csv`)
- **Thư mục dữ liệu gốc:** `part_01_AI_ML/data/raw/`
- **Tổng số tệp CSV gốc:** **`169` tệp** (135 tệp Train / Sub-Train + Validation và 34 tệp Holdout Test).
- **Tổng dung lượng dữ liệu gốc trên đĩa:** **`13,754,161,509` bytes** (`12.81` GiB / `13.754` GB).
- **Mã băm SHA-256 tổng hợp của bảng chỉ mục 169 tệp (`combined_169_files_index_sha256`):** `aaba015e1f375de4828f143545dd9e858efcd1bf08b832f753025593c5f886da`
- Danh sách mã băm SHA-256 và dung lượng byte của từng tệp trong 169 tệp CSV gốc được lưu đầy đủ tại tệp **`ciciot2023_raw_169_files_sha256.csv`** đính kèm trong gói bằng chứng.

### 8.4. Tuyên bố Minh bạch về Phạm vi Tái lập của Gói ZIP (`Reproducibility Scope Disclaimer`)
- **Những gì có thể tái lập và kiểm chứng trực tiếp ngay từ gói ZIP độc lập (`XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1.zip`):**
  + Kiểm tra toàn bộ mã băm SHA-256, ma trận nhầm lẫn, bảng đối chiếu chỉ số có trọng số/không trọng số/full-stream, bảng phân loại 46 đặc trưng và nhật ký thực thi.
  + Chạy lại suy luận (*inference*) của `xgboost_original.ubj`, `xgboost_retrained_identical.ubj`, `random_forest_identical.joblib`, và `xgboost_subtrain_108files.ubj` trên `lab_144_flows_features.csv`, `udp_port80_heuristic_audit.csv`, và `header_length_ablation_icmp_25flows.csv`.
- **Những gì KHÔNG thể tự tái lập nếu chỉ có riêng tệp ZIP mà thiếu kho mã nguồn MAA và dữ liệu gốc:**
  + **Không tuyên bố gói ZIP có thể tự tái lập hoàn toàn độc lập từ đầu** đối với việc huấn luyện lại mô hình hoặc chạy lại luồng đánh giá `9,560,672` dòng, bởi vì việc chạy lại từ đầu yêu cầu: (1) các module mã nguồn trong kho lưu trữ MAA (`part_01_AI_ML/src/...` và `part_05_IDS_ML_DETECTION/ids_bridge/...`, đã được khóa SHA-256 tại `maa_source_files_sha256.csv`) và (2) bộ dữ liệu gốc `169` tệp CSV `CICIoT2023` dung lượng `13.754 GB` tại `part_01_AI_ML/data/raw/` (đã được khóa SHA-256 từng tệp tại `ciciot2023_raw_169_files_sha256.csv`).

---

## 9. DANH MỤC TỆP BẰNG CHỨNG TRONG V5.1 VÀ KIỂM CHỨNG TOÀN VẸN SHA-256 (`ARTIFACTS_MANIFEST_SHA256.csv`)

Bảng dưới đây liệt kê toàn bộ **`75` tệp bằng chứng dữ liệu, mô hình, PCAP, biểu đồ, mã nguồn và nhật ký** trong thư mục `thesis_additional_evidence/xgboost_teacher_feedback_v5_1/`. Mã băm SHA-256 của toàn bộ **`76` tệp** (bao gồm cả chính tệp báo cáo `REPORT_XGBOOST_TEACHER_FEEDBACK.md` này sau khi ghi hoàn tất) được lưu trữ và kiểm chứng tự động 100% trong **`ARTIFACTS_MANIFEST_SHA256.csv`**.

| RelativePath | SizeBytes | SHA256 |
| --- | --- | --- |
| binary_features_comparison.csv | 2648 | 0b9e30abd00e9b1c5c8937c0fd0ef5d34793ce9ade54508b8aad9bed599f6e55 |
| build_v5_1.py | 50984 | ae59e3d9ccb8694382bd1848cff693f04d3c5bafbff1debbcdfae4289b2a3568 |
| ciciot2023_fullbody_sampling_manifest.csv | 35062 | 521b8968db6a01a8e2689aea6cec54e242e82a9ad43ba774df0c2a0cc49bba06 |
| ciciot2023_raw_169_files_sha256.csv | 36492 | d64589c674463cf7f2b739de023fd61280ccce671b1214d47016664d591b4c41 |
| comparison_barchart.png | 112454 | 9c1cc77a4efce9cf09b6e3cc938a11e27cfc208331e63f5514f4e559217ab17b |
| comparison_metrics.json | 26603 | 28065cc9aa25a4d6566c9b1479a7a223590c05ac338dbabab083523b5936cae9 |
| confidence_threshold_tradeoff.png | 133151 | 6e2e36e3ec3d8584c6d6b76d9b0a71c0f45f92f9513494c09a098f30bacbcd24 |
| confidence_tuning_summary.json | 5002 | 9a6c716b8893f9821595e4922b298f381ae83e445ff1a1f642076440f9cb9c9e |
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
| feature_distribution_comparison.csv | 8151 | 74ff409648505f003c4310e144c5671cbef50cc61f9e791c50a5aa95c8fded7f |
| feature_taxonomy_46.csv | 15845 | 2f6fa6c8095035bba6b67b613df136baac293d47d25691f3de2a1fe7f1ad47eb |
| generate_report_and_manifest_v5.py | 41172 | 857842bc76f53cd73f197393bbbc29c3e5bf5bb09e4619556e590a3431fb4c80 |
| generate_report_and_manifest_v5_1.py | 53424 | 6687adce6ced272248f9186828892dd911c172776309b808c4c0753f68abf998 |
| header_length_ablation_icmp_25flows.csv | 14087 | 2fdc0ac1c799198266b5483671003a68762ab1ba2694e0aab6fa82bf787c5f9e |
| holdout_sampling_manifest.csv | 10019 | 5268a584ef71f953709f5c11c3cb9a643abf723686e2bac9cc05d9b59cfe81e2 |
| holdout_test_verification.csv | 471 | 87cbb2b226f111c5dc3d8fb4c2c6b9bc8f6884569912a5eb06b71429088a2226 |
| holdout_test_verification_full_9560672.csv | 547 | 922b3b889a2fac8221bc49c33de8f35d20fc3b00c7d6dbc3ac66e4989a3fd972 |
| holdout_test_verification_weighted.csv | 508 | c09055f807051431a0e7cc69480c810def347c7c428352afd79b95b7b492aaaa |
| hyperparameter_validation_search.csv | 1165 | 1dccec39021a64749d23125aed7c45a794fbd01321291cdc740b455d22c99716 |
| lab_144_flows_features.csv | 62837 | 661890531da6004907275d28bb07266dd0f991992d78ad04b29fd9d2e9db53fc |
| lab_controlled_traffic.pcap | 201139 | 59d3482c3ef5a3afe6090999944d3e4a1340cf9d35bbbdc35c6ce4d1b52d9096 |
| llc_and_header_sensitivity_audit.csv | 19090 | f430637dbcb39070d911dbd870d588af0745b8c37110386f2d3147cb6cdc0f63 |
| llc_sensitivity_audit.csv | 13971 | edd35cb20bf6c7c2f07212544788d8c12a00bee34803d61f78b1813b3004cc78 |
| maa_source_files_sha256.csv | 1353 | 1a526e232aad164692c82dd1f6ed523c88cf2715d62a65fb501ee0be5fd979aa |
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
| source_and_environment_provenance.json | 6248 | c3a29a835fe6fd2879892ad8b6198556b1f631cb2a21a346a27aefb43d69d32b |
| split_holdout_34_files.txt | 1970 | 2bb4a5d20cf5aadbed4e5e129a3863f6750c23fdf0718439ab15c08dce3a1d66 |
| split_subtrain_108_files.txt | 6262 | 96d964fdc86ce138095f475c73163fbc257e40adb11df6c225103f67e832adaa |
| split_validation_27_files.txt | 1564 | 3076df7e5ff65b783e1c8b6c90c056c878bf388ae31db3137c4f206e7e53d2e3 |
| taxonomy_reconciliation_v3_v4_v5.csv | 1727 | ba81bd94b855dde284de3dcfb1509395e6cc2ee3f95ce0a97dbeb3da8fd1fb18 |
| teacher_feedback_v5_1_checklist.csv | 6529 | eebc2b09fb003d672d0360754165eaa0c6755fe175742ee0a48eebc17ea34e2f |
| test_files_list.txt | 1970 | 2bb4a5d20cf5aadbed4e5e129a3863f6750c23fdf0718439ab15c08dce3a1d66 |
| test_sampling_manifest.csv | 9994 | 2d4d21c82ae5cb7916d8f879bb385bf763e8805c53e3daa93594bee46319d2c2 |
| train_files_list.txt | 7828 | 24064b773b02a7638fd30742fb9c28cd383ff378a757b9840349019380b9dd71 |
| udp_port80_heuristic_audit.csv | 19383 | a87308386f49a8440bfc8f1d9b201cbc03592bc2d80c0900f87f93328ec958e2 |
| udp_port80_test_traffic.pcap | 6116 | c9f5123400d73fafa64f39cfc30665890663eaf2fb68a23cf94493546cbb44cd |
| validation_sampling_manifest.csv | 7938 | 89afd7b2124c47cb4b8d01220c4de631165ca5a6b26b6ae2e6f284bfea59f7c0 |
| validation_threshold_tuning.csv | 1257 | 4f48665c0b77ca165e673bbd78ab7682bd3fd054ea6fa9120204e28e5f690f80 |
| validation_threshold_tuning_full_8052938.csv | 1534 | 4f8493df71c5aa1492e553977aa26e45b29070ac39610d14280ab7ad65833ca7 |
| validation_threshold_tuning_weighted.csv | 1390 | 3b165259776fc83ab4dc85ccb669a748982d272cf47c784cffd25dbf988406f8 |
| validation_vs_holdout_comparison.csv | 1241 | 589be5c55edb1226ca8d60ba1e827bd88fdd638e43716bd9b1da036bc179e7e0 |
| weighted_metrics_reconciliation_v5_1.csv | 2593 | a57d552127b65d4508d769e8ff4fbb34fa3bab92bc767835ef2ed00b286e15a1 |
| weighted_vs_unweighted_vs_full_test_comparison.csv | 1333 | 0c1b1e5a2f6f920a42c54c08cbae0885d74935f126e4af5688303843e3bb2f50 |
| xgboost_inference_144_flows.csv | 27616 | 166045ed589dddbf1aa2280afea135c7450c333e11fb999f5f7b9585bbceef4c |
| xgboost_original.ubj | 25788428 | 18d3ebbe66d1abf869f3a5d8d88b02955e7a437b73f460e3fa67b6ac2e30595c |
| xgboost_original_manifest.json | 1198 | fa46aad46d48bdcb08e6a2233d54fb224def0ca3cad7302ecaee3489b6627d2d |
| xgboost_original_run_metadata.json | 14161 | 97f53d0e9d35a743af40a1c5a1cd2117cfe16348076d6fe34cdf14d8fb55f6dc |
| xgboost_retrained_identical.ubj | 25700349 | 4f3abff7ccefad0bc34e7d2e7daeb2ea6230d70983114cf603fd0c11d05c1b15 |
| xgboost_subtrain_108files.ubj | 21655610 | b4a0637b84844377eb361c52b4c3e0ce2566627812faafd2fa905066002709f1 |
