# BÁO CÁO KIỂM TOÁN VÀ HOÀN THIỆN BẰNG CHỨNG XGBOOST – BẢN HOÀN THIỆN NHẤT QUÁN CUỐI CÙNG V5.1.1B (CP21)

**Dự án:** Hệ thống Giám sát An ninh Mạng Đa Tác tử (MAA - *Multi-Agent Architecture*)  
**Chuyên đề kiểm toán:** Thực nghiệm Mô hình Cây Tăng cường Độ dốc (**XGBoost** - *Extreme Gradient Boosting*)  
**Thư mục bàn giao V5.1.1B:** `thesis_additional_evidence/xgboost_teacher_feedback_v5_1_1b/` (Giữ nguyên toàn vẹn các thư mục `v4`, `v5`, `v5_1`, `v5_1_1` và `v5_1_1a`)  
**Nguyên tắc khoa học:** Toàn bộ bảng biểu và số liệu được kết xuất trực tiếp từ các tệp CSV/JSON thực nghiệm đã xác minh; phân định tường minh ba mức trạng thái xác minh **`VERIFIED`** (*Đã xác minh thực nghiệm trong phạm vi xác định*), **`PARTIALLY VERIFIED`** (*Xác minh một phần kèm điều kiện giới hạn*), và **`NOT VERIFIED`** (*Chưa có bằng chứng xác minh trực tiếp*).

---

## 1. BẢNG ĐỐI CHIẾU TỪNG GÓP Ý GIÁO VIÊN TRONG BẢN HOÀN THIỆN V5.1.1B (`teacher_feedback_v5_1_checklist.csv`)

| Audit_Item | Verification_Status | Scope_Qualification | Primary_Evidence_File | Scientific_Summary |
| --- | --- | --- | --- | --- |
| 1. Validation & Holdout Protocol + JSON Metadata (confidence_tuning_summary.json) | VERIFIED | VERIFIED sau khi sửa trường evaluation_scope trong confidence_tuning_summary.json | confidence_tuning_summary.json; REPORT_XGBOOST_TEACHER_FEEDBACK.md | Trường evaluation_scope trong confidence_tuning_summary.json và báo cáo Markdown đã đồng bộ thống nhất thuật ngữ: 'Final Holdout Evaluation Using Pre-Specified Thresholds on 34 file-level held-out files'. Làm rõ Validation Reservoir (405k mẫu) và Full-Stream Validation (8.052.938 dòng) thuộc cùng 27 tệp Validation (quan hệ bao hàm, không độc lập), và bổ sung giới hạn của file-level split (không trùng lặp tệp nhưng chưa chứng minh độc lập tuyệt đối ở cấp session/device/scenario). Bổ sung trường legacy_candidate_name = Candidate_2_Selected_Production_Config để truy vết khớp với log thực nghiệm ban đầu. |
| 2A. Source Provenance Metadata (Git commit, Environment Versions & SHA256 Manifests) | VERIFIED | VERIFIED: provenance metadata, Git commit, environment versions và SHA256 manifest đã được ghi nhận | source_and_environment_provenance.json; maa_source_files_sha256.csv; ciciot2023_raw_169_files_sha256.csv | Đã ghi nhận đầy đủ provenance metadata: Git commit SHA (1000533e24907079afeb8ac2463ea31f70231264), trạng thái working-tree, phiên bản môi trường thực thi (Python 3.11.15, XGBoost 3.2.0, Scikit-learn 1.9.0, Scapy 2.7.0), bảng SHA256 của 9 Python source files + 2 JSON metadata/artifact files = 11 entries trong maa_source_files_sha256.csv, bảng SHA256 của 169 tệp CSV CICIoT2023 gốc, và đóng gói trực tiếp lab_144_flows_features_v4.csv (bundled_in_v5_1_1a = true) trong gói bằng chứng. |
| 2B. Standalone ZIP End-to-End Reproducibility (Khả năng tái lập độc lập từ gói ZIP) | PARTIALLY VERIFIED | PARTIALLY VERIFIED: khả năng tái lập độc lập từ ZIP do 9 Python source files và 169 raw CICIoT2023 CSV không được đóng gói | source_and_environment_provenance.json; maa_source_files_sha256.csv | Gói ZIP độc lập cho phép kiểm chứng trực tiếp toàn bộ kết quả, ma trận nhầm lẫn, tệp PCAP, mô hình (.ubj/.joblib) và tái tạo phép thử cô lập Header_Length từ lab_144_flows_features_v4.csv có sẵn trong ZIP. Tuy nhiên, khả năng tái lập lại từ đầu (re-running full training/streaming) chỉ ở mức PARTIALLY VERIFIED từ riêng gói ZIP vì 9 Python source files của kho mã nguồn MAA (included_in_standalone_zip = false) và 169 tệp CSV CICIoT2023 gốc (13.754 GB) không được đóng gói bên trong ZIP; không tuyên bố xác minh lại nội dung byte-level của các tệp không có trong ZIP. |
| 3. Thực nghiệm UDP Port 80 & Chuẩn hóa Mode B (TCP + Payload Presence Port Heuristic) | VERIFIED | VERIFIED trong phạm vi lab (Controlled Lab PCAP / FlowAccumulator test) | udp_port80_heuristic_audit.csv; udp_port80_test_traffic.pcap | Chứng minh trực tiếp trong phạm vi lab: gói tin Ethernet II / IPv4 / UDP (sport=50000 -> dport=80, có payload) khi đi qua FlowAccumulator nguyên bản của MAA (Mode A: Port-Only Heuristic) bị bật đồng thời HTTP=1.0 và UDP=1.0 (TCP=0.0). Đối chiếu với Mode B (TCP + Payload Presence Port Heuristic: kiểm tra TCP + payload > 0 + cổng dịch vụ; không phải L7 DPI; chưa triển khai vào production MAA) cho thấy luồng udp_port80_test_01 chuyển dự đoán từ Spoofing (0.629545) sang Recon (0.484441). |
| 4. Phép thử cô lập Header_Length (Ablation) trên 25 luồng ICMP & Kiểm toán LLC | VERIFIED | VERIFIED trong phạm vi phép thử kiểm soát (1 profile đặc trưng lặp lại trên 25 luồng 5-tuple khác IP nguồn) | header_length_ablation_icmp_25flows.csv; lab_144_flows_features_v4.csv; llc_sensitivity_audit.csv | Chứng minh trong phạm vi phép thử kiểm soát: giữ nguyên 45 đặc trưng và chỉ thay đổi Header_Length (84.0 <-> 68.0) thì 25/25 luồng ICMP không đổi nhãn dự đoán; thay nhóm 6 đặc trưng kích thước gói (53B <-> 67B do khung Ethernet II 14B) thì 25/25 luồng đổi kết quả giữa DDoS và Recon. Ghi rõ vì địa chỉ IP không nằm trong 46 đặc trưng của mô hình nên 25 luồng ICMP (dù có 25 IP nguồn và 25 khóa 5-tuple khác nhau) có cùng một vector 46 đặc trưng trong mỗi phiên bản V4 và V5, thể hiện tính tái lập trên một profile đặc trưng lặp lại chứ không phải 25 mẫu đặc trưng độc lập. |
| 5. Weighted Metrics JSON Class Order, PSI không trọng số & Taxonomy 46 đặc trưng 5 nhóm | VERIFIED | VERIFIED sau khi sửa class order trong metrics_weighted_680k_float_csv và kiểm tra tất cả per-class metrics khớp CSV bằng validation assertions | comparison_metrics.json; weighted_metrics_class_order_validation.log; weighted_metrics_reconciliation_v5_1.csv; feature_taxonomy_46.csv | Đã sửa dứt điểm lỗi thứ tự lớp trong metrics_weighted_680k_float_csv (cả XGBoost và Random Forest) bằng cách đọc class_order trực tiếp từ DataFrame index/columns của confusion_matrix_*_weighted.csv (Benign, DDoS, DoS, Recon, BruteForce, Spoofing, Mirai) thay vì class_names alphabetical của manifest. Đã chạy pass toàn bộ validation assertions trong weighted_metrics_class_order_validation.log: per-class F1 khớp 100% với CSV, Macro F1 bằng trung bình F1 các lớp, Benign FPR tính đúng từ hàng Benign, giữ nguyên các chỉ số aggregate và tách biệt rõ metrics_weighted_680k_legacy_int64 vs metrics_weighted_680k_float_csv vs Official Benchmark Full-Stream (9,560,672 mẫu). |
| 6. Hiệu năng lớp thiểu số BruteForce (0.0286% Holdout) & Độ nhạy cờ dịch vụ dựa trên cổng | PARTIALLY VERIFIED | Giữ nguyên trạng thái PARTIALLY VERIFIED do cỡ mẫu nhỏ (2.736 mẫu / 9.56M) và độ nhạy cờ SSH=1.0 | per_class_comparison.csv; service_indicator_heuristic_audit.csv | Trên toàn bộ 9.560.672 dòng Holdout, lớp BruteForce chỉ chiếm 0.0286% (2.736 mẫu; XGBoost F1 = 69.64% vs RF F1 = 58.26%) và nhạy cảm với cờ dịch vụ SSH=1.0 dựa trên cổng. Giữ nguyên trạng thái PARTIALLY VERIFIED. |
| 7. Công thức DPKT gốc của Duration/Tot_size, Bắt gói Live-NIC & Xác thực SSH thực tế trên Cowrie | NOT VERIFIED | Giữ nguyên trạng thái NOT VERIFIED (chưa có bằng chứng trực tiếp trong gói thực nghiệm này) | feature_taxonomy_46.csv; source_and_environment_provenance.json | Không có mã nguồn DPKT gốc của Neto et al. (2023) để xác minh công thức gốc của Duration (TTL) và Tot_size; không có bằng chứng bắt gói trực tiếp trên card mạng vật lý (Live-NIC) và không có bằng chứng phiên đăng nhập xác thực SSH thực tế trên Cowrie Honeypot. Giữ nguyên NOT VERIFIED. |

---

## 2. ĐỊNH DANH CÁC MÔ HÌNH SỬ DỤNG TRONG NHÓM THỰC NGHIỆM (MODEL PROVENANCE)

| Thực nghiệm | Tên Định danh Mô hình | Tệp Artifact trong V5.1.1B | Nguồn Sinh / Đường dẫn Gốc | Mã băm SHA-256 | Cấu hình & Cỡ mẫu Huấn luyện |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Thực nghiệm 1** *(XGB vs RF)* | `xgboost_retrained_identical` | `xgboost_retrained_identical.ubj` | Huấn luyện bởi `run_rf_experiment_v5.py` | `4f3abff7ccefad0bc34e7d2e7daeb2ea6230d70983114cf603fd0c11d05c1b15` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`610,328` dòng từ 135 tệp train) |
| **Thực nghiệm 1** *(Baseline RF)* | `random_forest_identical` | `random_forest_identical.joblib` | Huấn luyện bởi `run_rf_experiment_v5.py` | `d7674cffc2b16399d30107e8b203042f6c14b3d5493087e8049cf32e06d2ef25` | `n_estimators=100, max_depth=15, seed=42` (Cùng `610,328` dòng huấn luyện với XGBoost) |
| **Thực nghiệm 2** *(PCAP, UDP/80, Ablation)* | `xgboost_original` | `xgboost_original.ubj` | Sao chép nguyên bản từ `part_01_AI_ML/artifacts/xgboost_model.ubj` | `18d3ebbe66d1abf869f3a5d8d88b02955e7a437b73f460e3fa67b6ac2e30595c` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`610,328` dòng từ 135 tệp train) |
| **Thực nghiệm 3** *(Val Search & Tuning)* | `xgboost_subtrain_108files` | `xgboost_subtrain_108files.ubj` | Huấn luyện bởi `run_confidence_tuning_v5.py` | `b4a0637b84844377eb361c52b4c3e0ce2566627812faafd2fa905066002709f1` | Cấu hình `Candidate_2_Selected_Experimental_Config` (`308,144` dòng từ 108 tệp Sub-Train) |

> **Ghi chú truy vết tên định danh cấu hình Candidate 2:**  
> Tên `Candidate_2_Selected_Production_Config` trong script (`run_confidence_tuning_v5.py`) và log thực nghiệm ban đầu (`experiment_3_confidence_validation.log`) là tên định danh nội bộ cũ. Trong báo cáo hoàn thiện (cùng `hyperparameter_validation_search.csv` và `confidence_tuning_summary.json`), tên này được chuẩn hóa thành **`Candidate_2_Selected_Experimental_Config`** (kèm trường truy vết `legacy_candidate_name = "Candidate_2_Selected_Production_Config"` trong `confidence_tuning_summary.json`) nhằm tránh hiểu nhầm rằng mô hình đã được triển khai production. Đây vẫn là cùng một cấu hình và cùng artifact `xgboost_subtrain_108files.ubj` (SHA-256: `b4a0637b84844377eb361c52b4c3e0ce2566627812faafd2fa905066002709f1`).

---

## 3. KIỂM TOÁN UDP PORT 80 (`TCP + Payload Presence Port Heuristic`), PHÉP THỬ CÔ LẬP `HEADER_LENGTH` VÀ KỊCH BẢN TỔNG HỢP SCAPY

### 3.1. Thực nghiệm UDP Port 80 và Chuẩn hóa Tên Gọi Mode B (`udp_port80_heuristic_audit.csv`) — Trạng thái: `VERIFIED` (trong phạm vi lab)
Để chứng minh trực tiếp hành vi của lớp `FlowAccumulator` nguyên bản trong `part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py` (dòng 21–30 và 129–132) khi gặp lưu lượng **UDP gửi tới cổng đích 80**, 5 kịch bản gói tin **Ethernet II / IPv4 / UDP** (`source_port = 50000`, `destination_port = 80`, có tải trọng *payload*, nhãn thực tế `UDP_Test_Traffic (Non-HTTP)`) được đưa qua `FlowAccumulator` thực tế của MAA và đối chiếu giữa hai chế độ:
- **Mode A (`A_MAA_Port_Only_Heuristic` — Đang triển khai trong mã nguồn `flow_features.py` của MAA):** Chỉ kiểm tra tập cổng `{source_port, destination_port}` giao với `SERVICE_PORTS["HTTP"] = {80, 8080, 8000, 8888}` mà không kiểm tra giao thức tầng giao vận.
- **Mode B (`B_TCP_Payload_Presence_Port_Heuristic` — Tên chuẩn hóa: `TCP + Payload Presence Port Heuristic`):**
  + **Cơ chế hoạt động:** Chỉ kiểm tra 3 điều kiện ở tầng tiêu đề/độ dài: (1) giao thức tầng giao vận là `TCP` (`protocol == "TCP"` đối với các dịch vụ chạy trên TCP như HTTP, HTTPS, SSH, Telnet, SMTP, IRC), (2) có sự hiện diện của tải trọng (`payload_length > 0`), và (3) số hiệu cổng nằm trong bảng cổng dịch vụ (`SERVICE_PORTS`).
  + **Giới hạn kỹ thuật tường minh:** Quy tắc này **không phân tích cú pháp tầng ứng dụng (`HTTP`, `TLS` hoặc `SSH`)** và **không phải là bộ kiểm tra gói tin sâu tầng 7 (*L7 Deep Packet Inspection - DPI*)**.
  + **Trạng thái triển khai:** Chỉ được chạy trong kịch bản kiểm toán độc lập (`build_v5_1.py`) để đối chứng khoa học, **chưa triển khai vào mã nguồn production của hệ thống MAA**.

#### Bảng Kết quả Thực nghiệm UDP Port 80 (`udp_port80_heuristic_audit.csv`)

| flow_id | heuristic_mode | production_deployment_status | framing | src_port | dst_port | packet_count | payload_bytes_per_pkt | HTTP_feature | UDP_feature | TCP_feature | active_service_flags | predicted_label | max_predicted_class_probability | prediction_changed_A_vs_B |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| udp_port80_test_01 | A_MAA_Port_Only_Heuristic | DEPLOYED_IN_MAA_FLOW_FEATURES_PY | Ethernet_II/IPv4/UDP | 50000 | 80 | 5 | 36 | 1.0 | 1.0 | 0.0 | HTTP | Spoofing | 0.629545 | True |
| udp_port80_test_01 | B_TCP_Payload_Presence_Port_Heuristic | STANDALONE_EXPERIMENTAL_AUDIT_ONLY (Not deployed in production MAA; not L7 DPI) | Ethernet_II/IPv4/UDP | 50000 | 80 | 5 | 36 | 0.0 | 1.0 | 0.0 | None | Recon | 0.484441 | True |
| udp_port80_test_02 | A_MAA_Port_Only_Heuristic | DEPLOYED_IN_MAA_FLOW_FEATURES_PY | Ethernet_II/IPv4/UDP | 50000 | 80 | 1 | 36 | 1.0 | 1.0 | 0.0 | HTTP | Recon | 0.292923 | False |
| udp_port80_test_02 | B_TCP_Payload_Presence_Port_Heuristic | STANDALONE_EXPERIMENTAL_AUDIT_ONLY (Not deployed in production MAA; not L7 DPI) | Ethernet_II/IPv4/UDP | 50000 | 80 | 1 | 36 | 0.0 | 1.0 | 0.0 | None | Recon | 0.525807 | False |
| udp_port80_test_03 | A_MAA_Port_Only_Heuristic | DEPLOYED_IN_MAA_FLOW_FEATURES_PY | Ethernet_II/IPv4/UDP | 50000 | 80 | 10 | 64 | 1.0 | 1.0 | 0.0 | HTTP | DoS | 0.97406 | False |
| udp_port80_test_03 | B_TCP_Payload_Presence_Port_Heuristic | STANDALONE_EXPERIMENTAL_AUDIT_ONLY (Not deployed in production MAA; not L7 DPI) | Ethernet_II/IPv4/UDP | 50000 | 80 | 10 | 64 | 0.0 | 1.0 | 0.0 | None | DoS | 0.972881 | False |
| udp_port80_test_04 | A_MAA_Port_Only_Heuristic | DEPLOYED_IN_MAA_FLOW_FEATURES_PY | Ethernet_II/IPv4/UDP | 50000 | 80 | 20 | 128 | 1.0 | 1.0 | 0.0 | HTTP | DoS | 0.998272 | False |
| udp_port80_test_04 | B_TCP_Payload_Presence_Port_Heuristic | STANDALONE_EXPERIMENTAL_AUDIT_ONLY (Not deployed in production MAA; not L7 DPI) | Ethernet_II/IPv4/UDP | 50000 | 80 | 20 | 128 | 0.0 | 1.0 | 0.0 | None | DoS | 0.998101 | False |
| udp_port80_test_05_bidir | A_MAA_Port_Only_Heuristic | DEPLOYED_IN_MAA_FLOW_FEATURES_PY | Ethernet_II/IPv4/UDP | 50000 | 80 | 6 | 40 | 1.0 | 1.0 | 0.0 | HTTP | Spoofing | 0.684604 | False |
| udp_port80_test_05_bidir | B_TCP_Payload_Presence_Port_Heuristic | STANDALONE_EXPERIMENTAL_AUDIT_ONLY (Not deployed in production MAA; not L7 DPI) | Ethernet_II/IPv4/UDP | 50000 | 80 | 6 | 40 | 0.0 | 1.0 | 0.0 | None | Spoofing | 0.592896 | False |

#### Phát hiện Thực nghiệm Trọng yếu từ Phép thử UDP Port 80
1. **Chứng minh trực tiếp UDP/80 bật `HTTP = 1.0` trong MAA nguyên bản:** Trên cả 5 kịch bản `udp_port80_test_01..05` (`Ethernet_II/IPv4/UDP`, `sport=50000`, `dport=80`), `FlowAccumulator` nguyên bản của MAA (Mode A) đều gán đồng thời **`HTTP_feature = 1.0`** và **`UDP_feature = 1.0`** (`TCP_feature = 0.0`).
2. **Tác động làm đổi nhãn dự đoán của `xgboost_original.ubj`:** Trên luồng chuẩn `udp_port80_test_01` (5 gói tin UDP/80, mỗi gói mang 36 bytes payload):
   - Dưới **Mode A (`MAA Port-Only Heuristic`, `HTTP = 1.0`)**: Mô hình `xgboost_original.ubj` dự đoán nhãn là **`Spoofing`** với xác suất lớp dự đoán cực đại (*maximum predicted class probability*) bằng **`0.629545`**.
   - Dưới **Mode B (`TCP + Payload Presence Port Heuristic`, `HTTP = 0.0`)**: Giữ nguyên 45 đặc trưng còn lại và chỉ tắt cờ `HTTP` về `0.0`, dự đoán của `xgboost_original.ubj` chuyển từ **`Spoofing` (`0.629545`)** sang **`Recon` (`0.484441`)** (chênh lệch xác suất `0.145103`).

---

### 3.2. Phép thử Cô lập `Header_Length` trên 25 Luồng ICMP và Giới hạn của Profile Đặc trưng Lặp lại (`header_length_ablation_icmp_25flows.csv`) — Trạng thái: `VERIFIED` (trong phạm vi phép thử kiểm soát)
Tệp đặc trưng đầu vào của phiên bản V4 được đóng gói trực tiếp vào thư mục bàn giao dưới tên **`lab_144_flows_features_v4.csv`** (lấy nguyên bản từ `xgboost_teacher_feedback_v4/lab_144_flows_features.csv`, kích thước `54,413` bytes, mã băm SHA-256: `0c28088acc5f1bf8dc238d5ddcbadb4df8e846f6ec5032d275dc98caf0ca02c5`).

Script `build_v5_1.py` đọc trực tiếp `lab_144_flows_features_v4.csv` (`Header_Length = 68.0`, `AVG = 53.0`, `LLC = 1.0` trên 25 luồng ICMP) và `lab_144_flows_features.csv` của V5 (`Header_Length = 84.0`, `AVG = 67.0`, `LLC = 0.0` trên 25 luồng ICMP), chạy suy luận bằng cùng mô hình `xgboost_original.ubj` cho 5 cấu hình đối chứng trên 25 luồng ICMP (`icmp_ping_01 .. icmp_ping_25`):

#### Bảng Kết quả Cô lập `Header_Length` trên 25 Luồng ICMP (Trích 5 luồng đầu từ `header_length_ablation_icmp_25flows.csv`; cả 25 luồng cho kết quả đồng nhất 100%)

| flow_id | canonical_key_v5 | v4_input_source_file | v5_Header_Length | v4_Header_Length | pred_V5_baseline_HL84_Pkt67_LLC0 | max_prob_V5_baseline_HL84_Pkt67_LLC0 | pred_ablation_45V5_plus_V4_HL68 | max_prob_ablation_45V5_plus_V4_HL68 | hl_only_ablation_on_v5_label_changed | pred_V4_baseline_HL68_Pkt53_LLC1 | max_prob_V4_baseline_HL68_Pkt53_LLC1 | pred_ablation_45V4_plus_V5_HL84 | max_prob_ablation_45V4_plus_V5_HL84 | hl_only_ablation_on_v4_label_changed | pred_ablation_V5_HL84_with_V4_PktSize53 | max_prob_ablation_V5_HL84_with_V4_PktSize53 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| icmp_ping_01 | ('ICMP', ('10.0.0.70', 0), ('192.168.1.100', 0)) | lab_144_flows_features_v4.csv | 84.0 | 68.0 | Recon | 0.529004 | Recon | 0.529599 | False | DDoS | 0.987477 | DDoS | 0.981112 | False | DDoS | 0.981167 |
| icmp_ping_02 | ('ICMP', ('10.0.0.71', 0), ('192.168.1.100', 0)) | lab_144_flows_features_v4.csv | 84.0 | 68.0 | Recon | 0.529004 | Recon | 0.529599 | False | DDoS | 0.987477 | DDoS | 0.981112 | False | DDoS | 0.981167 |
| icmp_ping_03 | ('ICMP', ('10.0.0.72', 0), ('192.168.1.100', 0)) | lab_144_flows_features_v4.csv | 84.0 | 68.0 | Recon | 0.529004 | Recon | 0.529599 | False | DDoS | 0.987477 | DDoS | 0.981112 | False | DDoS | 0.981167 |
| icmp_ping_04 | ('ICMP', ('10.0.0.73', 0), ('192.168.1.100', 0)) | lab_144_flows_features_v4.csv | 84.0 | 68.0 | Recon | 0.529004 | Recon | 0.529599 | False | DDoS | 0.987477 | DDoS | 0.981112 | False | DDoS | 0.981167 |
| icmp_ping_05 | ('ICMP', ('10.0.0.74', 0), ('192.168.1.100', 0)) | lab_144_flows_features_v4.csv | 84.0 | 68.0 | Recon | 0.529004 | Recon | 0.529599 | False | DDoS | 0.987477 | DDoS | 0.981112 | False | DDoS | 0.981167 |

#### Kết luận Khoa học và Giới hạn của Phép thử Cô lập `Header_Length`
1. **Kết quả phép thử cô lập:**
   - **Header_Length-only ablation (`84.0 <-> 68.0`):** Cả **25/25 luồng ICMP không đổi nhãn dự đoán** (trên nền V5 giữ nguyên `Recon` với `max_prob` dịch chuyển nhẹ từ `0.529004` sang `0.529599`; trên nền V4 giữ nguyên `DDoS` với `max_prob` từ `0.987477` sang `0.981112`).
   - **Packet-size group ablation (`53B <-> 67B`):** Khi thay nhóm 6 đặc trưng kích thước gói tin (`Tot_sum, Min, Max, AVG, Tot_size, Magnitue`) của V5 về giá trị gói 53B chưa đóng khung Ethernet của V4 (giữ `Header_Length = 84.0`), cả **25/25 luồng đổi kết quả sang `DDoS` (`max_prob = 0.981167`)**.
   - Do đó, **không kết luận `Header_Length` là nguyên nhân duy nhất** khiến 25 luồng ICMP chuyển từ `DDoS` sang `Recon`; đây là sự thay đổi kết quả giữa hai phiên bản thực nghiệm do bổ sung khung Ethernet II 14 bytes.
2. **Giới hạn về tính độc lập của 25 vector đặc trưng ICMP:**
   > Mặc dù có 25 flow ID khác nhau và 25 khóa 5-tuple khác nhau, 25 vector 46 đặc trưng ICMP trong mỗi phiên bản V4 và V5 là giống nhau. Nguyên nhân là địa chỉ IP không nằm trong bộ 46 đặc trưng của mô hình. Do đó, phép thử 25 flow thể hiện khả năng tái lập kết quả trên một profile đặc trưng được lặp lại, không phải 25 mẫu đặc trưng độc lập.

---

### 3.3. Kiểm toán Độ nhạy `LLC` (`llc_sensitivity_audit.csv`) và Cờ Dịch vụ SYN Scan (`service_indicator_heuristic_audit.csv`) — Trạng thái: `VERIFIED` (trong phạm vi lab)
- Tệp **`llc_sensitivity_audit.csv`** chứng minh trên toàn bộ 144 luồng Scapy: việc dùng `LLC = 0.0` (kiểm tra thực tế `LLC in pkt` trên khung Ethernet II chuẩn) so với `LLC = 1.0` (gán cứng `is_llc = True` tại `live_sensor.py#L165`) giữ nguyên **144/144 nhãn dự đoán** (độ lệch xác suất cực đại tối đa là `0.020962`).
- Bảng dưới đây trích 5 luồng quét SYN không tải từ **`service_indicator_heuristic_audit.csv`** khi đối chiếu giữa **Mode A (`MAA Port-Only Heuristic`)** và **Mode B (`TCP + Payload Presence Port Heuristic`)**:

| flow_id | scenario | ground_truth | protocol | dst_port | maa_port_heuristic_active_services | tcp_payload_presence_port_heuristic_active_services | changed_service_flags | pred_maa_port_heuristic | max_prob_maa_port_heuristic | pred_tcp_payload_presence_port_heuristic | max_prob_tcp_payload_presence_port_heuristic | prediction_changed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| recon_scan_22 | SYN Port Scan port 22 | Recon | TCP | 22 | SSH | None | SSH | BruteForce | 0.8538 | Recon | 0.6009 | True |
| recon_scan_23 | SYN Port Scan port 23 | Recon | TCP | 23 | Telnet | None | Telnet | Recon | 0.6009 | Recon | 0.6009 | False |
| recon_scan_80 | SYN Port Scan port 80 | Recon | TCP | 80 | HTTP | None | HTTP | Recon | 0.4618 | Recon | 0.6009 | False |
| recon_scan_443 | SYN Port Scan port 443 | Recon | TCP | 443 | HTTPS | None | HTTPS | Recon | 0.387 | Recon | 0.6009 | False |
| recon_scan_8080 | SYN Port Scan port 8080 | Recon | TCP | 8080 | HTTP | None | HTTP | Recon | 0.4618 | Recon | 0.6009 | False |

---

### 3.4. Tổng hợp Kết quả Suy luận trên 144 Luồng Scapy, Ý nghĩa `passes_070_count` và Kịch bản `Simulated SSH Banner Exchange` (`scapy_144_flows_scenario_breakdown.csv`)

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

> **Làm rõ ý nghĩa cột `passes_070_count` và phạm vi ngưỡng:**  
> `passes_070_count` chỉ thể hiện kết quả giả định khi áp dụng ngưỡng `maximum predicted class probability` `0.70` lên đầu ra của `xgboost_original` trong kịch bản Scapy. Đây không phải ngưỡng đã được hiệu chỉnh hoặc kiểm chứng cho mô hình `xgboost_original`. Ngưỡng `0.80` chỉ áp dụng cho `xgboost_subtrain_108files`.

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

#### Diễn giải Chuẩn xác về Kịch bản `Simulated SSH Banner Exchange`
1. **Bản chất kịch bản:** 25 luồng trong kịch bản `Simulated SSH Banner Exchange` là **kịch bản trao đổi chuỗi banner tổng hợp bằng Scapy (*synthetic banner-exchange scenario generated via Scapy*)** trên cổng TCP 22, **không phải là phiên SSH hợp lệ hoàn chỉnh** và **không phải là phiên đăng nhập xác thực mật khẩu thực tế**.
2. **Quan hệ với không gian 7 nhãn mục tiêu:** Nhãn thử nghiệm `SSH_Banner_Exchange` nằm ngoài 7 nhãn mục tiêu huấn luyện của mô hình (`Benign, DDoS, DoS, Recon, BruteForce, Spoofing, Mirai`).
3. **Giới hạn bằng chứng thống kê và không quy kết OOD Detection:** Báo cáo **không khẳng định lớp `Benign` của CICIoT2023 có 0% SSH** (do `binary_features_comparison.csv` không cung cấp phân tích `SSH = 1` theo từng nhãn lớp). Việc mô hình phân loại tập đóng (*Closed-set Classifier*) gán 25 luồng tổng hợp có `SSH = 1.0` này vào lớp `BruteForce` (`maximum predicted class probability = 0.8239`) chỉ minh họa hành vi ép buộc chọn 1 trong 7 lớp đã học khi gặp cờ `SSH = 1.0`, **không khẳng định đã chứng minh cơ chế phát hiện dữ liệu ngoại lai (*Out-of-Distribution - OOD Detection*)**.

---

## 4. TÁCH ĐỐI TƯỢNG WEIGHTED METRICS TRONG JSON, SỬA THỨ TỰ LỚP (`CLASS ORDER`) VÀ ĐỐI CHIẾU VỚI BENCHMARK CHÍNH THỨC 9.560.672 DÒNG

### 4.1. Bản chất Toán học của Trọng số Horvitz-Thompson và Các Chỉ số Ước lượng Có Trọng số — Trạng thái: `VERIFIED`
1. **Tính chất không chệch (*Unbiasedness*) chỉ áp dụng cho ước lượng tổng số đếm tuyến tính:** Với trọng số nghịch đảo xác suất chọn $w_i = N_i / k_i$ trên thiết kế lấy mẫu hạn ngạch cố định theo tệp, chỉ có ước lượng tổng số đếm tuyến tính ($\hat{C}_{rc} = \sum_{i=1}^{34} \sum_{j=1}^{k_i} w_i I_{ij}$) là ước lượng không chệch theo thiết kế lấy mẫu.
2. **Các chỉ số tỷ số phi tuyến (`Precision`, `Recall`, `F1`, `Macro F1`, `Benign FPR`) không mặc nhiên không chệch:** Các chỉ số này là hàm phi tuyến của các tổng ước lượng, do đó phải được mô tả đúng là **các chỉ số ước lượng có trọng số (*weighted plug-in ratio estimators*)**, không mặc nhiên không chệch trên mẫu hữu hạn.

### 4.2. Sửa Dứt điểm Thứ tự Lớp (`class_order` & `per_class`) trong `metrics_weighted_680k_float_csv` (`comparison_metrics.json`) — Trạng thái: `VERIFIED`
Trong V5.1.1B, đối tượng `metrics_weighted_680k_float_csv` của cả **XGBoost** và **Random Forest** trong `comparison_metrics.json` đã được sửa bằng cách đọc trực tiếp thứ tự lớp từ `DataFrame.index` và `DataFrame.columns` của `confusion_matrix_xgboost_weighted.csv` và `confusion_matrix_rf_weighted.csv`:
- **Thứ tự hàng/cột chính xác của ma trận (`row_index == col_index == class_order`):**
  `["Benign", "DDoS", "DoS", "Recon", "BruteForce", "Spoofing", "Mirai"]` (tuyệt đối không dùng thứ tự alphabetical của `xgboost_original_manifest.json`).
- **Xác nhận bằng Validation Assertions (`weighted_metrics_class_order_validation.log`):**
  1. `per_class` F1 trong JSON khớp 100% với giá trị tính lại trực tiếp từ `confusion_matrix_*_weighted.csv`.
  2. `class_order` và thứ tự khóa trong `per_class` khớp chính xác với `row index` và `column index` của CSV.
  3. `macro_f1` bằng chính xác trung bình cộng F1 của 7 lớp (`91.6323%` cho XGBoost; `87.7086%` cho Random Forest).
  4. `benign_false_positive_rate` được tính chính xác từ hàng `Benign` (`6.0013%` cho XGBoost; `8.0819%` cho Random Forest).
  5. Giữ nguyên 100% các chỉ số tổng hợp (*aggregate metrics*) và giữ nguyên không thay đổi 2 tệp CSV ma trận nhầm lẫn có trọng số.

#### Bảng Per-Class Metrics Tính Trực tiếp từ Ma trận Nhầm lẫn Có Trọng số (`metrics_weighted_680k_float_csv` — Đã Kiểm chứng bằng Assertion)

| Model | Matrix_Row_Col_Index | Class | Precision_pct | Recall_pct | F1_pct | Expected_F1_pct | Weighted_Support_2dec |
| --- | --- | --- | --- | --- | --- | --- | --- |
| XGBoost (xgboost_retrained_identical) | 0 | Benign | 95.9114 | 93.9987 | 94.9454 | 94.9454 | 223052.71 |
| XGBoost (xgboost_retrained_identical) | 1 | DDoS | 99.996 | 99.9624 | 99.9792 | 99.9792 | 6969291.63 |
| XGBoost (xgboost_retrained_identical) | 2 | DoS | 99.9046 | 99.9771 | 99.9409 | 99.9409 | 1659217.0 |
| XGBoost (xgboost_retrained_identical) | 3 | Recon | 83.9972 | 91.1816 | 87.4421 | 87.4421 | 72451.83 |
| XGBoost (xgboost_retrained_identical) | 4 | BruteForce | 69.3441 | 68.9465 | 69.1447 | 69.1447 | 2799.59 |
| XGBoost (xgboost_retrained_identical) | 5 | Spoofing | 90.3656 | 89.6305 | 89.9966 | 89.9966 | 97404.42 |
| XGBoost (xgboost_retrained_identical) | 6 | Mirai | 99.9588 | 99.9955 | 99.9772 | 99.9772 | 536454.81 |
| Random Forest (random_forest_identical) | 0 | Benign | 94.2037 | 91.9181 | 93.0469 | 93.0469 | 223052.73 |
| Random Forest (random_forest_identical) | 1 | DDoS | 99.9951 | 99.6991 | 99.8469 | 99.8469 | 6969291.62 |
| Random Forest (random_forest_identical) | 2 | DoS | 99.8001 | 99.7675 | 99.7838 | 99.7838 | 1659217.0 |
| Random Forest (random_forest_identical) | 3 | Recon | 63.1087 | 88.9258 | 73.8253 | 73.8253 | 72451.84 |
| Random Forest (random_forest_identical) | 4 | BruteForce | 100.0 | 43.6689 | 60.791 | 60.791 | 2799.59 |
| Random Forest (random_forest_identical) | 5 | Spoofing | 87.2427 | 86.5529 | 86.8964 | 86.8964 | 97404.42 |
| Random Forest (random_forest_identical) | 6 | Mirai | 99.8354 | 99.704 | 99.7697 | 99.7697 | 536454.8 |

### 4.3. Bảng Đối chiếu Đầy đủ Các Chế độ Đánh giá (`weighted_metrics_reconciliation_v5_1.csv`)

| Model | Regime | JSON_Object_Key | Matrix_Type | Matrix_Sum_Rows | Accuracy_pct | Weighted_F1_pct | Macro_Precision_pct | Macro_Recall_pct | Macro_F1_pct | Benign_FPR_pct | Macro_F1_Diff_vs_Full_pct_pts |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| XGBoost (xgboost_retrained_identical) | Official Primary Benchmark: Full-Stream Unsampled (9,560,672 rows) | metrics_full_9560672 | Exact Integer Counts (confusion_matrix_xgboost_full_9560672.csv) | 9560672.0 | 99.6397 | 99.6425 | 91.3203 | 91.9814 | 91.6255 | 6.1286 | 0.0 |
| XGBoost (xgboost_retrained_identical) | Weighted Reservoir (evaluate.py legacy int64-cast matrix) | metrics_weighted_680k_legacy_int64 | Truncated int64 from weighted matrix (evaluate.py#L23; sum = 9,560,658) | 9560658.0 | 99.6469 | 99.6494 | 91.3592 | 91.9612 | 91.6375 | 6.0009 | 0.012 |
| XGBoost (xgboost_retrained_identical) | Weighted Reservoir (Floating-point matrix rounded to 2 decimals) | metrics_weighted_680k_float_csv | Floating-point matrix rounded to 2 decimals (confusion_matrix_xgboost_weighted.csv; sum = 9,560,671.99) | 9560671.99 | 99.6468 | 99.6493 | 91.354 | 91.9561 | 91.6323 | 6.0013 | 0.0068 |
| XGBoost (xgboost_retrained_identical) | Unweighted File-Stratified Reservoir (680,000 rows) | metrics_unweighted_680k | Exact Integer Counts (confusion_matrix_xgboost.csv) | 680000.0 | 99.6463 | 99.6489 | 91.5704 | 92.1435 | 91.8326 | 6.0111 | 0.2071 |
| Random Forest Baseline (random_forest_identical) | Official Primary Benchmark: Full-Stream Unsampled (9,560,672 rows) | metrics_full_9560672 | Exact Integer Counts (confusion_matrix_rf_full_9560672.csv) | 9560672.0 | 99.3034 | 99.337 | 91.9577 | 86.8329 | 87.369 | 8.1159 | 0.0 |
| Random Forest Baseline (random_forest_identical) | Weighted Reservoir (evaluate.py legacy int64-cast matrix) | metrics_weighted_680k_legacy_int64 | Truncated int64 from weighted matrix (evaluate.py#L23; sum = 9,560,656) | 9560656.0 | 99.2979 | 99.3325 | 92.0273 | 87.1777 | 87.7099 | 8.0816 | 0.3409 |
| Random Forest Baseline (random_forest_identical) | Weighted Reservoir (Floating-point matrix rounded to 2 decimals) | metrics_weighted_680k_float_csv | Floating-point matrix rounded to 2 decimals (confusion_matrix_rf_weighted.csv; sum = 9,560,672.00) | 9560672.0 | 99.2977 | 99.3324 | 92.0265 | 87.1766 | 87.7086 | 8.0819 | 0.3396 |
| Random Forest Baseline (random_forest_identical) | Unweighted File-Stratified Reservoir (680,000 rows) | metrics_unweighted_680k | Exact Integer Counts (confusion_matrix_rf.csv) | 680000.0 | 99.3009 | 99.3353 | 92.0663 | 87.1302 | 87.6626 | 8.0547 | 0.2936 |

### 4.4. Bảng Kết quả Benchmark Chính thức trên Toàn bộ `9.560.672` Mẫu (`per_class_comparison.csv`)

| Class | XGB F1 [680k Reservoir] (%) | RF F1 [680k Reservoir] (%) | Support [680k Reservoir] | XGB Precision [Full 9.56M] (%) | XGB Recall [Full 9.56M] (%) | XGB F1 [Full 9.56M] (%) | RF Precision [Full 9.56M] (%) | RF Recall [Full 9.56M] (%) | RF F1 [Full 9.56M] (%) | Support [Full 9.56M Rows] |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Benign | 94.96 | 93.08 | 15854 | 95.97 | 93.87 | 94.91 | 94.21 | 91.88 | 93.03 | 224718 |
| DDoS | 99.98 | 99.85 | 495480 | 100.0 | 99.96 | 99.98 | 99.99 | 99.72 | 99.85 | 6963377 |
| DoS | 99.94 | 99.78 | 118148 | 99.9 | 99.98 | 99.94 | 99.82 | 99.76 | 99.79 | 1658599 |
| Recon | 87.35 | 73.9 | 5151 | 83.42 | 90.99 | 87.04 | 63.32 | 89.04 | 74.01 | 72191 |
| BruteForce | 70.65 | 60.21 | 202 | 69.83 | 69.44 | 69.64 | 99.3 | 41.23 | 58.26 | 2736 |
| Spoofing | 89.98 | 87.05 | 6955 | 90.15 | 89.63 | 89.89 | 87.19 | 86.52 | 86.85 | 99248 |
| Mirai | 99.98 | 99.77 | 38210 | 99.98 | 99.99 | 99.99 | 99.87 | 99.69 | 99.78 | 539803 |

#### Ma trận Nhầm lẫn Benchmark Chính thức trên Toàn bộ `9.560.672` Mẫu Test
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

#### Ma trận Nhầm lẫn Có Trọng số Làm tròn 2 Chữ số Thập phân (`Floating-point matrix rounded to 2 decimals`)
- **XGBoost (`confusion_matrix_xgboost_weighted.csv`, tổng = `9,560,671.99`):**

| Unnamed: 0 | Benign | DDoS | DoS | Recon | BruteForce | Spoofing | Mirai |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Benign | 209666.61 | 0.0 | 0.0 | 6715.74 | 368.07 | 6302.29 | 0.0 |
| DDoS | 0.0 | 6966673.13 | 1583.42 | 706.48 | 0.0 | 141.64 | 186.96 |
| DoS | 34.07 | 276.72 | 1658837.86 | 34.11 | 0.0 | 0.0 | 34.24 |
| Recon | 3588.37 | 0.0 | 0.0 | 66062.74 | 163.0 | 2637.72 | 0.0 |
| BruteForce | 180.1 | 0.0 | 0.0 | 475.3 | 1930.22 | 213.97 | 0.0 |
| Spoofing | 5135.22 | 0.0 | 0.0 | 4642.84 | 322.25 | 87304.11 | 0.0 |
| Mirai | 0.0 | 0.0 | 0.0 | 11.55 | 0.0 | 12.36 | 536430.9 |

- **Random Forest (`confusion_matrix_rf_weighted.csv`, tổng = `9,560,672.00`):**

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

## 5. DIỄN GIẢI PSI VÀ BẢNG TAXONOMY 46 ĐẶC TRƯNG 5 NHÓM (14 / 8 / 14 / 8 / 2)

### 5.1. Phân tách Chuẩn xác 46 Đặc trưng thành 5 Nhóm (`taxonomy_reconciliation_v3_v4_v5.csv`) — Trạng thái: `VERIFIED`
Giữ đúng 46 trường và thứ tự `1..46` trong `xgboost_original_manifest.json`, 46 đặc trưng được phân loại thành 5 nhóm (`14 + 8 + 14 + 8 + 2 = 46`):
1. **`Direct_Protocol_Flag` (14 trường):** Các chỉ báo giao thức và cờ TCP nhị phân trực tiếp (`Protocol_Type`, 7 cờ `*_flag_number`, và `TCP, UDP, ARP, ICMP, IPv, LLC`). Không tuyên bố 14 hay 22 trường này đã chứng minh tương đương 100% với mã nguồn DPKT gốc chưa công bố của CICIoT2023.
2. **`Service_Port_Heuristic` (8 trường):** `HTTP, HTTPS, DNS, Telnet, SMTP, SSH, IRC, DHCP` — mô tả rõ là **`service-port heuristic`** dựa trên cổng trong `SERVICE_PORTS`, chưa có phân tích tầng ứng dụng L7 thực sự.
3. **`Approximated` (14 trường):** Các đặc trưng phụ thuộc cửa sổ tổng hợp (`Header_Length, Rate, Srate, Drate, ack_count, syn_count, fin_count, urg_count, rst_count, Tot_sum, Number, Covariance, Variance, Weight`).
4. **`Transformed` (8 trường):** Các thống kê tóm tắt và chuyển đổi đơn vị (`flow_duration, Min, Max, AVG, Std, IAT, Magnitue, Radius`).
5. **`Unverified` (2 trường):** `Duration` (pos 4) và `Tot_size` (pos 39) — giữ trạng thái **`NOT VERIFIED`** đối với công thức DPKT gốc.

| Category_V5_1 | V3_Count | V4_V5_Count_Combined_Direct | V5_1_Count | Features_Included | Methodological_Justification |
| --- | --- | --- | --- | --- | --- |
| Direct_Protocol_Flag | 19 | 22 | 14 | Protocol_Type (pos 3); fin/syn/rst/psh/ack/ece/cwr_flag_number (pos 8..14); TCP, UDP, ARP, ICMP, IPv, LLC (pos 27, 28, 30, 31, 32, 33) | Separated the 14 direct L2/L3/L4 protocol and binary TCP flag indicators from the 8 port-based service heuristics. Clarified that even direct protocol/flag definitions are verified against standard RFC/header semantics rather than unreleased upstream DPKT source code, and noted the live_sensor.py LLC=True discrepancy. |
| Service_Port_Heuristic | 8 | 0 | 8 | HTTP, HTTPS, DNS, Telnet, SMTP, SSH, IRC, DHCP (pos 20..26, 29) | Split out from V4/V5's 22 Direct fields into a dedicated 8-feature Service_Port_Heuristic category because FlowAccumulator sets these flags strictly by checking port membership in SERVICE_PORTS without L4 protocol or L7 payload analysis (proven by UDP/80 setting HTTP=1.0 and SYN scan port 22 setting SSH=1.0). |
| Approximated | 9 | 14 | 14 | Header_Length, Rate, Srate, Drate, ack_count, syn_count, fin_count, urg_count, rst_count, Tot_sum, Number, Covariance, Variance, Weight | 14 features whose values depend on the aggregation window (accumulated over full bidirectional 5-tuple flow lifetime in MAA vs fixed-size packet windows in CICIoT2023). |
| Transformed | 8 | 8 | 8 | flow_duration, Min, Max, AVG, Std, IAT, Magnitue, Radius | 8 summary statistics and unit conversions with explicit mathematical formulas. |
| Unverified | 2 | 2 | 2 | Duration (pos 4, TTL), Tot_size (pos 39) | 2 features whose upstream CICIoT2023 DPKT extraction code is not available in the repository to verify why Duration represents TTL and Tot_size behaves as mean packet size. |

### 5.2. Bảng Taxonomy Đầy đủ 46 Đặc trưng (`feature_taxonomy_46.csv`)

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

### 5.3. Phân tích Phân phối 11 Đặc trưng Trọng yếu và Quy ước KS / PSI (`feature_distribution_comparison.csv`)
- **Trọng số:** Chỉ có `CICIoT2023 Weighted Median` và `CICIoT2023 Weighted IQR` sử dụng trọng số kích thước tệp.
- **KS và PSI không trọng số:** `KS Statistic`, `KS p-value` và `PSI` là phép tính không trọng số trên **`file-balanced reservoir sample`** (`67,500` dòng), không đại diện chính xác tuyệt đối cho toàn bộ phân phối dữ liệu gốc; ngưỡng `PSI >= 0.25` chỉ là quy tắc kinh nghiệm phân mức độ dịch chuyển thực nghiệm (*heuristic rule-of-thumb*), không phải kiểm định ý nghĩa thống kê.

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

## 6. DIỄN GIẢI VALIDATION VÀ ĐÁNH GIÁ CUỐI CÙNG TRÊN HOLDOUT (`Final Holdout Evaluation Using Pre-Specified Thresholds on 34 file-level held-out files`)

### 6.1. Quan hệ Bao hàm Giữa Validation Reservoir (`405.000` mẫu) và Full-Stream Validation (`8.052.938` dòng) — Trạng thái: `VERIFIED`
Trong thiết kế chia tách cấp độ tệp (**108 tệp Sub-Train**, **27 tệp Validation**, **34 tệp Holdout**; tổng cộng 169 tệp CSV), vai trò của từng tập được chuẩn hóa thống nhất giữa báo cáo và `confidence_tuning_summary.json` như sau:
1. **Validation Reservoir (`405,000` mẫu lấy từ 27 tệp Validation):** Dùng để lựa chọn cấu hình siêu tham số thực nghiệm (`Candidate_2_Selected_Experimental_Config`, tên nội bộ cũ trong script/log là `Candidate_2_Selected_Production_Config`) và lựa chọn ngưỡng ban đầu (`0.80`) trên điểm số `maximum predicted class probability`.
2. **Full-Stream Validation (`8,052,938` dòng của chính 27 tệp Validation đó):** Dùng để **kiểm tra toàn bộ dữ liệu trên cùng Validation split (*full-split check on the same Validation split*)**. Vì `405,000` mẫu Reservoir được rút ra từ chính `8,052,938` dòng này, hai tập có **quan hệ bao hàm (*subset/inclusion relationship*), không độc lập thống kê với nhau**.
3. **Full-Stream Holdout (`9,560,672` dòng trên `34 file-level held-out files`):** Dùng cho **`Final Holdout Evaluation Using Pre-Specified Thresholds on 34 file-level held-out files`** (*Đánh giá cuối cùng trên 34 tệp Holdout tách riêng ở cấp độ tệp với các ngưỡng đã định trước*):
   - Ngưỡng mục tiêu **`0.80`** đã được khóa trên tập Validation trước khi thực hiện đánh giá trên tập Holdout (`Benign FPR = 0.8086%`).
   - Các ngưỡng tham chiếu trong bảng Holdout (`0.0` Pure Argmax và `0.70` mốc mặc định cũ của thiết kế hệ thống) chỉ dùng để đối chiếu đường cơ sở (*reference baseline comparison*).
   - Tuyệt đối **không điều chỉnh hay chọn lại ngưỡng dựa trên kết quả của tập Holdout**, và **không chuyển giao ngưỡng `0.80` sang mô hình `xgboost_original.ubj`**.

#### Bảng So sánh 3 Cấu hình Ứng viên trên Validation Reservoir `405.000` Mẫu (`hyperparameter_validation_search.csv`)

| Candidate_Name | n_estimators | max_depth | learning_rate | SubTrain_Fit_Seconds | Val_Unweighted_Accuracy (%) | Val_Unweighted_Weighted_F1 (%) | Val_Unweighted_Macro_F1 (%) | Val_Unweighted_Benign_FPR (%) | Val_FileSizeWeighted_Accuracy (%) | Val_FileSizeWeighted_Macro_F1 (%) | Val_FileSizeWeighted_Benign_FPR (%) | Selection_Status | Selection_Scope_Note |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Candidate_1_Shallow | 200 | 6 | 0.1 | 30.28 | 99.5677 | 99.5716 | 90.677 | 7.2974 | 99.5684 | 90.7786 | 7.3046 | Rejected on Validation | Evaluated and compared on 405,000-row Validation Reservoir (27 files x 15,000 rows/file) after training on 308,144 Sub-Train rows (108 files). |
| Candidate_2_Selected_Experimental_Config | 300 | 10 | 0.1 | 60.59 | 99.6005 | 99.604 | 91.0733 | 6.6074 | 99.5993 | 91.1072 | 6.6911 | SELECTED (Highest Validation Macro F1 & Accuracy) | Evaluated and compared on 405,000-row Validation Reservoir (27 files x 15,000 rows/file) after training on 308,144 Sub-Train rows (108 files). |
| Candidate_3_Conservative_LR | 300 | 8 | 0.05 | 57.32 | 99.5812 | 99.5849 | 90.9928 | 7.0047 | 99.5803 | 91.053 | 7.0647 | Rejected on Validation | Evaluated and compared on 405,000-row Validation Reservoir (27 files x 15,000 rows/file) after training on 308,144 Sub-Train rows (108 files). |

#### Bảng Kiểm tra Toàn bộ Dữ liệu trên Cùng Validation Split `8.052.938` Dòng (`validation_threshold_tuning_full_8052938.csv`)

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

#### Bảng Đánh giá Cuối cùng trên 34 Tệp Holdout Tách riêng ở Cấp độ Tệp — `Final Holdout Evaluation Using Pre-Specified Thresholds on 34 file-level held-out files` (`holdout_test_verification_full_9560672.csv`)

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

## 7. CÁC GIỚI HẠN HỌC THUẬT VÀ ĐE DỌA ĐẾN HIỆU LỰC KẾT LUẬN (ACADEMIC LIMITATIONS & THREATS TO VALIDITY)

1. **Giới hạn của việc chia dữ liệu theo cấp độ tệp (*File-level Split Limitation*):**
   > Việc chia dữ liệu theo cấp độ tệp (file-level split) bảo đảm không có tệp dữ liệu trùng lặp giữa Sub-Train, Validation và Holdout. Tuy nhiên, do chưa có metadata đầy đủ về session, device và scenario, nghiên cứu chưa thể chứng minh hoàn toàn tính độc lập của dữ liệu ở cấp phiên mạng, thiết bị và kịch bản. Vì vậy, kết quả Holdout được diễn giải là đánh giá trên các tệp chưa sử dụng trong huấn luyện và validation, không mặc nhiên khẳng định độc lập thống kê tuyệt đối.
2. **Sự mất cân bằng lớp rất lớn trong tập Holdout (`97,65%` Attack vs `2,35%` Benign):** Tập Holdout (`9,560,672` dòng trên `34 file-level held-out files`) gồm `9,335,954` mẫu Attack (`97.6496%`) và `224,718` mẫu Benign (`2.3504%`).
3. **Ảnh hưởng của tỷ lệ lớp nền (*Base-rate effect*) lên `Binary Attack Precision = 99,98%`:** Do Attack chiếm `97.65%`, ngay cả khi không lọc ngưỡng (`Pure Argmax`, `Benign FPR = 6.3840%`) thì `Binary Attack Precision` đã đạt `99.846%`. Vì vậy, hiệu quả thực sự của ngưỡng khóa `0.80` phải được đánh giá qua mức giảm **`Benign FPR` từ `6.3840%` xuống `0.8086%`**.
4. **Tỷ trọng rất nhỏ của lớp thiểu số `BruteForce` (`0,0286%` Holdout — Trạng thái: `PARTIALLY VERIFIED`):** Lớp `BruteForce` chỉ có `2,736 / 9,560,672` mẫu (`0.0286%`). Dù XGBoost đạt `F1 = 69.64%` (so với `58.26%` của RF baseline), cỡ mẫu nhỏ và sự nhạy cảm với cờ dịch vụ `SSH = 1.0` khiến lớp này giữ nguyên trạng thái `PARTIALLY VERIFIED`.
5. **Giới hạn khi so sánh với Random Forest Baseline:** Random Forest (`n_estimators=100, max_depth=15, seed=42`) là một cấu hình baseline cụ thể, chưa chứng minh ưu thế tổng quát của XGBoost trước mọi cấu hình Random Forest.
6. **Bản chất tổng hợp của kịch bản `Simulated SSH Banner Exchange`:** Đây là kịch bản trao đổi chuỗi banner tổng hợp bằng Scapy nằm ngoài 7 nhãn mục tiêu huấn luyện, **không phải là phiên SSH hợp lệ hoàn chỉnh hay phiên đăng nhập thực tế**, và báo cáo **không khẳng định lớp `Benign` của CICIoT2023 có 0% SSH** (do chưa có bảng phân rã `SSH = 1` theo từng nhãn lớp).
7. **Mô hình là Bộ phân loại tập đóng (*Closed-set Classifier*) — Chưa chứng minh OOD Detection:** Mô hình bắt buộc gán xác suất vào 7 lớp đã biết, chưa có cơ chế phát hiện lớp chưa biết/ngoại lai (*Unknown / OOD Detection*), và thực nghiệm Scapy không phải là bằng chứng chứng minh OOD Detection.
8. **Tính đại diện giới hạn của 144 luồng Scapy (và 5 luồng UDP/80) và profile lặp lại của 25 luồng ICMP:** Lưu lượng tổng hợp Scapy chỉ dùng để kiểm tra có kiểm soát logic gom luồng và trích xuất đặc trưng trong lab, không đại diện cho toàn bộ lưu lượng Web/SSH thực tế; riêng 25 luồng ICMP có cùng một vector 46 đặc trưng trong mỗi phiên bản V4/V5 do địa chỉ IP không nằm trong 46 đặc trưng.
9. **Không có bằng chứng bắt gói trực tiếp trên card mạng vật lý (*Live-NIC Capture*) — Trạng thái: `NOT VERIFIED`.**
10. **Không có bằng chứng xác thực SSH thực tế trên Cowrie Honeypot trong Thực nghiệm 2 — Trạng thái: `NOT VERIFIED`.**
11. **Khác biệt của trường `LLC` trong `live_sensor.py` và phạm vi ngưỡng `0.80`:** Dòng 165 của `live_sensor.py` vẫn gán cứng `is_llc = True` (`1.0`), khác với phép kiểm tra thực tế `LLC in pkt` của khung Ethernet II (`0.0`). Ngưỡng `0.80` chỉ dành riêng cho `xgboost_subtrain_108files.ubj`, không chuyển giao sang `xgboost_original.ubj`.

---

## 8. SOURCE PROVENANCE (`9 Python + 2 JSON = 11 Entries`) VÀ PHẠM VI TÁI LẬP (`source_and_environment_provenance.json`)

### 8.1. Thông tin Git, Phiên bản Môi trường và Phân loại Chính xác 11 Mục trong `maa_source_files_sha256.csv`
- **Trạng thái xác minh Source Provenance:**
  + **`VERIFIED`:** Provenance metadata, Git commit (`1000533e24907079afeb8ac2463ea31f70231264`), environment versions và SHA-256 manifest (`maa_source_files_sha256.csv`, `ciciot2023_raw_169_files_sha256.csv`) đã được ghi nhận đầy đủ; tệp `lab_144_flows_features_v4.csv` và 2 tệp JSON metadata được đóng gói trực tiếp trong gói bằng chứng.
  + **`PARTIALLY VERIFIED`:** Khả năng tái lập độc lập từ riêng gói ZIP do 9 tệp mã nguồn Python (`included_in_standalone_zip = false`) và 169 tệp CSV dữ liệu thô `CICIoT2023` (`13.754 GB`) không được đóng gói bên trong tệp ZIP; báo cáo không tuyên bố xác minh lại nội dung byte-level của các tệp nằm ngoài gói ZIP.
- **Git Commit SHA (`HEAD`):** `1000533e24907079afeb8ac2463ea31f70231264` (Nhánh: `main`)
- **Trạng thái Git Working-Tree:** `working_tree_clean = False` (`25` mục untracked/bằng chứng kiểm toán được liệt kê trong `source_and_environment_provenance.json`).
- **Phiên bản phần mềm:** Python `3.11.15 (main, Jun 11 2026, 04:59:07) [MSC v.1944 64 bit (AMD64)]` | XGBoost `3.2.0` | Scikit-learn `1.9.0` | Scapy `2.7.0` | NumPy `2.4.6` | Pandas `3.0.5`.
- **Phân loại chính xác 11 mục trong `maa_source_files_sha256.csv` và `source_and_environment_provenance.json`:**
  + **`9 Python source files` (`entry_type = Python_Source_File`):** `cleaner.py`, `labels.py`, `loader.py`, `sampler.py`, `evaluate.py`, `train.py`, `features.py`, `flow_features.py`, `live_sensor.py`.
  + **`2 JSON metadata/artifact files` (`entry_type = JSON_Metadata_Artifact`):** `part_01_AI_ML/artifacts/manifest.json` và `part_01_AI_ML/report/run_metadata.json`.
  + **Tổng cộng:** **`9 Python source files + 2 JSON metadata/artifact files = 11 entries`**.

| repository_relative_path | entry_type | size_bytes | sha256 | included_in_standalone_zip |
| --- | --- | --- | --- | --- |
| part_01_AI_ML/src/data/cleaner.py | Python_Source_File | 2840 | 5c7336113893a3ebd2f23bb419734ac213dd9222cdd144d9375ebb9540c7ef03 | False |
| part_01_AI_ML/src/data/labels.py | Python_Source_File | 2452 | d54cb78e8152a2a8b4456ee78dccc63423f9ab4302a93d0ef9cc37907be429e1 | False |
| part_01_AI_ML/src/data/loader.py | Python_Source_File | 2014 | 00b9b59b9051f7edba58d13cfa79d1312959c852ab2ccfbc1e9f83e1a8534306 | False |
| part_01_AI_ML/src/data/sampler.py | Python_Source_File | 2904 | 916cea06c7160777b3ad8a2934a1c13b648c4ff299ab63262efad9bb67e237e0 | False |
| part_01_AI_ML/src/models/evaluate.py | Python_Source_File | 5033 | 4deb979885a18af44711a339c4e52501bddf28bb49879ff92b4a9da634270482 | False |
| part_01_AI_ML/src/models/train.py | Python_Source_File | 8578 | eab818fc2b61fb0f8d5c3ba5219c427eaa510d5c011b55aa6088dae6c60680b1 | False |
| part_01_AI_ML/artifacts/manifest.json | JSON_Metadata_Artifact | 1198 | fa46aad46d48bdcb08e6a2233d54fb224def0ca3cad7302ecaee3489b6627d2d | True |
| part_01_AI_ML/report/run_metadata.json | JSON_Metadata_Artifact | 14161 | 97f53d0e9d35a743af40a1c5a1cd2117cfe16348076d6fe34cdf14d8fb55f6dc | True |
| part_05_IDS_ML_DETECTION/ids_bridge/features.py | Python_Source_File | 1617 | b82a25ee13aeb50d69f7fd26138fdecca941afcdf442b6811039c1374d0dd96d | False |
| part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py | Python_Source_File | 10088 | 170446a5b7b850ed6cf7f8fd0c595520d5398370f06359be1f43d399860ab64b | False |
| part_05_IDS_ML_DETECTION/ids_bridge/live_sensor.py | Python_Source_File | 12285 | 66d655f714aec02728c2c230c9af75e58b3bb5ff56b39c29959141c77942526d | False |

### 8.2. Phụ thuộc Đầu vào V4 (`lab_144_flows_features_v4.csv`) và Truy nguyên 169 Tệp Dữ liệu Gốc `CICIoT2023`
- **Tệp đầu vào V4 cho Header_Length Ablation:** `lab_144_flows_features_v4.csv` (`54,413` bytes, SHA-256: `0c28088acc5f1bf8dc238d5ddcbadb4df8e846f6ec5032d275dc98caf0ca02c5`, `bundled_in_v5_1_1a = true`, `bundled_in_v5_1_1b = true`) được đóng gói trực tiếp trong thư mục bàn giao.
- **Mã băm SHA-256 của 169 tệp CSV dữ liệu gốc `CICIoT2023`:** Lưu đầy đủ tại `ciciot2023_raw_169_files_sha256.csv` (`169` tệp, tổng dung lượng `13,754,161,509` bytes, mã băm chỉ mục tổng hợp: `aaba015e1f375de4828f143545dd9e858efcd1bf08b832f753025593c5f886da`).

---

## 9. DANH MỤC TỆP BẰNG CHỨNG TRONG V5.1.1B VÀ MANIFEST SHA-256 (`ARTIFACTS_MANIFEST_SHA256.csv`)

Bảng dưới đây liệt kê toàn bộ **`79` tệp bằng chứng dữ liệu, mô hình, PCAP, biểu đồ, mã nguồn và nhật ký** trong thư mục `thesis_additional_evidence/xgboost_teacher_feedback_v5_1_1b/`. Mã băm SHA-256 của toàn bộ **`80` tệp** (bao gồm cả chính tệp báo cáo `REPORT_XGBOOST_TEACHER_FEEDBACK.md` này sau khi ghi xong) được lưu trữ và kiểm chứng 100% trong **`ARTIFACTS_MANIFEST_SHA256.csv`**.

| RelativePath | SizeBytes | SHA256 |
| --- | --- | --- |
| binary_features_comparison.csv | 2648 | 0b9e30abd00e9b1c5c8937c0fd0ef5d34793ce9ade54508b8aad9bed599f6e55 |
| build_v5_1.py | 38317 | b5cb8527f8a92f5fbef113c6afc243407efa04fdf0e40915482f3e612b11a3d8 |
| build_v5_1_1a.py | 50044 | 42aec693e7a83c0a07ab35da40125a1363af37f410440613d83952081cb2023d |
| build_v5_1_1b.py | 62814 | e4a2bd60030412b0b463752a25318215d2a190f305f19e4d5b6c2418ec27ae61 |
| ciciot2023_fullbody_sampling_manifest.csv | 35062 | 521b8968db6a01a8e2689aea6cec54e242e82a9ad43ba774df0c2a0cc49bba06 |
| ciciot2023_raw_169_files_sha256.csv | 36492 | d64589c674463cf7f2b739de023fd61280ccce671b1214d47016664d591b4c41 |
| comparison_barchart.png | 112454 | 9c1cc77a4efce9cf09b6e3cc938a11e27cfc208331e63f5514f4e559217ab17b |
| comparison_metrics.json | 26200 | 26a18889736908d1dc3dca9a4f4f4a1afdcc4136a6aa217929f3e273f76e5262 |
| confidence_threshold_tradeoff.png | 133151 | 6e2e36e3ec3d8584c6d6b76d9b0a71c0f45f92f9513494c09a098f30bacbcd24 |
| confidence_tuning_summary.json | 6050 | 1277ab2908f22c0cbdfe794f080ac77c187e97cd7d8a4e58c5d01311be8f412b |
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
| generate_report_and_manifest_v5_1.py | 45672 | b021514962e7bbd98c00282ee30558ce9310bba099c3d78bbf5f3ccdb789791d |
| header_length_ablation_icmp_25flows.csv | 15554 | afcd13dd18ac9668bbfe147a60e98c5ef4f4e5ecba502bae2153bd955a88d575 |
| holdout_sampling_manifest.csv | 10019 | 5268a584ef71f953709f5c11c3cb9a643abf723686e2bac9cc05d9b59cfe81e2 |
| holdout_test_verification.csv | 471 | 87cbb2b226f111c5dc3d8fb4c2c6b9bc8f6884569912a5eb06b71429088a2226 |
| holdout_test_verification_full_9560672.csv | 547 | 922b3b889a2fac8221bc49c33de8f35d20fc3b00c7d6dbc3ac66e4989a3fd972 |
| holdout_test_verification_weighted.csv | 508 | c09055f807051431a0e7cc69480c810def347c7c428352afd79b95b7b492aaaa |
| hyperparameter_validation_search.csv | 1165 | 1dccec39021a64749d23125aed7c45a794fbd01321291cdc740b455d22c99716 |
| lab_144_flows_features.csv | 62837 | 661890531da6004907275d28bb07266dd0f991992d78ad04b29fd9d2e9db53fc |
| lab_144_flows_features_v4.csv | 54413 | 0c28088acc5f1bf8dc238d5ddcbadb4df8e846f6ec5032d275dc98caf0ca02c5 |
| lab_controlled_traffic.pcap | 201139 | 59d3482c3ef5a3afe6090999944d3e4a1340cf9d35bbbdc35c6ce4d1b52d9096 |
| llc_and_header_sensitivity_audit.csv | 19090 | f430637dbcb39070d911dbd870d588af0745b8c37110386f2d3147cb6cdc0f63 |
| llc_sensitivity_audit.csv | 13971 | edd35cb20bf6c7c2f07212544788d8c12a00bee34803d61f78b1813b3004cc78 |
| maa_source_files_sha256.csv | 1581 | f7488821256bff2954531ddd14b51f1cb19aa61d7827431ca6e29658635ab071 |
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
| source_and_environment_provenance.json | 7536 | f53d210062dcb3a4705100ce341de55b6cde8fb836ee8a6c2233b3203fb9f260 |
| split_holdout_34_files.txt | 1970 | 2bb4a5d20cf5aadbed4e5e129a3863f6750c23fdf0718439ab15c08dce3a1d66 |
| split_subtrain_108_files.txt | 6262 | 96d964fdc86ce138095f475c73163fbc257e40adb11df6c225103f67e832adaa |
| split_validation_27_files.txt | 1564 | 3076df7e5ff65b783e1c8b6c90c056c878bf388ae31db3137c4f206e7e53d2e3 |
| taxonomy_reconciliation_v3_v4_v5.csv | 1727 | ba81bd94b855dde284de3dcfb1509395e6cc2ee3f95ce0a97dbeb3da8fd1fb18 |
| teacher_feedback_v5_1_checklist.csv | 7105 | 1c7bfd8c1eeb21eefbb8393ab06946cf3bb6ecca54eadb168db3d78cc8b40887 |
| test_files_list.txt | 1970 | 2bb4a5d20cf5aadbed4e5e129a3863f6750c23fdf0718439ab15c08dce3a1d66 |
| test_sampling_manifest.csv | 9994 | 2d4d21c82ae5cb7916d8f879bb385bf763e8805c53e3daa93594bee46319d2c2 |
| train_files_list.txt | 7828 | 24064b773b02a7638fd30742fb9c28cd383ff378a757b9840349019380b9dd71 |
| udp_port80_heuristic_audit.csv | 19833 | 30560c95944df09ffaa04035e6b0a1afa14e0c562e9f40e977e7772c3af10ac9 |
| udp_port80_test_traffic.pcap | 6116 | c9f5123400d73fafa64f39cfc30665890663eaf2fb68a23cf94493546cbb44cd |
| validation_sampling_manifest.csv | 7938 | 89afd7b2124c47cb4b8d01220c4de631165ca5a6b26b6ae2e6f284bfea59f7c0 |
| validation_threshold_tuning.csv | 1257 | 4f48665c0b77ca165e673bbd78ab7682bd3fd054ea6fa9120204e28e5f690f80 |
| validation_threshold_tuning_full_8052938.csv | 1534 | 4f8493df71c5aa1492e553977aa26e45b29070ac39610d14280ab7ad65833ca7 |
| validation_threshold_tuning_weighted.csv | 1390 | 3b165259776fc83ab4dc85ccb669a748982d272cf47c784cffd25dbf988406f8 |
| validation_vs_holdout_comparison.csv | 1241 | 589be5c55edb1226ca8d60ba1e827bd88fdd638e43716bd9b1da036bc179e7e0 |
| weighted_metrics_class_order_validation.log | 3585 | 9db8922cecf1f6aa3ccefb3d792c37cde9c17e6c3c6bacf8ef0316ef45e208fd |
| weighted_metrics_reconciliation_v5_1.csv | 2334 | 269441882a7c217049a98f1e76735dc33e87b9f024bf2ea758ad640a869c97ae |
| weighted_vs_unweighted_vs_full_test_comparison.csv | 1333 | 0c1b1e5a2f6f920a42c54c08cbae0885d74935f126e4af5688303843e3bb2f50 |
| xgboost_inference_144_flows.csv | 27616 | 166045ed589dddbf1aa2280afea135c7450c333e11fb999f5f7b9585bbceef4c |
| xgboost_original.ubj | 25788428 | 18d3ebbe66d1abf869f3a5d8d88b02955e7a437b73f460e3fa67b6ac2e30595c |
| xgboost_original_manifest.json | 1198 | fa46aad46d48bdcb08e6a2233d54fb224def0ca3cad7302ecaee3489b6627d2d |
| xgboost_original_run_metadata.json | 14161 | 97f53d0e9d35a743af40a1c5a1cd2117cfe16348076d6fe34cdf14d8fb55f6dc |
| xgboost_retrained_identical.ubj | 25700349 | 4f3abff7ccefad0bc34e7d2e7daeb2ea6230d70983114cf603fd0c11d05c1b15 |
| xgboost_subtrain_108files.ubj | 21655610 | b4a0637b84844377eb361c52b4c3e0ce2566627812faafd2fa905066002709f1 |
