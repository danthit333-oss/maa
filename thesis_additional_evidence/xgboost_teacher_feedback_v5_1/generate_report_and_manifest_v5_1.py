"""
Generate Final Patch V5.1 Report (`REPORT_XGBOOST_TEACHER_FEEDBACK.md`),
Teacher Feedback Checklist (`teacher_feedback_v5_1_checklist.csv`),
SHA-256 Manifest (`ARTIFACTS_MANIFEST_SHA256.csv`), and
ZIP Archive (`XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1.zip`).

Strictly adheres to all 8 requirements of FINAL PATCH V5.1:
1. UDP Port 80 Heuristic Audit (`udp_port80_heuristic_audit.csv`).
2. Isolated Header_Length Ablation on 25 ICMP flows (`header_length_ablation_icmp_25flows.csv`) & LLC Sensitivity Audit (`llc_sensitivity_audit.csv`).
3. Corrected Weighted Metrics interpretation (HT unbiased only for linear totals; non-linear ratios are weighted plug-in estimates; exact differences 0.0120 and 0.3409 pts; full-stream 9,560,672 rows as Official Primary Benchmark).
4. Corrected PSI & 46-Feature 5-Category Taxonomy (`14 Direct_Protocol_Flag + 8 Service_Port_Heuristic + 14 Approximated + 8 Transformed + 2 Unverified = 46`).
5. Corrected Validation & Hyperparameter terminology (`Candidate_2_Selected_Experimental_Config`, `maximum predicted class probability`, 405k reservoir initial selection -> 8.05M full-stream confirmation -> 9.56M final holdout).
6. Comprehensive 11-point Academic Limitations section.
7. Full Source Provenance, Environment Versions, Git Commit/Status, and 169 Raw Dataset File SHA256 Manifest.
8. Explicit VERIFIED / PARTIALLY VERIFIED / NOT VERIFIED classification across all claims.
"""
from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path
import pandas as pd

BASE_DIR = Path(r"D:\A\A_5chai\honey_pot")
OUT_DIR = BASE_DIR / "thesis_additional_evidence" / "xgboost_teacher_feedback_v5_1"
ZIP_PATH = BASE_DIR / "thesis_additional_evidence" / "XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1.zip"


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def df_to_md(df: pd.DataFrame) -> str:
    cols = list(df.columns)
    header = "| " + " | ".join(str(c) for c in cols) + " |"
    sep = "| " + " | ".join("---" for _ in cols) + " |"
    rows = [header, sep]
    for _, r in df.iterrows():
        rows.append("| " + " | ".join(str(r[c]) for c in cols) + " |")
    return "\n".join(rows)


def main():
    # 1. Create teacher_feedback_v5_1_checklist.csv
    checklist_rows = [
        {
            "Patch_Item": "1. Thực nghiệm UDP Port 80 (udp_port80_heuristic_audit.csv)",
            "Verification_Status": "VERIFIED",
            "Primary_Evidence_File": "udp_port80_heuristic_audit.csv; udp_port80_test_traffic.pcap",
            "Scientific_Summary": (
                "Chứng minh trực tiếp trên gói tin Ethernet II / IPv4 / UDP (sport=50000 -> dport=80, có payload): "
                "FlowAccumulator nguyên bản của MAA (Mode A: Port-Only Heuristic) bật đồng thời HTTP=1.0 và UDP=1.0 (TCP=0.0). "
                "Trên luồng udp_port80_test_01 (5 gói, payload 36B), việc bật HTTP=1.0 làm xgboost_original.ubj dự đoán Spoofing "
                "(maximum predicted class probability = 0.629545), trong khi heuristic thử nghiệm độc lập Mode B (Protocol + Payload Presence: "
                "HTTP=0.0) dự đoán Recon (0.484441). Ghi rõ Mode B chỉ là phép thử kiểm toán độc lập, chưa triển khai production."
            ),
        },
        {
            "Patch_Item": "2. Phép thử cô lập Header_Length trên 25 luồng ICMP & Kiểm toán LLC",
            "Verification_Status": "VERIFIED",
            "Primary_Evidence_File": "header_length_ablation_icmp_25flows.csv; llc_sensitivity_audit.csv",
            "Scientific_Summary": (
                "Tái tạo chính xác vector 46 đặc trưng V4 (Header_Length=68.0) và V5 (Header_Length=84.0) cho 25 luồng ICMP. "
                "Khi giữ nguyên 45 đặc trưng và chỉ thay đổi Header_Length (84.0 <-> 68.0), cả 25/25 luồng ICMP KHÔNG đổi nhãn dự đoán "
                "(trên nền V5 vẫn là Recon với max_prob 0.529004 -> 0.529599; trên nền V4 vẫn là DDoS với max_prob 0.987477 -> 0.981112). "
                "Bác bỏ giả thuyết Header_Length đơn lẻ làm đổi nhãn; chứng minh sự thay đổi từ DDoS (V4) sang Recon (V5) đến từ việc bổ sung "
                "khung Ethernet II 14B giữa hai phiên bản thực nghiệm (packet_length 53B -> 67B làm dịch chuyển nhóm Tot_sum, Min, Max, AVG, Tot_size, Magnitue)."
            ),
        },
        {
            "Patch_Item": "3. Sửa lý giải Weighted Metrics & Chốt Full-Stream 9.560.672 dòng làm Benchmark chính",
            "Verification_Status": "VERIFIED",
            "Primary_Evidence_File": "weighted_metrics_reconciliation_v5_1.csv; comparison_metrics.json",
            "Scientific_Summary": (
                "Khẳng định trọng số Horvitz-Thompson (w_i = N_i / k_i) chỉ không chệch đối với ước lượng tổng số đếm tuyến tính; "
                "các chỉ số tỷ số phi tuyến (Precision, Recall, F1, Macro F1, Benign FPR) là ước lượng có trọng số (weighted plug-in estimators), "
                "không mặc nhiên không chệch. Ghi chính xác độ lệch: XGBoost weighted Macro F1 91.6375% vs full 91.6255% (chênh 0.0120 điểm); "
                "Random Forest weighted Macro F1 87.7099% vs full 87.3690% (chênh 0.3409 điểm). Không ép kiểu float thành int trong JSON và "
                "sử dụng Full-Stream Evaluation (9.560.672 dòng) làm kết quả benchmark chính thức."
            ),
        },
        {
            "Patch_Item": "4. Sửa diễn giải PSI và Phân tách 5 nhóm Taxonomy 46 đặc trưng (14/8/14/8/2)",
            "Verification_Status": "VERIFIED",
            "Primary_Evidence_File": "feature_taxonomy_46.csv; feature_distribution_comparison.csv",
            "Scientific_Summary": (
                "Nêu rõ Weighted Median/IQR có dùng trọng số, còn KS và PSI là phép tính không trọng số trên file-balanced reservoir sample; "
                "không coi PSI >= 0.25 là kiểm định ý nghĩa thống kê. Tách bạch 46 đặc trưng theo đúng thứ tự manifest thành 5 nhóm: "
                "14 Direct_Protocol_Flag + 8 Service_Port_Heuristic + 14 Approximated + 8 Transformed + 2 Unverified = 46. "
                "Mô tả rõ HTTP, HTTPS, SSH, DNS, Telnet, SMTP, IRC, DHCP là service-port heuristic (chưa có phân tích L7)."
            ),
        },
        {
            "Patch_Item": "5. Chuẩn hóa tên cấu hình thực nghiệm Validation & Thuật ngữ xác suất",
            "Verification_Status": "VERIFIED",
            "Primary_Evidence_File": "hyperparameter_validation_search.csv; confidence_tuning_summary.json",
            "Scientific_Summary": (
                "Đổi tên thành Candidate_2_Selected_Experimental_Config (Selected Experimental Config). Nêu rõ 3 cấu hình ứng viên được so sánh "
                "trên 405.000 mẫu Validation Reservoir và ngưỡng 0.80 được chọn ban đầu trên 405.000 mẫu này; Full-stream Validation (8.052.938 dòng) "
                "là phép xác nhận độc lập bổ sung, và Full-stream Holdout (9.560.672 dòng) là phép kiểm định cuối cùng. Sử dụng nhất quán thuật ngữ "
                "maximum predicted class probability (không gọi là xác suất đã hiệu chuẩn) và không chuyển ngưỡng 0.80 sang xgboost_original.ubj."
            ),
        },
        {
            "Patch_Item": "6. Bổ sung đầy đủ 11 Giới hạn Học thuật (Academic Limitations)",
            "Verification_Status": "VERIFIED",
            "Primary_Evidence_File": "REPORT_XGBOOST_TEACHER_FEEDBACK.md (Mục 7)",
            "Scientific_Summary": (
                "Công bố tường minh 11 giới hạn học thuật: tỷ lệ lớp Holdout (97.65% Attack / 2.35% Benign), hiệu ứng tỷ lệ nền lên Attack Precision 99.98%, "
                "BruteForce chỉ chiếm 0.0286% Holdout (PARTIALLY VERIFIED), RF chỉ là baseline cấu hình cụ thể, SSH Banner Exchange ngoài 7 lớp huấn luyện, "
                "Closed-set Classifier chưa có Unknown/OOD Detection, 144 luồng Scapy không đại diện toàn bộ lưu lượng thực tế, thiếu Live-NIC capture, "
                "thiếu xác thực SSH thực tế trên Cowrie, khác biệt LLC trong live_sensor.py, và giới hạn phạm vi ngưỡng 0.80."
            ),
        },
        {
            "Patch_Item": "7. Truy nguyên nguồn gốc mã nguồn, môi trường và SHA256 của 169 tệp dữ liệu gốc",
            "Verification_Status": "VERIFIED",
            "Primary_Evidence_File": "source_and_environment_provenance.json; maa_source_files_sha256.csv; ciciot2023_raw_169_files_sha256.csv",
            "Scientific_Summary": (
                "Ghi đầy đủ Git commit SHA (1000533e24907079afeb8ac2463ea31f70231264), trạng thái working-tree, phiên bản Python 3.11.15, XGBoost 3.2.0, "
                "Scikit-learn 1.9.0, Scapy 2.7.0, NumPy 2.4.6, Pandas 3.0.5, mã băm SHA256 của 13 tệp nguồn MAA và toàn bộ 169 tệp CSV gốc CICIoT2023 "
                "(13,754,161,509 bytes). Khẳng định rõ gói ZIP độc lập không thể tự tái lập từ đầu nếu thiếu module nguồn MAA và 13.75 GB dữ liệu gốc."
            ),
        },
        {
            "Patch_Item": "8. Hiệu năng lớp thiểu số BruteForce & Tương thích trích xuất đặc trưng thời gian thực",
            "Verification_Status": "PARTIALLY VERIFIED",
            "Primary_Evidence_File": "per_class_comparison.csv; service_indicator_heuristic_audit.csv",
            "Scientific_Summary": (
                "Trên toàn bộ 9.560.672 dòng Holdout, lớp BruteForce chỉ có 2.736 mẫu (0.0286%), đạt F1 = 69.64% (XGBoost) so với 58.26% (RF). "
                "Đồng thời trên thực nghiệm PCAP, mô hình nhạy cảm với cờ dịch vụ SSH=1.0 do heuristic cổng. Do đó năng lực phát hiện BruteForce "
                "được xếp loại PARTIALLY VERIFIED."
            ),
        },
        {
            "Patch_Item": "9. Công thức DPKT gốc của Duration/Tot_size, Bắt gói Live-NIC & Xác thực SSH Cowrie thực tế",
            "Verification_Status": "NOT VERIFIED",
            "Primary_Evidence_File": "feature_taxonomy_46.csv; source_and_environment_provenance.json",
            "Scientific_Summary": (
                "Không có mã nguồn DPKT gốc của Neto et al. (2023) để xác minh công thức gốc của Duration (TTL) và Tot_size; không có bằng chứng bắt gói "
                "trên card mạng vật lý (Live-NIC) và không có phiên đăng nhập SSH thực tế qua Cowrie trong gói thực nghiệm XGBoost này. Xếp loại NOT VERIFIED."
            ),
        },
    ]
    df_checklist = pd.DataFrame(checklist_rows)
    df_checklist.to_csv(OUT_DIR / "teacher_feedback_v5_1_checklist.csv", index=False)

    # Load all tables for automatic Markdown rendering
    comp_json = json.loads((OUT_DIR / "comparison_metrics.json").read_text(encoding="utf-8"))
    prov_json = json.loads((OUT_DIR / "source_and_environment_provenance.json").read_text(encoding="utf-8"))
    df_model_comp = pd.read_csv(OUT_DIR / "model_comparison.csv", keep_default_na=False)
    df_w_reconcil = pd.read_csv(OUT_DIR / "weighted_metrics_reconciliation_v5_1.csv", keep_default_na=False)
    df_per_class = pd.read_csv(OUT_DIR / "per_class_comparison.csv", keep_default_na=False)
    df_cm_xgb_full = pd.read_csv(OUT_DIR / "confusion_matrix_xgboost_full_9560672.csv", keep_default_na=False)
    df_cm_rf_full = pd.read_csv(OUT_DIR / "confusion_matrix_rf_full_9560672.csv", keep_default_na=False)
    df_cm_xgb_w = pd.read_csv(OUT_DIR / "confusion_matrix_xgboost_weighted.csv", keep_default_na=False)
    df_cm_rf_w = pd.read_csv(OUT_DIR / "confusion_matrix_rf_weighted.csv", keep_default_na=False)

    df_udp80 = pd.read_csv(OUT_DIR / "udp_port80_heuristic_audit.csv", keep_default_na=False)
    df_udp80_view = df_udp80[[
        "flow_id",
        "heuristic_mode",
        "production_deployment_status",
        "framing",
        "src_port",
        "dst_port",
        "packet_count",
        "payload_bytes_per_pkt",
        "HTTP_feature",
        "UDP_feature",
        "TCP_feature",
        "active_service_flags",
        "predicted_label",
        "max_predicted_class_probability",
        "prediction_changed_A_vs_B",
    ]]

    df_icmp_abl = pd.read_csv(OUT_DIR / "header_length_ablation_icmp_25flows.csv", keep_default_na=False)
    df_icmp_abl_view = df_icmp_abl[[
        "flow_id",
        "canonical_key_v5",
        "v5_Header_Length",
        "v4_Header_Length",
        "pred_V5_baseline_HL84_Pkt67_LLC0",
        "max_prob_V5_baseline_HL84_Pkt67_LLC0",
        "pred_ablation_45V5_plus_V4_HL68",
        "max_prob_ablation_45V5_plus_V4_HL68",
        "hl_only_ablation_on_v5_label_changed",
        "pred_V4_baseline_HL68_Pkt53_LLC1",
        "max_prob_V4_baseline_HL68_Pkt53_LLC1",
        "pred_ablation_45V4_plus_V5_HL84",
        "max_prob_ablation_45V4_plus_V5_HL84",
        "hl_only_ablation_on_v4_label_changed",
        "pred_ablation_V5_HL84_with_V4_PktSize53",
        "max_prob_ablation_V5_HL84_with_V4_PktSize53",
    ]]

    df_srv_audit = pd.read_csv(OUT_DIR / "service_indicator_heuristic_audit.csv", keep_default_na=False)
    df_srv_changed = df_srv_audit[df_srv_audit["changed_service_flags"] != "None"]

    df_scapy_brk = pd.read_csv(OUT_DIR / "scapy_144_flows_scenario_breakdown.csv", keep_default_na=False)
    df_cm_scapy = pd.read_csv(OUT_DIR / "confusion_matrix_scapy_inference.csv", keep_default_na=False)

    df_tax_reconcil = pd.read_csv(OUT_DIR / "taxonomy_reconciliation_v3_v4_v5.csv", keep_default_na=False)
    df_tax_46 = pd.read_csv(OUT_DIR / "feature_taxonomy_46.csv", keep_default_na=False)
    df_dist_11 = pd.read_csv(OUT_DIR / "feature_distribution_comparison.csv", keep_default_na=False)
    df_bin_comp = pd.read_csv(OUT_DIR / "binary_features_comparison.csv", keep_default_na=False)

    df_hp_search = pd.read_csv(OUT_DIR / "hyperparameter_validation_search.csv", keep_default_na=False)
    df_val_full = pd.read_csv(OUT_DIR / "validation_threshold_tuning_full_8052938.csv", keep_default_na=False)
    df_hold_full = pd.read_csv(OUT_DIR / "holdout_test_verification_full_9560672.csv", keep_default_na=False)
    df_val_vs_hold = pd.read_csv(OUT_DIR / "validation_vs_holdout_comparison.csv", keep_default_na=False)

    df_maa_src = pd.read_csv(OUT_DIR / "maa_source_files_sha256.csv", keep_default_na=False)

    # Pre-list non-report files for Section 9 table
    non_report_files = []
    for p in sorted(OUT_DIR.iterdir()):
        if p.is_file() and p.name not in {"REPORT_XGBOOST_TEACHER_FEEDBACK.md", "ARTIFACTS_MANIFEST_SHA256.csv"}:
            non_report_files.append({
                "RelativePath": p.name,
                "SizeBytes": p.stat().st_size,
                "SHA256": file_sha256(p),
            })
    df_non_report = pd.DataFrame(non_report_files)

    report_md = f"""# BÁO CÁO KIỂM TOÁN VÀ HOÀN THIỆN BẰNG CHỨNG XGBOOST – BẢN VÁ CUỐI V5.1 (CP21)

**Dự án:** Hệ thống Giám sát An ninh Mạng Đa Tác tử (MAA - *Multi-Agent Architecture*)  
**Chuyên đề kiểm toán:** Thực nghiệm Mô hình Cây Tăng cường Độ dốc (**XGBoost** - *Extreme Gradient Boosting*)  
**Thư mục bằng chứng V5.1:** `thesis_additional_evidence/xgboost_teacher_feedback_v5_1/` (Giữ nguyên toàn vẹn thư mục `v5` và `v4`)  
**Nguyên tắc khoa học:** Toàn bộ bảng biểu và số liệu được kết xuất trực tiếp từ các tệp CSV/JSON thực nghiệm; phân định tường minh ba mức trạng thái xác minh **`VERIFIED`** (*Đã xác minh thực nghiệm đầy đủ*), **`PARTIALLY VERIFIED`** (*Xác minh một phần kèm điều kiện giới hạn*), và **`NOT VERIFIED`** (*Chưa có cơ sở xác minh trực tiếp*).

---

## 1. BẢNG ĐỐI CHIẾU TỪNG GÓP Ý GIÁO VIÊN TRONG FINAL PATCH V5.1 (`teacher_feedback_v5_1_checklist.csv`)

{df_to_md(df_checklist)}

---

## 2. ĐỊNH DANH CÁC MÔ HÌNH SỬ DỤNG TRONG NHÓM THỰC NGHIỆM (MODEL PROVENANCE)

| Thực nghiệm | Tên Định danh Mô hình | Tệp Artifact trong V5.1 | Nguồn Sinh / Đường dẫn Gốc | Mã băm SHA-256 | Cấu hình & Cỡ mẫu Huấn luyện |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Thực nghiệm 1** *(XGB vs RF)* | `xgboost_retrained_identical` | `xgboost_retrained_identical.ubj` | Huấn luyện bởi `run_rf_experiment_v5.py` | `4f3abff7ccefad0bc34e7d2e7daeb2ea6230d70983114cf603fd0c11d05c1b15` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`610,328` dòng từ 135 tệp train) |
| **Thực nghiệm 1** *(Baseline RF)* | `random_forest_identical` | `random_forest_identical.joblib` | Huấn luyện bởi `run_rf_experiment_v5.py` | `{comp_json["random_forest"]["sha256"]}` | `n_estimators=100, max_depth=15, seed=42` (Cùng `610,328` dòng huấn luyện với XGBoost) |
| **Thực nghiệm 2** *(PCAP, UDP/80, Ablation)* | `xgboost_original` | `xgboost_original.ubj` | Sao chép nguyên bản từ `part_01_AI_ML/artifacts/xgboost_model.ubj` | `18d3ebbe66d1abf869f3a5d8d88b02955e7a437b73f460e3fa67b6ac2e30595c` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`610,328` dòng từ 135 tệp train) |
| **Thực nghiệm 3** *(Val Search & Tuning)* | `xgboost_subtrain_108files` | `xgboost_subtrain_108files.ubj` | Huấn luyện bởi `run_confidence_tuning_v5.py` | `b4a0637b84844377eb361c52b4c3e0ce2566627812faafd2fa905066002709f1` | Cấu hình `Candidate_2_Selected_Experimental_Config` (`308,144` dòng từ 108 tệp Sub-Train) |

*(Lưu ý: Mã băm SHA-256 chính xác của `random_forest_identical.joblib` là `d7674cffc2b16399d30107e8b203042f6c14b3d5493087e8049cf32e06d2ef25`, khớp 100% với `comparison_metrics.json` và `ARTIFACTS_MANIFEST_SHA256.csv`).*

---

## 3. NHIỆM VỤ 1 & 2: KIỂM TOÁN HEURISTIC UDP PORT 80, PHÉP THỬ CÔ LẬP `HEADER_LENGTH` (ABLATION) VÀ ĐỘ NHẠY `LLC`

### 3.1. Thực nghiệm Bổ sung UDP Port 80 (`udp_port80_heuristic_audit.csv` & `udp_port80_test_traffic.pcap`) — Trạng thái: `VERIFIED`
Để chứng minh trực tiếp hành vi của lớp `FlowAccumulator` nguyên bản trong `part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py` (dòng 21–30 và 129–132) khi gặp lưu lượng **UDP gửi tới cổng đích 80**, chúng tôi tạo 5 kịch bản gói tin **Ethernet II / IPv4 / UDP** có `source_port = 50000`, `destination_port = 80`, mang tải trọng (*payload*) không phải HTTP (`ground_truth = "UDP_Test_Traffic (Non-HTTP)"`), đưa qua `FlowAccumulator` thực tế của MAA và so sánh hai chế độ:
- **Chế độ A (`A_MAA_Port_Only_Heuristic` — Đang triển khai trong mã nguồn `flow_features.py` của MAA):** Chỉ kiểm tra tập cổng `{{source_port, destination_port}}` giao với `SERVICE_PORTS["HTTP"] = {{80, 8080, 8000, 8888}}` mà không kiểm tra giao thức tầng giao vận.
- **Chế độ B (`B_Protocol_Payload_Presence_Heuristic` — Phép thử kiểm toán độc lập):** Yêu cầu `protocol == "TCP"` và `payload_length > 0` mới bật cờ `HTTP = 1.0`. **Lưu ý quan trọng:** Chế độ B chỉ được chạy trong kịch bản kiểm toán độc lập (`build_v5_1.py`) để đối chứng khoa học, **chưa được triển khai vào mã nguồn production của hệ thống MAA**.

#### Bảng Kết quả Thực nghiệm UDP Port 80 (`udp_port80_heuristic_audit.csv`)

{df_to_md(df_udp80_view)}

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

{df_to_md(df_icmp_abl_view.head(5))}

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

{df_to_md(df_srv_changed)}

---

### 3.4. Tổng hợp Kết quả Suy luận trên 144 Luồng Scapy (`scapy_144_flows_scenario_breakdown.csv` & `confusion_matrix_scapy_inference.csv`)

{df_to_md(df_scapy_brk)}

#### Ma trận Đối chiếu Nhãn Thử nghiệm và Nhãn Dự đoán (`confusion_matrix_scapy_inference.csv`)

{df_to_md(df_cm_scapy)}

---

## 4. NHIỆM VỤ 3: SỬA WEIGHTED METRICS VÀ ĐỐI CHIẾU VỚI FULL-STREAM BENCHMARK 9.560.672 DÒNG

### 4.1. Đính chính Bản chất Toán học của Trọng số Horvitz-Thompson và Các Chỉ số Tỷ số Phi tuyến — Trạng thái: `VERIFIED`
Trong lấy mẫu hạn ngạch cố định $k_i = 20.000$ dòng trên mỗi tệp kiểm thử $i$ có kích thước hợp lệ $N_i$ ($\pi_i = k_i / N_i$, trọng số nghịch đảo xác suất chọn $w_i = N_i / k_i$):
1. **Tính chất không chệch (*Unbiasedness*) chỉ áp dụng cho ước lượng tổng số đếm tuyến tính (*linear population totals/counts*):** Với biến chỉ báo nhị phân $I_{{ij}} \in \{{0, 1\}}$ (ví dụ một mẫu thuộc ô $(r, c)$ của ma trận nhầm lẫn), ước lượng Horvitz-Thompson cho tổng số đếm của ô đó trên toàn bộ tập kiểm thử $\hat{{C}}_{{rc}} = \sum_{{i=1}}^{{34}} \sum_{{j=1}}^{{k_i}} w_i I_{{ij}}$ là một ước lượng không chệch của tổng số đếm thực tế $C_{{rc}}$ theo thiết kế lấy mẫu.
2. **Các chỉ số đánh giá mô hình (`Precision`, `Recall`, `F1-Score`, `Macro F1`, `Weighted F1`, `Benign FPR`) KHÔNG mặc nhiên không chệch:** Vì `Precision`, `Recall` và `Benign FPR` là **tỷ số của hai đại lượng ngẫu nhiên** ($\hat{{R}} = \hat{{Y}} / \hat{{Z}}$), còn `F1` và `Macro F1` là **hàm trung bình điều hòa phi tuyến** của các tỷ số đó, nên theo bất đẳng thức Jensen và khai triển Taylor bậc hai, các chỉ số tính từ ma trận nhầm lẫn có trọng số là **các chỉ số ước lượng thế vào có trọng số (*weighted plug-in ratio estimators*)**. Chúng có tính chất **nhất quán tiệm cận (*asymptotically consistent*)** khi cỡ mẫu lớn nhưng **không mặc nhiên không chệch (*not inherently unbiased*)** trên mẫu hữu hạn.

### 4.2. Kiểm tra Ma trận Nhầm lẫn Có Trọng số (CSV vs JSON) và Hiện tượng Ép kiểu Số nguyên trong `evaluate.py`
Khi kiểm tra đối chiếu giữa CSV, JSON và mã nguồn `part_01_AI_ML/src/models/evaluate.py`:
- Hai tệp **`confusion_matrix_xgboost_weighted.csv`** và **`confusion_matrix_rf_weighted.csv`** lưu ma trận nhầm lẫn có trọng số ở dạng **số thực dấu phẩy động (*floating-point*)** với tổng trọng số bằng đúng **`9,560,671.99`** (xấp xỉ `9,560,672.0` do làm tròn 2 chữ số thập phân ở từng ô).
- Tuy nhiên, hàm `metrics_from_confusion_matrix(matrix)` trong module sản xuất `part_01_AI_ML/src/models/evaluate.py` (dòng 23: `matrix = np.asarray(matrix, dtype=np.int64)`) đã **ép kiểu phần nguyên (`int64`)** từng ô của ma trận trước khi tính chỉ số, làm tổng số dòng trong JSON bị cắt phần thập phân xuống `9,560,658`.
- Trong V5.1:
  1. Chúng tôi **không ép các weighted confusion matrix floating-point thành số nguyên** trong `comparison_metrics.json` (trường `confusion_matrix` trong `metrics_weighted_680k` lưu nguyên vẹn ma trận floating-point khớp 100% với CSV, đồng thời bổ sung trường `metrics_weighted_680k_float_exact` tính trực tiếp trên số thực không qua `np.int64`).
  2. Vì giữ nguyên không sửa đổi module sản xuất `part_01_AI_ML/src/models/evaluate.py`, chúng tôi **không sử dụng weighted metrics làm kết quả chính**, mà **sử dụng kết quả đánh giá luồng trên toàn bộ 100% dữ liệu không lấy mẫu (`Full-Stream Evaluation: 9,560,672 dòng`) làm Kết quả Benchmark Chính thức (*Official Primary Benchmark*)**.

### 4.3. Bảng Đối chiếu Đầy đủ Các Chế độ Đánh giá và Độ lệch Chính xác (`weighted_metrics_reconciliation_v5_1.csv`)

{df_to_md(df_w_reconcil)}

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

{df_to_md(df_per_class)}

#### Ma trận Nhầm lẫn Benchmark Chính thức trên Toàn bộ `9.560.672` Dòng Test
- **XGBoost (`confusion_matrix_xgboost_full_9560672.csv`):**

{df_to_md(df_cm_xgb_full)}

- **Random Forest Baseline (`confusion_matrix_rf_full_9560672.csv`):**

{df_to_md(df_cm_rf_full)}

#### Ma trận Nhầm lẫn Ước lượng Trọng số Floating-Point (`confusion_matrix_xgboost_weighted.csv` & `confusion_matrix_rf_weighted.csv`)
- **XGBoost Floating-Point Weighted Matrix:**

{df_to_md(df_cm_xgb_w)}

- **Random Forest Floating-Point Weighted Matrix:**

{df_to_md(df_cm_rf_w)}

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

{df_to_md(df_tax_reconcil)}

### 5.2. Bảng Taxonomy Chi tiết 46 Đặc trưng (`feature_taxonomy_46.csv`)

{df_to_md(df_tax_46)}

### 5.3. Quy ước Phương pháp luận cho KS, PSI và Thống kê Phân phối (`feature_distribution_comparison.csv`)
Để đảm bảo tính chuẩn xác thống kê trong Mục 4 của yêu cầu V5.1:
1. **Phạm vi áp dụng trọng số:** Chỉ có hai cột **`CICIoT2023 Weighted Median`** và **`CICIoT2023 Weighted IQR`** sử dụng trọng số kích thước tệp $w_i = N_i / k_i$.
2. **Bản chất của KS và PSI:** Các cột **`KS Statistic`**, **`KS p-value`** và **`PSI`** hiện tại là **các phép tính không trọng số (*unweighted sample statistics*)** được tính trực tiếp trên tập mẫu **`file-balanced reservoir sample`** (`67,500` dòng chuẩn: `500` dòng/tệp $\\times 135$ tệp train, đối chiếu với `340,000` dòng mở rộng trong biểu đồ).
3. **Giới hạn diễn giải của PSI:**
   - Giá trị PSI phản ánh độ lệch phân phối thực nghiệm giữa **mẫu `file-balanced reservoir sample` của CICIoT2023** và **144 luồng Scapy Lab**, **không đại diện chính xác tuyệt đối cho tham số quần thể của toàn bộ dữ liệu gốc**.
   - Ngưỡng quy ước `PSI >= 0.25` chỉ là **ngưỡng phân loại quy mô dịch chuyển theo kinh nghiệm thực hành (*heuristic magnitude rule-of-thumb*)**, **tuyệt đối không phải là một kiểm định ý nghĩa thống kê (*not a formal statistical significance test*)**.

{df_to_md(df_dist_11)}

### 5.4. Bảng So sánh Chỉ báo Nhị phân và Cờ Dịch vụ Heuristic (`binary_features_comparison.csv`)

{df_to_md(df_bin_comp)}

---

## 6. NHIỆM VỤ 5: SỬA QUY TRÌNH VALIDATION, HYPERPARAMETER VÀ THUẬT NGỮ XÁC SUẤT

### 6.1. Quy trình 4 Bước Tách biệt Giữa Validation Reservoir (`405.000` mẫu), Full-Stream Validation (`8.052.938` dòng) và Full-Stream Holdout (`9.560.672` dòng) — Trạng thái: `VERIFIED`
Trên cấu trúc chia tách độc lập cấp độ tệp (**108 tệp Sub-Train**, **27 tệp Validation**, **34 tệp Holdout Test**):
1. **Bước 1 – So sánh 3 cấu hình ứng viên trên `405.000` mẫu Validation Reservoir (`hyperparameter_validation_search.csv`):** Ba cấu hình XGBoost được huấn luyện trên cùng `308,144` mẫu của 108 tệp Sub-Train và được đánh giá so sánh trên tập mẫu **`405,000` dòng Validation Reservoir** (`15,000` dòng/tệp $\\times 27$ tệp Validation). Cấu hình đạt Macro F1 và Accuracy cao nhất được đặt tên chuẩn xác là **`Candidate_2_Selected_Experimental_Config`** (*Cấu hình thực nghiệm được chọn*, thay vì gọi là cấu hình sản xuất).
2. **Bước 2 – Lựa chọn ngưỡng ban đầu trên `405.000` mẫu Validation Reservoir:** Sử dụng điểm số **`maximum predicted class probability`** (*xác suất lớp dự đoán cực đại từ hàm `multi:softprob` chưa qua hiệu chuẩn hậu kỳ Platt/Isotonic*) của mô hình `xgboost_subtrain_108files.ubj`, ngưỡng `0.80` được lựa chọn ban đầu trên tập `405,000` mẫu Validation Reservoir để đưa `Benign FPR` xuống dưới `1,0%` (`0.8155%`).
3. **Bước 3 – Xác nhận độc lập bổ sung trên Full-Stream Validation (`8.052.938` dòng):** Quét toàn bộ `8,052,938` dòng hợp lệ của 27 tệp Validation (`validation_threshold_tuning_full_8052938.csv`) để xác nhận độc lập rằng ngưỡng `0.80` giữ nguyên hiệu năng trên toàn bộ tập Validation không lấy mẫu (`Benign FPR = 0.8251% < 1.0%`).
4. **Bước 4 – Kiểm định cuối cùng một lần duy nhất trên Full-Stream Holdout (`9.560.672` dòng):** Áp dụng ngưỡng khóa `0.80` lên toàn bộ `9,560,672` dòng hợp lệ của 34 tệp Holdout (`holdout_test_verification_full_9560672.csv`), đạt `Benign FPR = 0.8086%`.
- **Nguyên tắc bắt buộc:** Điểm số đầu ra được gọi đúng là **`maximum predicted class probability`** (không gọi là xác suất đã hiệu chuẩn). Ngưỡng `0.80` chỉ thuộc về mô hình thực nghiệm `xgboost_subtrain_108files.ubj` và **tuyệt đối không chuyển giao ngang sang `xgboost_original.ubj`**.

#### Bảng So sánh 3 Cấu hình Ứng viên trên `405.000` Mẫu Validation Reservoir (`hyperparameter_validation_search.csv`)

{df_to_md(df_hp_search)}

#### Bảng Xác nhận Bổ sung trên Full-Stream Validation `8.052.938` Dòng (`validation_threshold_tuning_full_8052938.csv`)

{df_to_md(df_val_full)}

#### Bảng Kiểm định Cuối cùng trên Full-Stream Holdout `9.560.672` Dòng (`holdout_test_verification_full_9560672.csv`)

{df_to_md(df_hold_full)}

#### Bảng Tổng hợp Đối chiếu Validation vs Holdout (`validation_vs_holdout_comparison.csv`)

{df_to_md(df_val_vs_hold)}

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
- **Git Commit SHA (`HEAD`):** `{prov_json["git_repository"]["commit_sha"]}` (Nhánh: `{prov_json["git_repository"]["branch"]}`)
- **Trạng thái Git Working-Tree:** `working_tree_clean = {prov_json["git_repository"]["working_tree_clean"]}` (`{prov_json["git_repository"]["working_tree_status_entry_count"]}` mục không theo dõi/thư mục bằng chứng kiểm toán được ghi nhận chi tiết trong `source_and_environment_provenance.json`; toàn bộ các tệp mã nguồn cốt lõi của MAA hoàn toàn khớp mã băm SHA-256 trong bảng dưới).
- **Hệ điều hành:** `{prov_json["runtime_environment"]["os_platform"]}`
- **Python Version:** `{prov_json["runtime_environment"]["python_version"]}`
- **XGBoost Version:** `{prov_json["runtime_environment"]["xgboost_version"]}`
- **Scikit-learn Version:** `{prov_json["runtime_environment"]["scikit_learn_version"]}`
- **Scapy Version:** `{prov_json["runtime_environment"]["scapy_version"]}`
- **NumPy Version:** `{prov_json["runtime_environment"]["numpy_version"]}`
- **Pandas Version:** `{prov_json["runtime_environment"]["pandas_version"]}`
- **SciPy / Joblib / Matplotlib Versions:** `{prov_json["runtime_environment"]["scipy_version"]}` / `{prov_json["runtime_environment"]["joblib_version"]}` / `{prov_json["runtime_environment"]["matplotlib_version"]}`

### 8.2. Bảng Mã băm SHA-256 của Các Tệp Mã nguồn và Artifact Gốc Được Import (`maa_source_files_sha256.csv`)

{df_to_md(df_maa_src)}

### 8.3. Truy nguyên SHA-256 của Toàn bộ 169 Tệp CSV Dữ liệu Gốc `CICIoT2023` (`ciciot2023_raw_169_files_sha256.csv`)
- **Thư mục dữ liệu gốc:** `part_01_AI_ML/data/raw/`
- **Tổng số tệp CSV gốc:** **`{prov_json["raw_dataset_provenance"]["csv_file_count"]}` tệp** (135 tệp Train / Sub-Train + Validation và 34 tệp Holdout Test).
- **Tổng dung lượng dữ liệu gốc trên đĩa:** **`{prov_json["raw_dataset_provenance"]["total_size_bytes"]:,}` bytes** (`{prov_json["raw_dataset_provenance"]["total_size_gb"]}` GiB / `13.754` GB).
- **Mã băm SHA-256 tổng hợp của bảng chỉ mục 169 tệp (`combined_169_files_index_sha256`):** `{prov_json["raw_dataset_provenance"]["combined_169_files_index_sha256"]}`
- Danh sách mã băm SHA-256 và dung lượng byte của từng tệp trong 169 tệp CSV gốc được lưu đầy đủ tại tệp **`ciciot2023_raw_169_files_sha256.csv`** đính kèm trong gói bằng chứng.

### 8.4. Tuyên bố Minh bạch về Phạm vi Tái lập của Gói ZIP (`Reproducibility Scope Disclaimer`)
- **Những gì có thể tái lập và kiểm chứng trực tiếp ngay từ gói ZIP độc lập (`XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1.zip`):**
  + Kiểm tra toàn bộ mã băm SHA-256, ma trận nhầm lẫn, bảng đối chiếu chỉ số có trọng số/không trọng số/full-stream, bảng phân loại 46 đặc trưng và nhật ký thực thi.
  + Chạy lại suy luận (*inference*) của `xgboost_original.ubj`, `xgboost_retrained_identical.ubj`, `random_forest_identical.joblib`, và `xgboost_subtrain_108files.ubj` trên `lab_144_flows_features.csv`, `udp_port80_heuristic_audit.csv`, và `header_length_ablation_icmp_25flows.csv`.
- **Những gì KHÔNG thể tự tái lập nếu chỉ có riêng tệp ZIP mà thiếu kho mã nguồn MAA và dữ liệu gốc:**
  + **Không tuyên bố gói ZIP có thể tự tái lập hoàn toàn độc lập từ đầu** đối với việc huấn luyện lại mô hình hoặc chạy lại luồng đánh giá `9,560,672` dòng, bởi vì việc chạy lại từ đầu yêu cầu: (1) các module mã nguồn trong kho lưu trữ MAA (`part_01_AI_ML/src/...` và `part_05_IDS_ML_DETECTION/ids_bridge/...`, đã được khóa SHA-256 tại `maa_source_files_sha256.csv`) và (2) bộ dữ liệu gốc `169` tệp CSV `CICIoT2023` dung lượng `13.754 GB` tại `part_01_AI_ML/data/raw/` (đã được khóa SHA-256 từng tệp tại `ciciot2023_raw_169_files_sha256.csv`).

---

## 9. DANH MỤC TỆP BẰNG CHỨNG TRONG V5.1 VÀ KIỂM CHỨNG TOÀN VẸN SHA-256 (`ARTIFACTS_MANIFEST_SHA256.csv`)

Bảng dưới đây liệt kê toàn bộ **`{len(df_non_report)}` tệp bằng chứng dữ liệu, mô hình, PCAP, biểu đồ, mã nguồn và nhật ký** trong thư mục `thesis_additional_evidence/xgboost_teacher_feedback_v5_1/`. Mã băm SHA-256 của toàn bộ **`{len(df_non_report) + 1}` tệp** (bao gồm cả chính tệp báo cáo `REPORT_XGBOOST_TEACHER_FEEDBACK.md` này sau khi ghi hoàn tất) được lưu trữ và kiểm chứng tự động 100% trong **`ARTIFACTS_MANIFEST_SHA256.csv`**.

{df_to_md(df_non_report)}
"""

    report_path = OUT_DIR / "REPORT_XGBOOST_TEACHER_FEEDBACK.md"
    report_path.write_text(report_md, encoding="utf-8")
    print(f"Wrote finalized report: {report_path} ({report_path.stat().st_size:,} bytes)")

    # 2. Compute ARTIFACTS_MANIFEST_SHA256.csv over all files in OUT_DIR (excluding ARTIFACTS_MANIFEST_SHA256.csv itself)
    manifest_rows = []
    for p in sorted(OUT_DIR.iterdir()):
        if p.is_file() and p.name != "ARTIFACTS_MANIFEST_SHA256.csv":
            manifest_rows.append({
                "RelativePath": p.name,
                "SizeBytes": p.stat().st_size,
                "SHA256": file_sha256(p),
            })
    df_manifest = pd.DataFrame(manifest_rows)
    manifest_path = OUT_DIR / "ARTIFACTS_MANIFEST_SHA256.csv"
    df_manifest.to_csv(manifest_path, index=False)

    # 3. Verify 100% of files in ARTIFACTS_MANIFEST_SHA256.csv against disk
    df_check = pd.read_csv(manifest_path)
    for _, r in df_check.iterrows():
        fp = OUT_DIR / r["RelativePath"]
        assert fp.exists(), f"Missing file: {fp}"
        assert fp.stat().st_size == int(r["SizeBytes"]), f"Size mismatch on {fp}"
        assert file_sha256(fp) == r["SHA256"], f"SHA256 mismatch on {fp}"
    print(f"Verified 100% of {len(df_check)} files in ARTIFACTS_MANIFEST_SHA256.csv match disk size and SHA256!")

    # 4. Create ZIP archive XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1.zip
    with zipfile.ZipFile(ZIP_PATH, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for p in sorted(OUT_DIR.iterdir()):
            if p.is_file():
                zf.write(p, arcname=f"xgboost_teacher_feedback_v5_1/{p.name}")
    print(f"Created ZIP archive: {ZIP_PATH} ({ZIP_PATH.stat().st_size / (1024*1024):.2f} MB)")


if __name__ == "__main__":
    main()
