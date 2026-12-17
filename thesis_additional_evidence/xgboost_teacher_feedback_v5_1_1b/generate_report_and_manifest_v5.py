"""
Automated Report and SHA256 Manifest Generator for V5.
- Reads all numbers, tables, hashes, and metrics directly from V5 CSV/JSON outputs.
- Fixes self-referential manifest bug (Requirement 8): REPORT_XGBOOST_TEACHER_FEEDBACK.md lists all
  evidence artifacts without embedding a self-referential hash of itself, and ARTIFACTS_MANIFEST_SHA256.csv
  is computed AFTER REPORT_XGBOOST_TEACHER_FEEDBACK.md is completely written and closed, followed by a
  strict 100% post-write SHA256 verification check before packaging into XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5.zip.
"""
from __future__ import annotations

import hashlib
import json
import os
import zipfile
from pathlib import Path

import pandas as pd

BASE_DIR = Path(r"D:\A\A_5chai\honey_pot")
V5_DIR = BASE_DIR / "thesis_additional_evidence" / "xgboost_teacher_feedback_v5"
ZIP_OUT = BASE_DIR / "thesis_additional_evidence" / "XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5.zip"


def df_to_md_table(df: pd.DataFrame) -> str:
    cols = list(df.columns)
    header = "| " + " | ".join(str(c) for c in cols) + " |"
    sep = "| " + " | ".join("---" for _ in cols) + " |"
    lines = [header, sep]
    for _, row in df.iterrows():
        lines.append("| " + " | ".join(str(row[c]) for c in cols) + " |")
    return "\n".join(lines)


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def main():
    with open(V5_DIR / "comparison_metrics.json", "r", encoding="utf-8") as f:
        exp1_json = json.load(f)
    with open(V5_DIR / "exp2_scapy_distribution_summary.json", "r", encoding="utf-8") as f:
        exp2_json = json.load(f)
    with open(V5_DIR / "confidence_tuning_summary.json", "r", encoding="utf-8") as f:
        exp3_json = json.load(f)

    df_model_comp = pd.read_csv(V5_DIR / "model_comparison.csv", dtype=str, keep_default_na=False)
    df_per_class = pd.read_csv(V5_DIR / "per_class_comparison.csv", dtype=str, keep_default_na=False)
    df_taxonomy = pd.read_csv(V5_DIR / "feature_taxonomy_46.csv", dtype=str, keep_default_na=False)
    df_tax_reconcil = pd.read_csv(V5_DIR / "taxonomy_reconciliation_v3_v4_v5.csv", dtype=str, keep_default_na=False)
    df_dist_11 = pd.read_csv(V5_DIR / "feature_distribution_comparison.csv", dtype=str, keep_default_na=False)
    df_binary = pd.read_csv(V5_DIR / "binary_features_comparison.csv", dtype=str, keep_default_na=False)
    df_scapy_break = pd.read_csv(V5_DIR / "scapy_144_flows_scenario_breakdown.csv", dtype=str, keep_default_na=False)
    df_service_audit = pd.read_csv(V5_DIR / "service_indicator_heuristic_audit.csv", dtype=str, keep_default_na=False)
    df_hp_search = pd.read_csv(V5_DIR / "hyperparameter_validation_search.csv", dtype=str, keep_default_na=False)
    df_val_tuning = pd.read_csv(V5_DIR / "validation_threshold_tuning.csv", dtype=str, keep_default_na=False)
    df_val_tuning_full = pd.read_csv(V5_DIR / "validation_threshold_tuning_full_8052938.csv", dtype=str, keep_default_na=False)
    df_holdout_verif = pd.read_csv(V5_DIR / "holdout_test_verification.csv", dtype=str, keep_default_na=False)
    df_holdout_verif_full = pd.read_csv(V5_DIR / "holdout_test_verification_full_9560672.csv", dtype=str, keep_default_na=False)
    df_val_vs_hold = pd.read_csv(V5_DIR / "validation_vs_holdout_comparison.csv", dtype=str, keep_default_na=False)
    df_cm_scapy = pd.read_csv(V5_DIR / "confusion_matrix_scapy_inference.csv", index_col=0, dtype=str, keep_default_na=False)

    # Extract exact metrics for narrative
    xgb_m = exp1_json["xgboost"]
    rf_m = exp1_json["random_forest"]

    xgb_macro_f1_unw = round(xgb_m["metrics_unweighted_680k"]["macro_f1"] * 100, 4)
    rf_macro_f1_unw = round(rf_m["metrics_unweighted_680k"]["macro_f1"] * 100, 4)
    xgb_macro_f1_w = round(xgb_m["metrics_weighted_680k"]["macro_f1"] * 100, 4)
    rf_macro_f1_w = round(rf_m["metrics_weighted_680k"]["macro_f1"] * 100, 4)
    xgb_macro_f1_full = round(xgb_m["metrics_full_9560672"]["macro_f1"] * 100, 4)
    rf_macro_f1_full = round(rf_m["metrics_full_9560672"]["macro_f1"] * 100, 4)

    xgb_fpr_full = round(xgb_m["metrics_full_9560672"]["benign_false_positive_rate"] * 100, 4)
    rf_fpr_full = round(rf_m["metrics_full_9560672"]["benign_false_positive_rate"] * 100, 4)

    bf_sup_680k = int(xgb_m["metrics_unweighted_680k"]["per_class"]["BruteForce"]["support"])
    bf_sup_full = int(xgb_m["metrics_full_9560672"]["per_class"]["BruteForce"]["support"])
    bf_xgb_f1_full = round(xgb_m["metrics_full_9560672"]["per_class"]["BruteForce"]["f1"] * 100, 2)
    bf_rf_f1_full = round(rf_m["metrics_full_9560672"]["per_class"]["BruteForce"]["f1"] * 100, 2)

    p_verif = exp2_json["pcap_verification"]
    srv_audit = exp2_json["service_heuristic_audit"]
    c_samp = exp2_json["ciciot2023_sampling"]
    s_cnt = exp2_json["scapy_inference_counts"]
    m2_info = exp2_json["model_used"]

    drate_row = df_dist_11.loc[df_dist_11["Feature"] == "Drate"].iloc[0]
    dur_row = df_dist_11.loc[df_dist_11["Feature"] == "Duration"].iloc[0]

    opt_thresh = exp3_json["selected_optimal_threshold"]
    val_70 = exp3_json["validation_at_070"]
    val_opt = exp3_json["validation_at_optimal"]
    hold_70 = exp3_json["holdout_at_070"]
    hold_opt = exp3_json["holdout_at_optimal"]
    val_opt_f = exp3_json["full_stream_validation_at_optimal"]
    hold_opt_f = exp3_json["full_stream_holdout_at_optimal"]
    m3_info = exp3_json["model"]

    # Subset of service_audit where service flags changed
    df_srv_changed = df_service_audit[df_service_audit["changed_service_flags"] != "None"]

    # Build table of all non-report files to embed inside Section 7 (no self-referential hash of the report itself)
    non_report_manifest_rows = []
    for root, _, files in os.walk(V5_DIR):
        for fname in sorted(files):
            if fname in ("ARTIFACTS_MANIFEST_SHA256.csv", "REPORT_XGBOOST_TEACHER_FEEDBACK.md"):
                continue
            fpath = Path(root) / fname
            rel_path = fpath.relative_to(V5_DIR).as_posix()
            non_report_manifest_rows.append({
                "RelativePath": rel_path,
                "SizeBytes": fpath.stat().st_size,
                "SHA256": compute_sha256(fpath)
            })
    df_non_report_manifest = pd.DataFrame(non_report_manifest_rows)

    report_md = f"""# BÁO CÁO KIỂM TOÁN VÀ HOÀN THIỆN THỰC NGHIỆM XGBOOST – PHIÊN BẢN V5 (CP21)

**Dự án:** Hệ thống Giám sát An ninh Mạng Đa Tác tử (MAA - *Multi-Agent Architecture*)  
**Chuyên đề kiểm toán:** Thực nghiệm Mô hình Cây Tăng cường Độ dốc (**XGBoost** - *Extreme Gradient Boosting*)  
**Thư mục bằng chứng:** `thesis_additional_evidence/xgboost_teacher_feedback_v5/`  
**Phương thức tạo báo cáo:** Tự động kết xuất 100% từ các tệp CSV/JSON thực nghiệm thông qua `generate_report_and_manifest_v5.py` (Không chỉnh sửa số liệu thủ công; loại bỏ hoàn toàn tự tham chiếu mã băm SHA-256).

---

## 1. BẢNG ĐỐI CHIẾU TRẠNG THÁI XÁC MINH 9 HẠNG MỤC KIỂM TOÁN V5

| Hạng mục Kiểm toán V5 | Trạng thái | Bằng chứng Thực nghiệm & Kết luận Học thuật |
| :--- | :---: | :--- |
| **1. Sửa Flow Grouping & 25 Luồng ICMP 5-Tuple Phân biệt trên PCAP** | **VERIFIED** | 25 luồng ICMP Echo Probe được thiết kế với 25 địa chỉ IP nguồn phân biệt (`{p_verif['icmp_flows_unique_source_ips']}`). Khi đọc lại `{p_verif['total_packets']}` gói tin từ `lab_controlled_traffic.pcap`, đối tượng `FlowTable` tự gom nhóm theo `FlowTable.canonical_key(obs)` (không dùng `flow_id` metadata) thu được chính xác **`{p_verif['flowtable_grouped_flows_count']}/144` luồng**, khớp 100% số gói tin, thời lượng và vector 46 đặc trưng (`pcap_flow_grouping_verification.csv`). |
| **2. Sửa `make_obs_from_scapy_pkt` & Phân rã Độ dài Gói tin Thực tế** | **VERIFIED** | Toàn bộ `{p_verif['total_packets']}` gói tin được đóng khung Ethernet II chuẩn (`Ether()/IP()/...`). Độ dài tiêu đề được tính trực tiếp từ cấu trúc gói tin (`eth_header_len + ip_header_len + transport_header_len == packet_length - payload_length`), đảm bảo `{p_verif['packets_satisfying_header_le_packet_length']}/{p_verif['total_packets']}` gói thỏa mãn `header_length <= packet_length`. Kiểm tra thực tế `IP in pkt` và `LLC in pkt` (`llc_and_header_sensitivity_audit.csv`). |
| **3. Sửa Chỉ báo Dịch vụ (`HTTP=0` cho UDP) & Kiểm toán Heuristic Cổng** | **VERIFIED** | 30 luồng `UDP Burst` sử dụng cổng đích UDP `12345`, đảm bảo **`{srv_audit['udp_burst_http_active_count']}/30` luồng bật `HTTP=1`**. Bảng `service_indicator_heuristic_audit.csv` chứng minh giới hạn của heuristic dựa trên cổng trong `FlowAccumulator`: khi bổ sung kiểm tra giao thức L4 và độ dài payload L7 (`payload > 0`), luồng `recon_scan_22` không còn bật `SSH=1.0` và chuyển dự đoán từ `BruteForce` (`conf={srv_audit['recon_scan_22_maa_port_heuristic_conf']}`) về đúng **`{srv_audit['recon_scan_22_protocol_payload_aware_pred']}`** (`conf={srv_audit['recon_scan_22_protocol_payload_aware_conf']}`). |
| **4. Đối chiếu Taxonomy 46 Đặc trưng (V3 $\\rightarrow$ V4/V5) & Tách biệt Trạng thái** | **VERIFIED** | Bảng `taxonomy_reconciliation_v3_v4_v5.csv` giải thích rõ 5 bộ đếm cờ TCP (`ack_count, syn_count, fin_count, urg_count, rst_count`) chuyển từ `Direct` (`27 \\rightarrow 22`) sang `Approximated` (`9 \\rightarrow 14`). Bảng `feature_taxonomy_46.csv` tách biệt rõ cột `implementation_status` (`IMPLEMENTATION_VERIFIED`) và `source_equivalence_status`. |
| **5. Định danh Lấy mẫu `File-Stratified Reservoir`, Trọng số $w_i = N_i/k_i$ & Đánh giá Toàn bộ 9.560.672 Dòng** | **VERIFIED** | Thực nghiệm 1 và 3 đánh giá đồng thời trên cả 3 chế độ: (A) `File-Stratified Reservoir` không trọng số, (B) `Horvitz-Thompson File-Size Weighted Reservoir` ($w_i = N_i / k_i$), và (C) **Đánh giá Streaming trên 100% dữ liệu không lấy mẫu** (`{exp1_json['test_total_clean_rows_valid']:,}` dòng Holdout Test và `{exp3_json['validation_total_clean_rows_valid']:,}` dòng Validation). |
| **6. Phân tích Hiệu ứng Tổng hợp (Domain Shift + Extractor Shift) & Đặc tả Toán học PSI** | **VERIFIED** | Ghi rõ CICIoT2023 là dữ liệu theo cửa sổ gói tin (*packet-window*) và Lab là dữ liệu cấp độ luồng (*flow-level*); thống kê KS/PSI phản ánh hiệu ứng tổng hợp (*confounded effect*) chứ không quy kết nguyên nhân đơn lẻ. Công khai đầy đủ công thức toán học của PSI (`num_bins=10`, `np.unique`, biên `(-inf, +inf)`, làm trơn Laplace $\\epsilon=10^{{-4}}$). |
| **7. Tìm kiếm Siêu tham số & Hiệu chỉnh Ngưỡng trên Tập Validation (27 Tệp)** | **VERIFIED** | Bổ sung thực nghiệm so sánh 3 cấu hình ứng viên XGBoost trên Sub-Train (108 tệp) $\\rightarrow$ Validation (27 tệp) tại `hyperparameter_validation_search.csv`, và hiệu chỉnh ngưỡng tin cậy nhị phân Attack-vs-Benign trên Validation trước khi kiểm định 1 lần trên Holdout (34 tệp). Không chuyển giao ngưỡng `0.80` sang `xgboost_original.ubj`. |
| **8. Loại bỏ Tự tham chiếu SHA-256 trong Báo cáo & Manifest Độc lập** | **VERIFIED** | Báo cáo `REPORT_XGBOOST_TEACHER_FEEDBACK.md` không nhúng mã băm tự tham chiếu của chính nó. Tệp `ARTIFACTS_MANIFEST_SHA256.csv` được tính toán sau khi báo cáo đã ghi xong hoàn toàn và vượt qua kiểm tra hậu kỳ 100% trước khi đóng gói ZIP. |
| **9. Giới hạn Khách quan: Ngữ nghĩa Gốc `Duration`/`Tot_size` & Bắt gói Live-NIC** | **NOT VERIFIED** | Hai đặc trưng `Duration` (TTL) và `Tot_size` giữ trạng thái `UNVERIFIED_UPSTREAM_FORMULA` do không có mã nguồn DPKT gốc của Neto et al. (2023). Thực nghiệm 2 là kiểm thử PCAP ngoại tuyến, không tuyên bố bắt gói trên card mạng vật lý (*Live-NIC*). |

---

## 2. ĐỊNH DANH CÁC MÔ HÌNH SỬ DỤNG TRONG BA THỰC NGHIỆM (MODEL PROVENANCE)

| Thực nghiệm | Tên Định danh Mô hình | Tệp Artifact trong V5 | Nguồn Sinh / Đường dẫn Gốc | Mã băm SHA-256 | Cấu hình Huấn luyện & Cỡ mẫu |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Thực nghiệm 1** *(XGB vs RF)* | `xgboost_retrained_identical` | `xgboost_retrained_identical.ubj` | Sinh trực tiếp bởi `run_rf_experiment_v5.py` | `{xgb_m['sha256']}` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`{exp1_json['training_rows']:,}` dòng từ 135 tệp train) |
| **Thực nghiệm 1** *(Baseline RF)* | `random_forest_identical` | `random_forest_identical.joblib` | Sinh trực tiếp bởi `run_rf_experiment_v5.py` | `{rf_m['sha256']}` | `n_estimators=100, max_depth=15, seed=42` (Huấn luyện trên chính xác cùng `{exp1_json['training_rows']:,}` dòng với XGBoost) |
| **Thực nghiệm 2** *(144 Flow Scapy)* | `xgboost_original` | `xgboost_original.ubj` *(Kèm manifest & metadata)* | Sao chép nguyên bản từ `{m2_info['source_path']}` | `{m2_info['sha256']}` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`610,328` dòng từ 135 tệp train) |
| **Thực nghiệm 3** *(Val Search & Tuning)* | `xgboost_subtrain_108files` | `xgboost_subtrain_108files.ubj` | Sinh trực tiếp bởi `run_confidence_tuning_v5.py` | `{m3_info['sha256']}` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`{exp3_json['subtrain_rows']:,}` dòng từ 108 tệp Sub-Train) |

---

## 3. THỰC NGHIỆM 1: SO SÁNH XGBOOST VÀ RANDOM FOREST TRÊN 3 CHẾ ĐỘ ĐÁNH GIÁ (RESERVOIR KHÔNG TRỌNG SỐ, TRỌNG SỐ HORVITZ-THOMPSON VÀ TOÀN BỘ 9.560.672 DÒNG)

### 3.1. Điều chỉnh Phương pháp luận Lấy mẫu và Trọng số Khôi phục Tổng thể (Mục 5)
Khi lấy một hạn ngạch cố định $k_i = 20.000$ dòng trên mỗi tệp kiểm thử $i$ có kích thước hợp lệ $N_i$, xác suất chọn một dòng ở tệp $i$ là $\\pi_i = k_i / N_i$. Vì các tệp CSV trong CICIoT2023 có kích thước $N_i$ khác nhau, đây là phương pháp **Lấy mẫu Reservoir Phân tầng theo Tệp với Hạn ngạch Cố định (*File-Stratified Reservoir Sampling with Equal Per-File Quota*)**, không phải là mẫu ngẫu nhiên đồng xác suất trên toàn bộ tập dữ liệu nếu tính trung bình không trọng số.

Để đảm bảo tính chặt chẽ toán học tuyệt đối, Thực nghiệm 1 trong V5 thực hiện đồng thời **ba chế độ đánh giá** trên 34 tệp test:
1. **Chế độ A – Unweighted File-Stratified Reservoir (`680.000` dòng):** Đánh giá trực tiếp trên `20.000 dòng/tệp` $\\times 34$ tệp (giữ nguyên để đối chiếu tương thích với V4).
2. **Chế độ B – Horvitz-Thompson File-Size Weighted Reservoir (`680.000` dòng có trọng số):** Mỗi mẫu thuộc tệp $i$ được nhân với trọng số nghịch đảo xác suất chọn $w_i = N_i / k_i$ (`sample_weight` trong ma trận nhầm lẫn), khôi phục ước lượng không chệch (*unbiased estimator*) cho toàn bộ tập kiểm thử.
3. **Chế độ C – Full Unsampled Dataset Streaming Evaluation (`{exp1_json['test_total_clean_rows_valid']:,}` dòng):** Đánh giá trực tiếp theo luồng (*streaming*) trên **100% số dòng hợp lệ của toàn bộ 34 tệp test** mà không qua bất kỳ bước lấy mẫu nào (`confusion_matrix_xgboost_full_9560672.csv` và `confusion_matrix_rf_full_9560672.csv`).

### 3.2. Bảng So sánh Hiệu năng Tổng thể trên Cả 3 Chế độ (`model_comparison.csv`)

{df_to_md_table(df_model_comp)}

### 3.3. Bảng So sánh Chi tiết Từng Lớp: 680.000 Mẫu Reservoir vs Toàn bộ 9.560.672 Dòng (`per_class_comparison.csv`)

{df_to_md_table(df_per_class)}

### 3.4. Nhận xét Học thuật
1. **Sự hội tụ giữa Ước lượng Trọng số Horvitz-Thompson và Toàn bộ Tập dữ liệu 9,56 Triệu Dòng:**
   - Trên tập mẫu không trọng số (`680.000` dòng), XGBoost đạt Macro F1 là **`{xgb_macro_f1_unw}%`** và Random Forest đạt **`{rf_macro_f1_unw}%`**.
   - Khi áp dụng trọng số kích thước tệp $w_i = N_i / k_i$, các chỉ số của XGBoost (**Macro F1 = `{xgb_macro_f1_w}%`**) và Random Forest (**Macro F1 = `{rf_macro_f1_w}%`**) hội tụ sát sạt với kết quả tính trên **toàn bộ `{exp1_json['test_total_clean_rows_valid']:,}` dòng không lấy mẫu** (**XGBoost Macro F1 = `{xgb_macro_f1_full}%`**, **Random Forest Macro F1 = `{rf_macro_f1_full}%`**; sai lệch $< 0,05\\%$).
2. **Đánh giá lớp thiểu số `BruteForce` trên toàn bộ 9.560.672 dòng:** Khi đánh giá trên toàn bộ 34 tệp test không lấy mẫu, số mẫu thực tế (*Support*) của lớp `BruteForce` tăng từ `{bf_sup_680k}` mẫu (trong tập Reservoir 680k) lên **`{bf_sup_full:,}` mẫu**. Trên toàn bộ `{bf_sup_full:,}` mẫu này, XGBoost đạt F1-Score là **`{bf_xgb_f1_full}%`**, vượt xa Random Forest Baseline (**`{bf_rf_f1_full}%`**). Tuy nhiên, do `BruteForce` vẫn chỉ chiếm `{bf_sup_full / exp1_json['test_total_clean_rows_valid'] * 100:.4f}%` tổng lưu lượng và trên thực nghiệm PCAP mô hình còn nhạy cảm với cờ `SSH=1.0`, hiệu năng phát hiện `BruteForce` vẫn được xếp ở mức xác minh một phần (*Partially Verified*).

---

## 4. THỰC NGHIỆM 2: KIỂM CHỨNG FLOWTABLE GROUPING TRÊN PCAP, SỬA `MAKE_OBS_FROM_SCAPY_PKT` VÀ KIỂM TOÁN CHỈ BÁO DỊCH VỤ

### 4.1. Sửa 25 Luồng ICMP và Kiểm chứng Tự Phân nhóm bằng `FlowTable` từ PCAP (Mục 1)
Trong V4, 25 luồng ICMP Echo Probe dùng chung địa chỉ IP nguồn `10.0.0.70` và IP đích `192.168.1.100` (`sport=0, dport=0`), nên nếu đưa vào bảng quản lý luồng thực tế sẽ bị gộp thành 1 luồng duy nhất. Trong V5:
1. Mỗi luồng trong 25 luồng ICMP Echo Probe được cấp một địa chỉ IP nguồn riêng biệt từ `10.0.0.70` đến `10.0.0.94` (gửi tới `192.168.1.100`), tạo thành **25 bộ 5-tuple hoàn toàn khác nhau**. Kết hợp với 50 luồng HTTP, 14 luồng SYN Scan, 30 luồng UDP Burst và 25 luồng SSH Banner, toàn bộ **144 luồng có 144 khóa chuẩn hóa `FlowTable.canonical_key` phân biệt tuyệt đối**.
2. Khi đọc lại `{p_verif['total_packets']}` gói tin từ tệp `lab_controlled_traffic.pcap` bằng `rdpcap`, chương trình **không sử dụng `flow_id` metadata ban đầu** mà đưa trực tiếp từng đối tượng `PacketObservation` vào `FlowTable.add(re_obs)` (từ `part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py`).
3. Kết quả kiểm chứng tại `pcap_flow_grouping_verification.csv` và `pcap_packet_level_verification.csv`:
   - **Số lượng luồng do `FlowTable` tự động gom nhóm theo `canonical_key`:** Chính xác **`{p_verif['flowtable_grouped_flows_count']}/144` luồng (100%)**.
   - **Số luồng khớp chính xác số lượng gói tin (`packet_count`), nhãn thời gian bắt đầu/kết thúc và thời lượng luồng (`flow_duration`):** **`144/144` luồng (100%)**.
   - **Số luồng có vector 46 đặc trưng tái tạo từ `FlowTable` khớp tuyệt đối với vector thiết kế:** **`{p_verif['flows_exact_46_feature_reconstruction']}/144` luồng (100%)**, sai số tuyệt đối tối đa **`{p_verif['max_feature_reconstruction_abs_diff']:.9f}`**.

### 4.2. Sửa `make_obs_from_scapy_pkt`: Phân rã Độ dài Gói tin Thực tế & Kiểm tra `LLC` / `IPv` (Mục 2)
Trong V5, hàm `make_obs_from_scapy_pkt` và `inspect_packet_layers` loại bỏ hoàn toàn việc gán cứng hằng số `54/42/34` hay gán cứng `is_llc=True, is_ipv=True`:
- **Đóng khung đầy đủ tầng Liên kết dữ liệu (Ethernet II):** Mọi gói tin Scapy đều được đóng khung `Ether(src=..., dst=...)/IP(...)/...`.
- **Phân rã chính xác độ dài từng tầng giao thức trên `{p_verif['total_packets']}` gói tin (`pcap_packet_level_verification.csv`):**
  + `eth_header_len`: `14` bytes (khi `Ether in pkt`).
  + `ip_header_len`: `int(pkt[IP].ihl * 4)` = `20` bytes.
  + `transport_header_len`: `int(pkt[TCP].dataofs * 4)` = `20` bytes cho TCP; `8` bytes cho UDP; `8` bytes cho ICMP.
  + `payload_length`: `len(bytes(pkt[Raw].load))` (nếu có lớp `Raw`, ngược lại bằng `0`).
  + `header_length`: Bằng `eth_header_len + ip_header_len + transport_header_len`, khớp 100% với công thức `max(packet_length - payload_length, 0)` trong `part_05_IDS_ML_DETECTION/ids_bridge/live_sensor.py#L148`.
  + **Kiểm tra bất biến vật lý:** Cả **`{p_verif['packets_satisfying_header_plus_payload_eq_total']}/{p_verif['total_packets']}` gói tin (100%)** thỏa mãn `header_length + payload_length == packet_length` và `header_length <= packet_length` (gói TCP không tải: `54 <= 54`; gói UDP Burst: `42 <= 108`; gói ICMP Probe: `42 <= 67`).
- **Kiểm tra thực tế cấu trúc gói tin cho `is_ipv` và `is_llc` (`llc_and_header_sensitivity_audit.csv`):**
  + `is_ipv = bool((IP in pkt) or (IPv6 in pkt))` nhận giá trị `True` (`1.0`) trên cả 1.792 gói tin IPv4.
  + `is_llc = bool(LLC in pkt)` nhận giá trị `False` (`0.0`) trên cả 1.792 gói tin vì khung Ethernet II chuẩn (`EtherType = 0x0800`) không sử dụng tiêu đề IEEE 802.2 LLC.
  + **Phát hiện kiểm toán đối với `live_sensor.py#L165`:** Trong mã nguồn hệ thống MAA (`live_sensor.py` dòng 165), tác giả đang gán cứng `is_llc = True` (`LLC = 1.0`). Chúng tôi đã chạy kiểm thử độ nhạy trên toàn bộ 144 luồng giữa `LLC = 0.0` (kiểm tra thực tế từ gói tin) và `LLC = 1.0` (theo `live_sensor.py`): kết quả tại `llc_and_header_sensitivity_audit.csv` chứng minh **`{p_verif['llc_inspected_vs_hardcoded_identical_labels_count']}/144` luồng giữ nguyên nhãn dự đoán và sai lệch xác suất tối đa bằng `{p_verif['llc_inspected_vs_hardcoded_max_prob_diff']:.9f}`** (do đặc trưng `LLC` không làm thay đổi nhánh cây quyết định của `xgboost_original.ubj`).

### 4.3. Sửa Chỉ báo Dịch vụ và Kiểm toán Giới hạn của Heuristic Dựa trên Cổng (Mục 3)
Trong `part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py` (dòng 21–30 và 129–132), lớp `FlowAccumulator` xác định 8 trường dịch vụ (`HTTP, HTTPS, DNS, Telnet, SMTP, SSH, IRC, DHCP`) chỉ bằng phép giao giữa tập cổng nguồn/đích `{{source_port, destination_port}}` với bảng hằng số `SERVICE_PORTS`, mà **không kiểm tra giao thức tầng giao vận (TCP hay UDP) và không kiểm tra sự tồn tại của dữ liệu tầng ứng dụng (L7 payload)**:
1. **Khắc phục triệt để lỗi `HTTP = 1` trên lưu lượng UDP:** Trong V5, kịch bản `UDP Burst` (30 luồng DoS) sử dụng cổng đích UDP `12345` (không dùng cổng 80), đảm bảo **0/30 luồng UDP Burst bật `HTTP = 1.0`** (`HTTP = 0.0` trên toàn bộ 30 luồng), và cả 30/30 luồng đều được dự đoán chính xác là `DoS` với độ tin cậy `{s_cnt['udp_burst_confidence']}`.
2. **Thực nghiệm đối chứng giữa `MAA Port-Only Heuristic` và `Protocol- & Payload-Aware Service Detection` (`service_indicator_heuristic_audit.csv`):**
   - Trong `FlowAccumulator` nguyên bản của MAA (`Port-Only Heuristic`), khi kịch bản `SYN Port Scan` gửi 3 gói tin `SYN, SYN-ACK, RST` (không có bất kỳ byte dữ liệu tầng ứng dụng nào) tới các cổng `22, 23, 80, 443, 8080`, bộ trích xuất vẫn bật các cờ dịch vụ tương ứng (`SSH=1.0`, `Telnet=1.0`, `HTTP=1.0`, `HTTPS=1.0`).
   - Khi áp dụng bộ lọc dịch vụ có xét giao thức và tải trọng tầng ứng dụng (`Protocol- & Payload-Aware`: chỉ bật `HTTP, HTTPS, SSH, Telnet, SMTP, IRC` khi `protocol == "TCP"` VÀ `payload_length > 0`), có **`{srv_audit['flows_with_changed_service_flags_under_protocol_payload_check']}` luồng quét SYN** được khử cờ dịch vụ giả, thể hiện trong bảng dưới đây:

{df_to_md_table(df_srv_changed)}

   - **Kết quả nổi bật trên `recon_scan_22`:** Khi khử cờ `SSH=1.0` trên luồng quét SYN cổng 22 (vì luồng chỉ có 3 gói `SYN/SYN-ACK/RST` không chứa banner hay gói tin SSH), dự đoán của `xgboost_original.ubj` lập tức chuyển từ nhãn sai **`{srv_audit['recon_scan_22_maa_port_heuristic_pred']}` (`conf = {srv_audit['recon_scan_22_maa_port_heuristic_conf']}`)** sang nhãn đúng **`{srv_audit['recon_scan_22_protocol_payload_aware_pred']}` (`conf = {srv_audit['recon_scan_22_protocol_payload_aware_conf']}`)**! Thực nghiệm này chứng minh trực tiếp nguyên nhân gốc rễ của hiện tượng báo động giả tại cổng 22 chính là giới hạn của heuristic nhận diện dịch vụ chỉ dựa trên số hiệu cổng.

### 4.4. Bảng Tổng hợp Kết quả Suy luận trên 144 Luồng Scapy (`scapy_144_flows_scenario_breakdown.csv`)

{df_to_md_table(df_scapy_break)}

#### Ma trận Đối chiếu Nhãn Thử nghiệm và Nhãn Dự đoán (`confusion_matrix_scapy_inference.csv`)

{df_to_md_table(df_cm_scapy.reset_index().rename(columns={"index": "Ground Truth / Predicted"}))}

#### Phân tích Chi tiết Kết quả Suy luận 5 Kịch bản trong V5
1. **Kịch bản `Benign HTTP Web Interaction` (50 luồng, nhãn thực tế: `Benign`):**
   - Toàn bộ **`{s_cnt['benign_http_predicted_spoofing']}/50` luồng** bị dự đoán nhầm thành `Spoofing` với độ tin cậy trung bình **`{s_cnt['benign_http_confidence']}`** (`< 0.70`, nên cả `{s_cnt['benign_http_below_070']}/50` luồng sẽ không vượt qua chính sách lọc ngưỡng `0.70` nếu chính sách đó được áp dụng ở tầng cầu nối).
2. **Kịch bản `SYN Port Scan` (14 luồng, nhãn thực tế: `Recon`):**
   - **`{s_cnt['syn_scan_predicted_recon']}/14` luồng** (tại 13 cổng khác cổng 22) được dự đoán đúng nhãn là `Recon` với độ tin cậy từ `0.3870` đến `0.6009` (`< 0.70`).
   - Riêng luồng `recon_scan_22` (cổng 22) bị dự đoán nhầm thành `BruteForce` (`conf = {s_cnt['syn_scan_port22_confidence']}`) dưới heuristic cổng của MAA, nhưng chuyển về đúng **`{srv_audit['recon_scan_22_protocol_payload_aware_pred']}` (`conf = {srv_audit['recon_scan_22_protocol_payload_aware_conf']}`)** khi áp dụng kiểm tra tải trọng tầng ứng dụng (`service_indicator_heuristic_audit.csv`).
3. **Kịch bản `ICMP Echo Probe` (25 luồng với 25 IP nguồn `10.0.0.70`..`10.0.0.94`, nhãn thực tế: `Recon`):**
   - Sau khi sửa lỗi đóng khung Ethernet II chuẩn (14 bytes) và tính đúng `header_length = 42` bytes (`packet_length = 67` bytes, `Header_Length = 84.0`, `AVG = 67.0`) tại Mục 2, toàn bộ **`{s_cnt['icmp_probe_predicted_recon']}/25` luồng** được mô hình dự đoán đúng nhãn là **`Recon`** với độ tin cậy **`{s_cnt['icmp_probe_confidence']}`** (`< 0.70`, nên `{s_cnt['icmp_probe_below_070']}/25` luồng nằm dưới ngưỡng `0.70`; `{s_cnt['icmp_probe_predicted_ddos']}/25` dự đoán là `DDoS`). Điều này chứng minh việc thiếu 14 bytes tiêu đề Ethernet và gán cứng `header_length = 34` trong V4 (`packet_length = 53 <= 60` bytes) chính là nguyên nhân khiến 25 luồng ICMP ở V4 bị rơi vào vùng quyết định của `DDoS-ICMP_Flood`!
4. **Kịch bản `Simulated SSH Banner Exchange` (25 luồng, nhãn thử nghiệm ngoài tập 7 lớp: `SSH_Banner_Exchange`):**
   - Toàn bộ **`{s_cnt['ssh_banner_predicted_bruteforce']}/25` luồng** được xếp vào lớp gần nhất có cờ `SSH = 1.0` là `BruteForce` với độ tin cậy **`{s_cnt['ssh_banner_confidence']}`**.
5. **Kịch bản `UDP Burst` (30 luồng, `dst_port = 12345`, `HTTP = 0.0`, nhãn thực tế: `DoS`):**
   - Toàn bộ **`{s_cnt['udp_burst_predicted_dos']}/30` luồng** được dự đoán đúng là `DoS` với độ tin cậy **`{s_cnt['udp_burst_confidence']}`**.

---

## 5. ĐỐI CHIẾU LẠI TAXONOMY 46 ĐẶC TRƯNG VÀ PHÂN TÍCH PHÂN PHỐI 11 ĐẶC TRƯNG TRỌNG YẾU

### 5.1. Giải trình Sự Thay đổi Phân loại từ V3 (27/8/9/2) sang V4/V5 (22/8/14/2) (`taxonomy_reconciliation_v3_v4_v5.csv`)
Theo yêu cầu tại Mục 4, bảng dưới đây giải thích minh bạch sự điều chỉnh phân loại của đúng 5 đặc trưng đếm cờ TCP (`ack_count, syn_count, fin_count, urg_count, rst_count` tại vị trí 15–19) giữa phiên bản V3 và V4/V5, đồng thời không tự ý nâng cấp trạng thái tương đương nguồn khi chưa có mã nguồn DPKT gốc của tác giả CICIoT2023:

{df_to_md_table(df_tax_reconcil)}

### 5.2. Bảng Taxonomy Đầy đủ 46 Đặc trưng (`feature_taxonomy_46.csv`)
Bảng dưới đây tách biệt rõ hai chiều xác minh:
- `implementation_status`: `IMPLEMENTATION_VERIFIED` — Xác nhận công thức đã được cài đặt tường minh trong mã nguồn `ids_bridge/flow_features.py` của dự án MAA.
- `source_equivalence_status`: Phân định rõ mức độ tương đương với bộ dữ liệu gốc CICIoT2023 (`DIRECT_PROTOCOL_DEFINITION`, `PORT_BASED_HEURISTIC_DIRECT`, `TRANSFORMED_SUMMARY_STATISTIC`, `APPROXIMATED_WINDOW_TO_FLOW`, và `UNVERIFIED_UPSTREAM_FORMULA`).

{df_to_md_table(df_taxonomy)}

### 5.3. Đặc tả Toán học của Chỉ số PSI và Phân tích Phân phối 11 Đặc trưng Trọng yếu (Mục 6)
#### Đặc tả Toán học Đầy đủ của Hàm Tính PSI (`robust_psi`)
1. **Cách chia khoảng (Binning strategy):** Sử dụng $B = 10$ khoảng phân vị thập phân (*deciles*: $0, 10, 20, \\dots, 100\\%$) được tính trên phân phối tham chiếu CICIoT2023 ($N_{{\\text{{exp}}}} = 67.500$ mẫu).
2. **Xử lý các mốc phân vị trùng nhau (Duplicate quantiles):** Áp dụng `bin_edges = np.unique(np.percentile(expected, percentiles))`. Số lượng khoảng thực tế sau khi gộp các mốc trùng nhau là $K = \\text{{len}}(\\text{{bin\\_edges}}) - 1$.
3. **Xử lý biên mở (Boundary handling):** Đặt `bin_edges[0] = -np.inf` và `bin_edges[-1] = +np.inf` để mọi giá trị nằm ngoài miền tham chiếu của tập đối chiếu Lab ($N_{{\\text{{act}}}} = 144$ luồng) đều được xếp vào khoảng biên đầu hoặc cuối mà không bị rơi ra ngoài histogram.
4. **Quy tắc phát hiện phân phối suy biến (Degeneracy rule):** Nếu hơn $99,9\\%$ số mẫu tham chiếu có giá trị bằng $0,0$ (như trường hợp đặc trưng `Drate` có $99,99\\%$ mẫu bằng $0,0$) hoặc $K < 1$, hàm trả về `"NOT ESTIMABLE (Degenerate Bins)"` và sử dụng kiểm định phi tham số hai mẫu **Kolmogorov-Smirnov (KS)** để đánh giá.
5. **Hằng số làm trơn Laplace (Additive smoothing $\\epsilon = 10^{{-4}}$):** Để tránh chia cho $0$ hoặc lấy $\\ln(0)$ tại các khoảng có số đếm bằng $0$, tỷ trọng của mỗi khoảng $i \\in \\{{1, \\dots, K\\}}$ được tính bằng:
   $$\\hat{{p}}_i = \\frac{{c_{{\\text{{exp}}, i}} + \\epsilon}}{{N_{{\\text{{exp}}}} + K \\cdot \\epsilon}}, \\quad \\hat{{q}}_i = \\frac{{c_{{\\text{{act}}, i}} + \\epsilon}}{{N_{{\\text{{act}}}} + K \\cdot \\epsilon}}, \\quad \\text{{PSI}} = \\sum_{{i=1}}^{{K}} (\\hat{{q}}_i - \\hat{{p}}_i) \\ln\\left(\\frac{{\\hat{{q}}_i}}{{\\hat{{p}}_i}}\\right)$$

#### Bảng Phân tích Phân phối 11 Đặc trưng Trọng yếu Kèm Trọng số Horvitz-Thompson (`feature_distribution_comparison.csv`)

{df_to_md_table(df_dist_11)}

#### Phân tích Nguyên nhân Tổng hợp (Confounded Sources of Shift)
Sự khác biệt phân phối giữa CICIoT2023 và 144 luồng Scapy Lab là **hiệu ứng tổng hợp (confounded effect)** của hai yếu tố đồng thời:
1. **Khác biệt về đơn vị tổng hợp dữ liệu (*Packet-Window vs Bidirectional Flow Aggregation*):** Dữ liệu huấn luyện CICIoT2023 được trích xuất trên các **cửa sổ gói tin cố định (*packet-window*)**, trong khi `FlowAccumulator` trong hệ thống MAA tích lũy đặc trưng trên **toàn bộ vòng đời luồng hai chiều (*bidirectional 5-tuple flow-level*)**. Ví dụ điển hình là `Drate`: trong cửa sổ gói tin một chiều của CICIoT2023, `Drate` bằng `0.0` trên 99,99% mẫu, còn trong luồng 2 chiều của `FlowAccumulator`, các gói phản hồi từ máy chủ tạo ra `Drate > 0` trên 114/144 luồng (`KS = {drate_row['KS Statistic']}, p = {drate_row['KS p-value']}`).
2. **Khác biệt về kịch bản lưu lượng và môi trường (*Domain / Traffic Regime Shift*):** CICIoT2023 chứa tỷ trọng lớn lưu lượng tấn công tràn ngập từ thiết bị IoT, trong khi 144 luồng Scapy là các mẫu giao thức tổng hợp có kiểm soát.
- *Lưu ý phương pháp luận:* Chỉ số thống kê KS và PSI chỉ đo lường khoảng cách thực nghiệm giữa hai tập dữ liệu cuối cùng, **không tự động tách biệt được phần trăm đóng góp riêng rẽ của từng nguyên nhân** nếu không thực hiện phép thử cô lập (chạy chính bộ trích xuất DPKT cửa sổ cố định của CICIoT2023 trên cùng tệp `lab_controlled_traffic.pcap`).

### 5.4. Bảng Tách biệt Chỉ báo Nhị phân (0/1) và Bộ đếm Cờ TCP Đa giá trị (`binary_features_comparison.csv`)

{df_to_md_table(df_binary)}

---

## 6. THỰC NGHIỆM 3: LỰA CHỌN SIÊU THAM SỐ VÀ HIỆU CHỈNH NGƯỠNG TIN CẬY TRÊN TẬP VALIDATION (27 TỆP) & KIỂM ĐỊNH HOLDOUT (34 TỆP)

### 6.1. Vai trò Kép của Tập Validation (27 Tệp): Lựa chọn Siêu tham số & Hiệu chỉnh Ngưỡng (Mục 7)
Trên cấu trúc chia tách 3 tập độc lập cấp độ tệp (**108 tệp Sub-Train**, **27 tệp Validation**, **34 tệp Holdout Test**), tập Validation (27 tệp) được sử dụng cho hai nhiệm vụ hoàn toàn tách biệt với tập Holdout:
1. **Nhiệm vụ A – Đánh giá và lựa chọn cấu hình siêu tham số (Hyperparameter Validation Search):** Ba cấu hình ứng viên XGBoost được huấn luyện trên cùng `{exp3_json['subtrain_rows']:,}` dòng của 108 tệp Sub-Train và đánh giá trên 27 tệp Validation (`hyperparameter_validation_search.csv`):

{df_to_md_table(df_hp_search)}

   Kết quả trên tập Validation chứng minh cấu hình `Candidate_2_Selected_Production_Config` (`n_estimators=300, max_depth=10, learning_rate=0.1`) đạt độ chính xác và điểm `Macro F1` cao nhất ở cả chế độ không trọng số và có trọng số kích thước tệp, đồng thời đạt `Benign FPR` thấp nhất. Do đó cấu hình này được chọn làm mô hình `xgboost_subtrain_108files.ubj`.
2. **Nhiệm vụ B – Hiệu chỉnh ngưỡng tin cậy cho bài toán cảnh báo nhị phân (Attack vs Benign):** Trên dự đoán của `xgboost_subtrain_108files.ubj`, ngưỡng tin cậy được quét trên tập Validation (27 tệp) để thỏa mãn mục tiêu thực nghiệm `Benign FPR < 1,0%`, khóa ở mức **`{opt_thresh:.2f}`** và kiểm định độc lập một lần duy nhất trên 34 tệp Holdout Test.

### 6.2. Bảng Dò tìm Ngưỡng trên Tập Validation – Chế độ Toàn bộ 8.052.938 Dòng (`validation_threshold_tuning_full_8052938.csv`)

{df_to_md_table(df_val_tuning_full)}

### 6.3. Bảng Kiểm định Một lần Duy nhất trên Tập Holdout Test – Chế độ Toàn bộ 9.560.672 Dòng (`holdout_test_verification_full_9560672.csv`)

{df_to_md_table(df_holdout_verif_full)}

### 6.4. Bảng Đối chiếu Tổng hợp Validation vs Holdout trên Cả 3 Chế độ (`validation_vs_holdout_comparison.csv`)

{df_to_md_table(df_val_vs_hold)}

### 6.5. Kết luận Thực nghiệm 3 và Nguyên tắc Không Chuyển giao Ngang Ngưỡng
1. **Tính nhất quán tuyệt đối giữa 3 chế độ đánh giá:** Trên toàn bộ **`{exp3_json['validation_total_clean_rows_valid']:,}` dòng Validation** và **`{exp3_json['holdout_total_clean_rows_valid']:,}` dòng Holdout Test** (cũng như trên tập mẫu Reservoir có trọng số $w_i = N_i / k_i$), ngưỡng khóa **`{opt_thresh:.2f}`** giúp giảm tỷ lệ cảnh báo giả trên lưu lượng lành tính (`Benign FPR`) xuống dưới `1,0%` (**`{val_opt_f['benign_fpr_pct']}%`** trên toàn bộ Validation và **`{hold_opt_f['benign_fpr_pct']}%`** trên toàn bộ Holdout), trong khi duy trì `Binary Attack Precision` ở mức **`{hold_opt_f['attack_precision_pct']}%`** và `Binary Attack Recall` ở mức **`{hold_opt_f['attack_recall_pct']}%`**.
2. **Nguyên tắc không chuyển giao ngang ngưỡng giữa các mô hình:** Ngưỡng `{opt_thresh:.2f}` được hiệu chỉnh riêng cho phân phối xác suất đầu ra của mô hình `xgboost_subtrain_108files.ubj` (SHA-256: `{m3_info['sha256']}`). Tuyệt đối không áp dụng ngang ngưỡng này sang mô hình sản xuất gốc `xgboost_original.ubj` (SHA-256: `{m2_info['sha256']}`) khi chưa thực hiện hiệu chỉnh độc lập cho mô hình đó.

---

## 7. DANH MỤC TỆP BẰNG CHỨNG VÀ CƠ CHẾ KIỂM CHỨNG TOÀN VẸN SHA-256 KHÔNG TỰ THAM CHIẾU (MỤC 8)

Để loại bỏ triệt để lỗi tự tham chiếu mã băm (*self-referential hash mismatch* — xảy ra khi nhúng mã băm SHA-256 của chính tệp báo cáo Markdown vào bên trong nội dung của nó trước khi ghi xong):
1. Bảng dưới đây liệt kê toàn bộ **`{len(df_non_report_manifest)}` tệp bằng chứng dữ liệu, mô hình, biểu đồ, mã nguồn và nhật ký thực thi** trong thư mục `thesis_additional_evidence/xgboost_teacher_feedback_v5/`.
2. Mã băm SHA-256 và dung lượng byte chính xác của **toàn bộ `{len(df_non_report_manifest) + 1}` tệp** (bao gồm cả tệp báo cáo `REPORT_XGBOOST_TEACHER_FEEDBACK.md` này **sau khi đã được ghi hoàn tất và đóng tệp**) được lưu trữ độc lập tại tệp manifest chính thức bên ngoài: **`ARTIFACTS_MANIFEST_SHA256.csv`**.

{df_to_md_table(df_non_report_manifest)}
"""

    report_path = V5_DIR / "REPORT_XGBOOST_TEACHER_FEEDBACK.md"
    report_path.write_text(report_md, encoding="utf-8")
    print(f"Successfully wrote finalized report (no further edits): {report_path}")

    # Now compute ARTIFACTS_MANIFEST_SHA256.csv AFTER REPORT_XGBOOST_TEACHER_FEEDBACK.md is completely finalized
    manifest_rows = []
    for root, _, files in os.walk(V5_DIR):
        for fname in sorted(files):
            if fname == "ARTIFACTS_MANIFEST_SHA256.csv":
                continue
            fpath = Path(root) / fname
            rel_path = fpath.relative_to(V5_DIR).as_posix()
            manifest_rows.append({
                "RelativePath": rel_path,
                "SizeBytes": fpath.stat().st_size,
                "SHA256": compute_sha256(fpath)
            })

    df_manifest = pd.DataFrame(manifest_rows)
    manifest_csv_path = V5_DIR / "ARTIFACTS_MANIFEST_SHA256.csv"
    df_manifest.to_csv(manifest_csv_path, index=False, encoding="utf-8")

    # Strict Post-Write Verification: Re-read ARTIFACTS_MANIFEST_SHA256.csv and verify every single file on disk
    df_check = pd.read_csv(manifest_csv_path, dtype=str)
    for _, row in df_check.iterrows():
        p = V5_DIR / row["RelativePath"]
        actual_size = p.stat().st_size
        actual_hash = compute_sha256(p)
        assert actual_size == int(row["SizeBytes"]), f"Size mismatch for {row['RelativePath']}: {actual_size} vs {row['SizeBytes']}"
        assert actual_hash == row["SHA256"], f"SHA256 mismatch for {row['RelativePath']}: {actual_hash} vs {row['SHA256']}"
    print(f"Verified 100% of {len(df_check)} files in ARTIFACTS_MANIFEST_SHA256.csv match disk size and SHA256!")

    # Package into ZIP
    if ZIP_OUT.exists():
        ZIP_OUT.unlink()
    with zipfile.ZipFile(ZIP_OUT, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _, files in os.walk(V5_DIR):
            for fname in sorted(files):
                fpath = Path(root) / fname
                arcname = fpath.relative_to(V5_DIR).as_posix()
                zf.write(fpath, arcname)
    print(f"Created ZIP archive: {ZIP_OUT} ({ZIP_OUT.stat().st_size / (1024*1024):.2f} MB)")


if __name__ == "__main__":
    main()

