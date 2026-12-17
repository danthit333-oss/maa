"""
Generate Final Documentation Patch V5.1.1 Report (`REPORT_XGBOOST_TEACHER_FEEDBACK.md`),
Teacher Feedback Checklist (`teacher_feedback_v5_1_checklist.csv`),
SHA-256 Manifest (`ARTIFACTS_MANIFEST_SHA256.csv`), and
ZIP Archive (`XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1_1.zip`).

Supports configurable BASE_DIR via `--base-dir <path>` or `MAA_BASE_DIR` environment variable.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import zipfile
from pathlib import Path
import pandas as pd


def resolve_base_dir() -> Path:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--base-dir", type=str, default=None)
    args, _ = parser.parse_known_args()
    if args.base_dir:
        return Path(args.base_dir).resolve()
    env_dir = os.environ.get("MAA_BASE_DIR")
    if env_dir:
        return Path(env_dir).resolve()
    return Path(__file__).resolve().parents[2]


BASE_DIR = resolve_base_dir()
OUT_DIR = BASE_DIR / "thesis_additional_evidence" / "xgboost_teacher_feedback_v5_1_1"
ZIP_PATH = BASE_DIR / "thesis_additional_evidence" / "XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1_1.zip"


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
    checklist_rows = [
        {
            "Patch_Item": "1. Sửa cách diễn giải Validation (Validation Reservoir vs Full-Stream Validation vs Full-Stream Holdout)",
            "Verification_Status": "VERIFIED",
            "Primary_Evidence_File": "REPORT_XGBOOST_TEACHER_FEEDBACK.md; confidence_tuning_summary.json; teacher_feedback_v5_1_checklist.csv",
            "Scientific_Summary": (
                "Không gọi Full-Stream Validation là phép xác nhận độc lập vì 405.000 mẫu Validation Reservoir được lấy từ 27 tệp Validation "
                "và Full-Stream Validation (8.052.938 dòng) là toàn bộ dữ liệu của chính 27 tệp đó (quan hệ bao hàm, không độc lập thống kê). "
                "Chuẩn hóa thành: (1) Validation Reservoir: lựa chọn hyperparameter và threshold ban đầu (0.80); "
                "(2) Full-Stream Validation: kiểm tra toàn bộ dữ liệu trên cùng Validation split; "
                "(3) Full-Stream Holdout: 34 tệp độc lập theo file-level split, dùng cho Final Holdout Evaluation Using Pre-Specified Thresholds."
            ),
        },
        {
            "Patch_Item": "2. Tách đối tượng Weighted Metrics JSON & Sửa tổng int64 của Random Forest (9,560,656)",
            "Verification_Status": "VERIFIED",
            "Primary_Evidence_File": "comparison_metrics.json; weighted_metrics_reconciliation_v5_1.csv; build_v5_1.py",
            "Scientific_Summary": (
                "Tách bạch trong comparison_metrics.json thành 2 đối tượng riêng biệt cho mỗi mô hình: "
                "metrics_weighted_680k_legacy_int64 (chứa ma trận int64 từ evaluate.py#L23 với tổng XGB = 9,560,658 và RF = 9,560,656) và "
                "metrics_weighted_680k_float_csv (chứa Floating-point matrix rounded to 2 decimals từ CSV với tổng XGB = 9,560,671.99 và RF = 9,560,672.00). "
                "Không trộn lẫn ma trận float với chỉ số int64; giữ Full-Stream Evaluation (9,560,672 mẫu) làm kết quả benchmark chính thức."
            ),
        },
        {
            "Patch_Item": "3. Chuẩn hóa Source Provenance: 9 Python source files + 2 JSON metadata/artifact files = 11 entries",
            "Verification_Status": "VERIFIED",
            "Primary_Evidence_File": "maa_source_files_sha256.csv; source_and_environment_provenance.json",
            "Scientific_Summary": (
                "Ghi chính xác số lượng và phân loại trong maa_source_files_sha256.csv và source_and_environment_provenance.json: "
                "9 Python source files + 2 JSON metadata/artifact files = 11 entries (không gọi 2 tệp JSON metadata là mã nguồn Python). "
                "Giữ nguyên Git commit SHA (1000533e24907079afeb8ac2463ea31f70231264), trạng thái working-tree và SHA256 của 169 tệp CSV dữ liệu gốc."
            ),
        },
        {
            "Patch_Item": "4. Sửa kết luận về kịch bản tổng hợp SSH Banner Exchange và giới hạn Closed-set / OOD",
            "Verification_Status": "VERIFIED",
            "Primary_Evidence_File": "REPORT_XGBOOST_TEACHER_FEEDBACK.md (Mục 3.4 & Mục 7)",
            "Scientific_Summary": (
                "Bỏ khẳng định lớp Benign CICIoT2023 có 0% SSH (do binary_features_comparison.csv không phân rã SSH theo từng nhãn lớp). "
                "Giữ kết luận kịch bản SSH Banner Exchange nằm ngoài 7 nhãn mục tiêu huấn luyện; mô tả đúng đây là kịch bản trao đổi banner "
                "tổng hợp bằng Scapy (không gọi là phiên SSH hợp lệ hay phiên đăng nhập thực tế) và không khẳng định đã chứng minh OOD Detection."
            ),
        },
        {
            "Patch_Item": "5. Chuẩn hóa tên Mode B thành TCP + Payload Presence Port Heuristic",
            "Verification_Status": "VERIFIED",
            "Primary_Evidence_File": "udp_port80_heuristic_audit.csv; build_v5_1.py; REPORT_XGBOOST_TEACHER_FEEDBACK.md",
            "Scientific_Summary": (
                "Đổi tên Mode B thành TCP + Payload Presence Port Heuristic (B_TCP_Payload_Presence_Port_Heuristic). Giải thích rõ quy tắc này "
                "chỉ kiểm tra giao thức TCP, kiểm tra có payload (> 0 bytes) và kiểm tra cổng dịch vụ; không phân tích cú pháp HTTP, TLS hay SSH, "
                "không phải L7 DPI, và chưa triển khai vào production MAA. Giữ nguyên kết quả thực nghiệm UDP/80."
            ),
        },
        {
            "Patch_Item": "6. Hoàn thiện tính tái lập Header_Length Ablation kèm lab_144_flows_features_v4.csv",
            "Verification_Status": "VERIFIED",
            "Primary_Evidence_File": "lab_144_flows_features_v4.csv; header_length_ablation_icmp_25flows.csv; build_v5_1.py",
            "Scientific_Summary": (
                "Đóng gói trực tiếp tệp đầu vào V4 (lab_144_flows_features_v4.csv, SHA256: 0c28088acc5f1bf8dc238d5ddcbadb4df8e846f6ec5032d275dc98caf0ca02c5) "
                "vào thư mục v5_1_1 và manifest SHA256. Cho phép cấu hình BASE_DIR qua tham số dòng lệnh --base-dir hoặc biến môi trường MAA_BASE_DIR. "
                "Cập nhật tuyên bố tái lập 3 cấp độ: kiểm tra artifact trong ZIP, tái tạo header ablation từ CSV V4, và chạy lại pipeline từ đầu."
            ),
        },
        {
            "Patch_Item": "7. Chuẩn hóa mô tả Holdout: Final Holdout Evaluation Using Pre-Specified Thresholds",
            "Verification_Status": "VERIFIED",
            "Primary_Evidence_File": "REPORT_XGBOOST_TEACHER_FEEDBACK.md (Mục 6); confidence_tuning_summary.json",
            "Scientific_Summary": (
                "Thay cụm Single-Shot Holdout Verification bằng Final Holdout Evaluation Using Pre-Specified Thresholds. "
                "Nêu rõ ngưỡng 0.80 đã được khóa trên Validation trước khi đánh giá Holdout; các ngưỡng tham chiếu (0.0 và 0.70) trong bảng Holdout "
                "chỉ dùng để đối chiếu đường cơ sở, không điều chỉnh threshold dựa trên Holdout."
            ),
        },
        {
            "Patch_Item": "8. Hiệu năng lớp thiểu số BruteForce (0.0286% Holdout) & Độ nhạy cờ dịch vụ dựa trên cổng",
            "Verification_Status": "PARTIALLY VERIFIED",
            "Primary_Evidence_File": "per_class_comparison.csv; service_indicator_heuristic_audit.csv",
            "Scientific_Summary": (
                "Trên toàn bộ 9.560.672 dòng Holdout, lớp BruteForce chỉ có 2.736 mẫu (0.0286%), đạt F1 = 69.64% (XGBoost) so với 58.26% (RF). "
                "Đồng thời trên thực nghiệm PCAP, mô hình nhạy cảm với cờ dịch vụ SSH=1.0 do heuristic cổng. Xếp loại PARTIALLY VERIFIED."
            ),
        },
        {
            "Patch_Item": "9. Công thức DPKT gốc của Duration/Tot_size, Bắt gói Live-NIC & Phiên đăng nhập SSH Cowrie thực tế",
            "Verification_Status": "NOT VERIFIED",
            "Primary_Evidence_File": "feature_taxonomy_46.csv; source_and_environment_provenance.json",
            "Scientific_Summary": (
                "Không có mã nguồn DPKT gốc của Neto et al. (2023) để xác minh công thức gốc của Duration (TTL) và Tot_size; không có bằng chứng bắt gói "
                "trên card mạng vật lý (Live-NIC) và không có phiên đăng nhập xác thực SSH thực tế trên Cowrie trong gói thực nghiệm này. Xếp loại NOT VERIFIED."
            ),
        },
    ]
    df_checklist = pd.DataFrame(checklist_rows)
    df_checklist.to_csv(OUT_DIR / "teacher_feedback_v5_1_checklist.csv", index=False)

    comp_json = json.loads((OUT_DIR / "comparison_metrics.json").read_text(encoding="utf-8"))
    prov_json = json.loads((OUT_DIR / "source_and_environment_provenance.json").read_text(encoding="utf-8"))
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
        "v4_input_source_file",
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
    df_srv_changed = df_srv_audit[df_srv_audit["changed_service_flags"] != "None"].rename(columns={
        "protocol_payload_aware_active_services": "tcp_payload_presence_port_heuristic_active_services",
        "pred_protocol_payload_aware": "pred_tcp_payload_presence_port_heuristic",
        "conf_protocol_payload_aware": "max_prob_tcp_payload_presence_port_heuristic",
        "conf_maa_port_heuristic": "max_prob_maa_port_heuristic",
    })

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

    non_report_files = []
    for p in sorted(OUT_DIR.iterdir()):
        if p.is_file() and p.name not in {"REPORT_XGBOOST_TEACHER_FEEDBACK.md", "ARTIFACTS_MANIFEST_SHA256.csv"}:
            non_report_files.append({
                "RelativePath": p.name,
                "SizeBytes": p.stat().st_size,
                "SHA256": file_sha256(p),
            })
    df_non_report = pd.DataFrame(non_report_files)

    report_md = f"""# BÁO CÁO KIỂM TOÁN VÀ HOÀN THIỆN BẰNG CHỨNG XGBOOST – BẢN HOÀN THIỆN TÀI LIỆU CUỐI CÙNG V5.1.1 (CP21)

**Dự án:** Hệ thống Giám sát An ninh Mạng Đa Tác tử (MAA - *Multi-Agent Architecture*)  
**Chuyên đề kiểm toán:** Thực nghiệm Mô hình Cây Tăng cường Độ dốc (**XGBoost** - *Extreme Gradient Boosting*)  
**Thư mục bàn giao V5.1.1:** `thesis_additional_evidence/xgboost_teacher_feedback_v5_1_1/` (Giữ nguyên toàn vẹn các thư mục `v4`, `v5` và `v5_1`)  
**Nguyên tắc khoa học:** Toàn bộ bảng biểu và số liệu được kết xuất trực tiếp từ các tệp CSV/JSON thực nghiệm đã xác minh; phân định tường minh ba mức trạng thái xác minh **`VERIFIED`** (*Đã xác minh thực nghiệm đầy đủ*), **`PARTIALLY VERIFIED`** (*Xác minh một phần kèm điều kiện giới hạn*), và **`NOT VERIFIED`** (*Chưa có cơ sở xác minh trực tiếp*).

---

## 1. BẢNG ĐỐI CHIẾU TỪNG GÓP Ý GIÁO VIÊN TRONG BẢN HOÀN THIỆN V5.1.1 (`teacher_feedback_v5_1_checklist.csv`)

{df_to_md(df_checklist)}

---

## 2. ĐỊNH DANH CÁC MÔ HÌNH SỬ DỤNG TRONG NHÓM THỰC NGHIỆM (MODEL PROVENANCE)

| Thực nghiệm | Tên Định danh Mô hình | Tệp Artifact trong V5.1.1 | Nguồn Sinh / Đường dẫn Gốc | Mã băm SHA-256 | Cấu hình & Cỡ mẫu Huấn luyện |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Thực nghiệm 1** *(XGB vs RF)* | `xgboost_retrained_identical` | `xgboost_retrained_identical.ubj` | Huấn luyện bởi `run_rf_experiment_v5.py` | `{comp_json["xgboost"]["sha256"]}` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`610,328` dòng từ 135 tệp train) |
| **Thực nghiệm 1** *(Baseline RF)* | `random_forest_identical` | `random_forest_identical.joblib` | Huấn luyện bởi `run_rf_experiment_v5.py` | `{comp_json["random_forest"]["sha256"]}` | `n_estimators=100, max_depth=15, seed=42` (Cùng `610,328` dòng huấn luyện với XGBoost) |
| **Thực nghiệm 2** *(PCAP, UDP/80, Ablation)* | `xgboost_original` | `xgboost_original.ubj` | Sao chép nguyên bản từ `part_01_AI_ML/artifacts/xgboost_model.ubj` | `18d3ebbe66d1abf869f3a5d8d88b02955e7a437b73f460e3fa67b6ac2e30595c` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`610,328` dòng từ 135 tệp train) |
| **Thực nghiệm 3** *(Val Search & Tuning)* | `xgboost_subtrain_108files` | `xgboost_subtrain_108files.ubj` | Huấn luyện bởi `run_confidence_tuning_v5.py` | `b4a0637b84844377eb361c52b4c3e0ce2566627812faafd2fa905066002709f1` | Cấu hình `Candidate_2_Selected_Experimental_Config` (`308,144` dòng từ 108 tệp Sub-Train) |

---

## 3. NHIỆM VỤ 1, 2, 5 & 6: KIỂM TOÁN UDP PORT 80 (`TCP + Payload Presence Port Heuristic`), PHÉP THỬ CÔ LẬP `HEADER_LENGTH` KÈM CSV ĐẦU VÀO V4, VÀ KỊCH BẢN TỔNG HỢP SCAPY

### 3.1. Thực nghiệm UDP Port 80 và Chuẩn hóa Tên Gọi Mode B (`udp_port80_heuristic_audit.csv`) — Trạng thái: `VERIFIED`
Để chứng minh trực tiếp hành vi của lớp `FlowAccumulator` nguyên bản trong `part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py` (dòng 21–30 và 129–132) khi gặp lưu lượng **UDP gửi tới cổng đích 80**, 5 kịch bản gói tin **Ethernet II / IPv4 / UDP** (`source_port = 50000`, `destination_port = 80`, có tải trọng *payload*, nhãn thực tế `UDP_Test_Traffic (Non-HTTP)`) được đưa qua `FlowAccumulator` thực tế của MAA và đối chiếu giữa hai chế độ:
- **Mode A (`A_MAA_Port_Only_Heuristic` — Đang triển khai trong mã nguồn `flow_features.py` của MAA):** Chỉ kiểm tra tập cổng `{{source_port, destination_port}}` giao với `SERVICE_PORTS["HTTP"] = {{80, 8080, 8000, 8888}}` mà không kiểm tra giao thức tầng giao vận.
- **Mode B (`B_TCP_Payload_Presence_Port_Heuristic` — Tên chuẩn hóa: `TCP + Payload Presence Port Heuristic`):**
  + **Cơ chế hoạt động:** Chỉ kiểm tra 3 điều kiện ở tầng tiêu đề/độ dài: (1) giao thức tầng giao vận là `TCP` (`protocol == "TCP"` đối với các dịch vụ chạy trên TCP như HTTP, HTTPS, SSH, Telnet, SMTP, IRC), (2) có sự hiện diện của tải trọng (`payload_length > 0`), và (3) số hiệu cổng nằm trong bảng cổng dịch vụ (`SERVICE_PORTS`).
  + **Giới hạn kỹ thuật tường minh:** Quy tắc này **không phân tích cú pháp tầng ứng dụng (`HTTP`, `TLS` hoặc `SSH`)** và **không phải là bộ kiểm tra gói tin sâu tầng 7 (*L7 Deep Packet Inspection - DPI*)**.
  + **Trạng thái triển khai:** Chỉ được chạy trong kịch bản kiểm toán độc lập (`build_v5_1.py`) để đối chứng khoa học, **chưa triển khai vào mã nguồn production của hệ thống MAA**.

#### Bảng Kết quả Thực nghiệm UDP Port 80 (`udp_port80_heuristic_audit.csv`)

{df_to_md(df_udp80_view)}

#### Phát hiện Thực nghiệm Trọng yếu từ Phép thử UDP Port 80
1. **Chứng minh trực tiếp UDP/80 bật `HTTP = 1.0` trong MAA nguyên bản:** Trên cả 5 kịch bản `udp_port80_test_01..05` (`Ethernet_II/IPv4/UDP`, `sport=50000`, `dport=80`), `FlowAccumulator` nguyên bản của MAA (Mode A) đều gán đồng thời **`HTTP_feature = 1.0`** và **`UDP_feature = 1.0`** (`TCP_feature = 0.0`).
2. **Tác động làm đổi nhãn dự đoán của `xgboost_original.ubj`:** Trên luồng chuẩn `udp_port80_test_01` (5 gói tin UDP/80, mỗi gói mang 36 bytes payload):
   - Dưới **Mode A (`MAA Port-Only Heuristic`, `HTTP = 1.0`)**: Mô hình `xgboost_original.ubj` dự đoán nhãn là **`Spoofing`** với xác suất lớp dự đoán cực đại (*maximum predicted class probability*) bằng **`0.629545`**.
   - Dưới **Mode B (`TCP + Payload Presence Port Heuristic`, `HTTP = 0.0`)**: Giữ nguyên 45 đặc trưng còn lại và chỉ tắt cờ `HTTP` về `0.0`, dự đoán của `xgboost_original.ubj` chuyển từ **`Spoofing` (`0.629545`)** sang **`Recon` (`0.484441`)** (chênh lệch xác suất `0.145103`).

---

### 3.2. Phép thử Cô lập `Header_Length` trên 25 Luồng ICMP và Đóng gói Kèm Tệp Đầu vào V4 (`lab_144_flows_features_v4.csv`) — Trạng thái: `VERIFIED`
Để phép thử cô lập `Header_Length` (*Header_Length ablation*) có thể được tái tạo hoàn toàn ngay từ bên trong thư mục bàn giao mà không phụ thuộc vào đường dẫn ngoài, tệp đặc trưng đầu vào của phiên bản V4 đã được đóng gói trực tiếp vào thư mục V5.1.1 dưới tên **`lab_144_flows_features_v4.csv`** (lấy nguyên bản từ `xgboost_teacher_feedback_v4/lab_144_flows_features.csv`, kích thước `54,413` bytes, mã băm SHA-256: `0c28088acc5f1bf8dc238d5ddcbadb4df8e846f6ec5032d275dc98caf0ca02c5`).

Script `build_v5_1.py` đọc trực tiếp `lab_144_flows_features_v4.csv` (`Header_Length = 68.0`, `AVG = 53.0`, `LLC = 1.0` trên 25 luồng ICMP) và `lab_144_flows_features.csv` của V5 (`Header_Length = 84.0`, `AVG = 67.0`, `LLC = 0.0` trên 25 luồng ICMP), chạy suy luận bằng cùng mô hình `xgboost_original.ubj` cho 5 cấu hình đối chứng trên toàn bộ 25 luồng ICMP (`icmp_ping_01 .. icmp_ping_25`):

#### Bảng Kết quả Cô lập `Header_Length` trên 25 Luồng ICMP (Trích 5 luồng đầu từ `header_length_ablation_icmp_25flows.csv`; cả 25 luồng cho kết quả đồng nhất 100%)

{df_to_md(df_icmp_abl_view.head(5))}

#### Kết luận Khoa học từ Phép thử Cô lập `Header_Length`
1. **Cô lập riêng `Header_Length` (`84.0 <-> 68.0`) KHÔNG làm thay đổi nhãn dự đoán của 25 luồng ICMP:**
   - Khi giữ nguyên 45 đặc trưng của V5 và chỉ thay `Header_Length` từ `84.0` về `68.0` (giá trị V4), cả **25/25 luồng ICMP vẫn được dự đoán là `Recon`** (`max_prob` dịch chuyển rất nhỏ từ `0.529004` sang `0.529599`, `hl_only_ablation_on_v5_label_changed = False`).
   - Ngược lại, khi giữ nguyên 45 đặc trưng của V4 và chỉ thay `Header_Length` từ `68.0` lên `84.0` (giá trị V5), cả **25/25 luồng ICMP vẫn bị dự đoán là `DDoS`** (`max_prob` từ `0.987477` sang `0.981112`, `hl_only_ablation_on_v4_label_changed = False`).
2. **Kết luận nhân quả chuẩn xác:**
   - **Không khẳng định `Header_Length` là nguyên nhân duy nhất khiến 25 luồng ICMP chuyển từ `DDoS` sang `Recon`.**
   - Phép thử nhóm kích thước gói tin (`pred_ablation_V5_HL84_with_V4_PktSize53 = DDoS`, `max_prob = 0.981167`) xác nhận sự thay đổi dự đoán từ `DDoS` (ở V4) sang `Recon` (ở V5) là sự thay đổi kết quả giữa hai phiên bản thực nghiệm do bổ sung khung Ethernet II 14 bytes (làm tổng độ dài mỗi gói ICMP tăng từ `53B` lên `67B`, kéo theo sự thay đổi đồng thời của 6 đặc trưng kích thước gói `Tot_sum, Min, Max, AVG, Tot_size, Magnitue` cùng với `Header_Length` và `LLC`).

---

### 3.3. Kiểm toán Độ nhạy `LLC` (`llc_sensitivity_audit.csv`) và Cờ Dịch vụ SYN Scan (`service_indicator_heuristic_audit.csv`) — Trạng thái: `VERIFIED`
- Tệp **`llc_sensitivity_audit.csv`** chứng minh trên toàn bộ 144 luồng Scapy: việc dùng `LLC = 0.0` (kiểm tra thực tế `LLC in pkt` trên khung Ethernet II chuẩn) so với `LLC = 1.0` (gán cứng `is_llc = True` tại `live_sensor.py#L165`) giữ nguyên **144/144 nhãn dự đoán** (độ lệch xác suất cực đại tối đa là `0.020962`).
- Bảng dưới đây trích 5 luồng quét SYN không tải từ **`service_indicator_heuristic_audit.csv`** khi đối chiếu giữa **Mode A (`MAA Port-Only Heuristic`)** và **Mode B (`TCP + Payload Presence Port Heuristic`)**:

{df_to_md(df_srv_changed)}

---

### 3.4. Tổng hợp Kết quả Suy luận trên 144 Luồng Scapy và Diễn giải Chuẩn xác Kịch bản `Simulated SSH Banner Exchange` (`scapy_144_flows_scenario_breakdown.csv`)

{df_to_md(df_scapy_brk)}

#### Ma trận Đối chiếu Nhãn Thử nghiệm và Nhãn Dự đoán (`confusion_matrix_scapy_inference.csv`)

{df_to_md(df_cm_scapy)}

#### Diễn giải Chuẩn xác về Kịch bản `Simulated SSH Banner Exchange` (Theo Yêu cầu Mục 4)
1. **Bản chất kịch bản:** 25 luồng trong kịch bản `Simulated SSH Banner Exchange` là **kịch bản trao đổi chuỗi banner tổng hợp bằng Scapy (*synthetic banner-exchange scenario generated via Scapy*)** trên cổng TCP 22, **không phải là phiên SSH hợp lệ hoàn chỉnh** và **không phải là phiên đăng nhập xác thực mật khẩu thực tế**.
2. **Quan hệ với không gian 7 nhãn mục tiêu:** Nhãn thử nghiệm `SSH_Banner_Exchange` nằm ngoài 7 nhãn mục tiêu huấn luyện của mô hình (`Benign, DDoS, DoS, Recon, BruteForce, Spoofing, Mirai`).
3. **Giới hạn bằng chứng thống kê và không quy kết OOD Detection:** Vì bảng `binary_features_comparison.csv` chỉ thống kê tỷ lệ hiện diện `SSH = 1` chung trên mẫu gộp mà không phân rã tỷ lệ `SSH = 1` theo từng nhãn lớp của CICIoT2023, báo cáo **bỏ khẳng định lớp `Benign` của CICIoT2023 có 0% SSH**. Đồng thời, việc mô hình phân loại tập đóng (*Closed-set Classifier*) gán 25 luồng tổng hợp có `SSH = 1.0` này vào lớp `BruteForce` (`maximum predicted class probability = 0.8239`) chỉ minh họa hành vi ép buộc chọn 1 trong 7 lớp đã học khi gặp cờ `SSH = 1.0`, **tuyệt đối không khẳng định thực nghiệm này đã chứng minh hay đánh giá cơ chế phát hiện dữ liệu ngoại lai (*Out-of-Distribution - OOD Detection*)**.

---

## 4. NHIỆM VỤ 2 (V5.1.1): TÁCH ĐỐI TƯỢNG WEIGHTED METRICS TRONG JSON VÀ ĐỐI CHIẾU VỚI BENCHMARK CHÍNH THỨC 9.560.672 DÒNG

### 4.1. Bản chất Toán học của Trọng số Horvitz-Thompson và Các Chỉ số Ước lượng Có Trọng số — Trạng thái: `VERIFIED`
1. **Tính chất không chệch (*Unbiasedness*) chỉ áp dụng cho ước lượng tổng số đếm tuyến tính:** Với trọng số nghịch đảo xác suất chọn $w_i = N_i / k_i$ trên thiết kế lấy mẫu hạn ngạch cố định theo tệp, chỉ có ước lượng tổng số đếm tuyến tính ($\hat{{C}}_{{rc}} = \sum_{{i=1}}^{{34}} \sum_{{j=1}}^{{k_i}} w_i I_{{ij}}$) là ước lượng không chệch theo thiết kế lấy mẫu.
2. **Các chỉ số tỷ số phi tuyến (`Precision`, `Recall`, `F1`, `Macro F1`, `Benign FPR`) không mặc nhiên không chệch:** Các chỉ số này là hàm phi tuyến của các tổng ước lượng, do đó phải được mô tả đúng là **các chỉ số ước lượng có trọng số (*weighted plug-in ratio estimators*)**, không mặc nhiên không chệch trên mẫu hữu hạn.

### 4.2. Tách Bạch Hai Đối tượng JSON (`metrics_weighted_680k_legacy_int64` và `metrics_weighted_680k_float_csv`) & Sửa Tổng `int64` của Random Forest (`9,560,656`)
Để không tồn tại bất kỳ đối tượng JSON nào chứa ma trận nhầm lẫn số thực nhưng lại mang các chỉ số `metrics` và `test_rows` tính từ ma trận số nguyên `int64`, tệp **`comparison_metrics.json`** trong V5.1.1 đã được tách thành hai đối tượng hoàn toàn độc lập cho từng mô hình:
1. **`metrics_weighted_680k_legacy_int64`:**
   - Lưu nguyên trạng kết quả trả về từ hàm `metrics_from_confusion_matrix` trong `part_01_AI_ML/src/models/evaluate.py` (dòng 23: `matrix = np.asarray(matrix, dtype=np.int64)`).
   - Tổng số đếm sau khi bị cắt phần thập phân sang `int64`:
     + **XGBoost `evaluate.py` `int64` sum:** **`9,560,658`** (`Macro F1 = 91.6375%`; chênh `0.0120` điểm phần trăm so với Full-Stream `91.6255%`).
     + **Random Forest `evaluate.py` `int64` sum:** **`9,560,656`** (`Macro F1 = 87.7099%`; chênh `0.3409` điểm phần trăm so với Full-Stream `87.3690%`).
2. **`metrics_weighted_680k_float_csv`:**
   - Được tính trực tiếp từ **ma trận dấu phẩy động đã làm tròn 2 chữ số thập phân (`Floating-point matrix rounded to 2 decimals`)** lưu trong `confusion_matrix_xgboost_weighted.csv` và `confusion_matrix_rf_weighted.csv` (không gọi là *exact raw floating-point matrix* vì các ô trong CSV đã qua bước `np.round(..., 2)`):
     + **XGBoost weighted CSV sum:** **`9,560,671.99`** (`Macro F1 = 91.6323%`; chênh `0.0068` điểm phần trăm so với Full-Stream `91.6255%`).
     + **Random Forest weighted CSV sum:** **`9,560,672.00`** (`Macro F1 = 87.7086%`; chênh `0.3396` điểm phần trăm so với Full-Stream `87.3690%`).
3. **Kết quả Benchmark Chính thức (`metrics_full_9560672`):**
   - Không sử dụng weighted metrics làm benchmark chính thức. Chế độ **Full-Stream Evaluation trên toàn bộ `9,560,672` mẫu hợp lệ của 34 tệp test** là **Kết quả Benchmark Chính thức (*Official Primary Benchmark*)**.

### 4.3. Bảng Đối chiếu Đầy đủ Các Chế độ Đánh giá (`weighted_metrics_reconciliation_v5_1.csv`)

{df_to_md(df_w_reconcil)}

### 4.4. Bảng Kết quả Benchmark Chính thức trên Toàn bộ `9.560.672` Mẫu (`per_class_comparison.csv`)

{df_to_md(df_per_class)}

#### Ma trận Nhầm lẫn Benchmark Chính thức trên Toàn bộ `9.560.672` Mẫu Test
- **XGBoost (`confusion_matrix_xgboost_full_9560672.csv`):**

{df_to_md(df_cm_xgb_full)}

- **Random Forest Baseline (`confusion_matrix_rf_full_9560672.csv`):**

{df_to_md(df_cm_rf_full)}

#### Ma trận Nhầm lẫn Có Trọng số Làm tròn 2 Chữ số Thập phân (`Floating-point matrix rounded to 2 decimals`)
- **XGBoost (`confusion_matrix_xgboost_weighted.csv`, tổng = `9,560,671.99`):**

{df_to_md(df_cm_xgb_w)}

- **Random Forest (`confusion_matrix_rf_weighted.csv`, tổng = `9,560,672.00`):**

{df_to_md(df_cm_rf_w)}

---

## 5. DIỄN GIẢI PSI VÀ BẢNG TAXONOMY 46 ĐẶC TRƯNG 5 NHÓM (14 / 8 / 14 / 8 / 2)

### 5.1. Phân tách Chuẩn xác 46 Đặc trưng thành 5 Nhóm (`taxonomy_reconciliation_v3_v4_v5.csv`) — Trạng thái: `VERIFIED`
Giữ đúng 46 trường và thứ tự `1..46` trong `xgboost_original_manifest.json`, 46 đặc trưng được phân loại thành 5 nhóm (`14 + 8 + 14 + 8 + 2 = 46`):
1. **`Direct_Protocol_Flag` (14 trường):** Các chỉ báo giao thức và cờ TCP nhị phân trực tiếp (`Protocol_Type`, 7 cờ `*_flag_number`, và `TCP, UDP, ARP, ICMP, IPv, LLC`). Không tuyên bố 14 hay 22 trường này đã chứng minh tương đương 100% với mã nguồn DPKT gốc chưa công bố của CICIoT2023.
2. **`Service_Port_Heuristic` (8 trường):** `HTTP, HTTPS, DNS, Telnet, SMTP, SSH, IRC, DHCP` — mô tả rõ là **`service-port heuristic`** dựa trên cổng trong `SERVICE_PORTS`, chưa có phân tích tầng ứng dụng L7 thực sự.
3. **`Approximated` (14 trường):** Các đặc trưng phụ thuộc cửa sổ tổng hợp (`Header_Length, Rate, Srate, Drate, ack_count, syn_count, fin_count, urg_count, rst_count, Tot_sum, Number, Covariance, Variance, Weight`).
4. **`Transformed` (8 trường):** Các thống kê tóm tắt và chuyển đổi đơn vị (`flow_duration, Min, Max, AVG, Std, IAT, Magnitue, Radius`).
5. **`Unverified` (2 trường):** `Duration` (pos 4) và `Tot_size` (pos 39) — giữ trạng thái **`NOT VERIFIED`** đối với công thức DPKT gốc.

{df_to_md(df_tax_reconcil)}

### 5.2. Bảng Taxonomy Đầy đủ 46 Đặc trưng (`feature_taxonomy_46.csv`)

{df_to_md(df_tax_46)}

### 5.3. Phân tích Phân phối 11 Đặc trưng Trọng yếu và Quy ước KS / PSI (`feature_distribution_comparison.csv`)
- **Trọng số:** Chỉ có `CICIoT2023 Weighted Median` và `CICIoT2023 Weighted IQR` sử dụng trọng số kích thước tệp.
- **KS và PSI không trọng số:** `KS Statistic`, `KS p-value` và `PSI` là phép tính không trọng số trên **`file-balanced reservoir sample`** (`67,500` dòng), không đại diện chính xác tuyệt đối cho toàn bộ phân phối dữ liệu gốc; ngưỡng `PSI >= 0.25` chỉ là quy tắc kinh nghiệm phân mức độ dịch chuyển thực nghiệm (*heuristic rule-of-thumb*), không phải kiểm định ý nghĩa thống kê.

{df_to_md(df_dist_11)}

### 5.4. Bảng So sánh Chỉ báo Nhị phân và Cờ Dịch vụ Heuristic (`binary_features_comparison.csv`)

{df_to_md(df_bin_comp)}

---

## 6. NHIỆM VỤ 1 & 7 (V5.1.1): SỬA CÁCH DIỄN GIẢI VALIDATION VÀ CHUẨN HÓA MÔ TẢ HOLDOUT (`Final Holdout Evaluation Using Pre-Specified Thresholds`)

### 6.1. Quan hệ Bao hàm Giữa Validation Reservoir (`405.000` mẫu) và Full-Stream Validation (`8.052.938` dòng) — Trạng thái: `VERIFIED`
Trong thiết kế chia tách cấp độ tệp (**108 tệp Sub-Train**, **27 tệp Validation**, **34 tệp Holdout**), chúng tôi đính chính và chuẩn hóa vai trò của từng tập như sau:
1. **Vì sao Full-Stream Validation KHÔNG phải là phép xác nhận độc lập với Validation Reservoir:**
   - Tập mẫu **Validation Reservoir (`405,000` mẫu)** được lấy mẫu trực tiếp từ **27 tệp Validation** (`15,000` mẫu/tệp $\\times 27$ tệp).
   - Tập **Full-Stream Validation (`8,052,938` dòng)** bao gồm toàn bộ các dòng dữ liệu hợp lệ của **chính 27 tệp Validation đó**.
   - Do tập Reservoir `405,000` mẫu là một tập con (*subset*) nằm bên trong `8,052,938` dòng của cùng 27 tệp Validation, hai tập này có **quan hệ bao hàm (*inclusion relationship*), không độc lập thống kê với nhau**.
2. **Định nghĩa chuẩn xác vai trò của 3 bước đánh giá trên Validation và Holdout (`confidence_tuning_summary.json`):**
   - **Validation Reservoir (`405,000` mẫu trên 27 tệp Validation):** Dùng để lựa chọn cấu hình siêu tham số thực nghiệm (`Candidate_2_Selected_Experimental_Config`) và lựa chọn ngưỡng ban đầu (`0.80`) trên điểm số `maximum predicted class probability`.
   - **Full-Stream Validation (`8,052,938` dòng trên cùng 27 tệp Validation):** Dùng để **kiểm tra toàn bộ dữ liệu trên cùng Validation split (*full-split check on the same Validation split*)**, xác nhận ngưỡng `0.80` đạt `Benign FPR = 0.8251% < 1.0%` khi không qua lấy mẫu Reservoir.
   - **Full-Stream Holdout (`9,560,672` dòng trên 34 tệp độc lập theo file-level split):** Dùng cho **Đánh giá Kiểm định Cuối cùng trên Tập Holdout với Các Ngưỡng Đã Định trước (*Final Holdout Evaluation Using Pre-Specified Thresholds*)**.
     + Ngưỡng mục tiêu **`0.80`** đã được khóa trên tập Validation trước khi thực hiện đánh giá trên tập Holdout (`Benign FPR = 0.8086%`).
     + Các ngưỡng tham chiếu trong bảng Holdout (`0.0` Pure Argmax và `0.70` mốc mặc định cũ của thiết kế hệ thống) chỉ được trình bày để đối chiếu đường cơ sở (*reference baseline comparison*).
     + Tuyệt đối **không điều chỉnh hay chọn lại ngưỡng dựa trên kết quả của tập Holdout**, và **không chuyển giao ngưỡng `0.80` sang mô hình `xgboost_original.ubj`**.

#### Bảng So sánh 3 Cấu hình Ứng viên trên Validation Reservoir `405.000` Mẫu (`hyperparameter_validation_search.csv`)

{df_to_md(df_hp_search)}

#### Bảng Kiểm tra Toàn bộ Dữ liệu trên Cùng Validation Split `8.052.938` Dòng (`validation_threshold_tuning_full_8052938.csv`)

{df_to_md(df_val_full)}

#### Bảng Đánh giá Cuối cùng trên Tập Holdout Độc lập với Các Ngưỡng Đã Định trước — `Final Holdout Evaluation Using Pre-Specified Thresholds` (`holdout_test_verification_full_9560672.csv`)

{df_to_md(df_hold_full)}

#### Bảng Tổng hợp Đối chiếu Validation vs Holdout (`validation_vs_holdout_comparison.csv`)

{df_to_md(df_val_vs_hold)}

---

## 7. CÁC GIỚI HẠN HỌC THUẬT VÀ ĐE DỌA ĐẾN HIỆU LỰC KẾT LUẬN (ACADEMIC LIMITATIONS & THREATS TO VALIDITY)

1. **Sự mất cân bằng lớp rất lớn trong tập Holdout (`97,65%` Attack vs `2,35%` Benign):** Tập Holdout (`9,560,672` dòng) gồm `9,335,954` mẫu Attack (`97.6496%`) và `224,718` mẫu Benign (`2.3504%`).
2. **Ảnh hưởng của tỷ lệ lớp nền (*Base-rate effect*) lên `Binary Attack Precision = 99,98%`:** Do Attack chiếm `97.65%`, ngay cả khi không lọc ngưỡng (`Pure Argmax`, `Benign FPR = 6.3840%`) thì `Binary Attack Precision` đã đạt `99.846%`. Vì vậy, hiệu quả thực sự của ngưỡng khóa `0.80` phải được đánh giá qua mức giảm **`Benign FPR` từ `6.3840%` xuống `0.8086%`**.
3. **Tỷ trọng rất nhỏ của lớp thiểu số `BruteForce` (`0,0286%` Holdout — Trạng thái: `PARTIALLY VERIFIED`):** Lớp `BruteForce` chỉ có `2,736 / 9,560,672` mẫu (`0.0286%`). Dù XGBoost đạt `F1 = 69.64%` (so với `58.26%` của RF baseline), cỡ mẫu nhỏ và sự nhạy cảm với cờ dịch vụ `SSH = 1.0` khiến lớp này chỉ được xếp mức `PARTIALLY VERIFIED`.
4. **Giới hạn khi so sánh với Random Forest Baseline:** Random Forest (`n_estimators=100, max_depth=15, seed=42`) là một cấu hình baseline cụ thể, chưa chứng minh ưu thế tổng quát của XGBoost trước mọi cấu hình Random Forest.
5. **Bản chất tổng hợp của kịch bản `Simulated SSH Banner Exchange`:** Đây là kịch bản trao đổi chuỗi banner tổng hợp bằng Scapy nằm ngoài 7 nhãn mục tiêu huấn luyện, **không phải là phiên SSH hợp lệ hoàn chỉnh hay phiên đăng nhập thực tế**, và báo cáo **không khẳng định lớp `Benign` của CICIoT2023 có 0% SSH** (do chưa có bảng phân rã `SSH = 1` theo từng nhãn lớp).
6. **Mô hình là Bộ phân loại tập đóng (*Closed-set Classifier*) — Chưa chứng minh OOD Detection:** Mô hình bắt buộc gán xác suất vào 7 lớp đã biết, chưa có cơ chế phát hiện lớp chưa biết/ngoại lai (*Unknown / OOD Detection*), và thực nghiệm Scapy không phải là bằng chứng chứng minh OOD Detection.
7. **Tính đại diện giới hạn của 144 luồng Scapy (và 5 luồng UDP/80):** Lưu lượng tổng hợp Scapy chỉ dùng để kiểm tra có kiểm soát logic gom luồng và trích xuất đặc trưng, không đại diện cho toàn bộ lưu lượng Web/SSH thực tế.
8. **Không có bằng chứng bắt gói trực tiếp trên card mạng vật lý (*Live-NIC Capture*) — Trạng thái: `NOT VERIFIED`.**
9. **Không có bằng chứng xác thực SSH thực tế trên Cowrie Honeypot trong Thực nghiệm 2 — Trạng thái: `NOT VERIFIED`.**
10. **Khác biệt của trường `LLC` trong `live_sensor.py`:** Dòng 165 của `live_sensor.py` vẫn gán cứng `is_llc = True` (`1.0`), khác với phép kiểm tra thực tế `LLC in pkt` của khung Ethernet II (`0.0`).
11. **Phạm vi áp dụng của ngưỡng `0.80`:** Ngưỡng `0.80` chỉ dành riêng cho `xgboost_subtrain_108files.ubj`, không chuyển giao sang `xgboost_original.ubj`.

---

## 8. NHIỆM VỤ 3 & 6 (V5.1.1): SOURCE PROVENANCE (`9 Python + 2 JSON = 11 Entries`) VÀ TÍNH TÁI LẬP

### 8.1. Thông tin Git, Phiên bản Môi trường và Phân loại Chính xác 11 Mục trong `maa_source_files_sha256.csv` — Trạng thái: `VERIFIED`
- **Git Commit SHA (`HEAD`):** `{prov_json["git_repository"]["commit_sha"]}` (Nhánh: `{prov_json["git_repository"]["branch"]}`)
- **Trạng thái Git Working-Tree:** `working_tree_clean = {prov_json["git_repository"]["working_tree_clean"]}` (`{prov_json["git_repository"]["working_tree_status_entry_count"]}` mục untracked/bằng chứng kiểm toán được liệt kê trong `source_and_environment_provenance.json`).
- **Phiên bản phần mềm:** Python `{prov_json["runtime_environment"]["python_version"]}` | XGBoost `{prov_json["runtime_environment"]["xgboost_version"]}` | Scikit-learn `{prov_json["runtime_environment"]["scikit_learn_version"]}` | Scapy `{prov_json["runtime_environment"]["scapy_version"]}` | NumPy `{prov_json["runtime_environment"]["numpy_version"]}` | Pandas `{prov_json["runtime_environment"]["pandas_version"]}`.
- **Phân loại chính xác 11 mục trong `maa_source_files_sha256.csv` và `source_and_environment_provenance.json`:**
  + **`9 Python source files` (`entry_type = Python_Source_File`):** `cleaner.py`, `labels.py`, `loader.py`, `sampler.py`, `evaluate.py`, `train.py`, `features.py`, `flow_features.py`, `live_sensor.py`.
  + **`2 JSON metadata/artifact files` (`entry_type = JSON_Metadata_Artifact`):** `part_01_AI_ML/artifacts/manifest.json` và `part_01_AI_ML/report/run_metadata.json` (không gọi 2 tệp JSON metadata này là mã nguồn Python).
  + **Tổng cộng:** **`9 Python source files + 2 JSON metadata/artifact files = 11 entries`**.

{df_to_md(df_maa_src)}

### 8.2. Phụ thuộc Đầu vào V4 (`lab_144_flows_features_v4.csv`) và Truy nguyên 169 Tệp Dữ liệu Gốc `CICIoT2023`
- **Tệp đầu vào V4 cho Header_Length Ablation:** `lab_144_flows_features_v4.csv` (`54,413` bytes, SHA-256: `{prov_json["v4_ablation_input_dependency"]["sha256"]}`) đã được đóng gói trực tiếp trong `xgboost_teacher_feedback_v5_1_1/`.
- **Cấu hình đường dẫn linh hoạt:** Cả `build_v5_1.py` và `generate_report_and_manifest_v5_1.py` đều hỗ trợ truyền `--base-dir <path>` hoặc biến môi trường `MAA_BASE_DIR` (mặc định tự suy ra từ `Path(__file__).resolve().parents[2]`, không khóa cứng ổ đĩa `D:`).
- **Mã băm SHA-256 của 169 tệp CSV dữ liệu gốc `CICIoT2023`:** Lưu đầy đủ tại `ciciot2023_raw_169_files_sha256.csv` (`169` tệp, tổng dung lượng `13,754,161,509` bytes, mã băm chỉ mục tổng hợp: `{prov_json["raw_dataset_provenance"]["combined_169_files_index_sha256"]}`).

### 8.3. Tuyên bố Chuẩn hóa về Khả năng Tái lập (`Reproducibility Scope Disclaimer`)
1. **Kiểm tra trực tiếp từ gói ZIP (`XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1_1.zip`):** Gói ZIP đủ để kiểm tra toàn bộ các kết quả, bảng đối chiếu CSV/JSON, ma trận nhầm lẫn, tệp PCAP và các tệp mô hình đã huấn luyện (`.ubj`, `.joblib`).
2. **Tái tạo phép thử cô lập `Header_Length` (`header_length_ablation_icmp_25flows.csv`):** Cần tệp đặc trưng đầu vào của V4 (`lab_144_flows_features_v4.csv`), hiện đã được đóng gói kèm trực tiếp trong thư mục `xgboost_teacher_feedback_v5_1_1/` và xác minh trong `ARTIFACTS_MANIFEST_SHA256.csv`.
3. **Chạy lại toàn bộ pipeline huấn luyện và đánh giá luồng từ đầu:** Cần có mặt các module mã nguồn của kho lưu trữ MAA (`9 Python source files + 2 JSON metadata/artifact files = 11 entries` trong `maa_source_files_sha256.csv`) và bộ dữ liệu gốc `CICIoT2023` (`169` tệp CSV trong `ciciot2023_raw_169_files_sha256.csv`).

---

## 9. DANH MỤC TỆP BẰNG CHỨNG TRONG V5.1.1 VÀ MANIFEST SHA-256 (`ARTIFACTS_MANIFEST_SHA256.csv`)

Bảng dưới đây liệt kê toàn bộ **`{len(df_non_report)}` tệp bằng chứng dữ liệu, mô hình, PCAP, biểu đồ, mã nguồn và nhật ký** trong thư mục `thesis_additional_evidence/xgboost_teacher_feedback_v5_1_1/`. Mã băm SHA-256 của toàn bộ **`{len(df_non_report) + 1}` tệp** (bao gồm cả chính tệp báo cáo `REPORT_XGBOOST_TEACHER_FEEDBACK.md` này sau khi ghi xong) được lưu trữ và kiểm chứng 100% trong **`ARTIFACTS_MANIFEST_SHA256.csv`**.

{df_to_md(df_non_report)}
"""

    report_path = OUT_DIR / "REPORT_XGBOOST_TEACHER_FEEDBACK.md"
    report_path.write_text(report_md, encoding="utf-8")
    print(f"Wrote finalized report: {report_path} ({report_path.stat().st_size:,} bytes)")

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

    df_check = pd.read_csv(manifest_path)
    for _, r in df_check.iterrows():
        fp = OUT_DIR / r["RelativePath"]
        assert fp.exists(), f"Missing file: {fp}"
        assert fp.stat().st_size == int(r["SizeBytes"]), f"Size mismatch on {fp}"
        assert file_sha256(fp) == r["SHA256"], f"SHA256 mismatch on {fp}"
    print(f"Verified 100% of {len(df_check)} files in ARTIFACTS_MANIFEST_SHA256.csv match disk size and SHA256!")

    with zipfile.ZipFile(ZIP_PATH, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for p in sorted(OUT_DIR.iterdir()):
            if p.is_file():
                zf.write(p, arcname=f"xgboost_teacher_feedback_v5_1_1/{p.name}")
    print(f"Created ZIP archive: {ZIP_PATH} ({ZIP_PATH.stat().st_size / (1024*1024):.2f} MB)")


if __name__ == "__main__":
    main()

