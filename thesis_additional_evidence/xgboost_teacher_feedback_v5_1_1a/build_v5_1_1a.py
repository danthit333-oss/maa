"""
V5.1.1A Final Documentation & Metadata Hotfix Builder for CP21 XGBoost Evidence Package.
Creates `thesis_additional_evidence/xgboost_teacher_feedback_v5_1_1a/` and
`thesis_additional_evidence/XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1_1A.zip`
while preserving `v4`, `v5`, `v5_1`, and `v5_1_1` untouched.

Strictly implements all 7 items of V5.1.1A without retraining models,
re-running 9,560,672 rows, or modifying PCAP/benchmark numbers.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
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
SRC_V5_1_1_DIR = BASE_DIR / "thesis_additional_evidence" / "xgboost_teacher_feedback_v5_1_1"
OUT_DIR = BASE_DIR / "thesis_additional_evidence" / "xgboost_teacher_feedback_v5_1_1a"
ZIP_PATH = BASE_DIR / "thesis_additional_evidence" / "XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1_1A.zip"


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
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # 0. Copy all artifacts from V5.1.1 (except report/manifest which we regenerate)
    for item in SRC_V5_1_1_DIR.iterdir():
        if item.is_file() and item.name not in {"REPORT_XGBOOST_TEACHER_FEEDBACK.md", "ARTIFACTS_MANIFEST_SHA256.csv"}:
            shutil.copy2(item, OUT_DIR / item.name)

    # =========================================================================
    # ITEM 1 & ITEM 4: FIX confidence_tuning_summary.json
    # =========================================================================
    conf_path = OUT_DIR / "confidence_tuning_summary.json"
    conf_json = json.loads(conf_path.read_text(encoding="utf-8"))
    conf_json["evaluation_scope"] = (
        "Two-stage Validation on 27 file-level validation files: (1) 7-Class Hyperparameter Candidate Selection on 405,000-row Validation Reservoir, "
        "and (2) Binary Attack-vs-Benign Threshold Selection on 405,000-row Validation Reservoir with Full-Stream Validation check on the same 27 files, "
        "followed by Final Holdout Evaluation Using Pre-Specified Thresholds on 34 file-level held-out files."
    )
    conf_json["selected_experimental_config_name"] = "Candidate_2_Selected_Experimental_Config"
    conf_json["legacy_candidate_name"] = "Candidate_2_Selected_Production_Config"
    conf_json["candidate_name_reconciliation_note"] = (
        "Tên Candidate_2_Selected_Production_Config trong script và log thực nghiệm ban đầu là tên định danh nội bộ cũ. "
        "Trong báo cáo hoàn thiện, tên này được chuẩn hóa thành Candidate_2_Selected_Experimental_Config nhằm tránh hiểu nhầm "
        "rằng mô hình đã được triển khai production. Đây vẫn là cùng một cấu hình và cùng artifact xgboost_subtrain_108files.ubj."
    )
    conf_json["validation_and_holdout_protocol"] = {
        "step_1_validation_reservoir_selection": (
            "Validation Reservoir (405,000 rows sampled across the 27 Validation files): "
            "used for initial hyperparameter comparison across the 3 candidate configurations and initial selection of threshold 0.80."
        ),
        "step_2_full_stream_validation_check": (
            "Full-Stream Validation (all 8,052,938 valid rows of the exact same 27 Validation files): "
            "full-split evaluation on the same Validation split (contains the 405,000-row Reservoir as a subset, hence NOT statistically independent of the Reservoir) "
            "confirming Benign FPR = 0.8251% across the complete Validation split."
        ),
        "step_3_final_holdout_evaluation": (
            "Final Holdout Evaluation Using Pre-Specified Thresholds on 34 file-level held-out files (all 9,560,672 valid rows): "
            "threshold 0.80 was locked on Validation prior to Holdout evaluation; reference thresholds (0.0 Pure Argmax and 0.70 legacy baseline) "
            "are reported strictly for baseline comparison, with zero threshold tuning on Holdout."
        ),
        "threshold_transfer_restriction": (
            "Threshold 0.80 applies strictly to xgboost_subtrain_108files.ubj and MUST NOT be transferred to xgboost_original.ubj."
        ),
    }
    conf_path.write_text(json.dumps(conf_json, indent=2, ensure_ascii=False), encoding="utf-8")

    # =========================================================================
    # ITEM 6: UPDATE teacher_feedback_v5_1_checklist.csv
    # =========================================================================
    checklist_rows = [
        {
            "Audit_Item": "1. Validation & Holdout Protocol + JSON Metadata (confidence_tuning_summary.json)",
            "Verification_Status": "VERIFIED",
            "Scope_Qualification": "VERIFIED sau khi sửa trường evaluation_scope trong confidence_tuning_summary.json",
            "Primary_Evidence_File": "confidence_tuning_summary.json; REPORT_XGBOOST_TEACHER_FEEDBACK.md",
            "Scientific_Summary": (
                "Trường evaluation_scope trong confidence_tuning_summary.json và báo cáo Markdown đã đồng bộ thống nhất thuật ngữ: "
                "'Final Holdout Evaluation Using Pre-Specified Thresholds on 34 file-level held-out files'. "
                "Làm rõ Validation Reservoir (405k mẫu) và Full-Stream Validation (8.052.938 dòng) thuộc cùng 27 tệp Validation (quan hệ bao hàm, không độc lập), "
                "và bổ sung giới hạn của file-level split (không trùng lặp tệp nhưng chưa chứng minh độc lập tuyệt đối ở cấp session/device/scenario). "
                "Bổ sung trường legacy_candidate_name = Candidate_2_Selected_Production_Config để truy vết khớp với log thực nghiệm ban đầu."
            ),
        },
        {
            "Audit_Item": "2. Source Provenance & Reproducibility Metadata (9 Python + 2 JSON = 11 entries)",
            "Verification_Status": "VERIFIED",
            "Scope_Qualification": "VERIFIED trên toàn bộ mã nguồn được import, môi trường thực thi và 169 tệp dữ liệu gốc",
            "Primary_Evidence_File": "maa_source_files_sha256.csv; source_and_environment_provenance.json; ciciot2023_raw_169_files_sha256.csv",
            "Scientific_Summary": (
                "Xác minh chính xác 9 Python source files + 2 JSON metadata/artifact files = 11 entries trong maa_source_files_sha256.csv "
                "(không gọi 2 tệp JSON metadata là mã nguồn Python), kèm Git commit SHA (1000533e24907079afeb8ac2463ea31f70231264), "
                "working-tree status, phiên bản thư viện, tệp lab_144_flows_features_v4.csv đóng gói kèm, và SHA256 của 169 tệp CSV CICIoT2023 gốc."
            ),
        },
        {
            "Audit_Item": "3. Thực nghiệm UDP Port 80 & Chuẩn hóa Mode B (TCP + Payload Presence Port Heuristic)",
            "Verification_Status": "VERIFIED",
            "Scope_Qualification": "VERIFIED trong phạm vi lab (Controlled Lab PCAP / FlowAccumulator test)",
            "Primary_Evidence_File": "udp_port80_heuristic_audit.csv; udp_port80_test_traffic.pcap",
            "Scientific_Summary": (
                "Chứng minh trực tiếp trong phạm vi lab: gói tin Ethernet II / IPv4 / UDP (sport=50000 -> dport=80, có payload) khi đi qua "
                "FlowAccumulator nguyên bản của MAA (Mode A: Port-Only Heuristic) bị bật đồng thời HTTP=1.0 và UDP=1.0 (TCP=0.0). "
                "Đối chiếu với Mode B (TCP + Payload Presence Port Heuristic: kiểm tra TCP + payload > 0 + cổng dịch vụ; không phải L7 DPI; "
                "chưa triển khai vào production MAA) cho thấy luồng udp_port80_test_01 chuyển dự đoán từ Spoofing (0.629545) sang Recon (0.484441)."
            ),
        },
        {
            "Audit_Item": "4. Phép thử cô lập Header_Length (Ablation) trên 25 luồng ICMP & Kiểm toán LLC",
            "Verification_Status": "VERIFIED",
            "Scope_Qualification": "VERIFIED trong phạm vi phép thử kiểm soát (1 profile đặc trưng lặp lại trên 25 luồng 5-tuple khác IP nguồn)",
            "Primary_Evidence_File": "header_length_ablation_icmp_25flows.csv; lab_144_flows_features_v4.csv; llc_sensitivity_audit.csv",
            "Scientific_Summary": (
                "Chứng minh trong phạm vi phép thử kiểm soát: giữ nguyên 45 đặc trưng và chỉ thay đổi Header_Length (84.0 <-> 68.0) thì 25/25 luồng ICMP "
                "không đổi nhãn dự đoán; thay nhóm 6 đặc trưng kích thước gói (53B <-> 67B do khung Ethernet II 14B) thì 25/25 luồng đổi kết quả giữa DDoS và Recon. "
                "Ghi rõ vì địa chỉ IP không nằm trong 46 đặc trưng của mô hình nên 25 luồng ICMP (dù có 25 IP nguồn và 25 khóa 5-tuple khác nhau) có cùng "
                "một vector 46 đặc trưng trong mỗi phiên bản V4 và V5, thể hiện tính tái lập trên một profile đặc trưng lặp lại chứ không phải 25 mẫu đặc trưng độc lập."
            ),
        },
        {
            "Audit_Item": "5. Tách đối tượng Weighted Metrics JSON, PSI không trọng số & Taxonomy 46 đặc trưng 5 nhóm",
            "Verification_Status": "VERIFIED",
            "Scope_Qualification": "VERIFIED trên toàn bộ bảng CSV, JSON và báo cáo Markdown",
            "Primary_Evidence_File": "comparison_metrics.json; weighted_metrics_reconciliation_v5_1.csv; feature_taxonomy_46.csv",
            "Scientific_Summary": (
                "Tách riêng metrics_weighted_680k_legacy_int64 (tổng int64 XGB = 9,560,658; RF = 9,560,656) và metrics_weighted_680k_float_csv "
                "(Floating-point matrix rounded to 2 decimals: tổng XGB = 9,560,671.99; RF = 9,560,672.00); giữ Full-Stream Evaluation (9,560,672 mẫu) "
                "làm benchmark chính thức. Phân tách 46 đặc trưng thành 5 nhóm (14 Direct_Protocol_Flag + 8 Service_Port_Heuristic + 14 Approximated + "
                "8 Transformed + 2 Unverified = 46). Làm rõ passes_070_count trong Scapy chỉ là phép chiếu giả định với ngưỡng 0.70 chưa hiệu chuẩn."
            ),
        },
        {
            "Audit_Item": "6. Hiệu năng lớp thiểu số BruteForce (0.0286% Holdout) & Độ nhạy cờ dịch vụ dựa trên cổng",
            "Verification_Status": "PARTIALLY VERIFIED",
            "Scope_Qualification": "Giữ nguyên trạng thái PARTIALLY VERIFIED do cỡ mẫu nhỏ (2.736 mẫu / 9.56M) và độ nhạy cờ SSH=1.0",
            "Primary_Evidence_File": "per_class_comparison.csv; service_indicator_heuristic_audit.csv",
            "Scientific_Summary": (
                "Trên toàn bộ 9.560.672 dòng Holdout, lớp BruteForce chỉ chiếm 0.0286% (2.736 mẫu; XGBoost F1 = 69.64% vs RF F1 = 58.26%) "
                "và nhạy cảm với cờ dịch vụ SSH=1.0 dựa trên cổng. Giữ nguyên trạng thái PARTIALLY VERIFIED."
            ),
        },
        {
            "Audit_Item": "7. Công thức DPKT gốc của Duration/Tot_size, Bắt gói Live-NIC & Xác thực SSH thực tế trên Cowrie",
            "Verification_Status": "NOT VERIFIED",
            "Scope_Qualification": "Giữ nguyên trạng thái NOT VERIFIED (chưa có bằng chứng trực tiếp trong gói thực nghiệm này)",
            "Primary_Evidence_File": "feature_taxonomy_46.csv; source_and_environment_provenance.json",
            "Scientific_Summary": (
                "Không có mã nguồn DPKT gốc của Neto et al. (2023) để xác minh công thức gốc của Duration (TTL) và Tot_size; không có bằng chứng bắt gói "
                "trực tiếp trên card mạng vật lý (Live-NIC) và không có bằng chứng phiên đăng nhập xác thực SSH thực tế trên Cowrie Honeypot. Giữ nguyên NOT VERIFIED."
            ),
        },
    ]
    df_checklist = pd.DataFrame(checklist_rows)
    df_checklist.to_csv(OUT_DIR / "teacher_feedback_v5_1_checklist.csv", index=False)

    # Load all tables for automatic Markdown rendering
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

    report_md = f"""# BÁO CÁO KIỂM TOÁN VÀ HOÀN THIỆN BẰNG CHỨNG XGBOOST – BẢN HOÀN THIỆN TÀI LIỆU CUỐI CÙNG V5.1.1A (CP21)

**Dự án:** Hệ thống Giám sát An ninh Mạng Đa Tác tử (MAA - *Multi-Agent Architecture*)  
**Chuyên đề kiểm toán:** Thực nghiệm Mô hình Cây Tăng cường Độ dốc (**XGBoost** - *Extreme Gradient Boosting*)  
**Thư mục bàn giao V5.1.1A:** `thesis_additional_evidence/xgboost_teacher_feedback_v5_1_1a/` (Giữ nguyên toàn vẹn các thư mục `v4`, `v5`, `v5_1` và `v5_1_1`)  
**Nguyên tắc khoa học:** Toàn bộ bảng biểu và số liệu được kết xuất trực tiếp từ các tệp CSV/JSON thực nghiệm đã xác minh; phân định tường minh ba mức trạng thái xác minh **`VERIFIED`** (*Đã xác minh thực nghiệm trong phạm vi xác định*), **`PARTIALLY VERIFIED`** (*Xác minh một phần kèm điều kiện giới hạn*), và **`NOT VERIFIED`** (*Chưa có bằng chứng xác minh trực tiếp*).

---

## 1. BẢNG ĐỐI CHIẾU TỪNG GÓP Ý GIÁO VIÊN TRONG BẢN HOÀN THIỆN V5.1.1A (`teacher_feedback_v5_1_checklist.csv`)

{df_to_md(df_checklist)}

---

## 2. ĐỊNH DANH CÁC MÔ HÌNH SỬ DỤNG TRONG NHÓM THỰC NGHIỆM (MODEL PROVENANCE)

| Thực nghiệm | Tên Định danh Mô hình | Tệp Artifact trong V5.1.1A | Nguồn Sinh / Đường dẫn Gốc | Mã băm SHA-256 | Cấu hình & Cỡ mẫu Huấn luyện |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Thực nghiệm 1** *(XGB vs RF)* | `xgboost_retrained_identical` | `xgboost_retrained_identical.ubj` | Huấn luyện bởi `run_rf_experiment_v5.py` | `{comp_json["xgboost"]["sha256"]}` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`610,328` dòng từ 135 tệp train) |
| **Thực nghiệm 1** *(Baseline RF)* | `random_forest_identical` | `random_forest_identical.joblib` | Huấn luyện bởi `run_rf_experiment_v5.py` | `{comp_json["random_forest"]["sha256"]}` | `n_estimators=100, max_depth=15, seed=42` (Cùng `610,328` dòng huấn luyện với XGBoost) |
| **Thực nghiệm 2** *(PCAP, UDP/80, Ablation)* | `xgboost_original` | `xgboost_original.ubj` | Sao chép nguyên bản từ `part_01_AI_ML/artifacts/xgboost_model.ubj` | `18d3ebbe66d1abf869f3a5d8d88b02955e7a437b73f460e3fa67b6ac2e30595c` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`610,328` dòng từ 135 tệp train) |
| **Thực nghiệm 3** *(Val Search & Tuning)* | `xgboost_subtrain_108files` | `xgboost_subtrain_108files.ubj` | Huấn luyện bởi `run_confidence_tuning_v5.py` | `b4a0637b84844377eb361c52b4c3e0ce2566627812faafd2fa905066002709f1` | Cấu hình `Candidate_2_Selected_Experimental_Config` (`308,144` dòng từ 108 tệp Sub-Train) |

> **Ghi chú truy vết tên định danh cấu hình Candidate 2 (Mục 4 V5.1.1A):**  
> Tên `Candidate_2_Selected_Production_Config` trong script (`run_confidence_tuning_v5.py`) và log thực nghiệm ban đầu (`experiment_3_confidence_validation.log`) là tên định danh nội bộ cũ. Trong báo cáo hoàn thiện (cùng `hyperparameter_validation_search.csv` và `confidence_tuning_summary.json`), tên này được chuẩn hóa thành **`Candidate_2_Selected_Experimental_Config`** (kèm trường truy vết `legacy_candidate_name = "Candidate_2_Selected_Production_Config"` trong `confidence_tuning_summary.json`) nhằm tránh hiểu nhầm rằng mô hình đã được triển khai production. Đây vẫn là cùng một cấu hình và cùng artifact `xgboost_subtrain_108files.ubj` (SHA-256: `b4a0637b84844377eb361c52b4c3e0ce2566627812faafd2fa905066002709f1`).

---

## 3. KIỂM TOÁN UDP PORT 80 (`TCP + Payload Presence Port Heuristic`), PHÉP THỬ CÔ LẬP `HEADER_LENGTH` VÀ KỊCH BẢN TỔNG HỢP SCAPY

### 3.1. Thực nghiệm UDP Port 80 và Chuẩn hóa Tên Gọi Mode B (`udp_port80_heuristic_audit.csv`) — Trạng thái: `VERIFIED` (trong phạm vi lab)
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

### 3.2. Phép thử Cô lập `Header_Length` trên 25 Luồng ICMP và Giới hạn của Profile Đặc trưng Lặp lại (`header_length_ablation_icmp_25flows.csv`) — Trạng thái: `VERIFIED` (trong phạm vi phép thử kiểm soát)
Tệp đặc trưng đầu vào của phiên bản V4 được đóng gói trực tiếp vào thư mục bàn giao dưới tên **`lab_144_flows_features_v4.csv`** (lấy nguyên bản từ `xgboost_teacher_feedback_v4/lab_144_flows_features.csv`, kích thước `54,413` bytes, mã băm SHA-256: `0c28088acc5f1bf8dc238d5ddcbadb4df8e846f6ec5032d275dc98caf0ca02c5`).

Script `build_v5_1.py` đọc trực tiếp `lab_144_flows_features_v4.csv` (`Header_Length = 68.0`, `AVG = 53.0`, `LLC = 1.0` trên 25 luồng ICMP) và `lab_144_flows_features.csv` của V5 (`Header_Length = 84.0`, `AVG = 67.0`, `LLC = 0.0` trên 25 luồng ICMP), chạy suy luận bằng cùng mô hình `xgboost_original.ubj` cho 5 cấu hình đối chứng trên 25 luồng ICMP (`icmp_ping_01 .. icmp_ping_25`):

#### Bảng Kết quả Cô lập `Header_Length` trên 25 Luồng ICMP (Trích 5 luồng đầu từ `header_length_ablation_icmp_25flows.csv`; cả 25 luồng cho kết quả đồng nhất 100%)

{df_to_md(df_icmp_abl_view.head(5))}

#### Kết luận Khoa học và Giới hạn của Phép thử Cô lập `Header_Length`
1. **Kết quả phép thử cô lập:**
   - **Header_Length-only ablation (`84.0 <-> 68.0`):** Cả **25/25 luồng ICMP không đổi nhãn dự đoán** (trên nền V5 giữ nguyên `Recon` với `max_prob` dịch chuyển nhẹ từ `0.529004` sang `0.529599`; trên nền V4 giữ nguyên `DDoS` với `max_prob` từ `0.987477` sang `0.981112`).
   - **Packet-size group ablation (`53B <-> 67B`):** Khi thay nhóm 6 đặc trưng kích thước gói tin (`Tot_sum, Min, Max, AVG, Tot_size, Magnitue`) của V5 về giá trị gói 53B chưa đóng khung Ethernet của V4 (giữ `Header_Length = 84.0`), cả **25/25 luồng đổi kết quả sang `DDoS` (`max_prob = 0.981167`)**.
   - Do đó, **không kết luận `Header_Length` là nguyên nhân duy nhất** khiến 25 luồng ICMP chuyển từ `DDoS` sang `Recon`; đây là sự thay đổi kết quả giữa hai phiên bản thực nghiệm do bổ sung khung Ethernet II 14 bytes.
2. **Giới hạn về tính độc lập của 25 vector đặc trưng ICMP (Mục 3 V5.1.1A):**
   > Mặc dù có 25 flow ID khác nhau và 25 khóa 5-tuple khác nhau, 25 vector 46 đặc trưng ICMP trong mỗi phiên bản V4 và V5 là giống nhau. Nguyên nhân là địa chỉ IP không nằm trong bộ 46 đặc trưng của mô hình. Do đó, phép thử 25 flow thể hiện khả năng tái lập kết quả trên một profile đặc trưng được lặp lại, không phải 25 mẫu đặc trưng độc lập.

---

### 3.3. Kiểm toán Độ nhạy `LLC` (`llc_sensitivity_audit.csv`) và Cờ Dịch vụ SYN Scan (`service_indicator_heuristic_audit.csv`) — Trạng thái: `VERIFIED` (trong phạm vi lab)
- Tệp **`llc_sensitivity_audit.csv`** chứng minh trên toàn bộ 144 luồng Scapy: việc dùng `LLC = 0.0` (kiểm tra thực tế `LLC in pkt` trên khung Ethernet II chuẩn) so với `LLC = 1.0` (gán cứng `is_llc = True` tại `live_sensor.py#L165`) giữ nguyên **144/144 nhãn dự đoán** (độ lệch xác suất cực đại tối đa là `0.020962`).
- Bảng dưới đây trích 5 luồng quét SYN không tải từ **`service_indicator_heuristic_audit.csv`** khi đối chiếu giữa **Mode A (`MAA Port-Only Heuristic`)** và **Mode B (`TCP + Payload Presence Port Heuristic`)**:

{df_to_md(df_srv_changed)}

---

### 3.4. Tổng hợp Kết quả Suy luận trên 144 Luồng Scapy, Ý nghĩa `passes_070_count` và Kịch bản `Simulated SSH Banner Exchange` (`scapy_144_flows_scenario_breakdown.csv`)

{df_to_md(df_scapy_brk)}

> **Làm rõ ý nghĩa cột `passes_070_count` và phạm vi ngưỡng (Mục 5 V5.1.1A):**  
> `passes_070_count` chỉ thể hiện kết quả giả định khi áp dụng ngưỡng `maximum predicted class probability` `0.70` lên đầu ra của `xgboost_original` trong kịch bản Scapy. Đây không phải ngưỡng đã được hiệu chỉnh hoặc kiểm chứng cho mô hình `xgboost_original`. Ngưỡng `0.80` chỉ áp dụng cho `xgboost_subtrain_108files`.

#### Ma trận Đối chiếu Nhãn Thử nghiệm và Nhãn Dự đoán (`confusion_matrix_scapy_inference.csv`)

{df_to_md(df_cm_scapy)}

#### Diễn giải Chuẩn xác về Kịch bản `Simulated SSH Banner Exchange`
1. **Bản chất kịch bản:** 25 luồng trong kịch bản `Simulated SSH Banner Exchange` là **kịch bản trao đổi chuỗi banner tổng hợp bằng Scapy (*synthetic banner-exchange scenario generated via Scapy*)** trên cổng TCP 22, **không phải là phiên SSH hợp lệ hoàn chỉnh** và **không phải là phiên đăng nhập xác thực mật khẩu thực tế**.
2. **Quan hệ với không gian 7 nhãn mục tiêu:** Nhãn thử nghiệm `SSH_Banner_Exchange` nằm ngoài 7 nhãn mục tiêu huấn luyện của mô hình (`Benign, DDoS, DoS, Recon, BruteForce, Spoofing, Mirai`).
3. **Giới hạn bằng chứng thống kê và không quy kết OOD Detection:** Báo cáo **không khẳng định lớp `Benign` của CICIoT2023 có 0% SSH** (do `binary_features_comparison.csv` không cung cấp phân tích `SSH = 1` theo từng nhãn lớp). Việc mô hình phân loại tập đóng (*Closed-set Classifier*) gán 25 luồng tổng hợp có `SSH = 1.0` này vào lớp `BruteForce` (`maximum predicted class probability = 0.8239`) chỉ minh họa hành vi ép buộc chọn 1 trong 7 lớp đã học khi gặp cờ `SSH = 1.0`, **không khẳng định đã chứng minh cơ chế phát hiện dữ liệu ngoại lai (*Out-of-Distribution - OOD Detection*)**.

---

## 4. TÁCH ĐỐI TƯỢNG WEIGHTED METRICS TRONG JSON VÀ ĐỐI CHIẾU VỚI BENCHMARK CHÍNH THỨC 9.560.672 DÒNG

### 4.1. Bản chất Toán học của Trọng số Horvitz-Thompson và Các Chỉ số Ước lượng Có Trọng số — Trạng thái: `VERIFIED`
1. **Tính chất không chệch (*Unbiasedness*) chỉ áp dụng cho ước lượng tổng số đếm tuyến tính:** Với trọng số nghịch đảo xác suất chọn $w_i = N_i / k_i$ trên thiết kế lấy mẫu hạn ngạch cố định theo tệp, chỉ có ước lượng tổng số đếm tuyến tính ($\hat{{C}}_{{rc}} = \sum_{{i=1}}^{{34}} \sum_{{j=1}}^{{k_i}} w_i I_{{ij}}$) là ước lượng không chệch theo thiết kế lấy mẫu.
2. **Các chỉ số tỷ số phi tuyến (`Precision`, `Recall`, `F1`, `Macro F1`, `Benign FPR`) không mặc nhiên không chệch:** Các chỉ số này là hàm phi tuyến của các tổng ước lượng, do đó phải được mô tả đúng là **các chỉ số ước lượng có trọng số (*weighted plug-in ratio estimators*)**, không mặc nhiên không chệch trên mẫu hữu hạn.

### 4.2. Tách Bạch Hai Đối tượng JSON (`metrics_weighted_680k_legacy_int64` và `metrics_weighted_680k_float_csv`) & Tổng `int64` Chính xác (`9,560,658` và `9,560,656`)
Tệp **`comparison_metrics.json`** tách thành hai đối tượng riêng biệt cho mỗi mô hình (không trộn lẫn ma trận dấu phẩy động với các chỉ số tính từ ma trận `int64`):
1. **`metrics_weighted_680k_legacy_int64`:**
   - Lưu kết quả từ `metrics_from_confusion_matrix` trong `part_01_AI_ML/src/models/evaluate.py` (dòng 23: `matrix = np.asarray(matrix, dtype=np.int64)`):
     + **XGBoost `evaluate.py` `int64` sum:** **`9,560,658`** (`Macro F1 = 91.6375%`; chênh `0.0120` điểm phần trăm so với Full-Stream `91.6255%`).
     + **Random Forest `evaluate.py` `int64` sum:** **`9,560,656`** (`Macro F1 = 87.7099%`; chênh `0.3409` điểm phần trăm so với Full-Stream `87.3690%`).
2. **`metrics_weighted_680k_float_csv`:**
   - Tính trực tiếp từ **ma trận dấu phẩy động đã làm tròn 2 chữ số thập phân (`Floating-point matrix rounded to 2 decimals`)** trong `confusion_matrix_xgboost_weighted.csv` và `confusion_matrix_rf_weighted.csv`:
     + **XGBoost weighted CSV sum:** **`9,560,671.99`** (`Macro F1 = 91.6323%`; chênh `0.0068` điểm phần trăm so với Full-Stream `91.6255%`).
     + **Random Forest weighted CSV sum:** **`9,560,672.00`** (`Macro F1 = 87.7086%`; chênh `0.3396` điểm phần trăm so với Full-Stream `87.3690%`).
3. **Kết quả Benchmark Chính thức (`metrics_full_9560672`):**
   - Không sử dụng weighted metrics làm benchmark chính thức. Chế độ **Full-Stream Evaluation trên toàn bộ `9,560,672` mẫu hợp lệ của 34 tệp test tách riêng ở cấp độ tệp** là **Kết quả Benchmark Chính thức (*Official Primary Benchmark*)**.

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

{df_to_md(df_hp_search)}

#### Bảng Kiểm tra Toàn bộ Dữ liệu trên Cùng Validation Split `8.052.938` Dòng (`validation_threshold_tuning_full_8052938.csv`)

{df_to_md(df_val_full)}

#### Bảng Đánh giá Cuối cùng trên 34 Tệp Holdout Tách riêng ở Cấp độ Tệp — `Final Holdout Evaluation Using Pre-Specified Thresholds on 34 file-level held-out files` (`holdout_test_verification_full_9560672.csv`)

{df_to_md(df_hold_full)}

#### Bảng Tổng hợp Đối chiếu Validation vs Holdout (`validation_vs_holdout_comparison.csv`)

{df_to_md(df_val_vs_hold)}

---

## 7. CÁC GIỚI HẠN HỌC THUẬT VÀ ĐE DỌA ĐẾN HIỆU LỰC KẾT LUẬN (ACADEMIC LIMITATIONS & THREATS TO VALIDITY)

1. **Giới hạn của việc chia dữ liệu theo cấp độ tệp (*File-level Split Limitation* — Mục 2 V5.1.1A):**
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

## 8. SOURCE PROVENANCE (`9 Python + 2 JSON = 11 Entries`) VÀ TÍNH TÁI LẬP (`source_and_environment_provenance.json`)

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
- **Tệp đầu vào V4 cho Header_Length Ablation:** `lab_144_flows_features_v4.csv` (`54,413` bytes, SHA-256: `{prov_json["v4_ablation_input_dependency"]["sha256"]}`) đã được đóng gói trực tiếp trong `xgboost_teacher_feedback_v5_1_1a/`.
- **Mã băm SHA-256 của 169 tệp CSV dữ liệu gốc `CICIoT2023`:** Lưu đầy đủ tại `ciciot2023_raw_169_files_sha256.csv` (`169` tệp, tổng dung lượng `13,754,161,509` bytes, mã băm chỉ mục tổng hợp: `{prov_json["raw_dataset_provenance"]["combined_169_files_index_sha256"]}`).

### 8.3. Tuyên bố Chuẩn hóa về Khả năng Tái lập (`Reproducibility Scope Disclaimer`)
1. **Kiểm tra trực tiếp từ gói ZIP (`XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1_1A.zip`):** Gói ZIP đủ để kiểm tra toàn bộ các kết quả, bảng đối chiếu CSV/JSON, ma trận nhầm lẫn, tệp PCAP và các tệp mô hình đã huấn luyện (`.ubj`, `.joblib`).
2. **Tái tạo phép thử cô lập `Header_Length` (`header_length_ablation_icmp_25flows.csv`):** Cần tệp đặc trưng đầu vào của V4 (`lab_144_flows_features_v4.csv`), đã được đóng gói kèm trực tiếp trong thư mục bàn giao và xác minh trong `ARTIFACTS_MANIFEST_SHA256.csv`.
3. **Chạy lại toàn bộ pipeline huấn luyện và đánh giá luồng từ đầu:** Cần có mặt các module mã nguồn của kho lưu trữ MAA (`9 Python source files + 2 JSON metadata/artifact files = 11 entries` trong `maa_source_files_sha256.csv`) và bộ dữ liệu gốc `CICIoT2023` (`169` tệp CSV trong `ciciot2023_raw_169_files_sha256.csv`).

---

## 9. DANH MỤC TỆP BẰNG CHỨNG TRONG V5.1.1A VÀ MANIFEST SHA-256 (`ARTIFACTS_MANIFEST_SHA256.csv`)

Bảng dưới đây liệt kê toàn bộ **`{len(df_non_report)}` tệp bằng chứng dữ liệu, mô hình, PCAP, biểu đồ, mã nguồn và nhật ký** trong thư mục `thesis_additional_evidence/xgboost_teacher_feedback_v5_1_1a/`. Mã băm SHA-256 của toàn bộ **`{len(df_non_report) + 1}` tệp** (bao gồm cả chính tệp báo cáo `REPORT_XGBOOST_TEACHER_FEEDBACK.md` này sau khi ghi xong) được lưu trữ và kiểm chứng 100% trong **`ARTIFACTS_MANIFEST_SHA256.csv`**.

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
                zf.write(p, arcname=f"xgboost_teacher_feedback_v5_1_1a/{p.name}")
    print(f"Created ZIP archive: {ZIP_PATH} ({ZIP_PATH.stat().st_size / (1024*1024):.2f} MB)")


if __name__ == "__main__":
    main()

