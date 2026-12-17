"""
V5.1.1B Final Patch Builder – JSON Class Order & Provenance Consistency (CP21 XGBoost).
Creates `thesis_additional_evidence/xgboost_teacher_feedback_v5_1_1b/` and
`thesis_additional_evidence/XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1_1B.zip`
based on `XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1_1A.zip` while preserving all prior folders.

Strictly implements all 4 sections of V5.1.1B without retraining models,
re-running 9,560,672 rows, or modifying PCAP/verified benchmark results:
1. Fixes `per_class` and `class_order` in `metrics_weighted_680k_float_csv` inside
   `comparison_metrics.json` for both XGBoost and Random Forest by reading class order
   directly from the DataFrame index/columns of `confusion_matrix_*_weighted.csv`,
   preserving all verified aggregate metrics and running strict validation assertions.
2. Updates `source_and_environment_provenance.json` package/path/key references
   (`XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1_1A.zip`, `xgboost_teacher_feedback_v5_1_1a/`,
   `bundled_in_v5_1_1a`, plus `v5_1_1b` parity) while keeping V4 origin path, SHA256,
   size_bytes, commit SHA, and runtime versions unchanged.
3. Updates `teacher_feedback_v5_1_checklist.csv` to separate Source Provenance into
   `VERIFIED` (recorded metadata, Git commit, environment versions, SHA256 manifests) and
   `PARTIALLY VERIFIED` (standalone ZIP reproducibility because 9 Python source files and
   169 raw CICIoT2023 CSVs are not packaged in the ZIP), and records `VERIFIED` for
   Weighted Metrics JSON after passing all per-class and class-order assertions.
4. Generates `weighted_metrics_class_order_validation.log`, synchronized
   `REPORT_XGBOOST_TEACHER_FEEDBACK.md`, and `ARTIFACTS_MANIFEST_SHA256.csv`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import zipfile
from pathlib import Path
import numpy as np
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
SRC_V5_1_1A_DIR = BASE_DIR / "thesis_additional_evidence" / "xgboost_teacher_feedback_v5_1_1a"
OUT_DIR = BASE_DIR / "thesis_additional_evidence" / "xgboost_teacher_feedback_v5_1_1b"
ZIP_PATH = BASE_DIR / "thesis_additional_evidence" / "XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1_1B.zip"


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


def compute_and_verify_weighted_float_csv_metrics(
    csv_path: Path,
    existing_block: dict,
    expected_f1_pct_4dec: dict[str, float],
    model_label: str,
    log_lines: list[str],
) -> tuple[dict, pd.DataFrame]:
    """
    Reads class order directly from the DataFrame index of `confusion_matrix_*_weighted.csv`,
    verifies columns == index, computes per-class metrics in exact matrix order without touching
    `xgboost_original_manifest.json`, preserves verified aggregate metrics, and runs all assertions.
    """
    df = pd.read_csv(csv_path, index_col=0)
    row_index_classes = [str(c).strip() for c in df.index]
    col_index_classes = [str(c).strip() for c in df.columns]

    expected_matrix_order = [
        "Benign",
        "DDoS",
        "DoS",
        "Recon",
        "BruteForce",
        "Spoofing",
        "Mirai",
    ]

    # 1. Verify columns == index and matches expected matrix order
    assert row_index_classes == col_index_classes, (
        f"[{model_label}] CSV row index {row_index_classes} != column index {col_index_classes}"
    )
    assert row_index_classes == expected_matrix_order, (
        f"[{model_label}] CSV class order {row_index_classes} != expected {expected_matrix_order}"
    )

    mat = df.to_numpy(dtype=np.float64)
    total = float(mat.sum())
    diag = np.diag(mat)
    row_sums = mat.sum(axis=1)
    col_sums = mat.sum(axis=0)

    per_class = {}
    recomputed_f1s = []
    summary_rows = []
    for idx, cls_name in enumerate(row_index_classes):
        tp = float(diag[idx])
        sup = float(row_sums[idx])
        pred_pos = float(col_sums[idx])
        prec = float(tp / pred_pos) if pred_pos > 0.0 else 0.0
        rec = float(tp / sup) if sup > 0.0 else 0.0
        f1 = float(2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0.0 else 0.0
        recomputed_f1s.append(f1)
        per_class[cls_name] = {
            "precision": prec,
            "recall": rec,
            "f1": f1,
            "weighted_support_rounded_2dec": round(sup, 2),
        }
        summary_rows.append({
            "Model": model_label,
            "Matrix_Row_Col_Index": idx,
            "Class": cls_name,
            "Precision_pct": round(prec * 100.0, 4),
            "Recall_pct": round(rec * 100.0, 4),
            "F1_pct": round(f1 * 100.0, 4),
            "Expected_F1_pct": expected_f1_pct_4dec[cls_name],
            "Weighted_Support_2dec": round(sup, 2),
        })

    # Construct updated block while preserving verified aggregate metrics & matrix
    updated_block = {
        "matrix_source_type": existing_block["matrix_source_type"],
        "accuracy": existing_block["accuracy"],
        "macro_precision": existing_block["macro_precision"],
        "macro_recall": existing_block["macro_recall"],
        "macro_f1": existing_block["macro_f1"],
        "weighted_f1": existing_block["weighted_f1"],
        "benign_false_positive_rate": existing_block["benign_false_positive_rate"],
        "csv_matrix_sum_rows": existing_block["csv_matrix_sum_rows"],
        "per_class": per_class,
        "confusion_matrix_float_rounded_2dec": existing_block["confusion_matrix_float_rounded_2dec"],
        "class_order": list(row_index_classes),
    }

    # Assertions required by Section 1:
    # Assertion A: Class order in JSON matches row index and column index
    assert updated_block["class_order"] == row_index_classes == col_index_classes
    assert list(updated_block["per_class"].keys()) == row_index_classes

    # Assertion B: Per-class F1 in JSON matches recomputed values from weighted CSV and prompt's 4-decimal values
    for idx, cls_name in enumerate(row_index_classes):
        json_f1 = updated_block["per_class"][cls_name]["f1"]
        csv_f1 = recomputed_f1s[idx]
        assert abs(json_f1 - csv_f1) < 1e-15, f"[{model_label}] F1 mismatch on {cls_name}: {json_f1} vs {csv_f1}"
        f1_pct_4dec = round(json_f1 * 100.0, 4)
        exp_pct = expected_f1_pct_4dec[cls_name]
        assert abs(f1_pct_4dec - exp_pct) < 1e-9, (
            f"[{model_label}] 4-dec F1% mismatch on {cls_name}: got {f1_pct_4dec}%, expected {exp_pct}%"
        )

    # Assertion C: Macro F1 equals arithmetic mean of per-class F1 scores
    mean_f1 = float(np.mean([updated_block["per_class"][c]["f1"] for c in row_index_classes]))
    assert abs(updated_block["macro_f1"] - mean_f1) < 1e-12, (
        f"[{model_label}] Macro F1 mismatch: JSON={updated_block['macro_f1']} vs mean(per_class F1)={mean_f1}"
    )

    # Assertion D: Benign FPR is computed from the Benign row (index 0)
    benign_idx = row_index_classes.index("Benign")
    assert benign_idx == 0
    benign_tp = float(mat[benign_idx, benign_idx])
    benign_support = float(row_sums[benign_idx])
    benign_fp = benign_support - benign_tp
    recomputed_benign_fpr = float(benign_fp / benign_support)
    assert abs(updated_block["benign_false_positive_rate"] - recomputed_benign_fpr) < 1e-12, (
        f"[{model_label}] Benign FPR mismatch: JSON={updated_block['benign_false_positive_rate']} vs {recomputed_benign_fpr}"
    )

    # Assertion E: Confusion matrix in JSON is identical to CSV values
    assert np.allclose(np.array(updated_block["confusion_matrix_float_rounded_2dec"], dtype=np.float64), mat, atol=1e-9)
    assert abs(updated_block["csv_matrix_sum_rows"] - round(total, 2)) < 1e-9

    log_lines.append(f"=== [{model_label}] VALIDATION ASSERTIONS PASSED ===")
    log_lines.append(f"CSV File: {csv_path.name} (SHA256: {file_sha256(csv_path)})")
    log_lines.append(f"Row Index == Column Index == JSON class_order: {row_index_classes}")
    log_lines.append(f"Macro F1 (JSON): {updated_block['macro_f1']:.12f} | Mean(Per-Class F1): {mean_f1:.12f} | Diff: {abs(updated_block['macro_f1'] - mean_f1):.2e}")
    log_lines.append(
        f"Benign Row (idx={benign_idx}): Support={benign_support:.2f}, TP={benign_tp:.2f}, FP={benign_fp:.2f} "
        f"-> Benign FPR={recomputed_benign_fpr:.12f} ({recomputed_benign_fpr*100:.4f}%)"
    )
    log_lines.append("Per-Class Metrics (in exact matrix order):")
    for r in summary_rows:
        log_lines.append(
            f"  [{r['Matrix_Row_Col_Index']}] {r['Class']:<11} | "
            f"Precision={r['Precision_pct']:>8.4f}% | Recall={r['Recall_pct']:>8.4f}% | "
            f"F1={r['F1_pct']:>8.4f}% (Expected={r['Expected_F1_pct']:>8.4f}%) | "
            f"Weighted_Support={r['Weighted_Support_2dec']:>11.2f}"
        )
    log_lines.append("")

    return updated_block, pd.DataFrame(summary_rows)


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # 0. Copy all artifacts from V5.1.1A (except report/manifest which we regenerate)
    for item in SRC_V5_1_1A_DIR.iterdir():
        if item.is_file() and item.name not in {"REPORT_XGBOOST_TEACHER_FEEDBACK.md", "ARTIFACTS_MANIFEST_SHA256.csv"}:
            shutil.copy2(item, OUT_DIR / item.name)

    # Verify that weighted confusion matrix CSVs are byte-for-byte identical to V5.1.1A
    for cm_name in ["confusion_matrix_xgboost_weighted.csv", "confusion_matrix_rf_weighted.csv"]:
        assert file_sha256(OUT_DIR / cm_name) == file_sha256(SRC_V5_1_1A_DIR / cm_name), (
            f"Weighted confusion matrix {cm_name} must not be modified!"
        )

    # =========================================================================
    # SECTION 1: FIX CLASS ORDER IN WEIGHTED METRICS JSON & RUN ASSERTIONS
    # =========================================================================
    comp_path = OUT_DIR / "comparison_metrics.json"
    comp_json = json.loads(comp_path.read_text(encoding="utf-8"))

    expected_xgb_f1_pct = {
        "Benign": 94.9454,
        "DDoS": 99.9792,
        "DoS": 99.9409,
        "Recon": 87.4421,
        "BruteForce": 69.1447,
        "Spoofing": 89.9966,
        "Mirai": 99.9772,
    }
    expected_rf_f1_pct = {
        "Benign": 93.0469,
        "DDoS": 99.8469,
        "DoS": 99.7838,
        "Recon": 73.8253,
        "BruteForce": 60.7910,
        "Spoofing": 86.8964,
        "Mirai": 99.7697,
    }

    validation_log_lines = [
        "================================================================================",
        "V5.1.1B WEIGHTED METRICS JSON CLASS-ORDER & PER-CLASS VALIDATION LOG",
        "================================================================================",
        "Rule enforced: Read class order directly from DataFrame index/columns of",
        "confusion_matrix_xgboost_weighted.csv and confusion_matrix_rf_weighted.csv.",
        "Do NOT use alphabetical class_names from xgboost_original_manifest.json.",
        "",
    ]

    xgb_updated_block, df_xgb_w_per_class = compute_and_verify_weighted_float_csv_metrics(
        csv_path=OUT_DIR / "confusion_matrix_xgboost_weighted.csv",
        existing_block=comp_json["xgboost"]["metrics_weighted_680k_float_csv"],
        expected_f1_pct_4dec=expected_xgb_f1_pct,
        model_label="XGBoost (xgboost_retrained_identical)",
        log_lines=validation_log_lines,
    )
    rf_updated_block, df_rf_w_per_class = compute_and_verify_weighted_float_csv_metrics(
        csv_path=OUT_DIR / "confusion_matrix_rf_weighted.csv",
        existing_block=comp_json["random_forest"]["metrics_weighted_680k_float_csv"],
        expected_f1_pct_4dec=expected_rf_f1_pct,
        model_label="Random Forest (random_forest_identical)",
        log_lines=validation_log_lines,
    )

    comp_json["xgboost"]["metrics_weighted_680k_float_csv"] = xgb_updated_block
    comp_json["random_forest"]["metrics_weighted_680k_float_csv"] = rf_updated_block

    # Verify all 4 metric regimes in comparison_metrics.json now have identical class_order
    expected_order = ["Benign", "DDoS", "DoS", "Recon", "BruteForce", "Spoofing", "Mirai"]
    for model_key in ["xgboost", "random_forest"]:
        for regime_key in [
            "metrics_unweighted_680k",
            "metrics_full_9560672",
            "metrics_weighted_680k_legacy_int64",
            "metrics_weighted_680k_float_csv",
        ]:
            blk = comp_json[model_key][regime_key]
            assert blk["class_order"] == expected_order, f"Order mismatch in {model_key}.{regime_key}"
            assert list(blk["per_class"].keys()) == expected_order, f"per_class key mismatch in {model_key}.{regime_key}"

    validation_log_lines.append("ALL 4 REGIMES IN comparison_metrics.json (XGBoost & Random Forest) VERIFIED:")
    validation_log_lines.append(f"  Unified class_order across all regimes: {expected_order}")
    validation_log_lines.append("  Status: 100% PASS (Zero discrepancies)")

    comp_path.write_text(json.dumps(comp_json, indent=2, ensure_ascii=False), encoding="utf-8")

    val_log_path = OUT_DIR / "weighted_metrics_class_order_validation.log"
    val_log_path.write_text("\n".join(validation_log_lines) + "\n", encoding="utf-8")

    df_w_per_class_combined = pd.concat([df_xgb_w_per_class, df_rf_w_per_class], ignore_index=True)

    # =========================================================================
    # SECTION 2: FIX source_and_environment_provenance.json
    # =========================================================================
    prov_path = OUT_DIR / "source_and_environment_provenance.json"
    prov_json = json.loads(prov_path.read_text(encoding="utf-8"))

    # Replace old V5_1_1 package name, directory path, and key while preserving
    # V4 origin path, SHA256, size_bytes, commit SHA, and runtime versions.
    prov_json["reproducibility_scope_disclaimer"] = (
        "1. The standalone ZIP archive (XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1_1A.zip / "
        "XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1_1B.zip) allows direct inspection and verification "
        "of all packaged results, confusion matrices, audit CSV/JSON tables, PCAP files, and trained "
        "model binaries (.ubj/.joblib). "
        "2. Reproducing the Header_Length ablation (header_length_ablation_icmp_25flows.csv) requires "
        "the V4 feature CSV (lab_144_flows_features_v4.csv), which is now bundled directly inside "
        "xgboost_teacher_feedback_v5_1_1a/ (and xgboost_teacher_feedback_v5_1_1b/) and verified in "
        "ARTIFACTS_MANIFEST_SHA256.csv. "
        "3. Re-running the full training and 9,560,672-row streaming pipeline from scratch requires "
        "the external MAA repository modules (9 Python source files + 2 JSON metadata/artifact files = "
        "11 entries in maa_source_files_sha256.csv) and the raw CICIoT2023 dataset (169 CSV files, "
        "13.754 GB, indexed in ciciot2023_raw_169_files_sha256.csv)."
    )

    v4_dep = prov_json["v4_ablation_input_dependency"]
    assert v4_dep["origin_path"] == "thesis_additional_evidence/xgboost_teacher_feedback_v4/lab_144_flows_features.csv"
    assert v4_dep["size_bytes"] == 54413
    assert v4_dep["sha256"] == "0c28088acc5f1bf8dc238d5ddcbadb4df8e846f6ec5032d275dc98caf0ca02c5"

    prov_json["v4_ablation_input_dependency"] = {
        "file_name": v4_dep["file_name"],
        "origin_path": v4_dep["origin_path"],
        "bundled_in_v5_1_1a": True,
        "bundled_in_v5_1_1b": True,
        "size_bytes": v4_dep["size_bytes"],
        "sha256": v4_dep["sha256"],
    }

    prov_text = json.dumps(prov_json, indent=2, ensure_ascii=False)
    assert "XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1_1.zip" not in prov_text
    assert "xgboost_teacher_feedback_v5_1_1/" not in prov_text
    assert '"bundled_in_v5_1_1"' not in prov_text
    assert "XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1_1A.zip" in prov_text
    assert "xgboost_teacher_feedback_v5_1_1a/" in prov_text
    assert '"bundled_in_v5_1_1a": true' in prov_text
    prov_path.write_text(prov_text, encoding="utf-8")

    # =========================================================================
    # SECTION 3: UPDATE teacher_feedback_v5_1_checklist.csv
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
            "Audit_Item": "2A. Source Provenance Metadata (Git commit, Environment Versions & SHA256 Manifests)",
            "Verification_Status": "VERIFIED",
            "Scope_Qualification": "VERIFIED: provenance metadata, Git commit, environment versions và SHA256 manifest đã được ghi nhận",
            "Primary_Evidence_File": "source_and_environment_provenance.json; maa_source_files_sha256.csv; ciciot2023_raw_169_files_sha256.csv",
            "Scientific_Summary": (
                "Đã ghi nhận đầy đủ provenance metadata: Git commit SHA (1000533e24907079afeb8ac2463ea31f70231264), trạng thái working-tree, "
                "phiên bản môi trường thực thi (Python 3.11.15, XGBoost 3.2.0, Scikit-learn 1.9.0, Scapy 2.7.0), bảng SHA256 của 9 Python source files + "
                "2 JSON metadata/artifact files = 11 entries trong maa_source_files_sha256.csv, bảng SHA256 của 169 tệp CSV CICIoT2023 gốc, "
                "và đóng gói trực tiếp lab_144_flows_features_v4.csv (bundled_in_v5_1_1a = true) trong gói bằng chứng."
            ),
        },
        {
            "Audit_Item": "2B. Standalone ZIP End-to-End Reproducibility (Khả năng tái lập độc lập từ gói ZIP)",
            "Verification_Status": "PARTIALLY VERIFIED",
            "Scope_Qualification": "PARTIALLY VERIFIED: khả năng tái lập độc lập từ ZIP do 9 Python source files và 169 raw CICIoT2023 CSV không được đóng gói",
            "Primary_Evidence_File": "source_and_environment_provenance.json; maa_source_files_sha256.csv",
            "Scientific_Summary": (
                "Gói ZIP độc lập cho phép kiểm chứng trực tiếp toàn bộ kết quả, ma trận nhầm lẫn, tệp PCAP, mô hình (.ubj/.joblib) và tái tạo phép thử cô lập "
                "Header_Length từ lab_144_flows_features_v4.csv có sẵn trong ZIP. Tuy nhiên, khả năng tái lập lại từ đầu (re-running full training/streaming) "
                "chỉ ở mức PARTIALLY VERIFIED từ riêng gói ZIP vì 9 Python source files của kho mã nguồn MAA (included_in_standalone_zip = false) và "
                "169 tệp CSV CICIoT2023 gốc (13.754 GB) không được đóng gói bên trong ZIP; không tuyên bố xác minh lại nội dung byte-level của các tệp không có trong ZIP."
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
            "Audit_Item": "5. Weighted Metrics JSON Class Order, PSI không trọng số & Taxonomy 46 đặc trưng 5 nhóm",
            "Verification_Status": "VERIFIED",
            "Scope_Qualification": "VERIFIED sau khi sửa class order trong metrics_weighted_680k_float_csv và kiểm tra tất cả per-class metrics khớp CSV bằng validation assertions",
            "Primary_Evidence_File": "comparison_metrics.json; weighted_metrics_class_order_validation.log; weighted_metrics_reconciliation_v5_1.csv; feature_taxonomy_46.csv",
            "Scientific_Summary": (
                "Đã sửa dứt điểm lỗi thứ tự lớp trong metrics_weighted_680k_float_csv (cả XGBoost và Random Forest) bằng cách đọc class_order trực tiếp từ "
                "DataFrame index/columns của confusion_matrix_*_weighted.csv (Benign, DDoS, DoS, Recon, BruteForce, Spoofing, Mirai) thay vì class_names "
                "alphabetical của manifest. Đã chạy pass toàn bộ validation assertions trong weighted_metrics_class_order_validation.log: per-class F1 khớp 100% "
                "với CSV, Macro F1 bằng trung bình F1 các lớp, Benign FPR tính đúng từ hàng Benign, giữ nguyên các chỉ số aggregate và tách biệt rõ "
                "metrics_weighted_680k_legacy_int64 vs metrics_weighted_680k_float_csv vs Official Benchmark Full-Stream (9,560,672 mẫu)."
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

    # Load all tables for synchronized Markdown rendering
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

    report_md = f"""# BÁO CÁO KIỂM TOÁN VÀ HOÀN THIỆN BẰNG CHỨNG XGBOOST – BẢN HOÀN THIỆN NHẤT QUÁN CUỐI CÙNG V5.1.1B (CP21)

**Dự án:** Hệ thống Giám sát An ninh Mạng Đa Tác tử (MAA - *Multi-Agent Architecture*)  
**Chuyên đề kiểm toán:** Thực nghiệm Mô hình Cây Tăng cường Độ dốc (**XGBoost** - *Extreme Gradient Boosting*)  
**Thư mục bàn giao V5.1.1B:** `thesis_additional_evidence/xgboost_teacher_feedback_v5_1_1b/` (Giữ nguyên toàn vẹn các thư mục `v4`, `v5`, `v5_1`, `v5_1_1` và `v5_1_1a`)  
**Nguyên tắc khoa học:** Toàn bộ bảng biểu và số liệu được kết xuất trực tiếp từ các tệp CSV/JSON thực nghiệm đã xác minh; phân định tường minh ba mức trạng thái xác minh **`VERIFIED`** (*Đã xác minh thực nghiệm trong phạm vi xác định*), **`PARTIALLY VERIFIED`** (*Xác minh một phần kèm điều kiện giới hạn*), và **`NOT VERIFIED`** (*Chưa có bằng chứng xác minh trực tiếp*).

---

## 1. BẢNG ĐỐI CHIẾU TỪNG GÓP Ý GIÁO VIÊN TRONG BẢN HOÀN THIỆN V5.1.1B (`teacher_feedback_v5_1_checklist.csv`)

{df_to_md(df_checklist)}

---

## 2. ĐỊNH DANH CÁC MÔ HÌNH SỬ DỤNG TRONG NHÓM THỰC NGHIỆM (MODEL PROVENANCE)

| Thực nghiệm | Tên Định danh Mô hình | Tệp Artifact trong V5.1.1B | Nguồn Sinh / Đường dẫn Gốc | Mã băm SHA-256 | Cấu hình & Cỡ mẫu Huấn luyện |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Thực nghiệm 1** *(XGB vs RF)* | `xgboost_retrained_identical` | `xgboost_retrained_identical.ubj` | Huấn luyện bởi `run_rf_experiment_v5.py` | `{comp_json["xgboost"]["sha256"]}` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`610,328` dòng từ 135 tệp train) |
| **Thực nghiệm 1** *(Baseline RF)* | `random_forest_identical` | `random_forest_identical.joblib` | Huấn luyện bởi `run_rf_experiment_v5.py` | `{comp_json["random_forest"]["sha256"]}` | `n_estimators=100, max_depth=15, seed=42` (Cùng `610,328` dòng huấn luyện với XGBoost) |
| **Thực nghiệm 2** *(PCAP, UDP/80, Ablation)* | `xgboost_original` | `xgboost_original.ubj` | Sao chép nguyên bản từ `part_01_AI_ML/artifacts/xgboost_model.ubj` | `18d3ebbe66d1abf869f3a5d8d88b02955e7a437b73f460e3fa67b6ac2e30595c` | `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, hist, seed=42` (`610,328` dòng từ 135 tệp train) |
| **Thực nghiệm 3** *(Val Search & Tuning)* | `xgboost_subtrain_108files` | `xgboost_subtrain_108files.ubj` | Huấn luyện bởi `run_confidence_tuning_v5.py` | `b4a0637b84844377eb361c52b4c3e0ce2566627812faafd2fa905066002709f1` | Cấu hình `Candidate_2_Selected_Experimental_Config` (`308,144` dòng từ 108 tệp Sub-Train) |

> **Ghi chú truy vết tên định danh cấu hình Candidate 2:**  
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
2. **Giới hạn về tính độc lập của 25 vector đặc trưng ICMP:**
   > Mặc dù có 25 flow ID khác nhau và 25 khóa 5-tuple khác nhau, 25 vector 46 đặc trưng ICMP trong mỗi phiên bản V4 và V5 là giống nhau. Nguyên nhân là địa chỉ IP không nằm trong bộ 46 đặc trưng của mô hình. Do đó, phép thử 25 flow thể hiện khả năng tái lập kết quả trên một profile đặc trưng được lặp lại, không phải 25 mẫu đặc trưng độc lập.

---

### 3.3. Kiểm toán Độ nhạy `LLC` (`llc_sensitivity_audit.csv`) và Cờ Dịch vụ SYN Scan (`service_indicator_heuristic_audit.csv`) — Trạng thái: `VERIFIED` (trong phạm vi lab)
- Tệp **`llc_sensitivity_audit.csv`** chứng minh trên toàn bộ 144 luồng Scapy: việc dùng `LLC = 0.0` (kiểm tra thực tế `LLC in pkt` trên khung Ethernet II chuẩn) so với `LLC = 1.0` (gán cứng `is_llc = True` tại `live_sensor.py#L165`) giữ nguyên **144/144 nhãn dự đoán** (độ lệch xác suất cực đại tối đa là `0.020962`).
- Bảng dưới đây trích 5 luồng quét SYN không tải từ **`service_indicator_heuristic_audit.csv`** khi đối chiếu giữa **Mode A (`MAA Port-Only Heuristic`)** và **Mode B (`TCP + Payload Presence Port Heuristic`)**:

{df_to_md(df_srv_changed)}

---

### 3.4. Tổng hợp Kết quả Suy luận trên 144 Luồng Scapy, Ý nghĩa `passes_070_count` và Kịch bản `Simulated SSH Banner Exchange` (`scapy_144_flows_scenario_breakdown.csv`)

{df_to_md(df_scapy_brk)}

> **Làm rõ ý nghĩa cột `passes_070_count` và phạm vi ngưỡng:**  
> `passes_070_count` chỉ thể hiện kết quả giả định khi áp dụng ngưỡng `maximum predicted class probability` `0.70` lên đầu ra của `xgboost_original` trong kịch bản Scapy. Đây không phải ngưỡng đã được hiệu chỉnh hoặc kiểm chứng cho mô hình `xgboost_original`. Ngưỡng `0.80` chỉ áp dụng cho `xgboost_subtrain_108files`.

#### Ma trận Đối chiếu Nhãn Thử nghiệm và Nhãn Dự đoán (`confusion_matrix_scapy_inference.csv`)

{df_to_md(df_cm_scapy)}

#### Diễn giải Chuẩn xác về Kịch bản `Simulated SSH Banner Exchange`
1. **Bản chất kịch bản:** 25 luồng trong kịch bản `Simulated SSH Banner Exchange` là **kịch bản trao đổi chuỗi banner tổng hợp bằng Scapy (*synthetic banner-exchange scenario generated via Scapy*)** trên cổng TCP 22, **không phải là phiên SSH hợp lệ hoàn chỉnh** và **không phải là phiên đăng nhập xác thực mật khẩu thực tế**.
2. **Quan hệ với không gian 7 nhãn mục tiêu:** Nhãn thử nghiệm `SSH_Banner_Exchange` nằm ngoài 7 nhãn mục tiêu huấn luyện của mô hình (`Benign, DDoS, DoS, Recon, BruteForce, Spoofing, Mirai`).
3. **Giới hạn bằng chứng thống kê và không quy kết OOD Detection:** Báo cáo **không khẳng định lớp `Benign` của CICIoT2023 có 0% SSH** (do `binary_features_comparison.csv` không cung cấp phân tích `SSH = 1` theo từng nhãn lớp). Việc mô hình phân loại tập đóng (*Closed-set Classifier*) gán 25 luồng tổng hợp có `SSH = 1.0` này vào lớp `BruteForce` (`maximum predicted class probability = 0.8239`) chỉ minh họa hành vi ép buộc chọn 1 trong 7 lớp đã học khi gặp cờ `SSH = 1.0`, **không khẳng định đã chứng minh cơ chế phát hiện dữ liệu ngoại lai (*Out-of-Distribution - OOD Detection*)**.

---

## 4. TÁCH ĐỐI TƯỢNG WEIGHTED METRICS TRONG JSON, SỬA THỨ TỰ LỚP (`CLASS ORDER`) VÀ ĐỐI CHIẾU VỚI BENCHMARK CHÍNH THỨC 9.560.672 DÒNG

### 4.1. Bản chất Toán học của Trọng số Horvitz-Thompson và Các Chỉ số Ước lượng Có Trọng số — Trạng thái: `VERIFIED`
1. **Tính chất không chệch (*Unbiasedness*) chỉ áp dụng cho ước lượng tổng số đếm tuyến tính:** Với trọng số nghịch đảo xác suất chọn $w_i = N_i / k_i$ trên thiết kế lấy mẫu hạn ngạch cố định theo tệp, chỉ có ước lượng tổng số đếm tuyến tính ($\hat{{C}}_{{rc}} = \sum_{{i=1}}^{{34}} \sum_{{j=1}}^{{k_i}} w_i I_{{ij}}$) là ước lượng không chệch theo thiết kế lấy mẫu.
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

{df_to_md(df_w_per_class_combined)}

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
- **Git Commit SHA (`HEAD`):** `{prov_json["git_repository"]["commit_sha"]}` (Nhánh: `{prov_json["git_repository"]["branch"]}`)
- **Trạng thái Git Working-Tree:** `working_tree_clean = {prov_json["git_repository"]["working_tree_clean"]}` (`{prov_json["git_repository"]["working_tree_status_entry_count"]}` mục untracked/bằng chứng kiểm toán được liệt kê trong `source_and_environment_provenance.json`).
- **Phiên bản phần mềm:** Python `{prov_json["runtime_environment"]["python_version"]}` | XGBoost `{prov_json["runtime_environment"]["xgboost_version"]}` | Scikit-learn `{prov_json["runtime_environment"]["scikit_learn_version"]}` | Scapy `{prov_json["runtime_environment"]["scapy_version"]}` | NumPy `{prov_json["runtime_environment"]["numpy_version"]}` | Pandas `{prov_json["runtime_environment"]["pandas_version"]}`.
- **Phân loại chính xác 11 mục trong `maa_source_files_sha256.csv` và `source_and_environment_provenance.json`:**
  + **`9 Python source files` (`entry_type = Python_Source_File`):** `cleaner.py`, `labels.py`, `loader.py`, `sampler.py`, `evaluate.py`, `train.py`, `features.py`, `flow_features.py`, `live_sensor.py`.
  + **`2 JSON metadata/artifact files` (`entry_type = JSON_Metadata_Artifact`):** `part_01_AI_ML/artifacts/manifest.json` và `part_01_AI_ML/report/run_metadata.json`.
  + **Tổng cộng:** **`9 Python source files + 2 JSON metadata/artifact files = 11 entries`**.

{df_to_md(df_maa_src)}

### 8.2. Phụ thuộc Đầu vào V4 (`lab_144_flows_features_v4.csv`) và Truy nguyên 169 Tệp Dữ liệu Gốc `CICIoT2023`
- **Tệp đầu vào V4 cho Header_Length Ablation:** `lab_144_flows_features_v4.csv` (`54,413` bytes, SHA-256: `{prov_json["v4_ablation_input_dependency"]["sha256"]}`, `bundled_in_v5_1_1a = true`, `bundled_in_v5_1_1b = true`) được đóng gói trực tiếp trong thư mục bàn giao.
- **Mã băm SHA-256 của 169 tệp CSV dữ liệu gốc `CICIoT2023`:** Lưu đầy đủ tại `ciciot2023_raw_169_files_sha256.csv` (`169` tệp, tổng dung lượng `13,754,161,509` bytes, mã băm chỉ mục tổng hợp: `{prov_json["raw_dataset_provenance"]["combined_169_files_index_sha256"]}`).

---

## 9. DANH MỤC TỆP BẰNG CHỨNG TRONG V5.1.1B VÀ MANIFEST SHA-256 (`ARTIFACTS_MANIFEST_SHA256.csv`)

Bảng dưới đây liệt kê toàn bộ **`{len(df_non_report)}` tệp bằng chứng dữ liệu, mô hình, PCAP, biểu đồ, mã nguồn và nhật ký** trong thư mục `thesis_additional_evidence/xgboost_teacher_feedback_v5_1_1b/`. Mã băm SHA-256 của toàn bộ **`{len(df_non_report) + 1}` tệp** (bao gồm cả chính tệp báo cáo `REPORT_XGBOOST_TEACHER_FEEDBACK.md` này sau khi ghi xong) được lưu trữ và kiểm chứng 100% trong **`ARTIFACTS_MANIFEST_SHA256.csv`**.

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
                zf.write(p, arcname=f"xgboost_teacher_feedback_v5_1_1b/{p.name}")
    print(f"Created ZIP archive: {ZIP_PATH} ({ZIP_PATH.stat().st_size / (1024*1024):.2f} MB)")


if __name__ == "__main__":
    main()

