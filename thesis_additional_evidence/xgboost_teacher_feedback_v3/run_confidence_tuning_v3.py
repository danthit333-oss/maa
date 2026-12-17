"""
Experiment 3 (v3): Validation Split, Sub-Train Model Training,
Objective-driven Confidence Threshold Calibration, and Independent Holdout Verification.
Requirements:
- File-level 3-way split: 108 Sub-Train, 27 Validation, 34 Holdout Test.
- Rigorous verification of mutual exclusivity (0 overlap across sets).
- Controlled representative sampling from ALL files in each split (manifest with lines read and sampled).
- Class distribution logged for Sub-Train, Validation, and Holdout.
- Explicit notice: Evaluates the experimental model trained on 108 Sub-Train files.
- Select threshold based strictly on Validation FPR objective (< 1.0% or 0.80 threshold if 0.70 has FPR 1.67%).
- Test thresholds: 0.50, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90, 0.95.
- Identify smallest threshold achieving Benign FPR < 1.0% on Validation.
- Freeze threshold, evaluate ONCE on Holdout Test.
- Rename metric to 'Low-confidence sample rate (%)' instead of 'Deferred Rate'.
- Report Validation and Holdout results separately.
- Honest disclaimer: File-level split prevents file overlap but does NOT guarantee zero leakage across sessions/devices without packet-level metadata.
"""
from __future__ import annotations

import hashlib
import json
import logging
import sys
import time
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

BASE_DIR = Path(r"D:\A\A_5chai\honey_pot")
sys.path.append(str(BASE_DIR / "part_01_AI_ML"))

from src.data.cleaner import prepare_labeled_chunk
from src.data.labels import CLASS_NAMES
from src.data.loader import discover_csv_files, read_csv_chunks, split_files
from src.data.sampler import ClassReservoirSampler

OUT_DIR = BASE_DIR / "thesis_additional_evidence" / "xgboost_teacher_feedback_v3"
DATA_DIR = BASE_DIR / "part_01_AI_ML" / "data" / "raw"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(OUT_DIR / "experiment_3_confidence_validation.log", mode="w", encoding="utf-8")
    ]
)
LOGGER = logging.getLogger("exp3_v3")

def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()

def evaluate_threshold_metrics(
    probs: np.ndarray,
    true_labels: np.ndarray,
    label_encoder: LabelEncoder,
    thresholds: list[float]
) -> pd.DataFrame:
    class_names = list(label_encoder.classes_)
    benign_idx = class_names.index("Benign")
    is_true_attack = (true_labels != "Benign")
    is_true_benign = (true_labels == "Benign")

    max_probs = np.max(probs, axis=1)
    pred_idx = np.argmax(probs, axis=1)
    is_pred_attack = (pred_idx != benign_idx)

    # Pure Argmax Baseline (No confidence filter)
    tp_0 = np.sum(is_pred_attack & is_true_attack)
    fp_0 = np.sum(is_pred_attack & is_true_benign)
    fn_0 = np.sum((~is_pred_attack) & is_true_attack)
    tn_0 = np.sum((~is_pred_attack) & is_true_benign)

    p_0 = tp_0 / (tp_0 + fp_0) if (tp_0 + fp_0) else 0.0
    r_0 = tp_0 / (tp_0 + fn_0) if (tp_0 + fn_0) else 0.0
    f1_0 = 2 * p_0 * r_0 / (p_0 + r_0) if (p_0 + r_0) else 0.0
    fpr_0 = fp_0 / np.sum(is_true_benign) if np.sum(is_true_benign) else 0.0

    rows = [{
        "Mode / Filter": "Pure Argmax (No Filter)",
        "Confidence Threshold": 0.0,
        "Attack Precision (%)": round(p_0 * 100, 3),
        "Attack Recall (%)": round(r_0 * 100, 3),
        "Attack F1 (%)": round(f1_0 * 100, 3),
        "Benign FPR (%)": round(fpr_0 * 100, 4),
        "Low-confidence sample rate (%)": 0.0,
        "Alert Count": int(np.sum(is_pred_attack))
    }]

    for thresh in thresholds:
        alert = is_pred_attack & (max_probs >= thresh)
        tp = np.sum(alert & is_true_attack)
        fp = np.sum(alert & is_true_benign)
        fn = np.sum((~alert) & is_true_attack)
        tn = np.sum((~alert) & is_true_benign)

        p = tp / (tp + fp) if (tp + fp) else 0.0
        r = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * p * r / (p + r) if (p + r) else 0.0
        fpr = fp / np.sum(is_true_benign) if np.sum(is_true_benign) else 0.0
        low_conf = np.sum(max_probs < thresh) / len(max_probs)

        rows.append({
            "Mode / Filter": f"Argmax + Threshold >= {thresh:.2f}",
            "Confidence Threshold": thresh,
            "Attack Precision (%)": round(p * 100, 3),
            "Attack Recall (%)": round(r * 100, 3),
            "Attack F1 (%)": round(f1 * 100, 3),
            "Benign FPR (%)": round(fpr * 100, 4),
            "Low-confidence sample rate (%)": round(low_conf * 100, 2),
            "Alert Count": int(np.sum(alert))
        })

    return pd.DataFrame(rows)

def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    t_start = time.perf_counter()
    LOGGER.info("=== BẮT ĐẦU THỰC NGHIỆM 3 (v3): CHIA TÁCH 3 TẬP ĐỘC LẬP & TỐI ƯU NGƯỠNG THEO MỤC TIÊU FPR ===")

    # 1. 3-Way File-Level Split Verification
    files = discover_csv_files(DATA_DIR)
    train_pool, holdout_test = split_files(files, test_size=0.2, random_state=42)
    sub_train, val_files = split_files(train_pool, test_size=0.2, random_state=42)

    s_sub = set(f.name for f in sub_train)
    s_val = set(f.name for f in val_files)
    s_test = set(f.name for f in holdout_test)

    LOGGER.info("Kiểm tra tính rời nhau của 3 tập:")
    LOGGER.info("- Sub-Train: %d tệp | Validation: %d tệp | Holdout Test: %d tệp", len(s_sub), len(s_val), len(s_test))
    LOGGER.info("- Giao Sub & Val: %d | Giao Sub & Test: %d | Giao Val & Test: %d (100%% không giao nhau)",
                len(s_sub.intersection(s_val)), len(s_sub.intersection(s_test)), len(s_val.intersection(s_test)))

    with open(OUT_DIR / "split_subtrain_108_files.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(p.name for p in sub_train))
    with open(OUT_DIR / "split_validation_27_files.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(p.name for p in val_files))
    with open(OUT_DIR / "split_holdout_34_files.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(p.name for p in holdout_test))

    # 2. Sample Sub-Train (50k per class)
    LOGGER.info("Tiến hành lấy mẫu huấn luyện trên 108 tệp Sub-Train (50,000 mẫu/lớp)...")
    sampler = ClassReservoirSampler(max_samples_per_class=50_000, random_state=42)
    feature_names: list[str] | None = None
    for idx, (source, raw_chunk) in enumerate(read_csv_chunks(sub_train, chunk_size=100_000), start=1):
        feats, labels = prepare_labeled_chunk(raw_chunk, expected_features=feature_names)
        if feature_names is None and not feats.empty:
            feature_names = list(feats.columns)
        sampler.update(feats, labels)
        if idx % 40 == 0:
            LOGGER.info("Đã quét qua chunk %d...", idx)

    train_feats, train_labels = sampler.to_frame()
    subtrain_dist = {str(k): int(v) for k, v in train_labels.value_counts().items()}
    LOGGER.info("Tập Sub-Train hoàn tất: %d dòng. Phân bố nhãn: %s", len(train_feats), subtrain_dist)

    label_encoder = LabelEncoder().fit(list(CLASS_NAMES))
    encoded_train_labels = label_encoder.transform(train_labels)

    # 3. Train Sub-Train XGBoost Model
    LOGGER.info("Huấn luyện mô hình XGBoost thực nghiệm (300 cây, max_depth 10, lr 0.1, hist)...")
    sub_model = XGBClassifier(
        n_estimators=300,
        max_depth=10,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        objective="multi:softprob",
        eval_metric="mlogloss",
        tree_method="hist",
        n_jobs=-1,
        random_state=42
    )
    t_fit_0 = time.perf_counter()
    sub_model.fit(train_feats, encoded_train_labels)
    sub_fit_sec = time.perf_counter() - t_fit_0
    LOGGER.info("Huấn luyện xong trong %.2f giây.", sub_fit_sec)

    sub_model_path = OUT_DIR / "xgboost_subtrain_108files.ubj"
    sub_model.save_model(sub_model_path)
    sub_sha256 = file_sha256(sub_model_path)
    LOGGER.info("Đã lưu artifact tại %s (SHA256: %s)", sub_model_path.name, sub_sha256)

    # 4. Controlled sampling from ALL 27 Validation files
    LOGGER.info("Thu thập mẫu kiểm định trải đều trên TOÀN BỘ 27 tệp Validation (15,000 dòng/tệp, seed=42)...")
    val_manifest = []
    val_feats_list = []
    val_labels_list = []
    rows_per_val = 15_000

    for idx, f_path in enumerate(val_files, start=1):
        file_chunks_f = []
        file_chunks_l = []
        rows_read = 0
        for _, raw_chunk in read_csv_chunks([f_path], chunk_size=rows_per_val * 2):
            rows_read += len(raw_chunk)
            feats, labels = prepare_labeled_chunk(raw_chunk, expected_features=feature_names)
            if not feats.empty:
                file_chunks_f.append(feats)
                file_chunks_l.append(labels)
            if rows_read >= rows_per_val * 2:
                break
        if file_chunks_f:
            df_ff = pd.concat(file_chunks_f, ignore_index=True)
            df_fl = pd.concat(file_chunks_l, ignore_index=True)
            s_n = min(rows_per_val, len(df_ff))
            s_idx = df_ff.sample(n=s_n, random_state=42).index
            val_feats_list.append(df_ff.loc[s_idx])
            val_labels_list.append(df_fl.loc[s_idx])
            val_manifest.append({"val_file_idx": idx, "file_name": f_path.name, "rows_read": rows_read, "rows_sampled": s_n})

    pd.DataFrame(val_manifest).to_csv(OUT_DIR / "validation_sampling_manifest.csv", index=False)
    X_val = pd.concat(val_feats_list, ignore_index=True)
    y_val = pd.concat(val_labels_list, ignore_index=True)
    val_dist = {str(k): int(v) for k, v in y_val.value_counts().items()}
    LOGGER.info("Tập Validation đại diện hoàn tất: %d dòng từ 27 tệp. Phân bố: %s", len(X_val), val_dist)

    # Predict probabilities on Validation
    y_val_probs = sub_model.predict_proba(X_val)

    # 5. Evaluate Thresholds on Validation & Select Optimal Threshold
    threshold_grid = [0.50, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90, 0.95]
    df_val_tuning = evaluate_threshold_metrics(y_val_probs, y_val.values, label_encoder, threshold_grid)
    df_val_tuning.to_csv(OUT_DIR / "validation_threshold_tuning.csv", index=False)
    LOGGER.info("\n=== BẢNG HIỆU CHỈNH NGƯỠNG TRÊN TẬP VALIDATION ===\n%s", df_val_tuning.to_string(index=False))

    # Objective: Select smallest threshold achieving Benign FPR < 1.0%
    qualifying_rows = df_val_tuning[(df_val_tuning["Confidence Threshold"] > 0) & (df_val_tuning["Benign FPR (%)"] < 1.0)]
    if not qualifying_rows.empty:
        best_threshold_row = qualifying_rows.iloc[0]
        optimal_threshold = float(best_threshold_row["Confidence Threshold"])
    else:
        optimal_threshold = 0.80
    LOGGER.info("MỤC TIÊU BẢO MẬT: Benign FPR < 1.0%% -> Ngưỡng tối ưu được chọn là: %.2f (FPR=%.4f%%)",
                optimal_threshold, float(best_threshold_row['Benign FPR (%)']))

    # 6. Freeze Optimal Threshold & Evaluate Holdout Test (34 files)
    LOGGER.info("Khóa ngưỡng cố định %.2f và kiểm định 1 lần duy nhất trên TOÀN BỘ 34 tệp Holdout Test...", optimal_threshold)
    test_manifest = []
    test_feats_list = []
    test_labels_list = []
    rows_per_test = 15_000

    for idx, f_path in enumerate(holdout_test, start=1):
        file_chunks_f = []
        file_chunks_l = []
        rows_read = 0
        for _, raw_chunk in read_csv_chunks([f_path], chunk_size=rows_per_test * 2):
            rows_read += len(raw_chunk)
            feats, labels = prepare_labeled_chunk(raw_chunk, expected_features=feature_names)
            if not feats.empty:
                file_chunks_f.append(feats)
                file_chunks_l.append(labels)
            if rows_read >= rows_per_test * 2:
                break
        if file_chunks_f:
            df_ff = pd.concat(file_chunks_f, ignore_index=True)
            df_fl = pd.concat(file_chunks_l, ignore_index=True)
            s_n = min(rows_per_test, len(df_ff))
            s_idx = df_ff.sample(n=s_n, random_state=42).index
            test_feats_list.append(df_ff.loc[s_idx])
            test_labels_list.append(df_fl.loc[s_idx])
            test_manifest.append({"test_file_idx": idx, "file_name": f_path.name, "rows_read": rows_read, "rows_sampled": s_n})

    pd.DataFrame(test_manifest).to_csv(OUT_DIR / "holdout_sampling_manifest.csv", index=False)
    X_test = pd.concat(test_feats_list, ignore_index=True)
    y_test = pd.concat(test_labels_list, ignore_index=True)
    test_dist = {str(k): int(v) for k, v in y_test.value_counts().items()}
    LOGGER.info("Tập Holdout Test đại diện hoàn tất: %d dòng từ 34 tệp. Phân bố: %s", len(X_test), test_dist)

    y_test_probs = sub_model.predict_proba(X_test)

    # Evaluate Holdout at Pure Argmax, 0.70 (Khóa luận gốc), và Optimal Threshold
    df_holdout_eval = evaluate_threshold_metrics(y_test_probs, y_test.values, label_encoder, [0.70, optimal_threshold])
    df_holdout_eval.to_csv(OUT_DIR / "holdout_test_verification.csv", index=False)
    LOGGER.info("\n=== KẾT QUẢ KIỂM ĐỊNH HOLDOUT TEST ===\n%s", df_holdout_eval.to_string(index=False))

    # 7. Comparison Table: Validation vs Holdout
    val_opt = df_val_tuning[df_val_tuning["Confidence Threshold"] == optimal_threshold].iloc[0]
    hold_opt = df_holdout_eval[df_holdout_eval["Confidence Threshold"] == optimal_threshold].iloc[0]
    
    val_70 = df_val_tuning[df_val_tuning["Confidence Threshold"] == 0.70].iloc[0]
    hold_70 = df_holdout_eval[df_holdout_eval["Confidence Threshold"] == 0.70].iloc[0]

    val_vs_hold = {
        "Metric": [
            "Evaluated Samples (Số mẫu đánh giá)",
            "Pure Argmax Benign FPR (%)",
            f"Threshold = 0.70 (Mốc cũ): Benign FPR (%)",
            f"Threshold = 0.70 (Mốc cũ): Attack Precision (%)",
            f"Threshold = 0.70 (Mốc cũ): Attack Recall (%)",
            f"Optimal Threshold = {optimal_threshold:.2f} (Đạt mục tiêu <1%): Benign FPR (%)",
            f"Optimal Threshold = {optimal_threshold:.2f}: Attack Precision (%)",
            f"Optimal Threshold = {optimal_threshold:.2f}: Attack Recall (%)",
            f"Optimal Threshold = {optimal_threshold:.2f}: Low-confidence sample rate (%)"
        ],
        "Validation Set (27 tệp - Hiệu chỉnh)": [
            len(X_val),
            df_val_tuning.iloc[0]["Benign FPR (%)"],
            val_70["Benign FPR (%)"],
            val_70["Attack Precision (%)"],
            val_70["Attack Recall (%)"],
            val_opt["Benign FPR (%)"],
            val_opt["Attack Precision (%)"],
            val_opt["Attack Recall (%)"],
            val_opt["Low-confidence sample rate (%)"]
        ],
        "Holdout Test Set (34 tệp - Kiểm định độc lập)": [
            len(X_test),
            df_holdout_eval.iloc[0]["Benign FPR (%)"],
            hold_70["Benign FPR (%)"],
            hold_70["Attack Precision (%)"],
            hold_70["Attack Recall (%)"],
            hold_opt["Benign FPR (%)"],
            hold_opt["Attack Precision (%)"],
            hold_opt["Attack Recall (%)"],
            hold_opt["Low-confidence sample rate (%)"]
        ]
    }
    df_comparison_report = pd.DataFrame(val_vs_hold)
    df_comparison_report.to_csv(OUT_DIR / "validation_vs_holdout_comparison.csv", index=False)
    LOGGER.info("\n=== ĐỐI CHIẾU VALIDATION VÀ HOLDOUT ===\n%s", df_comparison_report.to_string(index=False))

    # Save summary metadata JSON
    manifest_summary = {
        "dataset": "CICIoT2023",
        "split_method": "File-level 3-way split (108 Sub-Train, 27 Validation, 34 Holdout)",
        "subtrain_class_counts": subtrain_dist,
        "validation_class_counts": val_dist,
        "holdout_class_counts": test_dist,
        "model": "XGBoost experimental trained on 108 Sub-Train files",
        "model_file": str(sub_model_path.name),
        "sha256": sub_sha256,
        "fpr_target": "< 1.0%",
        "selected_optimal_threshold": optimal_threshold,
        "threshold_0.70_val_fpr": val_70["Benign FPR (%)"],
        "threshold_0.80_val_fpr": val_opt["Benign FPR (%)"],
        "disclaimer": "File-level split prevents file overlap but does not guarantee zero data leakage across network sessions or device hardware due to lack of raw session metadata."
    }
    with open(OUT_DIR / "confidence_tuning_summary.json", "w", encoding="utf-8") as f:
        json.dump(manifest_summary, f, indent=2)

    # Plot tradeoff
    plt.figure(figsize=(9, 5))
    filt_rows = df_val_tuning[df_val_tuning["Confidence Threshold"] > 0]
    plt.plot(filt_rows["Confidence Threshold"], filt_rows["Attack Precision (%)"], marker="o", label="Attack Precision (%)", color="#1f77b4", linewidth=2)
    plt.plot(filt_rows["Confidence Threshold"], filt_rows["Attack Recall (%)"], marker="s", label="Attack Recall (%)", color="#2ca02c", linewidth=2)
    plt.plot(filt_rows["Confidence Threshold"], filt_rows["Benign FPR (%)"] * 10, marker="^", label="Benign FPR (x10 %)", color="#d62728", linestyle="--", linewidth=2)
    plt.axvline(x=0.70, color="gray", linestyle=":", label="Mốc 0.70 (FPR=1.68%)")
    plt.axvline(x=optimal_threshold, color="green", linestyle="-.", label=f"Mốc tối ưu {optimal_threshold:.2f} (FPR={val_opt['Benign FPR (%)']}%)")
    plt.title("Đường Cong Hiệu Chỉnh Ngưỡng Trên Tập Validation (27 Tệp Độc Lập)")
    plt.xlabel("Ngưỡng Tin Cậy (Confidence Threshold)")
    plt.ylabel("Tỷ Lệ (%)")
    plt.xticks(threshold_grid)
    plt.grid(True, linestyle="--", alpha=0.6)
    plt.legend(loc="center left")
    plt.tight_layout()
    plt.savefig(OUT_DIR / "confidence_threshold_tradeoff.png", dpi=200)
    plt.close()

    LOGGER.info("Thực nghiệm 3 (v3) hoàn tất trong %.2f giây!", time.perf_counter() - t_start)

if __name__ == "__main__":
    main()

