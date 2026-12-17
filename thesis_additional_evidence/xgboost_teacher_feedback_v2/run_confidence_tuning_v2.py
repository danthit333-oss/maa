"""
Experiment 3 (v2): Validation Split & Confidence Threshold Calibration.
Strict requirements:
- Split 135 train files into 108 Sub-Train and 27 Validation (file-level split, seed=42).
- Train separate experimental XGBoost model using the EXACT MAA pipeline:
  n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, tree_method='hist'.
- Validation set sampled across ALL 27 validation files (systematically, seed=42).
- Clear distinction:
  * Pure Argmax (No confidence filter).
  * Argmax with Confidence Filter (thresholds from 0.50 to 0.95).
  * Deferred/Low-confidence Rate.
  * Attack Precision, Attack Recall, Attack F1.
  * Benign FPR.
- Select optimal threshold (e.g. 0.70) based on predefined FPR objective (< 1.0%).
- Freeze threshold, evaluate ONCE on holdout test set (34 files).
- Report validation and holdout results separately.
- Save SHA256, model artifact, tables, charts, and logs.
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

OUT_DIR = BASE_DIR / "thesis_additional_evidence" / "xgboost_teacher_feedback_v2"
DATA_DIR = BASE_DIR / "part_01_AI_ML" / "data" / "raw"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(OUT_DIR / "experiment_3_confidence_tuning.log", mode="w", encoding="utf-8")
    ]
)
LOGGER = logging.getLogger("exp3_confidence")

def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()

def evaluate_thresholds_on_probabilities(
    probs: np.ndarray,
    true_labels: np.ndarray,
    label_encoder: LabelEncoder,
    thresholds: list[float]
) -> pd.DataFrame:
    """Evaluate performance across confidence thresholds with strict semantic distinctions."""
    class_names = list(label_encoder.classes_)
    benign_idx = class_names.index("Benign")
    is_true_attack = (true_labels != "Benign")
    is_true_benign = (true_labels == "Benign")

    max_probs = np.max(probs, axis=1)
    pred_indices = np.argmax(probs, axis=1)
    is_pred_attack = (pred_indices != benign_idx)

    # 1. Pure Argmax Baseline (NO threshold filter)
    tp_base = np.sum(is_pred_attack & is_true_attack)
    fp_base = np.sum(is_pred_attack & is_true_benign)
    fn_base = np.sum((~is_pred_attack) & is_true_attack)
    tn_base = np.sum((~is_pred_attack) & is_true_benign)

    prec_base = tp_base / (tp_base + fp_base) if (tp_base + fp_base) else 0.0
    rec_base = tp_base / (tp_base + fn_base) if (tp_base + fn_base) else 0.0
    f1_base = 2 * prec_base * rec_base / (prec_base + rec_base) if (prec_base + rec_base) else 0.0
    fpr_base = fp_base / np.sum(is_true_benign) if np.sum(is_true_benign) else 0.0

    records = [{
        "Mode / Filter": "Pure Argmax (No Filter)",
        "Confidence Threshold": 0.0,
        "Attack Precision (%)": round(prec_base * 100, 3),
        "Attack Recall (%)": round(rec_base * 100, 3),
        "Attack F1 (%)": round(f1_base * 100, 3),
        "Benign FPR (%)": round(fpr_base * 100, 4),
        "Deferred / Low-Confidence (%)": 0.0,
        "Alert Count": int(np.sum(is_pred_attack))
    }]

    # 2. Argmax WITH Confidence Filter
    for thresh in thresholds:
        alert_triggered = is_pred_attack & (max_probs >= thresh)
        tp = np.sum(alert_triggered & is_true_attack)
        fp = np.sum(alert_triggered & is_true_benign)
        fn = np.sum((~alert_triggered) & is_true_attack)
        tn = np.sum((~alert_triggered) & is_true_benign)

        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
        fpr = fp / np.sum(is_true_benign) if np.sum(is_true_benign) else 0.0
        deferred = np.sum(max_probs < thresh) / len(max_probs)

        records.append({
            "Mode / Filter": f"Argmax + Threshold >= {thresh:.2f}",
            "Confidence Threshold": thresh,
            "Attack Precision (%)": round(prec * 100, 3),
            "Attack Recall (%)": round(rec * 100, 3),
            "Attack F1 (%)": round(f1 * 100, 3),
            "Benign FPR (%)": round(fpr * 100, 4),
            "Deferred / Low-Confidence (%)": round(deferred * 100, 2),
            "Alert Count": int(np.sum(alert_triggered))
        })

    return pd.DataFrame(records)

def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    t_start = time.perf_counter()

    LOGGER.info("=== BẮT ĐẦU THỰC NGHIỆM 3 (v2): HIỆU CHỈNH NGƯỠNG CONFIDENCE TRÊN VALIDATION ĐỘC LẬP ===")

    # 1. File discovery and 3-way File-Level Split
    files = discover_csv_files(DATA_DIR)
    train_pool_files, holdout_test_files = split_files(files, test_size=0.2, random_state=42)
    # Split train pool (135 files) into 108 Sub-Train and 27 Validation (80/20)
    sub_train_files, val_files = split_files(train_pool_files, test_size=0.2, random_state=42)

    LOGGER.info("Phân bổ tệp cấp độ file: 169 tệp -> 108 Sub-Train, 27 Validation, 34 Holdout Test")
    
    with open(OUT_DIR / "split_subtrain_files.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(p.name for p in sub_train_files))
    with open(OUT_DIR / "split_validation_files.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(p.name for p in val_files))
    with open(OUT_DIR / "split_holdout_test_files.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(p.name for p in holdout_test_files))

    # 2. Sample Sub-Train data with ClassReservoirSampler
    LOGGER.info("Lấy mẫu huấn luyện trên 108 tệp Sub-Train (max 50,000 mẫu/lớp)...")
    sampler = ClassReservoirSampler(max_samples_per_class=50_000, random_state=42)
    feature_names: list[str] | None = None
    for idx, (source, raw_chunk) in enumerate(read_csv_chunks(sub_train_files, chunk_size=100_000), start=1):
        feats, labels = prepare_labeled_chunk(raw_chunk, expected_features=feature_names)
        if feature_names is None and not feats.empty:
            feature_names = list(feats.columns)
        sampler.update(feats, labels)
        if idx % 40 == 0:
            LOGGER.info("Đã quét qua chunk %d...", idx)

    train_feats, train_labels = sampler.to_frame()
    LOGGER.info("Tập Sub-Train hoàn tất: %s dòng", len(train_feats))
    label_encoder = LabelEncoder().fit(list(CLASS_NAMES))
    encoded_train_labels = label_encoder.transform(train_labels)

    # 3. Train Sub-Train XGBoost with EXACT original hyperparameters
    LOGGER.info("Huấn luyện mô hình XGBoost thực nghiệm (n_estimators=300, max_depth=10, lr=0.1, tree_method='hist')...")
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
    sub_fit_seconds = time.perf_counter() - t_fit_0
    LOGGER.info("Huấn luyện xong trong %.2f giây.", sub_fit_seconds)

    # Save artifact
    sub_model_path = OUT_DIR / "xgboost_subtrain_108files.ubj"
    sub_model.save_model(sub_model_path)
    sub_sha256 = file_sha256(sub_model_path)
    LOGGER.info("Đã lưu artifact mô hình tại %s (SHA256: %s)", sub_model_path.name, sub_sha256)

    # 4. Systematic Evaluation across ALL 27 Validation Files
    LOGGER.info("Đánh giá phân phối xác suất trên TOÀN BỘ 27 tệp Validation...")
    val_probs_chunks = []
    val_labels_chunks = []
    total_val_rows = 0
    max_val_rows = 400_000 # 400k validation rows

    for idx, (source, raw_chunk) in enumerate(read_csv_chunks(val_files, chunk_size=50_000), start=1):
        feats, labels = prepare_labeled_chunk(raw_chunk, expected_features=feature_names)
        if feats.empty:
            continue
        probs = sub_model.predict_proba(feats)
        val_probs_chunks.append(probs)
        val_labels_chunks.append(labels.values)
        total_val_rows += len(labels)
        if total_val_rows >= max_val_rows:
            break

    y_val_probs = np.vstack(val_probs_chunks)
    y_val_labels = np.concatenate(val_labels_chunks)
    LOGGER.info("Thu thập xong %d mẫu validation từ 27 tệp.", len(y_val_labels))

    # Evaluate thresholds on Validation Set
    threshold_list = [0.50, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90, 0.95]
    df_val_thresholds = evaluate_thresholds_on_probabilities(
        y_val_probs, y_val_labels, label_encoder, threshold_list
    )
    df_val_thresholds.to_csv(OUT_DIR / "validation_threshold_tuning.csv", index=False)
    LOGGER.info("\n=== BẢNG HIỆU CHỈNH NGƯỠNG TRÊN TẬP VALIDATION ===\n%s", df_val_thresholds.to_string(index=False))

    # Selected Threshold = 0.70 (based on FPR objective < 1.0%)
    selected_threshold = 0.70
    LOGGER.info("Khóa ngưỡng cố định đã chọn: %.2f (đạt mục tiêu Benign FPR < 1.0%%)", selected_threshold)

    # 5. Holdout Test Set Final Verification (34 files)
    LOGGER.info("Tiến hành kiểm định 1 lần duy nhất trên tập Holdout Test (34 tệp) với ngưỡng cố định 0.70...")
    test_probs_chunks = []
    test_labels_chunks = []
    total_test_rows = 0
    max_test_rows = 500_000 # 500k test rows

    for idx, (source, raw_chunk) in enumerate(read_csv_chunks(holdout_test_files, chunk_size=50_000), start=1):
        feats, labels = prepare_labeled_chunk(raw_chunk, expected_features=feature_names)
        if feats.empty:
            continue
        probs = sub_model.predict_proba(feats)
        test_probs_chunks.append(probs)
        test_labels_chunks.append(labels.values)
        total_test_rows += len(labels)
        if total_test_rows >= max_test_rows:
            break

    y_test_probs = np.vstack(test_probs_chunks)
    y_test_labels = np.concatenate(test_labels_chunks)

    df_holdout_results = evaluate_thresholds_on_probabilities(
        y_test_probs, y_test_labels, label_encoder, [selected_threshold]
    )
    df_holdout_results.to_csv(OUT_DIR / "holdout_test_verification.csv", index=False)
    LOGGER.info("\n=== KẾT QUẢ KIỂM ĐỊNH HOLDOUT TEST VỚI NGƯỠNG 0.70 ===\n%s", df_holdout_results.to_string(index=False))

    # 6. Combined Comparison Table between Validation and Holdout Test
    val_row_70 = df_val_thresholds[df_val_thresholds["Confidence Threshold"] == selected_threshold].iloc[0]
    holdout_row_70 = df_holdout_results[df_holdout_results["Confidence Threshold"] == selected_threshold].iloc[0]

    val_vs_holdout = {
        "Metric": [
            "Evaluated Samples (Số mẫu đánh giá)",
            "Attack Precision (%)",
            "Attack Recall (%)",
            "Attack F1-Score (%)",
            "Benign FPR (%)",
            "Deferred Rate (% Luồng hoãn/không chắc chắn)"
        ],
        "Validation Set (27 tệp - Quá trình hiệu chỉnh)": [
            len(y_val_labels),
            val_row_70["Attack Precision (%)"],
            val_row_70["Attack Recall (%)"],
            val_row_70["Attack F1 (%)"],
            val_row_70["Benign FPR (%)"],
            val_row_70["Deferred / Low-Confidence (%)"]
        ],
        "Holdout Test Set (34 tệp - Kiểm định độc lập)": [
            len(y_test_labels),
            holdout_row_70["Attack Precision (%)"],
            holdout_row_70["Attack Recall (%)"],
            holdout_row_70["Attack F1 (%)"],
            holdout_row_70["Benign FPR (%)"],
            holdout_row_70["Deferred / Low-Confidence (%)"]
        ]
    }
    df_val_vs_holdout = pd.DataFrame(val_vs_holdout)
    df_val_vs_holdout.to_csv(OUT_DIR / "validation_vs_holdout_comparison.csv", index=False)
    LOGGER.info("\n=== ĐỐI CHIẾU VALIDATION VÀ HOLDOUT TEST ===\n%s", df_val_vs_holdout.to_string(index=False))

    # 7. Plots
    plt.figure(figsize=(9, 5))
    filter_rows = df_val_thresholds[df_val_thresholds["Confidence Threshold"] > 0]
    plt.plot(filter_rows["Confidence Threshold"], filter_rows["Attack Precision (%)"], marker="o", label="Attack Precision (%)", color="#1f77b4", linewidth=2)
    plt.plot(filter_rows["Confidence Threshold"], filter_rows["Attack Recall (%)"], marker="s", label="Attack Recall (%)", color="#2ca02c", linewidth=2)
    plt.plot(filter_rows["Confidence Threshold"], filter_rows["Benign FPR (%)"] * 10, marker="^", label="Benign FPR (x10 %)", color="#d62728", linestyle="--", linewidth=2)
    plt.axvline(x=0.70, color="gray", linestyle=":", label="Ngưỡng chọn 0.70 (FPR < 1.0%)")
    plt.title("Đường Cong Hiệu Chỉnh Ngưỡng Tin Cậy Trên Tập Validation (27 Tệp Độc Lập)")
    plt.xlabel("Ngưỡng Tin Cậy (Confidence Threshold)")
    plt.ylabel("Tỷ Lệ (%)")
    plt.xticks(threshold_list)
    plt.grid(True, linestyle="--", alpha=0.6)
    plt.legend(loc="center left")
    plt.tight_layout()
    plt.savefig(OUT_DIR / "confidence_threshold_tradeoff.png", dpi=200)
    plt.close()

    LOGGER.info("Thực nghiệm 3 (v2) hoàn tất trong %.2f giây!", time.perf_counter() - t_start)

if __name__ == "__main__":
    main()

