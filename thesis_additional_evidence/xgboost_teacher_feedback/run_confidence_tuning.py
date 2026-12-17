"""
Experiment 3: Validation Split & Confidence Threshold Calibration.
- Splits the 135 training files at file level: 108 train files, 27 validation files.
- Samples training data using ClassReservoirSampler.
- Trains XGBoost (or loads baseline).
- Evaluates on Validation Set across confidence thresholds from 0.50 to 0.95 (especially 0.70).
- Calculates Precision, Recall, Benign FPR, and F1 across thresholds to justify the 0.70 production threshold.
- Outputs trade-off curves and calibration tables.
"""
from __future__ import annotations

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
from sklearn.metrics import precision_score, recall_score, f1_score
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

sys.path.append(r"D:\A\A_5chai\honey_pot\part_01_AI_ML")

from src.data.cleaner import prepare_labeled_chunk
from src.data.labels import CLASS_NAMES
from src.data.loader import discover_csv_files, read_csv_chunks, split_files
from src.data.sampler import ClassReservoirSampler

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
LOGGER = logging.getLogger("confidence_tuning")

OUT_DIR = Path(r"D:\A\A_5chai\honey_pot\thesis_additional_evidence\xgboost_teacher_feedback")
DATA_DIR = Path(r"D:\A\A_5chai\honey_pot\part_01_AI_ML\data\raw")

def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Discover 169 files and reproduce original 135 train files
    files = discover_csv_files(DATA_DIR)
    train_files_all, holdout_test_files = split_files(files, test_size=0.2, random_state=42)
    
    # 2. Split 135 train files at FILE LEVEL into 108 sub-train files and 27 validation files (80/20 split)
    sub_train_files, val_files = split_files(train_files_all, test_size=0.2, random_state=42)
    LOGGER.info("File split: Total 169 -> 135 Train pool (108 sub-train / 27 validation) + 34 Holdout Test files")

    # 3. Train or load model on sub-train
    # To calibrate confidence quickly and faithfully, we sample from sub-train files
    LOGGER.info("Sampling sub-train files (max 40k per class)...")
    sampler = ClassReservoirSampler(max_samples_per_class=40_000, random_state=42)
    feature_names: list[str] | None = None
    
    for idx, (source, raw_chunk) in enumerate(read_csv_chunks(sub_train_files, chunk_size=100_000), start=1):
        feats, labels = prepare_labeled_chunk(raw_chunk, expected_features=feature_names)
        if feature_names is None and not feats.empty:
            feature_names = list(feats.columns)
        sampler.update(feats, labels)
        if idx % 20 == 0:
            LOGGER.info("Sampled through sub-train chunk %d...", idx)
            
    train_features, train_labels = sampler.to_frame()
    label_encoder = LabelEncoder().fit(list(CLASS_NAMES))
    encoded_train_labels = label_encoder.transform(train_labels)

    LOGGER.info("Fitting XGBoost on sub-train (%d rows)...", len(train_features))
    model = XGBClassifier(
        n_estimators=150,
        max_depth=8,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        objective="multi:softprob",
        eval_metric="mlogloss",
        tree_method="hist",
        n_jobs=-1,
        random_state=42
    )
    model.fit(train_features, encoded_train_labels)
    LOGGER.info("Model fitted successfully.")

    # 4. Stream evaluation on Validation Files to collect predicted probabilities
    LOGGER.info("Evaluating on 27 Validation Files to calibrate confidence threshold...")
    val_probs_list = []
    val_true_list = []
    total_val_rows = 0
    max_val_rows = 300_000 # 300k validation rows for tight probability calibration

    for idx, (source, raw_chunk) in enumerate(read_csv_chunks(val_files, chunk_size=50_000), start=1):
        feats, labels = prepare_labeled_chunk(raw_chunk, expected_features=feature_names)
        if feats.empty:
            continue
        probs = model.predict_proba(feats)
        val_probs_list.append(probs)
        val_true_list.append(labels.values)
        total_val_rows += len(labels)
        if total_val_rows >= max_val_rows:
            break

    y_val_probs = np.vstack(val_probs_list)
    y_val_true = np.concatenate(val_true_list)
    LOGGER.info("Collected %d validation samples for threshold tuning.", len(y_val_true))

    # 5. Evaluate Metrics at various confidence thresholds
    # When max(probability) < threshold: classify as 'Uncertain' / 'Benign_Hold' (no alert triggered)
    # Attack alert is only triggered if max_prob >= threshold AND predicted != 'Benign'
    thresholds = [0.50, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90, 0.95]
    threshold_results = []

    class_names = list(label_encoder.classes_)
    benign_idx = class_names.index("Benign")
    is_true_attack = (y_val_true != "Benign")
    is_true_benign = (y_val_true == "Benign")

    max_probs = np.max(y_val_probs, axis=1)
    predicted_indices = np.argmax(y_val_probs, axis=1)
    is_pred_attack = (predicted_indices != benign_idx)

    for thresh in thresholds:
        # High confidence attack alert: Model predicts Attack AND confidence >= thresh
        alert_triggered = is_pred_attack & (max_probs >= thresh)
        
        # True Positive: Alert triggered and is truly attack
        tp = np.sum(alert_triggered & is_true_attack)
        # False Positive: Alert triggered but was actually benign
        fp = np.sum(alert_triggered & is_true_benign)
        # False Negative: True attack but no alert triggered
        fn = np.sum((~alert_triggered) & is_true_attack)
        # True Negative: Benign and no alert triggered
        tn = np.sum((~alert_triggered) & is_true_benign)

        precision = (tp / (tp + fp)) if (tp + fp) > 0 else 0.0
        recall = (tp / (tp + fn)) if (tp + fn) > 0 else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
        benign_fpr = (fp / np.sum(is_true_benign)) if np.sum(is_true_benign) > 0 else 0.0
        filtered_ratio = np.sum(max_probs < thresh) / len(max_probs)

        threshold_results.append({
            "Confidence Threshold": thresh,
            "Attack Precision (%)": round(precision * 100, 3),
            "Attack Recall (%)": round(recall * 100, 3),
            "Attack F1 (%)": round(f1 * 100, 3),
            "Benign FPR (%)": round(benign_fpr * 100, 4),
            "Deferred / Filtered Rate (%)": round(filtered_ratio * 100, 2),
            "Alert Count": int(np.sum(alert_triggered))
        })

    df_thresh = pd.DataFrame(threshold_results)
    df_thresh.to_csv(OUT_DIR / "confidence_threshold_tuning.csv", index=False)
    LOGGER.info("\n%s", df_thresh.to_string(index=False))

    # 6. Plot Trade-off Curves
    plt.figure(figsize=(9, 5))
    plt.plot(df_thresh["Confidence Threshold"], df_thresh["Attack Precision (%)"], marker="o", label="Attack Precision (%)", color="#1f77b4", linewidth=2)
    plt.plot(df_thresh["Confidence Threshold"], df_thresh["Attack Recall (%)"], marker="s", label="Attack Recall (%)", color="#2ca02c", linewidth=2)
    plt.plot(df_thresh["Confidence Threshold"], df_thresh["Benign FPR (%)"] * 10, marker="^", label="Benign FPR (x10 %)", color="#d62728", linestyle="--", linewidth=2)
    
    # Highlight threshold 0.70
    row_70 = df_thresh[df_thresh["Confidence Threshold"] == 0.70].iloc[0]
    plt.axvline(x=0.70, color="gray", linestyle=":", label="Ngưỡng chọn 0.70 (Khóa luận)")
    plt.scatter([0.70], [row_70["Attack Precision (%)"]], color="blue", s=100, zorder=5)
    
    plt.title("Tác Động Của Ngưỡng Tin Cậy (Confidence Threshold) Trên Tập Validation")
    plt.xlabel("Ngưỡng Tin Cậy (Confidence Threshold)")
    plt.ylabel("Tỷ Lệ (%)")
    plt.xticks(thresholds)
    plt.grid(True, linestyle="--", alpha=0.6)
    plt.legend(loc="center left")
    plt.tight_layout()
    plt.savefig(OUT_DIR / "confidence_threshold_tradeoff.png", dpi=200)
    plt.close()

    LOGGER.info("Nhiệm vụ 3 hoàn tất thành công! Đã lưu kết quả tại %s", OUT_DIR)

if __name__ == "__main__":
    main()

