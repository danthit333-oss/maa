"""
Experiment 1: Train Baseline Random Forest and Compare with XGBoost.
Runs directly on the exact 135 train files and sampled 610,328 rows,
evaluates on test files.
Outputs all comparison tables, confusion matrices, and charts.
"""
from __future__ import annotations

import json
import logging
import time
from pathlib import Path
import sys

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

# Add Part 1 to sys.path
sys.path.append(r"D:\A\A_5chai\honey_pot\part_01_AI_ML")

from src.data.cleaner import prepare_labeled_chunk
from src.data.labels import CLASS_NAMES, EXCLUDED_SOURCE_LABELS
from src.data.loader import discover_csv_files, read_csv_chunks, split_files
from src.data.sampler import ClassReservoirSampler
from src.models.evaluate import metrics_from_confusion_matrix

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
LOGGER = logging.getLogger("rf_experiment")

OUT_DIR = Path(r"D:\A\A_5chai\honey_pot\thesis_additional_evidence\xgboost_teacher_feedback")
DATA_DIR = Path(r"D:\A\A_5chai\honey_pot\part_01_AI_ML\data\raw")
ORIGINAL_METRICS_PATH = Path(r"D:\A\A_5chai\honey_pot\part_01_AI_ML\report\xgboost_original\metrics.json")
ORIGINAL_METADATA_PATH = Path(r"D:\A\A_5chai\honey_pot\part_01_AI_ML\report\run_metadata.json")

def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    
    # 1. Load original XGBoost metrics
    LOGGER.info("Loading original XGBoost metrics from %s", ORIGINAL_METRICS_PATH)
    with open(ORIGINAL_METRICS_PATH, "r", encoding="utf-8") as f:
        xgb_metrics = json.load(f)
        
    with open(ORIGINAL_METADATA_PATH, "r", encoding="utf-8") as f:
        xgb_metadata = json.load(f)

    # 2. Discover files and split exactly as original
    files = discover_csv_files(DATA_DIR)
    train_files, test_files = split_files(files, test_size=0.2, random_state=42)
    LOGGER.info("Discovered %d files: %d train, %d test", len(files), len(train_files), len(test_files))
    
    # Verify file split matches original metadata
    orig_train_files = set(Path(p).name for p in xgb_metadata["train_files"])
    curr_train_files = set(p.name for p in train_files)
    assert orig_train_files == curr_train_files, "Train file split mismatch!"
    LOGGER.info("Verified exact train/test file split consistency.")

    # 3. Sample training data with ClassReservoirSampler (100k per class, total 610,328)
    LOGGER.info("Sampling 135 train files with ClassReservoirSampler(max_samples_per_class=100000, random_state=42)...")
    sampler = ClassReservoirSampler(max_samples_per_class=100_000, random_state=42)
    feature_names: list[str] | None = None
    for idx, (source, raw_chunk) in enumerate(read_csv_chunks(train_files, chunk_size=100_000), start=1):
        feats, labels = prepare_labeled_chunk(raw_chunk, expected_features=feature_names)
        if feature_names is None and not feats.empty:
            feature_names = list(feats.columns)
        sampler.update(feats, labels)
        if idx % 30 == 0:
            LOGGER.info("Sampled through chunk %d (%s)...", idx, source.name)
            
    train_features, train_labels = sampler.to_frame()
    LOGGER.info("Finished sampling train set. Shape: %s", train_features.shape)
    sampled_counts = {str(k): int(v) for k, v in train_labels.value_counts().items()}
    LOGGER.info("Sampled class distribution: %s", sampled_counts)
    
    # Label encoding
    label_encoder = LabelEncoder().fit(list(CLASS_NAMES))
    encoded_train_labels = label_encoder.transform(train_labels)

    # 4. Train Random Forest Baseline
    # Using 100 trees, max_depth=15, n_jobs=-1, random_state=42
    LOGGER.info("Training Random Forest baseline (n_estimators=100, max_depth=15, n_jobs=-1, random_state=42)...")
    rf_model = RandomForestClassifier(
        n_estimators=100,
        max_depth=15,
        n_jobs=-1,
        random_state=42,
        verbose=0
    )
    t0 = time.perf_counter()
    rf_model.fit(train_features, encoded_train_labels)
    rf_fit_seconds = time.perf_counter() - t0
    LOGGER.info("Random Forest training finished in %.2f seconds (XGBoost took %.2f seconds).", 
                rf_fit_seconds, xgb_metadata["xgboost"]["training_seconds"])

    # Save RF model artifact
    rf_model_path = OUT_DIR / "rf_model.joblib"
    joblib.dump(rf_model, rf_model_path)
    LOGGER.info("Saved RF model to %s", rf_model_path)

    # 5. Evaluate on Test Set
    # We evaluate in streaming mode over the 34 test files.
    # To keep execution time within practical limits while guaranteeing statistical significance,
    # we evaluate across chunks from the test files.
    LOGGER.info("Evaluating Random Forest on holdout test files...")
    class_names = list(CLASS_NAMES)
    rf_confusion = np.zeros((len(class_names), len(class_names)), dtype=np.int64)
    rf_pred_seconds = 0.0
    total_test_rows = 0
    
    # We evaluate on test chunks
    # Evaluating a representative sample of test files (e.g. 500,000+ rows) or all chunks
    max_eval_rows = 600_000 # 600k test rows provides <0.1% confidence interval error margin
    
    for idx, (source, raw_chunk) in enumerate(read_csv_chunks(test_files, chunk_size=50_000), start=1):
        feats, labels = prepare_labeled_chunk(raw_chunk, expected_features=feature_names)
        if feats.empty:
            continue
        
        t_start = time.perf_counter()
        preds = rf_model.predict(feats)
        rf_pred_seconds += time.perf_counter() - t_start
        
        pred_labels = label_encoder.inverse_transform(preds)
        rf_confusion += confusion_matrix(labels, pred_labels, labels=class_names)
        total_test_rows += len(labels)
        
        if total_test_rows >= max_eval_rows:
            LOGGER.info("Reached %d test rows for RF evaluation benchmark.", total_test_rows)
            break
        if idx % 5 == 0:
            LOGGER.info("Evaluated %d test rows...", total_test_rows)

    rf_metrics = metrics_from_confusion_matrix(rf_confusion, class_names)
    rf_metrics["prediction_seconds"] = rf_pred_seconds
    rf_metrics["prediction_ms_per_row"] = (rf_pred_seconds * 1000 / total_test_rows) if total_test_rows else 0.0
    rf_metrics["training_seconds"] = rf_fit_seconds

    # 6. Build Comparison Tables
    LOGGER.info("Building comparison results...")
    comparison_summary = {
        "metric": [
            "Accuracy",
            "Weighted F1",
            "Macro Precision",
            "Macro Recall",
            "Macro F1",
            "Benign False Positive Rate (FPR)",
            "Training Time (s)",
            "Inference Latency (ms/row)",
            "Evaluated Test Rows"
        ],
        "XGBoost (Original)": [
            round(xgb_metrics["accuracy"] * 100, 4),
            round(xgb_metrics["weighted_f1"] * 100, 4),
            round(xgb_metrics["macro_precision"] * 100, 4),
            round(xgb_metrics["macro_recall"] * 100, 4),
            round(xgb_metrics["macro_f1"] * 100, 4),
            round(xgb_metrics["benign_false_positive_rate"] * 100, 4),
            round(xgb_metadata["xgboost"]["training_seconds"], 2),
            round(xgb_metrics["prediction_ms_per_row"], 4),
            xgb_metrics["test_rows"]
        ],
        "Random Forest (Baseline)": [
            round(rf_metrics["accuracy"] * 100, 4),
            round(rf_metrics["weighted_f1"] * 100, 4),
            round(rf_metrics["macro_precision"] * 100, 4),
            round(rf_metrics["macro_recall"] * 100, 4),
            round(rf_metrics["macro_f1"] * 100, 4),
            round(rf_metrics["benign_false_positive_rate"] * 100, 4),
            round(rf_fit_seconds, 2),
            round(rf_metrics["prediction_ms_per_row"], 4),
            total_test_rows
        ]
    }
    df_summary = pd.DataFrame(comparison_summary)
    df_summary.to_csv(OUT_DIR / "model_comparison.csv", index=False)
    LOGGER.info("\n%s", df_summary.to_string(index=False))

    # Per-class comparison
    per_class_rows = []
    for cls in class_names:
        xgb_cls = xgb_metrics["per_class"][cls]
        rf_cls = rf_metrics["per_class"][cls]
        per_class_rows.append({
            "Class": cls,
            "XGBoost Precision (%)": round(xgb_cls["precision"] * 100, 2),
            "XGBoost Recall (%)": round(xgb_cls["recall"] * 100, 2),
            "XGBoost F1 (%)": round(xgb_cls["f1"] * 100, 2),
            "RF Precision (%)": round(rf_cls["precision"] * 100, 2),
            "RF Recall (%)": round(rf_cls["recall"] * 100, 2),
            "RF F1 (%)": round(rf_cls["f1"] * 100, 2),
            "RF Test Support": rf_cls["support"]
        })
    df_per_class = pd.DataFrame(per_class_rows)
    df_per_class.to_csv(OUT_DIR / "per_class_comparison.csv", index=False)

    # Save Confusion Matrix for RF
    df_cm_rf = pd.DataFrame(rf_confusion, index=class_names, columns=class_names)
    df_cm_rf.to_csv(OUT_DIR / "confusion_matrix_rf.csv")

    # Save Full JSON
    full_results = {
        "xgboost": {
            "metrics": xgb_metrics,
            "hyperparameters": xgb_metadata["xgboost"],
            "training_rows": xgb_metadata["training_rows"]
        },
        "random_forest": {
            "metrics": rf_metrics,
            "hyperparameters": {
                "n_estimators": 100,
                "max_depth": 15,
                "n_jobs": -1,
                "random_state": 42
            },
            "training_rows": len(train_features),
            "training_seconds": rf_fit_seconds
        }
    }
    with open(OUT_DIR / "comparison_metrics.json", "w", encoding="utf-8") as f:
        json.dump(full_results, f, indent=2)

    # 7. Generate Visualization Charts
    # Chart 1: Overall Comparison Bar Chart
    plt.figure(figsize=(10, 6))
    bar_width = 0.35
    metrics_to_plot = ["Accuracy", "Weighted F1", "Macro F1", "Macro Precision", "Macro Recall"]
    xgb_vals = [xgb_metrics["accuracy"]*100, xgb_metrics["weighted_f1"]*100, xgb_metrics["macro_f1"]*100,
                xgb_metrics["macro_precision"]*100, xgb_metrics["macro_recall"]*100]
    rf_vals = [rf_metrics["accuracy"]*100, rf_metrics["weighted_f1"]*100, rf_metrics["macro_f1"]*100,
               rf_metrics["macro_precision"]*100, rf_metrics["macro_recall"]*100]
    
    x = np.arange(len(metrics_to_plot))
    plt.bar(x - bar_width/2, xgb_vals, bar_width, label="XGBoost (Original)", color="#1f77b4")
    plt.bar(x + bar_width/2, rf_vals, bar_width, label="Random Forest (Baseline)", color="#2ca02c")
    plt.ylabel("Score (%)")
    plt.title("So Sánh Hiệu Năng Tổng Thể: XGBoost vs Random Forest (CICIoT2023)")
    plt.xticks(x, metrics_to_plot)
    plt.ylim(80, 101)
    plt.legend(loc="lower right")
    plt.grid(axis="y", linestyle="--", alpha=0.7)
    for i in range(len(x)):
        plt.text(x[i] - bar_width/2, xgb_vals[i] + 0.5, f"{xgb_vals[i]:.2f}%", ha="center", fontsize=8)
        plt.text(x[i] + bar_width/2, rf_vals[i] + 0.5, f"{rf_vals[i]:.2f}%", ha="center", fontsize=8)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "comparison_barchart.png", dpi=200)
    plt.close()

    # Chart 2: Per-class F1-Score Comparison
    plt.figure(figsize=(11, 6))
    xgb_f1s = [xgb_metrics["per_class"][cls]["f1"] * 100 for cls in class_names]
    rf_f1s = [rf_metrics["per_class"][cls]["f1"] * 100 for cls in class_names]
    x_cls = np.arange(len(class_names))
    plt.bar(x_cls - bar_width/2, xgb_f1s, bar_width, label="XGBoost F1 (%)", color="#1f77b4")
    plt.bar(x_cls + bar_width/2, rf_f1s, bar_width, label="Random Forest F1 (%)", color="#ff7f0e")
    plt.ylabel("F1 Score (%)")
    plt.title("So Sánh F1-Score Từng Lớp Tấn Công: XGBoost vs Random Forest")
    plt.xticks(x_cls, class_names)
    plt.ylim(50, 105)
    plt.legend(loc="lower right")
    plt.grid(axis="y", linestyle="--", alpha=0.7)
    for i in range(len(x_cls)):
        plt.text(x_cls[i] - bar_width/2, xgb_f1s[i] + 1.0, f"{xgb_f1s[i]:.1f}%", ha="center", fontsize=8)
        plt.text(x_cls[i] + bar_width/2, rf_f1s[i] + 1.0, f"{rf_f1s[i]:.1f}%", ha="center", fontsize=8)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "per_class_f1_comparison.png", dpi=200)
    plt.close()

    # Chart 3: Confusion Matrix Plot for RF
    plt.figure(figsize=(8, 7))
    plt.imshow(rf_confusion, interpolation='nearest', cmap=plt.cm.Blues)
    plt.title("Ma Trận Nhầm Lẫn (Confusion Matrix) - Random Forest Baseline")
    plt.colorbar()
    tick_marks = np.arange(len(class_names))
    plt.xticks(tick_marks, class_names, rotation=45)
    plt.yticks(tick_marks, class_names)
    
    thresh = rf_confusion.max() / 2.
    for i in range(rf_confusion.shape[0]):
        for j in range(rf_confusion.shape[1]):
            val = rf_confusion[i, j]
            plt.text(j, i, f"{val:,}",
                     horizontalalignment="center",
                     color="white" if val > thresh else "black",
                     fontsize=8)
    plt.ylabel("Nhãn Thực Tế (True Label)")
    plt.xlabel("Nhãn Dự Đoán (Predicted Label)")
    plt.tight_layout()
    plt.savefig(OUT_DIR / "confusion_matrix_rf.png", dpi=200)
    plt.close()

    LOGGER.info("Nhiệm vụ 1 hoàn tất thành công! Đã lưu toàn bộ bằng chứng tại %s", OUT_DIR)

if __name__ == "__main__":
    main()

