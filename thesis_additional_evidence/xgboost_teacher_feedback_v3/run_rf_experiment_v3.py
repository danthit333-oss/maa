"""
Experiment 1 (v3): Retrain BOTH XGBoost and Random Forest on the EXACT same training sample,
evaluate on controlled representative stratified sample from ALL 34 test files.
Requirements:
- Retrains XGBoost on the exact train_features and train_labels used for Random Forest.
- Exact same hyperparameters for XGBoost: 300 estimators, max_depth 10, lr 0.1, hist tree_method, etc.
- Random Forest baseline: 100 estimators, max_depth 15, seed 42.
- Precise measurement of training time on the same machine without hardcoding.
- Controlled sampling from ALL 34 test files (not sequential early stopping) with full manifest.
- Separate inference time measurement from preprocessing time.
- Confusion matrix and per-class metrics for both models.
- Honest analysis of class support (especially BruteForce).
"""
from __future__ import annotations

import hashlib
import json
import logging
import sys
import time
from pathlib import Path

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

BASE_DIR = Path(r"D:\A\A_5chai\honey_pot")
sys.path.append(str(BASE_DIR / "part_01_AI_ML"))

from src.data.cleaner import prepare_labeled_chunk
from src.data.labels import CLASS_NAMES
from src.data.loader import discover_csv_files, read_csv_chunks, split_files
from src.data.sampler import ClassReservoirSampler
from src.models.evaluate import metrics_from_confusion_matrix

OUT_DIR = BASE_DIR / "thesis_additional_evidence" / "xgboost_teacher_feedback_v3"
DATA_DIR = BASE_DIR / "part_01_AI_ML" / "data" / "raw"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(OUT_DIR / "experiment_1_rf_vs_xgb_retrained.log", mode="w", encoding="utf-8")
    ]
)
LOGGER = logging.getLogger("exp1_retrained")

def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()

def plot_cm(cm: np.ndarray, class_names: list[str], title: str, path: Path):
    plt.figure(figsize=(8, 7))
    plt.imshow(cm, interpolation='nearest', cmap=plt.cm.Blues)
    plt.title(title, fontsize=11)
    plt.colorbar()
    tick_marks = np.arange(len(class_names))
    plt.xticks(tick_marks, class_names, rotation=45)
    plt.yticks(tick_marks, class_names)
    thresh = cm.max() / 2.
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            val = cm[i, j]
            plt.text(j, i, f"{val:,}", horizontalalignment="center",
                     color="white" if val > thresh else "black", fontsize=8)
    plt.ylabel("Nhãn Thực Tế (True Label)")
    plt.xlabel("Nhãn Dự Đoán (Predicted Label)")
    plt.tight_layout()
    plt.savefig(path, dpi=200)
    plt.close()

def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    t0_all = time.perf_counter()
    LOGGER.info("=== BẮT ĐẦU THỰC NGHIỆM 1 (v3): HUẤN LUYỆN LẠI CẢ HAI MÔ HÌNH TRÊN CÙNG TẬP MẪU ===")

    # 1. File discovery and exact file-level split
    files = discover_csv_files(DATA_DIR)
    train_files, test_files = split_files(files, test_size=0.2, random_state=42)
    LOGGER.info("Tập dữ liệu: %d tệp -> Huấn luyện: %d tệp, Kiểm thử: %d tệp", len(files), len(train_files), len(test_files))

    # Save file manifests
    with open(OUT_DIR / "train_files_list.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(p.name for p in train_files))
    with open(OUT_DIR / "test_files_list.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(p.name for p in test_files))

    # 2. Sample training data with ClassReservoirSampler (100k per class)
    LOGGER.info("Tiến hành lấy mẫu huấn luyện trên 135 tệp train (ClassReservoirSampler, seed=42)...")
    sampler = ClassReservoirSampler(max_samples_per_class=100_000, random_state=42)
    feature_names: list[str] | None = None
    for idx, (source, raw_chunk) in enumerate(read_csv_chunks(train_files, chunk_size=100_000), start=1):
        feats, labels = prepare_labeled_chunk(raw_chunk, expected_features=feature_names)
        if feature_names is None and not feats.empty:
            feature_names = list(feats.columns)
        sampler.update(feats, labels)
        if idx % 50 == 0:
            LOGGER.info("Đã xử lý chunk huấn luyện %d (%s)...", idx, source.name)

    train_features, train_labels = sampler.to_frame()
    LOGGER.info("Tập huấn luyện chung hoàn tất: %s dòng", len(train_features))
    train_dist = {str(k): int(v) for k, v in train_labels.value_counts().items()}
    LOGGER.info("Phân bố mẫu huấn luyện theo lớp: %s", train_dist)

    label_encoder = LabelEncoder().fit(list(CLASS_NAMES))
    encoded_train_labels = label_encoder.transform(train_labels)

    # 3. Train XGBoost from scratch on THIS EXACT dataset
    LOGGER.info("Huấn luyện XGBoost nguyên bản trên đúng 610,328 dòng này (300 cây, max_depth 10, lr 0.1, hist)...")
    xgb_model = XGBClassifier(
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
    t_xgb_start = time.perf_counter()
    xgb_model.fit(train_features, encoded_train_labels)
    xgb_fit_seconds = time.perf_counter() - t_xgb_start
    LOGGER.info("XGBoost huấn luyện xong trong %.2f giây (Đo lường thực tế, không hardcode).", xgb_fit_seconds)

    xgb_model_path = OUT_DIR / "xgboost_retrained_identical.ubj"
    xgb_model.save_model(xgb_model_path)
    xgb_sha256 = file_sha256(xgb_model_path)
    LOGGER.info("Đã lưu artifact XGBoost tại %s (SHA256: %s)", xgb_model_path.name, xgb_sha256)

    # 4. Train Random Forest Baseline on THIS EXACT dataset
    LOGGER.info("Huấn luyện Random Forest Baseline trên đúng 610,328 dòng này (100 cây, max_depth 15, seed 42)...")
    rf_model = RandomForestClassifier(
        n_estimators=100,
        max_depth=15,
        n_jobs=-1,
        random_state=42,
        verbose=0
    )
    t_rf_start = time.perf_counter()
    rf_model.fit(train_features, encoded_train_labels)
    rf_fit_seconds = time.perf_counter() - t_rf_start
    LOGGER.info("Random Forest huấn luyện xong trong %.2f giây (Đo lường thực tế).", rf_fit_seconds)

    rf_model_path = OUT_DIR / "random_forest_identical.joblib"
    joblib.dump(rf_model, rf_model_path)
    rf_sha256 = file_sha256(rf_model_path)
    LOGGER.info("Đã lưu artifact RF tại %s (SHA256: %s)", rf_model_path.name, rf_sha256)

    # 5. Controlled sampling from ALL 34 test files
    LOGGER.info("Thu thập tập kiểm thử đại diện trải đều trên TOÀN BỘ 34 tệp test (20,000 dòng/tệp, seed=42)...")
    test_manifest = []
    test_features_list = []
    test_labels_list = []
    rows_per_test_file = 20_000

    for f_idx, t_path in enumerate(test_files, start=1):
        read_rows_file = 0
        file_chunks_feats = []
        file_chunks_labels = []
        for _, raw_chunk in read_csv_chunks([t_path], chunk_size=rows_per_test_file * 2):
            read_rows_file += len(raw_chunk)
            feats, labels = prepare_labeled_chunk(raw_chunk, expected_features=feature_names)
            if not feats.empty:
                file_chunks_feats.append(feats)
                file_chunks_labels.append(labels)
            if read_rows_file >= rows_per_test_file * 2:
                break
        if file_chunks_feats:
            df_file_feats = pd.concat(file_chunks_feats, ignore_index=True)
            df_file_labels = pd.concat(file_chunks_labels, ignore_index=True)
            sample_n = min(rows_per_test_file, len(df_file_feats))
            sample_idx = df_file_feats.sample(n=sample_n, random_state=42).index
            
            sampled_feats = df_file_feats.loc[sample_idx]
            sampled_labels = df_file_labels.loc[sample_idx]

            test_features_list.append(sampled_feats)
            test_labels_list.append(sampled_labels)

            test_manifest.append({
                "test_file_index": f_idx,
                "file_name": t_path.name,
                "rows_read": read_rows_file,
                "rows_sampled": len(sampled_feats)
            })

    pd.DataFrame(test_manifest).to_csv(OUT_DIR / "test_sampling_manifest.csv", index=False)
    X_test = pd.concat(test_features_list, ignore_index=True)
    y_test = pd.concat(test_labels_list, ignore_index=True)
    LOGGER.info("Tập test đại diện từ toàn bộ 34 tệp hoàn tất: %d dòng kiểm thử.", len(X_test))

    test_class_dist = {str(k): int(v) for k, v in y_test.value_counts().items()}
    LOGGER.info("Phân bố nhãn trong tập test mẫu đại diện: %s", test_class_dist)

    # 6. Synchronized Evaluation & Timing Measurement
    class_names = list(CLASS_NAMES)

    # XGBoost Inference
    t_xgb_infer_0 = time.perf_counter()
    xgb_raw_preds = xgb_model.predict(X_test)
    xgb_infer_seconds = time.perf_counter() - t_xgb_infer_0
    xgb_pred_labels = label_encoder.inverse_transform(xgb_raw_preds.astype(int))
    xgb_ms_per_row = (xgb_infer_seconds * 1000.0) / len(X_test)

    # Random Forest Inference
    t_rf_infer_0 = time.perf_counter()
    rf_raw_preds = rf_model.predict(X_test)
    rf_infer_seconds = time.perf_counter() - t_rf_infer_0
    rf_pred_labels = label_encoder.inverse_transform(rf_raw_preds.astype(int))
    rf_ms_per_row = (rf_infer_seconds * 1000.0) / len(X_test)

    # Confusion matrices
    xgb_cm = confusion_matrix(y_test, xgb_pred_labels, labels=class_names)
    rf_cm = confusion_matrix(y_test, rf_pred_labels, labels=class_names)

    pd.DataFrame(xgb_cm, index=class_names, columns=class_names).to_csv(OUT_DIR / "confusion_matrix_xgboost.csv")
    pd.DataFrame(rf_cm, index=class_names, columns=class_names).to_csv(OUT_DIR / "confusion_matrix_rf.csv")
    plot_cm(xgb_cm, class_names, f"Ma Trận Nhầm Lẫn - XGBoost Huấn Luyện Lại ({len(X_test):,} mẫu test từ 34 tệp)", OUT_DIR / "confusion_matrix_xgboost.png")
    plot_cm(rf_cm, class_names, f"Ma Trận Nhầm Lẫn - Random Forest ({len(X_test):,} mẫu test từ 34 tệp)", OUT_DIR / "confusion_matrix_rf.png")

    xgb_metrics = metrics_from_confusion_matrix(xgb_cm, class_names)
    rf_metrics = metrics_from_confusion_matrix(rf_cm, class_names)

    # 7. Export Comparison Tables
    comparison_summary = {
        "Metric": [
            "Accuracy (Độ chính xác)",
            "Weighted F1 (F1 có trọng số)",
            "Macro Precision (Độ chuẩn xác trung bình)",
            "Macro Recall (Độ thu hồi trung bình)",
            "Macro F1 (F1 trung bình các lớp)",
            "Benign FPR (Tỷ lệ báo động giả trên Benign)",
            "Training Time (Thời gian huấn luyện thực tế)",
            "Inference Time Total (Tổng thời gian suy luận thuần)",
            "Inference Latency (Độ trễ suy luận thuần)",
            "Evaluated Test Rows (Số mẫu test đại diện từ 34 tệp)"
        ],
        "XGBoost (Huấn luyện lại trên cùng tập mẫu)": [
            round(xgb_metrics["accuracy"] * 100, 4),
            round(xgb_metrics["weighted_f1"] * 100, 4),
            round(xgb_metrics["macro_precision"] * 100, 4),
            round(xgb_metrics["macro_recall"] * 100, 4),
            round(xgb_metrics["macro_f1"] * 100, 4),
            round(xgb_metrics["benign_false_positive_rate"] * 100, 4),
            f"{xgb_fit_seconds:.2f} s",
            f"{xgb_infer_seconds:.2f} s",
            f"{xgb_ms_per_row:.4f} ms/dòng",
            len(X_test)
        ],
        "Random Forest Baseline": [
            round(rf_metrics["accuracy"] * 100, 4),
            round(rf_metrics["weighted_f1"] * 100, 4),
            round(rf_metrics["macro_precision"] * 100, 4),
            round(rf_metrics["macro_recall"] * 100, 4),
            round(rf_metrics["macro_f1"] * 100, 4),
            round(rf_metrics["benign_false_positive_rate"] * 100, 4),
            f"{rf_fit_seconds:.2f} s",
            f"{rf_infer_seconds:.2f} s",
            f"{rf_ms_per_row:.4f} ms/dòng",
            len(X_test)
        ]
    }
    df_summary = pd.DataFrame(comparison_summary)
    df_summary.to_csv(OUT_DIR / "model_comparison.csv", index=False)
    LOGGER.info("\n=== KẾT QUẢ SO SÁNH TỔNG THỂ ===\n%s", df_summary.to_string(index=False))

    per_class_rows = []
    for cls in class_names:
        xc = xgb_metrics["per_class"][cls]
        rc = rf_metrics["per_class"][cls]
        per_class_rows.append({
            "Class": cls,
            "XGBoost Precision (%)": round(xc["precision"] * 100, 2),
            "XGBoost Recall (%)": round(xc["recall"] * 100, 2),
            "XGBoost F1 (%)": round(xc["f1"] * 100, 2),
            "RF Precision (%)": round(rc["precision"] * 100, 2),
            "RF Recall (%)": round(rc["recall"] * 100, 2),
            "RF F1 (%)": round(rc["f1"] * 100, 2),
            "Test Support (Mẫu thực tế)": xc["support"]
        })
    df_per_class = pd.DataFrame(per_class_rows)
    df_per_class.to_csv(OUT_DIR / "per_class_comparison.csv", index=False)
    LOGGER.info("\n=== KẾT QUẢ TỪNG LỚP ===\n%s", df_per_class.to_string(index=False))

    # Bar chart comparison
    plt.figure(figsize=(10, 6))
    bar_width = 0.35
    metrics_names = ["Accuracy", "Weighted F1", "Macro F1", "Macro Precision", "Macro Recall"]
    xgb_vals = [xgb_metrics["accuracy"]*100, xgb_metrics["weighted_f1"]*100, xgb_metrics["macro_f1"]*100,
                xgb_metrics["macro_precision"]*100, xgb_metrics["macro_recall"]*100]
    rf_vals = [rf_metrics["accuracy"]*100, rf_metrics["weighted_f1"]*100, rf_metrics["macro_f1"]*100,
               rf_metrics["macro_precision"]*100, rf_metrics["macro_recall"]*100]
    x_idx = np.arange(len(metrics_names))
    plt.bar(x_idx - bar_width/2, xgb_vals, bar_width, label="XGBoost (Retrained cùng mẫu)", color="#1f77b4")
    plt.bar(x_idx + bar_width/2, rf_vals, bar_width, label="Random Forest Baseline", color="#2ca02c")
    plt.ylabel("Điểm số (%)")
    plt.title(f"So Sánh Hiệu Năng: XGBoost vs Random Forest ({len(X_test):,} mẫu từ 34 tệp test)")
    plt.xticks(x_idx, metrics_names)
    plt.ylim(80, 101)
    plt.legend(loc="lower right")
    plt.grid(axis="y", linestyle="--", alpha=0.7)
    for i in range(len(x_idx)):
        plt.text(x_idx[i] - bar_width/2, xgb_vals[i] + 0.4, f"{xgb_vals[i]:.2f}%", ha="center", fontsize=8)
        plt.text(x_idx[i] + bar_width/2, rf_vals[i] + 0.4, f"{rf_vals[i]:.2f}%", ha="center", fontsize=8)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "comparison_barchart.png", dpi=200)
    plt.close()

    plt.figure(figsize=(11, 6))
    xgb_f1s = [xgb_metrics["per_class"][c]["f1"] * 100 for c in class_names]
    rf_f1s = [rf_metrics["per_class"][c]["f1"] * 100 for c in class_names]
    xc_idx = np.arange(len(class_names))
    plt.bar(xc_idx - bar_width/2, xgb_f1s, bar_width, label="XGBoost F1 (%)", color="#1f77b4")
    plt.bar(xc_idx + bar_width/2, rf_f1s, bar_width, label="Random Forest F1 (%)", color="#ff7f0e")
    plt.ylabel("F1 Score (%)")
    plt.title("So Sánh F1-Score Từng Lớp Tấn Công (Tập Mẫu 34 Tệp Test)")
    plt.xticks(xc_idx, class_names)
    plt.ylim(50, 105)
    plt.legend(loc="lower right")
    plt.grid(axis="y", linestyle="--", alpha=0.7)
    for i in range(len(xc_idx)):
        plt.text(xc_idx[i] - bar_width/2, xgb_f1s[i] + 1.0, f"{xgb_f1s[i]:.1f}%", ha="center", fontsize=8)
        plt.text(xc_idx[i] + bar_width/2, rf_f1s[i] + 1.0, f"{rf_f1s[i]:.1f}%", ha="center", fontsize=8)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "per_class_f1_comparison.png", dpi=200)
    plt.close()

    # Save full JSON
    full_json = {
        "dataset": "CICIoT2023",
        "training_rows": len(train_features),
        "test_rows": len(X_test),
        "xgboost": {
            "model_file": str(xgb_model_path.name),
            "sha256": xgb_sha256,
            "training_seconds": xgb_fit_seconds,
            "inference_seconds": xgb_infer_seconds,
            "metrics": xgb_metrics
        },
        "random_forest": {
            "model_file": str(rf_model_path.name),
            "sha256": rf_sha256,
            "training_seconds": rf_fit_seconds,
            "inference_seconds": rf_infer_seconds,
            "metrics": rf_metrics
        }
    }
    with open(OUT_DIR / "comparison_metrics.json", "w", encoding="utf-8") as f:
        json.dump(full_json, f, indent=2)

    LOGGER.info("Thực nghiệm 1 (v3) hoàn tất trong %.2f giây!", time.perf_counter() - t0_all)

if __name__ == "__main__":
    main()

