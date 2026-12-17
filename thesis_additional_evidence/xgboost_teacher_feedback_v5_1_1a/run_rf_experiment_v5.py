"""
Experiment 1 (v5):
1. Retrain BOTH XGBoost and Random Forest on the EXACT same 610,328-row training sample across all 135 train files.
2. Explicitly distinguish File-Stratified Reservoir Sampling (Equal Per-File Quota of 20,000 rows/file = 680,000 rows) from an equal-probability sample across the whole dataset.
3. Evaluate BOTH models simultaneously under THREE rigorous evaluation regimes across all 34 test files:
   - Regime A: Unweighted File-Stratified Reservoir Sample (680,000 rows, 20,000 rows/file)
   - Regime B: Horvitz-Thompson File-Size Weighted Reservoir Sample (680,000 rows, sample_weight w_i = N_i / k_i)
   - Regime C: Full Unsampled Dataset Streaming Evaluation (100% of all 9,560,672 valid rows across all 34 test files)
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

OUT_DIR = BASE_DIR / "thesis_additional_evidence" / "xgboost_teacher_feedback_v5"
DATA_DIR = BASE_DIR / "part_01_AI_ML" / "data" / "raw"
OUT_DIR.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(OUT_DIR / "experiment_1_rf_vs_xgb_retrained.log", mode="w", encoding="utf-8")
    ]
)
LOGGER = logging.getLogger("exp1_v5")


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


class FileReservoirSampler:
    """File-Stratified Vitter's Algorithm R Reservoir Sampling over 100% of rows in a CSV file."""
    def __init__(self, sample_size: int, random_state: int = 42):
        self.sample_size = sample_size
        self.random_state = random_state
        self.rng = np.random.default_rng(random_state)
        self.seen_raw_rows = 0
        self.seen_clean_rows = 0
        self.res_X: np.ndarray | None = None
        self.res_y: np.ndarray | None = None
        self.columns: list[str] | None = None

    def update(self, features: pd.DataFrame, labels: pd.Series, raw_row_count: int):
        self.seen_raw_rows += raw_row_count
        n_clean = len(features)
        if n_clean == 0:
            return
        if self.columns is None:
            self.columns = list(features.columns)

        X_chunk = features.to_numpy(dtype=np.float64, copy=True)
        y_chunk = labels.to_numpy(dtype=object, copy=True)

        if self.res_X is None:
            if n_clean <= self.sample_size:
                self.res_X = X_chunk.copy()
                self.res_y = y_chunk.copy()
                self.seen_clean_rows = n_clean
                return
            else:
                chosen = np.sort(self.rng.choice(n_clean, size=self.sample_size, replace=False))
                self.res_X = X_chunk[chosen].copy()
                self.res_y = y_chunk[chosen].copy()
                self.seen_clean_rows = n_clean
                return

        curr_len = len(self.res_X)
        if curr_len < self.sample_size:
            needed = min(self.sample_size - curr_len, n_clean)
            self.res_X = np.vstack([self.res_X, X_chunk[:needed]])
            self.res_y = np.concatenate([self.res_y, y_chunk[:needed]])
            self.seen_clean_rows += needed
            X_chunk = X_chunk[needed:]
            y_chunk = y_chunk[needed:]
            n_clean = len(X_chunk)
            if n_clean == 0:
                return

        global_indices = np.arange(self.seen_clean_rows + 1, self.seen_clean_rows + n_clean + 1, dtype=np.int64)
        rand_targets = self.rng.integers(0, global_indices)
        keep_mask = rand_targets < self.sample_size
        for pos_in_chunk, slot in zip(np.where(keep_mask)[0], rand_targets[keep_mask]):
            self.res_X[slot] = X_chunk[pos_in_chunk]
            self.res_y[slot] = y_chunk[pos_in_chunk]

        self.seen_clean_rows += n_clean

    def to_dataframe(self) -> tuple[pd.DataFrame, pd.Series]:
        if self.res_X is None or self.columns is None:
            return pd.DataFrame(), pd.Series(dtype="string")
        return (
            pd.DataFrame(self.res_X, columns=self.columns),
            pd.Series(self.res_y, dtype="string")
        )


def plot_cm(cm: np.ndarray, class_names: list[str], title: str, path: Path):
    plt.figure(figsize=(8, 7))
    plt.imshow(cm, interpolation="nearest", cmap=plt.cm.Blues)
    plt.title(title, fontsize=10.5)
    plt.colorbar()
    tick_marks = np.arange(len(class_names))
    plt.xticks(tick_marks, class_names, rotation=45)
    plt.yticks(tick_marks, class_names)
    thresh = cm.max() / 2.0
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            val = cm[i, j]
            txt = f"{int(round(val)):,}"
            plt.text(j, i, txt, horizontalalignment="center",
                     color="white" if val > thresh else "black", fontsize=7.5)
    plt.ylabel("Nhãn Thực Tế (True Label)")
    plt.xlabel("Nhãn Dự Đoán (Predicted Label)")
    plt.tight_layout()
    plt.savefig(path, dpi=200)
    plt.close()


def main():
    t0_all = time.perf_counter()
    LOGGER.info("=== BẮT ĐẦU THỰC NGHIỆM 1 (v5): HUẤN LUYỆN CÙNG TẬP MẪU & ĐÁNH GIÁ 3 CHẾ ĐỘ (UNWEIGHTED, WEIGHTED, FULL 9.56M) ===")

    files = discover_csv_files(DATA_DIR)
    train_files, test_files = split_files(files, test_size=0.2, random_state=42)
    LOGGER.info("Tập dữ liệu: %d tệp -> Huấn luyện: %d tệp, Kiểm thử: %d tệp", len(files), len(train_files), len(test_files))

    with open(OUT_DIR / "train_files_list.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(p.name for p in train_files))
    with open(OUT_DIR / "test_files_list.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(p.name for p in test_files))

    # 1. Sample training data with ClassReservoirSampler (100k per class across 100% of 135 train files)
    LOGGER.info("Lấy mẫu huấn luyện trên 100%% dữ liệu của 135 tệp train (ClassReservoirSampler, seed=42)...")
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
    train_dist = {str(k): int(v) for k, v in train_labels.value_counts().items()}
    LOGGER.info("Tập huấn luyện chung hoàn tất: %d dòng (%s)", len(train_features), train_dist)

    label_encoder = LabelEncoder().fit(list(CLASS_NAMES))
    encoded_train_labels = label_encoder.transform(train_labels)
    class_names = list(CLASS_NAMES)
    num_classes = len(class_names)

    # 2. Train XGBoost from scratch on THIS EXACT dataset
    xgb_hyperparams = {
        "n_estimators": 300,
        "max_depth": 10,
        "learning_rate": 0.1,
        "subsample": 0.8,
        "colsample_bytree": 0.8,
        "objective": "multi:softprob",
        "eval_metric": "mlogloss",
        "tree_method": "hist",
        "n_jobs": -1,
        "random_state": 42
    }
    LOGGER.info("Huấn luyện XGBoost trên đúng %d dòng...", len(train_features))
    xgb_model = XGBClassifier(**xgb_hyperparams)
    t_xgb_start = time.perf_counter()
    xgb_model.fit(train_features, encoded_train_labels)
    xgb_fit_seconds = time.perf_counter() - t_xgb_start

    xgb_model_path = OUT_DIR / "xgboost_retrained_identical.ubj"
    xgb_model.save_model(xgb_model_path)
    xgb_sha256 = file_sha256(xgb_model_path)
    LOGGER.info("XGBoost huấn luyện xong trong %.2f s (SHA256: %s)", xgb_fit_seconds, xgb_sha256)

    # 3. Train Random Forest Baseline on THIS EXACT dataset
    rf_hyperparams = {
        "n_estimators": 100,
        "max_depth": 15,
        "n_jobs": -1,
        "random_state": 42,
        "verbose": 0
    }
    LOGGER.info("Huấn luyện Random Forest Baseline trên đúng %d dòng...", len(train_features))
    rf_model = RandomForestClassifier(**rf_hyperparams)
    t_rf_start = time.perf_counter()
    rf_model.fit(train_features, encoded_train_labels)
    rf_fit_seconds = time.perf_counter() - t_rf_start

    rf_model_path = OUT_DIR / "random_forest_identical.joblib"
    joblib.dump(rf_model, rf_model_path)
    rf_sha256 = file_sha256(rf_model_path)
    LOGGER.info("Random Forest huấn luyện xong trong %.2f s (SHA256: %s)", rf_fit_seconds, rf_sha256)

    # 4. Single-pass Full Streaming Evaluation (all 9,560,672 rows) + File-Stratified Reservoir Sampling (20,000 rows/file)
    LOGGER.info("Duyệt 100%% dữ liệu của 34 tệp test: vừa đánh giá Streaming trên TOÀN BỘ 9.560.672 dòng, vừa lấy mẫu File-Stratified Reservoir (20,000 dòng/tệp)...")
    test_manifest = []
    test_features_list = []
    test_labels_list = []
    test_weights_list = []
    rows_per_test_file = 20_000

    xgb_cm_full = np.zeros((num_classes, num_classes), dtype=np.int64)
    rf_cm_full = np.zeros((num_classes, num_classes), dtype=np.int64)
    xgb_full_infer_sec = 0.0
    rf_full_infer_sec = 0.0
    label_range = np.arange(num_classes)

    for f_idx, t_path in enumerate(test_files, start=1):
        file_seed = 42 + f_idx
        res_sampler = FileReservoirSampler(sample_size=rows_per_test_file, random_state=file_seed)
        for _, raw_chunk in read_csv_chunks([t_path], chunk_size=150_000):
            feats, labels = prepare_labeled_chunk(raw_chunk, expected_features=feature_names)
            res_sampler.update(feats, labels, raw_row_count=len(raw_chunk))
            if not feats.empty:
                y_true_idx = label_encoder.transform(labels)

                t0_x = time.perf_counter()
                x_preds = xgb_model.predict(feats).astype(int)
                xgb_full_infer_sec += (time.perf_counter() - t0_x)

                t0_r = time.perf_counter()
                r_preds = rf_model.predict(feats).astype(int)
                rf_full_infer_sec += (time.perf_counter() - t0_r)

                xgb_cm_full += confusion_matrix(y_true_idx, x_preds, labels=label_range)
                rf_cm_full += confusion_matrix(y_true_idx, r_preds, labels=label_range)

        sampled_feats, sampled_labels = res_sampler.to_dataframe()
        k_i = len(sampled_feats)
        n_i = res_sampler.seen_clean_rows
        w_i = float(n_i) / float(k_i) if k_i > 0 else 1.0

        test_features_list.append(sampled_feats)
        test_labels_list.append(sampled_labels)
        test_weights_list.append(np.full(k_i, w_i, dtype=np.float64))

        cls_counts = {str(k): int(v) for k, v in sampled_labels.value_counts().items()}
        test_manifest.append({
            "test_file_index": f_idx,
            "file_name": t_path.name,
            "total_raw_rows_read": res_sampler.seen_raw_rows,
            "total_clean_rows_valid": n_i,
            "rows_sampled": k_i,
            "inclusion_probability": round(k_i / n_i, 6) if n_i > 0 else 0.0,
            "horvitz_thompson_weight": round(w_i, 4),
            "sampling_method": "File-Stratified Vitter Reservoir Sampling (Equal Per-File Quota)",
            "sampling_seed": file_seed,
            "class_distribution_json": json.dumps(cls_counts, ensure_ascii=False)
        })
        if f_idx % 10 == 0 or f_idx == len(test_files):
            LOGGER.info("Đã xử lý tệp test %d/%d (%s: %d dòng hợp lệ, w_i=%.4f)",
                        f_idx, len(test_files), t_path.name, n_i, w_i)

    df_test_manifest = pd.DataFrame(test_manifest)
    df_test_manifest.to_csv(OUT_DIR / "test_sampling_manifest.csv", index=False)

    X_test = pd.concat(test_features_list, ignore_index=True)
    y_test = pd.concat(test_labels_list, ignore_index=True)
    w_test = np.concatenate(test_weights_list)

    total_raw_test_read = int(df_test_manifest["total_raw_rows_read"].sum())
    total_clean_test_valid = int(df_test_manifest["total_clean_rows_valid"].sum())
    assert int(xgb_cm_full.sum()) == total_clean_test_valid

    # Permute xgb_cm_full and rf_cm_full from label_encoder.classes_ order to CLASS_NAMES (class_names) order
    le_order = [list(label_encoder.classes_).index(c) for c in class_names]
    xgb_cm_full = xgb_cm_full[np.ix_(le_order, le_order)]
    rf_cm_full = rf_cm_full[np.ix_(le_order, le_order)]

    # 5. Evaluate on 680,000 File-Stratified Reservoir Sample (Unweighted & Weighted)
    t_xgb_infer_0 = time.perf_counter()
    xgb_raw_preds = xgb_model.predict(X_test)
    xgb_infer_seconds = time.perf_counter() - t_xgb_infer_0
    xgb_pred_labels = label_encoder.inverse_transform(xgb_raw_preds.astype(int))
    xgb_ms_per_row = (xgb_infer_seconds * 1000.0) / len(X_test)

    t_rf_infer_0 = time.perf_counter()
    rf_raw_preds = rf_model.predict(X_test)
    rf_infer_seconds = time.perf_counter() - t_rf_infer_0
    rf_pred_labels = label_encoder.inverse_transform(rf_raw_preds.astype(int))
    rf_ms_per_row = (rf_infer_seconds * 1000.0) / len(X_test)

    # Regime A: Unweighted File-Stratified Reservoir (680,000 rows)
    xgb_cm_unw = confusion_matrix(y_test, xgb_pred_labels, labels=class_names)
    rf_cm_unw = confusion_matrix(y_test, rf_pred_labels, labels=class_names)

    # Regime B: Horvitz-Thompson File-Size Weighted Reservoir (680,000 rows, w_i = N_i / k_i)
    xgb_cm_w = confusion_matrix(y_test, xgb_pred_labels, labels=class_names, sample_weight=w_test)
    rf_cm_w = confusion_matrix(y_test, rf_pred_labels, labels=class_names, sample_weight=w_test)

    # Save confusion matrices
    pd.DataFrame(xgb_cm_unw, index=class_names, columns=class_names).to_csv(OUT_DIR / "confusion_matrix_xgboost.csv")
    pd.DataFrame(rf_cm_unw, index=class_names, columns=class_names).to_csv(OUT_DIR / "confusion_matrix_rf.csv")
    pd.DataFrame(np.round(xgb_cm_w, 2), index=class_names, columns=class_names).to_csv(OUT_DIR / "confusion_matrix_xgboost_weighted.csv")
    pd.DataFrame(np.round(rf_cm_w, 2), index=class_names, columns=class_names).to_csv(OUT_DIR / "confusion_matrix_rf_weighted.csv")
    pd.DataFrame(xgb_cm_full, index=class_names, columns=class_names).to_csv(OUT_DIR / "confusion_matrix_xgboost_full_9560672.csv")
    pd.DataFrame(rf_cm_full, index=class_names, columns=class_names).to_csv(OUT_DIR / "confusion_matrix_rf_full_9560672.csv")

    plot_cm(xgb_cm_unw, class_names, f"Ma Trận Nhầm Lẫn - XGBoost ({len(X_test):,} mẫu File-Stratified Reservoir)", OUT_DIR / "confusion_matrix_xgboost.png")
    plot_cm(rf_cm_unw, class_names, f"Ma Trận Nhầm Lẫn - Random Forest ({len(X_test):,} mẫu File-Stratified Reservoir)", OUT_DIR / "confusion_matrix_rf.png")
    plot_cm(xgb_cm_full, class_names, f"Ma Trận Nhầm Lẫn - XGBoost (Toàn bộ {total_clean_test_valid:,} dòng Test)", OUT_DIR / "confusion_matrix_xgboost_full_9560672.png")
    plot_cm(rf_cm_full, class_names, f"Ma Trận Nhầm Lẫn - Random Forest (Toàn bộ {total_clean_test_valid:,} dòng Test)", OUT_DIR / "confusion_matrix_rf_full_9560672.png")

    xgb_metrics_unw = metrics_from_confusion_matrix(xgb_cm_unw, class_names)
    rf_metrics_unw = metrics_from_confusion_matrix(rf_cm_unw, class_names)
    xgb_metrics_w = metrics_from_confusion_matrix(xgb_cm_w, class_names)
    rf_metrics_w = metrics_from_confusion_matrix(rf_cm_w, class_names)
    xgb_metrics_full = metrics_from_confusion_matrix(xgb_cm_full, class_names)
    rf_metrics_full = metrics_from_confusion_matrix(rf_cm_full, class_names)

    # 6. Export Comprehensive Comparison Tables
    comparison_summary = {
        "Metric": [
            "Accuracy (Độ chính xác - %)",
            "Weighted F1 (F1 có trọng số - %)",
            "Macro Precision (Độ chuẩn xác trung bình - %)",
            "Macro Recall (Độ thu hồi trung bình - %)",
            "Macro F1 (F1 trung bình 7 lớp - %)",
            "Benign FPR (Tỷ lệ báo động giả trên Benign - %)",
            "Training Time (Thời gian huấn luyện thực tế)",
            "Batch Inference Time (680k mẫu / Toàn bộ 9.56M mẫu)",
            "Batch Inference Time per Row (ms/dòng)",
            "Evaluated Rows (Số dòng thực tế được đánh giá)"
        ],
        "XGBoost [File-Stratified Reservoir 680k]": [
            round(xgb_metrics_unw["accuracy"] * 100, 4),
            round(xgb_metrics_unw["weighted_f1"] * 100, 4),
            round(xgb_metrics_unw["macro_precision"] * 100, 4),
            round(xgb_metrics_unw["macro_recall"] * 100, 4),
            round(xgb_metrics_unw["macro_f1"] * 100, 4),
            round(xgb_metrics_unw["benign_false_positive_rate"] * 100, 4),
            f"{xgb_fit_seconds:.2f} s",
            f"{xgb_infer_seconds:.2f} s",
            f"{xgb_ms_per_row:.4f} ms/dòng",
            len(X_test)
        ],
        "Random Forest [File-Stratified Reservoir 680k]": [
            round(rf_metrics_unw["accuracy"] * 100, 4),
            round(rf_metrics_unw["weighted_f1"] * 100, 4),
            round(rf_metrics_unw["macro_precision"] * 100, 4),
            round(rf_metrics_unw["macro_recall"] * 100, 4),
            round(rf_metrics_unw["macro_f1"] * 100, 4),
            round(rf_metrics_unw["benign_false_positive_rate"] * 100, 4),
            f"{rf_fit_seconds:.2f} s",
            f"{rf_infer_seconds:.2f} s",
            f"{rf_ms_per_row:.4f} ms/dòng",
            len(X_test)
        ],
        "XGBoost [File-Size Weighted w_i=N_i/k_i]": [
            round(xgb_metrics_w["accuracy"] * 100, 4),
            round(xgb_metrics_w["weighted_f1"] * 100, 4),
            round(xgb_metrics_w["macro_precision"] * 100, 4),
            round(xgb_metrics_w["macro_recall"] * 100, 4),
            round(xgb_metrics_w["macro_f1"] * 100, 4),
            round(xgb_metrics_w["benign_false_positive_rate"] * 100, 4),
            f"{xgb_fit_seconds:.2f} s",
            f"{xgb_infer_seconds:.2f} s",
            f"{xgb_ms_per_row:.4f} ms/dòng",
            f"680,000 (weighted to {total_clean_test_valid:,})"
        ],
        "Random Forest [File-Size Weighted w_i=N_i/k_i]": [
            round(rf_metrics_w["accuracy"] * 100, 4),
            round(rf_metrics_w["weighted_f1"] * 100, 4),
            round(rf_metrics_w["macro_precision"] * 100, 4),
            round(rf_metrics_w["macro_recall"] * 100, 4),
            round(rf_metrics_w["macro_f1"] * 100, 4),
            round(rf_metrics_w["benign_false_positive_rate"] * 100, 4),
            f"{rf_fit_seconds:.2f} s",
            f"{rf_infer_seconds:.2f} s",
            f"{rf_ms_per_row:.4f} ms/dòng",
            f"680,000 (weighted to {total_clean_test_valid:,})"
        ],
        "XGBoost [Full Unsampled 9,560,672 Rows]": [
            round(xgb_metrics_full["accuracy"] * 100, 4),
            round(xgb_metrics_full["weighted_f1"] * 100, 4),
            round(xgb_metrics_full["macro_precision"] * 100, 4),
            round(xgb_metrics_full["macro_recall"] * 100, 4),
            round(xgb_metrics_full["macro_f1"] * 100, 4),
            round(xgb_metrics_full["benign_false_positive_rate"] * 100, 4),
            f"{xgb_fit_seconds:.2f} s",
            f"{xgb_full_infer_sec:.2f} s",
            f"{(xgb_full_infer_sec * 1000.0) / total_clean_test_valid:.4f} ms/dòng",
            total_clean_test_valid
        ],
        "Random Forest [Full Unsampled 9,560,672 Rows]": [
            round(rf_metrics_full["accuracy"] * 100, 4),
            round(rf_metrics_full["weighted_f1"] * 100, 4),
            round(rf_metrics_full["macro_precision"] * 100, 4),
            round(rf_metrics_full["macro_recall"] * 100, 4),
            round(rf_metrics_full["macro_f1"] * 100, 4),
            round(rf_metrics_full["benign_false_positive_rate"] * 100, 4),
            f"{rf_fit_seconds:.2f} s",
            f"{rf_full_infer_sec:.2f} s",
            f"{(rf_full_infer_sec * 1000.0) / total_clean_test_valid:.4f} ms/dòng",
            total_clean_test_valid
        ]
    }
    df_summary = pd.DataFrame(comparison_summary)
    df_summary.to_csv(OUT_DIR / "model_comparison.csv", index=False)
    df_summary.to_csv(OUT_DIR / "weighted_vs_unweighted_vs_full_test_comparison.csv", index=False)
    LOGGER.info("\n=== KẾT QUẢ SO SÁNH TỔNG THỂ TRÊN CẢ 3 CHẾ ĐỘ ĐÁNH GIÁ ===\n%s", df_summary.to_string(index=False))

    per_class_rows = []
    for cls in class_names:
        xc_u = xgb_metrics_unw["per_class"][cls]
        rc_u = rf_metrics_unw["per_class"][cls]
        xc_f = xgb_metrics_full["per_class"][cls]
        rc_f = rf_metrics_full["per_class"][cls]
        per_class_rows.append({
            "Class": cls,
            "XGB F1 [680k Reservoir] (%)": round(xc_u["f1"] * 100, 2),
            "RF F1 [680k Reservoir] (%)": round(rc_u["f1"] * 100, 2),
            "Support [680k Reservoir]": int(xc_u["support"]),
            "XGB Precision [Full 9.56M] (%)": round(xc_f["precision"] * 100, 2),
            "XGB Recall [Full 9.56M] (%)": round(xc_f["recall"] * 100, 2),
            "XGB F1 [Full 9.56M] (%)": round(xc_f["f1"] * 100, 2),
            "RF Precision [Full 9.56M] (%)": round(rc_f["precision"] * 100, 2),
            "RF Recall [Full 9.56M] (%)": round(rc_f["recall"] * 100, 2),
            "RF F1 [Full 9.56M] (%)": round(rc_f["f1"] * 100, 2),
            "Support [Full 9.56M Rows]": int(xc_f["support"])
        })
    df_per_class = pd.DataFrame(per_class_rows)
    df_per_class.to_csv(OUT_DIR / "per_class_comparison.csv", index=False)
    LOGGER.info("\n=== KẾT QUẢ TỪNG LỚP (680K RESERVOIR VS FULL 9.56M ROWS) ===\n%s", df_per_class.to_string(index=False))

    # Plots
    plt.figure(figsize=(10, 6))
    bar_width = 0.35
    metrics_names = ["Accuracy", "Weighted F1", "Macro F1", "Macro Precision", "Macro Recall"]
    xgb_vals = [xgb_metrics_full["accuracy"]*100, xgb_metrics_full["weighted_f1"]*100, xgb_metrics_full["macro_f1"]*100,
                xgb_metrics_full["macro_precision"]*100, xgb_metrics_full["macro_recall"]*100]
    rf_vals = [rf_metrics_full["accuracy"]*100, rf_metrics_full["weighted_f1"]*100, rf_metrics_full["macro_f1"]*100,
               rf_metrics_full["macro_precision"]*100, rf_metrics_full["macro_recall"]*100]
    x_idx = np.arange(len(metrics_names))
    plt.bar(x_idx - bar_width/2, xgb_vals, bar_width, label="XGBoost (Retrained cùng mẫu)", color="#1f77b4")
    plt.bar(x_idx + bar_width/2, rf_vals, bar_width, label="Random Forest Baseline", color="#2ca02c")
    plt.ylabel("Điểm số (%)")
    plt.title(f"So Sánh Hiệu Năng: XGBoost vs Random Forest (Toàn bộ {total_clean_test_valid:,} dòng trên 34 tệp test)")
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
    xgb_f1s = [xgb_metrics_full["per_class"][c]["f1"] * 100 for c in class_names]
    rf_f1s = [rf_metrics_full["per_class"][c]["f1"] * 100 for c in class_names]
    xc_idx = np.arange(len(class_names))
    plt.bar(xc_idx - bar_width/2, xgb_f1s, bar_width, label="XGBoost F1 (%)", color="#1f77b4")
    plt.bar(xc_idx + bar_width/2, rf_f1s, bar_width, label="Random Forest F1 (%)", color="#ff7f0e")
    plt.ylabel("F1 Score (%)")
    plt.title(f"So Sánh F1-Score Từng Lớp Tấn Công (Toàn Bộ {total_clean_test_valid:,} Dòng Trên 34 Tệp Test)")
    plt.xticks(xc_idx, class_names)
    plt.ylim(40, 105)
    plt.legend(loc="lower right")
    plt.grid(axis="y", linestyle="--", alpha=0.7)
    for i in range(len(xc_idx)):
        plt.text(xc_idx[i] - bar_width/2, xgb_f1s[i] + 1.0, f"{xgb_f1s[i]:.1f}%", ha="center", fontsize=8)
        plt.text(xc_idx[i] + bar_width/2, rf_f1s[i] + 1.0, f"{rf_f1s[i]:.1f}%", ha="center", fontsize=8)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "per_class_f1_comparison.png", dpi=200)
    plt.close()

    test_class_dist_680k = {str(k): int(v) for k, v in y_test.value_counts().items()}
    test_class_dist_full = {cls: int(xgb_metrics_full["per_class"][cls]["support"]) for cls in class_names}

    full_json = {
        "dataset": "CICIoT2023",
        "training_rows": len(train_features),
        "training_class_distribution": train_dist,
        "test_sampling_method": "Evaluated under 3 regimes: (A) File-Stratified Reservoir Sampling (20,000 rows/file = 680,000 rows unweighted), (B) Horvitz-Thompson File-Size Weighted Reservoir (w_i = N_i / 20,000), and (C) Full Unsampled Streaming Evaluation across all 9,560,672 valid rows of 34 test files",
        "test_total_raw_rows_read": total_raw_test_read,
        "test_total_clean_rows_valid": total_clean_test_valid,
        "test_rows": len(X_test),
        "test_class_distribution_680k_reservoir": test_class_dist_680k,
        "test_class_distribution_full_9560672": test_class_dist_full,
        "xgboost": {
            "model_name": "xgboost_retrained_identical",
            "model_file": str(xgb_model_path.name),
            "model_path": str(xgb_model_path.relative_to(BASE_DIR)),
            "sha256": xgb_sha256,
            "hyperparameters": xgb_hyperparams,
            "training_seconds": round(xgb_fit_seconds, 2),
            "batch_inference_seconds_680k": round(xgb_infer_seconds, 2),
            "batch_inference_ms_per_row_680k": round(xgb_ms_per_row, 4),
            "full_streaming_inference_seconds_9560672": round(xgb_full_infer_sec, 2),
            "full_streaming_inference_ms_per_row": round((xgb_full_infer_sec * 1000.0) / total_clean_test_valid, 4),
            "metrics_unweighted_680k": xgb_metrics_unw,
            "metrics_weighted_680k": xgb_metrics_w,
            "metrics_full_9560672": xgb_metrics_full
        },
        "random_forest": {
            "model_name": "random_forest_identical",
            "model_file": str(rf_model_path.name),
            "model_path": str(rf_model_path.relative_to(BASE_DIR)),
            "sha256": rf_sha256,
            "hyperparameters": rf_hyperparams,
            "training_seconds": round(rf_fit_seconds, 2),
            "batch_inference_seconds_680k": round(rf_infer_seconds, 2),
            "batch_inference_ms_per_row_680k": round(rf_ms_per_row, 4),
            "full_streaming_inference_seconds_9560672": round(rf_full_infer_sec, 2),
            "full_streaming_inference_ms_per_row": round((rf_full_infer_sec * 1000.0) / total_clean_test_valid, 4),
            "metrics_unweighted_680k": rf_metrics_unw,
            "metrics_weighted_680k": rf_metrics_w,
            "metrics_full_9560672": rf_metrics_full
        },
        "runtime_seconds": round(time.perf_counter() - t0_all, 2)
    }
    with open(OUT_DIR / "comparison_metrics.json", "w", encoding="utf-8") as f:
        json.dump(full_json, f, indent=2, ensure_ascii=False)

    LOGGER.info("Thực nghiệm 1 (v5) hoàn tất trong %.2f giây!", full_json["runtime_seconds"])


if __name__ == "__main__":
    main()

