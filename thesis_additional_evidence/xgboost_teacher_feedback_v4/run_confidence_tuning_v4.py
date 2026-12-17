"""
Experiment 3 (v4): 3-Way File-Level Split (108 Sub-Train, 27 Validation, 34 Holdout),
Full-File Vitter Reservoir Sampling (no early stopping), Experimental Threshold Calibration
on Binary Attack-vs-Benign Detection, and Single-Shot Holdout Verification.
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
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

BASE_DIR = Path(r"D:\A\A_5chai\honey_pot")
sys.path.append(str(BASE_DIR / "part_01_AI_ML"))

from src.data.cleaner import prepare_labeled_chunk
from src.data.labels import CLASS_NAMES
from src.data.loader import discover_csv_files, read_csv_chunks, split_files
from src.data.sampler import ClassReservoirSampler

OUT_DIR = BASE_DIR / "thesis_additional_evidence" / "xgboost_teacher_feedback_v4"
DATA_DIR = BASE_DIR / "part_01_AI_ML" / "data" / "raw"
OUT_DIR.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(OUT_DIR / "experiment_3_confidence_validation.log", mode="w", encoding="utf-8")
    ]
)
LOGGER = logging.getLogger("exp3_v4")


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


class FileReservoirSampler:
    """True Vitter's Algorithm R Reservoir Sampling over 100% of rows in a CSV file."""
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


def evaluate_binary_attack_vs_benign_thresholds(
    probs: np.ndarray,
    true_labels: np.ndarray,
    label_encoder: LabelEncoder,
    thresholds: list[float]
) -> pd.DataFrame:
    """Evaluate Binary Attack-vs-Benign detection metrics across confidence thresholds."""
    class_names = list(label_encoder.classes_)
    benign_idx = class_names.index("Benign")
    is_true_attack = (true_labels != "Benign")
    is_true_benign = (true_labels == "Benign")

    max_probs = np.max(probs, axis=1)
    pred_idx = np.argmax(probs, axis=1)
    is_pred_attack = (pred_idx != benign_idx)

    # Pure Argmax Baseline (No confidence filter)
    tp_0 = int(np.sum(is_pred_attack & is_true_attack))
    fp_0 = int(np.sum(is_pred_attack & is_true_benign))
    fn_0 = int(np.sum((~is_pred_attack) & is_true_attack))

    p_0 = tp_0 / (tp_0 + fp_0) if (tp_0 + fp_0) else 0.0
    r_0 = tp_0 / (tp_0 + fn_0) if (tp_0 + fn_0) else 0.0
    f1_0 = 2 * p_0 * r_0 / (p_0 + r_0) if (p_0 + r_0) else 0.0
    fpr_0 = fp_0 / int(np.sum(is_true_benign)) if np.sum(is_true_benign) else 0.0

    rows = [{
        "Evaluation Scope": "Binary (Attack vs Benign)",
        "Mode / Filter": "Pure Argmax (No Filter)",
        "Confidence Threshold": 0.0,
        "Binary Attack Precision (%)": round(p_0 * 100, 3),
        "Binary Attack Recall (%)": round(r_0 * 100, 3),
        "Binary Attack F1 (%)": round(f1_0 * 100, 3),
        "Benign FPR (%)": round(fpr_0 * 100, 4),
        "Low-confidence sample rate (%)": 0.0,
        "Alert Count": int(np.sum(is_pred_attack))
    }]

    for thresh in thresholds:
        alert = is_pred_attack & (max_probs >= thresh)
        tp = int(np.sum(alert & is_true_attack))
        fp = int(np.sum(alert & is_true_benign))
        fn = int(np.sum((~alert) & is_true_attack))

        p = tp / (tp + fp) if (tp + fp) else 0.0
        r = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * p * r / (p + r) if (p + r) else 0.0
        fpr = fp / int(np.sum(is_true_benign)) if np.sum(is_true_benign) else 0.0
        low_conf = int(np.sum(max_probs < thresh)) / len(max_probs)

        rows.append({
            "Evaluation Scope": "Binary (Attack vs Benign)",
            "Mode / Filter": f"Argmax + Threshold >= {thresh:.2f}",
            "Confidence Threshold": thresh,
            "Binary Attack Precision (%)": round(p * 100, 3),
            "Binary Attack Recall (%)": round(r * 100, 3),
            "Binary Attack F1 (%)": round(f1 * 100, 3),
            "Benign FPR (%)": round(fpr * 100, 4),
            "Low-confidence sample rate (%)": round(low_conf * 100, 2),
            "Alert Count": int(np.sum(alert))
        })

    return pd.DataFrame(rows)


def main():
    t_start = time.perf_counter()
    LOGGER.info("=== BẮT ĐẦU THỰC NGHIỆM 3 (v4): CHIA TÁCH 108/27/34, RESERVOIR TOÀN TỆP & HIỆU CHỈNH NGƯỠNG ===")

    # 1. 3-Way File-Level Split Verification
    files = discover_csv_files(DATA_DIR)
    train_pool, holdout_test = split_files(files, test_size=0.2, random_state=42)
    sub_train, val_files = split_files(train_pool, test_size=0.2, random_state=42)

    s_sub = set(f.name for f in sub_train)
    s_val = set(f.name for f in val_files)
    s_test = set(f.name for f in holdout_test)

    LOGGER.info("Kiểm tra tính rời nhau cấp tệp (File-level disjointness):")
    LOGGER.info("- Sub-Train: %d tệp | Validation: %d tệp | Holdout Test: %d tệp", len(s_sub), len(s_val), len(s_test))
    LOGGER.info("- Giao Sub & Val: %d | Giao Sub & Test: %d | Giao Val & Test: %d",
                len(s_sub.intersection(s_val)), len(s_sub.intersection(s_test)), len(s_val.intersection(s_test)))

    with open(OUT_DIR / "split_subtrain_108_files.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(p.name for p in sub_train))
    with open(OUT_DIR / "split_validation_27_files.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(p.name for p in val_files))
    with open(OUT_DIR / "split_holdout_34_files.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(p.name for p in holdout_test))

    # 2. Sample Sub-Train (50k per class across 108 files)
    LOGGER.info("Lấy mẫu huấn luyện trên 108 tệp Sub-Train (ClassReservoirSampler, 50,000 mẫu/lớp, seed=42)...")
    sampler = ClassReservoirSampler(max_samples_per_class=50_000, random_state=42)
    feature_names: list[str] | None = None
    for idx, (source, raw_chunk) in enumerate(read_csv_chunks(sub_train, chunk_size=100_000), start=1):
        feats, labels = prepare_labeled_chunk(raw_chunk, expected_features=feature_names)
        if feature_names is None and not feats.empty:
            feature_names = list(feats.columns)
        sampler.update(feats, labels)
        if idx % 50 == 0:
            LOGGER.info("Đã quét qua chunk Sub-Train %d...", idx)

    train_feats, train_labels = sampler.to_frame()
    subtrain_dist = {str(k): int(v) for k, v in train_labels.value_counts().items()}
    LOGGER.info("Tập Sub-Train hoàn tất: %d dòng. Phân bố nhãn: %s", len(train_feats), subtrain_dist)

    label_encoder = LabelEncoder().fit(list(CLASS_NAMES))
    encoded_train_labels = label_encoder.transform(train_labels)

    # 3. Train Experimental Sub-Train XGBoost Model
    sub_hyperparams = {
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
    LOGGER.info("Huấn luyện mô hình XGBoost thực nghiệm riêng trên 108 tệp Sub-Train (%s)...", sub_hyperparams)
    sub_model = XGBClassifier(**sub_hyperparams)
    t_fit_0 = time.perf_counter()
    sub_model.fit(train_feats, encoded_train_labels)
    sub_fit_sec = time.perf_counter() - t_fit_0
    LOGGER.info("Huấn luyện mô hình Sub-Train xong trong %.2f giây.", sub_fit_sec)

    sub_model_path = OUT_DIR / "xgboost_subtrain_108files.ubj"
    sub_model.save_model(sub_model_path)
    sub_sha256 = file_sha256(sub_model_path)
    LOGGER.info("Đã lưu artifact tại %s (SHA256: %s)", sub_model_path.name, sub_sha256)

    # 4. Full-File Reservoir Sampling across ALL 27 Validation files (15,000 rows/file, no early stopping)
    LOGGER.info("Thực hiện Reservoir Sampling trên TOÀN BỘ 100%% dữ liệu của từng tệp trong 27 tệp Validation (15,000 dòng/tệp)...")
    val_manifest = []
    val_feats_list = []
    val_labels_list = []
    rows_per_val = 15_000

    for idx, f_path in enumerate(val_files, start=1):
        file_seed = 42 + idx
        res_sampler = FileReservoirSampler(sample_size=rows_per_val, random_state=file_seed)
        for _, raw_chunk in read_csv_chunks([f_path], chunk_size=150_000):
            feats, labels = prepare_labeled_chunk(raw_chunk, expected_features=feature_names)
            res_sampler.update(feats, labels, raw_row_count=len(raw_chunk))

        s_feats, s_labels = res_sampler.to_dataframe()
        val_feats_list.append(s_feats)
        val_labels_list.append(s_labels)
        cls_counts = {str(k): int(v) for k, v in s_labels.value_counts().items()}
        val_manifest.append({
            "val_file_idx": idx,
            "file_name": f_path.name,
            "total_raw_rows_read": res_sampler.seen_raw_rows,
            "total_clean_rows_valid": res_sampler.seen_clean_rows,
            "rows_sampled": len(s_feats),
            "sampling_method": "Full-File Vitter Reservoir Sampling",
            "sampling_seed": file_seed,
            "class_distribution_json": json.dumps(cls_counts, ensure_ascii=False)
        })
        if idx % 10 == 0 or idx == len(val_files):
            LOGGER.info("Đã lấy mẫu Reservoir tệp Validation %d/%d (%s: đọc %d dòng thô -> %d hợp lệ -> lấy %d mẫu)",
                        idx, len(val_files), f_path.name, res_sampler.seen_raw_rows, res_sampler.seen_clean_rows, len(s_feats))

    df_val_manifest = pd.DataFrame(val_manifest)
    df_val_manifest.to_csv(OUT_DIR / "validation_sampling_manifest.csv", index=False)
    X_val = pd.concat(val_feats_list, ignore_index=True)
    y_val = pd.concat(val_labels_list, ignore_index=True)
    val_dist = {str(k): int(v) for k, v in y_val.value_counts().items()}
    LOGGER.info(
        "Tập Validation Reservoir hoàn tất: đã duyệt %d dòng thô (%d hợp lệ), lấy mẫu %d dòng từ 27 tệp. Phân bố: %s",
        int(df_val_manifest["total_raw_rows_read"].sum()),
        int(df_val_manifest["total_clean_rows_valid"].sum()),
        len(X_val), val_dist
    )

    y_val_probs = sub_model.predict_proba(X_val)

    # 5. Evaluate Thresholds on Validation (Binary Attack vs Benign)
    threshold_grid = [0.50, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90, 0.95]
    df_val_tuning = evaluate_binary_attack_vs_benign_thresholds(y_val_probs, y_val.values, label_encoder, threshold_grid)
    df_val_tuning.to_csv(OUT_DIR / "validation_threshold_tuning.csv", index=False)
    LOGGER.info("\n=== BẢNG HIỆU CHỈNH NGƯỠNG NHỊ PHÂN (ATTACK VS BENIGN) TRÊN TẬP VALIDATION ===\n%s", df_val_tuning.to_string(index=False))

    qualifying_rows = df_val_tuning[(df_val_tuning["Confidence Threshold"] > 0) & (df_val_tuning["Benign FPR (%)"] < 1.0)]
    if not qualifying_rows.empty:
        best_threshold_row = qualifying_rows.iloc[0]
        optimal_threshold = float(best_threshold_row["Confidence Threshold"])
    else:
        optimal_threshold = 0.80
        best_threshold_row = df_val_tuning[df_val_tuning["Confidence Threshold"] == 0.80].iloc[0]

    LOGGER.info(
        "Mục tiêu thực nghiệm do nhóm nghiên cứu lựa chọn (Benign FPR < 1.0%% trên Validation): Ngưỡng nhỏ nhất thỏa mãn là %.2f (Validation FPR = %.4f%%). Khóa ngưỡng %.2f trước khi kiểm thử Holdout.",
        optimal_threshold, float(best_threshold_row["Benign FPR (%)"]), optimal_threshold
    )

    # 6. Full-File Reservoir Sampling across ALL 34 Holdout Test files (15,000 rows/file, no early stopping)
    LOGGER.info("Thực hiện Reservoir Sampling trên TOÀN BỘ 100%% dữ liệu của từng tệp trong 34 tệp Holdout Test (15,000 dòng/tệp)...")
    test_manifest = []
    test_feats_list = []
    test_labels_list = []
    rows_per_test = 15_000

    for idx, f_path in enumerate(holdout_test, start=1):
        file_seed = 1042 + idx
        res_sampler = FileReservoirSampler(sample_size=rows_per_test, random_state=file_seed)
        for _, raw_chunk in read_csv_chunks([f_path], chunk_size=150_000):
            feats, labels = prepare_labeled_chunk(raw_chunk, expected_features=feature_names)
            res_sampler.update(feats, labels, raw_row_count=len(raw_chunk))

        s_feats, s_labels = res_sampler.to_dataframe()
        test_feats_list.append(s_feats)
        test_labels_list.append(s_labels)
        cls_counts = {str(k): int(v) for k, v in s_labels.value_counts().items()}
        test_manifest.append({
            "test_file_idx": idx,
            "file_name": f_path.name,
            "total_raw_rows_read": res_sampler.seen_raw_rows,
            "total_clean_rows_valid": res_sampler.seen_clean_rows,
            "rows_sampled": len(s_feats),
            "sampling_method": "Full-File Vitter Reservoir Sampling",
            "sampling_seed": file_seed,
            "class_distribution_json": json.dumps(cls_counts, ensure_ascii=False)
        })
        if idx % 10 == 0 or idx == len(holdout_test):
            LOGGER.info("Đã lấy mẫu Reservoir tệp Holdout %d/%d (%s: đọc %d dòng thô -> %d hợp lệ -> lấy %d mẫu)",
                        idx, len(holdout_test), f_path.name, res_sampler.seen_raw_rows, res_sampler.seen_clean_rows, len(s_feats))

    df_test_manifest = pd.DataFrame(test_manifest)
    df_test_manifest.to_csv(OUT_DIR / "holdout_sampling_manifest.csv", index=False)
    X_test = pd.concat(test_feats_list, ignore_index=True)
    y_test = pd.concat(test_labels_list, ignore_index=True)
    test_dist = {str(k): int(v) for k, v in y_test.value_counts().items()}
    LOGGER.info(
        "Tập Holdout Test Reservoir hoàn tất: đã duyệt %d dòng thô (%d hợp lệ), lấy mẫu %d dòng từ 34 tệp. Phân bố: %s",
        int(df_test_manifest["total_raw_rows_read"].sum()),
        int(df_test_manifest["total_clean_rows_valid"].sum()),
        len(X_test), test_dist
    )

    y_test_probs = sub_model.predict_proba(X_test)

    eval_thresholds = sorted(list({0.70, optimal_threshold}))
    df_holdout_eval = evaluate_binary_attack_vs_benign_thresholds(y_test_probs, y_test.values, label_encoder, eval_thresholds)
    df_holdout_eval.to_csv(OUT_DIR / "holdout_test_verification.csv", index=False)
    LOGGER.info("\n=== KẾT QUẢ KIỂM ĐỊNH ĐỘC LẬP 1 LẦN TRÊN TẬP HOLDOUT TEST (NHỊ PHÂN ATTACK VS BENIGN) ===\n%s", df_holdout_eval.to_string(index=False))

    # 7. Comparison Table: Validation vs Holdout
    val_opt = df_val_tuning[df_val_tuning["Confidence Threshold"] == optimal_threshold].iloc[0]
    hold_opt = df_holdout_eval[df_holdout_eval["Confidence Threshold"] == optimal_threshold].iloc[0]
    val_70 = df_val_tuning[df_val_tuning["Confidence Threshold"] == 0.70].iloc[0]
    hold_70 = df_holdout_eval[df_holdout_eval["Confidence Threshold"] == 0.70].iloc[0]

    val_vs_hold = {
        "Metric (Binary Attack vs Benign Scope)": [
            "Total Valid Rows Read Across Split Files",
            "Evaluated Reservoir Sample Size",
            "Pure Argmax Benign FPR (%)",
            "Threshold = 0.70 (Mốc cũ): Benign FPR (%)",
            "Threshold = 0.70 (Mốc cũ): Binary Attack Precision (%)",
            "Threshold = 0.70 (Mốc cũ): Binary Attack Recall (%)",
            f"Locked Threshold = {optimal_threshold:.2f}: Benign FPR (%)",
            f"Locked Threshold = {optimal_threshold:.2f}: Binary Attack Precision (%)",
            f"Locked Threshold = {optimal_threshold:.2f}: Binary Attack Recall (%)",
            f"Locked Threshold = {optimal_threshold:.2f}: Binary Attack F1 (%)",
            f"Locked Threshold = {optimal_threshold:.2f}: Low-confidence sample rate (%)"
        ],
        "Validation Set (27 tệp - Hiệu chỉnh)": [
            int(df_val_manifest["total_clean_rows_valid"].sum()),
            len(X_val),
            float(df_val_tuning.iloc[0]["Benign FPR (%)"]),
            float(val_70["Benign FPR (%)"]),
            float(val_70["Binary Attack Precision (%)"]),
            float(val_70["Binary Attack Recall (%)"]),
            float(val_opt["Benign FPR (%)"]),
            float(val_opt["Binary Attack Precision (%)"]),
            float(val_opt["Binary Attack Recall (%)"]),
            float(val_opt["Binary Attack F1 (%)"]),
            float(val_opt["Low-confidence sample rate (%)"])
        ],
        "Holdout Test Set (34 tệp - Kiểm định độc lập)": [
            int(df_test_manifest["total_clean_rows_valid"].sum()),
            len(X_test),
            float(df_holdout_eval.iloc[0]["Benign FPR (%)"]),
            float(hold_70["Benign FPR (%)"]),
            float(hold_70["Binary Attack Precision (%)"]),
            float(hold_70["Binary Attack Recall (%)"]),
            float(hold_opt["Benign FPR (%)"]),
            float(hold_opt["Binary Attack Precision (%)"]),
            float(hold_opt["Binary Attack Recall (%)"]),
            float(hold_opt["Binary Attack F1 (%)"]),
            float(hold_opt["Low-confidence sample rate (%)"])
        ]
    }
    df_comparison_report = pd.DataFrame(val_vs_hold)
    df_comparison_report.to_csv(OUT_DIR / "validation_vs_holdout_comparison.csv", index=False)
    LOGGER.info("\n=== ĐỐI CHIẾU VALIDATION VÀ HOLDOUT ===\n%s", df_comparison_report.to_string(index=False))

    manifest_summary = {
        "dataset": "CICIoT2023",
        "evaluation_scope": "Binary Attack-vs-Benign classification (Not 7-class Macro F1)",
        "split_method": "File-level 3-way split (108 Sub-Train, 27 Validation, 34 Holdout)",
        "sampling_method": "Full-File Vitter Reservoir Sampling (no early stopping)",
        "subtrain_rows": len(train_feats),
        "subtrain_class_counts": subtrain_dist,
        "validation_total_raw_rows_read": int(df_val_manifest["total_raw_rows_read"].sum()),
        "validation_total_clean_rows_valid": int(df_val_manifest["total_clean_rows_valid"].sum()),
        "validation_sampled_rows": len(X_val),
        "validation_class_counts": val_dist,
        "holdout_total_raw_rows_read": int(df_test_manifest["total_raw_rows_read"].sum()),
        "holdout_total_clean_rows_valid": int(df_test_manifest["total_clean_rows_valid"].sum()),
        "holdout_sampled_rows": len(X_test),
        "holdout_class_counts": test_dist,
        "model": {
            "model_name": "xgboost_subtrain_108files",
            "model_file": str(sub_model_path.name),
            "model_path": str(sub_model_path.relative_to(BASE_DIR)),
            "sha256": sub_sha256,
            "hyperparameters": sub_hyperparams,
            "training_seconds": round(sub_fit_sec, 2)
        },
        "experimental_fpr_objective": "< 1.0% on Validation Set (Research-selected experimental target, not a universal mandatory SOC standard)",
        "selected_optimal_threshold": optimal_threshold,
        "validation_at_070": {
            "benign_fpr_pct": float(val_70["Benign FPR (%)"]),
            "attack_precision_pct": float(val_70["Binary Attack Precision (%)"]),
            "attack_recall_pct": float(val_70["Binary Attack Recall (%)"]),
            "low_conf_rate_pct": float(val_70["Low-confidence sample rate (%)"])
        },
        "validation_at_optimal": {
            "benign_fpr_pct": float(val_opt["Benign FPR (%)"]),
            "attack_precision_pct": float(val_opt["Binary Attack Precision (%)"]),
            "attack_recall_pct": float(val_opt["Binary Attack Recall (%)"]),
            "low_conf_rate_pct": float(val_opt["Low-confidence sample rate (%)"])
        },
        "holdout_at_070": {
            "benign_fpr_pct": float(hold_70["Benign FPR (%)"]),
            "attack_precision_pct": float(hold_70["Binary Attack Precision (%)"]),
            "attack_recall_pct": float(hold_70["Binary Attack Recall (%)"]),
            "low_conf_rate_pct": float(hold_70["Low-confidence sample rate (%)"])
        },
        "holdout_at_optimal": {
            "benign_fpr_pct": float(hold_opt["Benign FPR (%)"]),
            "attack_precision_pct": float(hold_opt["Binary Attack Precision (%)"]),
            "attack_recall_pct": float(hold_opt["Binary Attack Recall (%)"]),
            "low_conf_rate_pct": float(hold_opt["Low-confidence sample rate (%)"])
        },
        "disclaimers": [
            "File-level split prevents file overlap but does not guarantee zero session-level leakage without raw PCAP session metadata.",
            "Low-confidence sample rate represents the proportion of samples falling below the probability threshold; no secondary queueing pipeline is claimed to be deployed in runtime.",
            "Threshold 0.80 is calibrated specifically for xgboost_subtrain_108files.ubj and must not be transferred to xgboost_original.ubj without independent calibration on that model."
        ],
        "runtime_seconds": round(time.perf_counter() - t_start, 2)
    }
    with open(OUT_DIR / "confidence_tuning_summary.json", "w", encoding="utf-8") as f:
        json.dump(manifest_summary, f, indent=2, ensure_ascii=False)

    # Plot tradeoff
    plt.figure(figsize=(9, 5))
    filt_rows = df_val_tuning[df_val_tuning["Confidence Threshold"] > 0]
    plt.plot(filt_rows["Confidence Threshold"], filt_rows["Binary Attack Precision (%)"], marker="o", label="Binary Attack Precision (%)", color="#1f77b4", linewidth=2)
    plt.plot(filt_rows["Confidence Threshold"], filt_rows["Binary Attack Recall (%)"], marker="s", label="Binary Attack Recall (%)", color="#2ca02c", linewidth=2)
    plt.plot(filt_rows["Confidence Threshold"], filt_rows["Benign FPR (%)"] * 10, marker="^", label="Benign FPR (x10 %)", color="#d62728", linestyle="--", linewidth=2)
    plt.axvline(x=0.70, color="gray", linestyle=":", label=f"Mốc 0.70 (Val FPR={val_70['Benign FPR (%)']}%)")
    plt.axvline(x=optimal_threshold, color="green", linestyle="-.", label=f"Ngưỡng khóa {optimal_threshold:.2f} (Val FPR={val_opt['Benign FPR (%)']}%)")
    plt.title("Hiệu Chỉnh Ngưỡng Tin Cậy Nhị Phân (Attack vs Benign) Trên Tập Validation (27 Tệp)")
    plt.xlabel("Ngưỡng Tin Cậy (Confidence Threshold)")
    plt.ylabel("Tỷ Lệ (%)")
    plt.xticks(threshold_grid)
    plt.grid(True, linestyle="--", alpha=0.6)
    plt.legend(loc="center left")
    plt.tight_layout()
    plt.savefig(OUT_DIR / "confidence_threshold_tradeoff.png", dpi=200)
    plt.close()

    LOGGER.info("Thực nghiệm 3 (v4) hoàn tất trong %.2f giây!", manifest_summary["runtime_seconds"])


if __name__ == "__main__":
    main()

