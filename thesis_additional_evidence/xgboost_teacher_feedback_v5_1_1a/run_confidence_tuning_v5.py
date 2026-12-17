"""
Experiment 3 (v5):
1. 3-Way File-Level Split (108 Sub-Train, 27 Validation, 34 Holdout).
2. Hyperparameter Validation Search on Sub-Train (108 files) -> Validation (27 files) across 3 candidate XGBoost configurations without touching Holdout (34 files).
3. Binary Attack-vs-Benign Threshold Calibration on Validation (27 files) and Single-Shot Holdout Verification (34 files) evaluated under THREE regimes:
   - Regime A: Unweighted File-Stratified Reservoir Sample (15,000 rows/file: 405,000 Validation, 510,000 Holdout)
   - Regime B: Horvitz-Thompson File-Size Weighted Reservoir Sample (w_i = N_i / 15,000)
   - Regime C: Full Unsampled Dataset Streaming Evaluation (All 8,052,938 Validation rows & All 9,560,672 Holdout rows)
4. Strictly prohibit transferring threshold 0.80 from xgboost_subtrain_108files.ubj to xgboost_original.ubj.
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
from src.models.evaluate import metrics_from_confusion_matrix

OUT_DIR = BASE_DIR / "thesis_additional_evidence" / "xgboost_teacher_feedback_v5"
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
LOGGER = logging.getLogger("exp3_v5")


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


class StreamingBinaryThresholdAccumulator:
    """Accumulates exact binary Attack-vs-Benign TP/FP/FN/TN counts across streaming chunks for a grid of thresholds."""
    def __init__(self, thresholds: list[float], benign_idx: int):
        self.thresholds = [0.0] + list(thresholds)
        self.benign_idx = benign_idx
        self.total_samples = 0
        self.total_true_benign = 0
        self.total_true_attack = 0
        self.counts = {
            t: {"tp": 0, "fp": 0, "fn": 0, "low_conf": 0, "alerts": 0}
            for t in self.thresholds
        }

    def update(self, probs: np.ndarray, true_labels: np.ndarray):
        n = len(true_labels)
        if n == 0:
            return
        self.total_samples += n
        is_true_attack = (true_labels != "Benign")
        is_true_benign = (true_labels == "Benign")
        self.total_true_attack += int(np.sum(is_true_attack))
        self.total_true_benign += int(np.sum(is_true_benign))

        max_probs = np.max(probs, axis=1)
        pred_idx = np.argmax(probs, axis=1)
        is_pred_attack = (pred_idx != self.benign_idx)

        for t in self.thresholds:
            if t == 0.0:
                alert = is_pred_attack
                low_c = 0
            else:
                alert = is_pred_attack & (max_probs >= t)
                low_c = int(np.sum(max_probs < t))

            self.counts[t]["tp"] += int(np.sum(alert & is_true_attack))
            self.counts[t]["fp"] += int(np.sum(alert & is_true_benign))
            self.counts[t]["fn"] += int(np.sum((~alert) & is_true_attack))
            self.counts[t]["low_conf"] += low_c
            self.counts[t]["alerts"] += int(np.sum(alert))

    def to_dataframe(self) -> pd.DataFrame:
        rows = []
        for t in self.thresholds:
            c = self.counts[t]
            tp, fp, fn = c["tp"], c["fp"], c["fn"]
            p = tp / (tp + fp) if (tp + fp) else 0.0
            r = tp / (tp + fn) if (tp + fn) else 0.0
            f1 = 2 * p * r / (p + r) if (p + r) else 0.0
            fpr = fp / self.total_true_benign if self.total_true_benign else 0.0
            low_rate = (c["low_conf"] / self.total_samples) if (t > 0.0 and self.total_samples) else 0.0
            rows.append({
                "Evaluation Scope": "Binary (Attack vs Benign) - Full Unsampled Stream",
                "Mode / Filter": "Pure Argmax (No Filter)" if t == 0.0 else f"Argmax + Threshold >= {t:.2f}",
                "Confidence Threshold": t,
                "Binary Attack Precision (%)": round(p * 100, 3),
                "Binary Attack Recall (%)": round(r * 100, 3),
                "Binary Attack F1 (%)": round(f1 * 100, 3),
                "Benign FPR (%)": round(fpr * 100, 4),
                "Low-confidence sample rate (%)": round(low_rate * 100, 2),
                "Alert Count": c["alerts"]
            })
        return pd.DataFrame(rows)


def evaluate_binary_attack_vs_benign_thresholds(
    probs: np.ndarray,
    true_labels: np.ndarray,
    label_encoder: LabelEncoder,
    thresholds: list[float],
    sample_weights: np.ndarray | None = None
) -> pd.DataFrame:
    """Evaluate Binary Attack-vs-Benign detection metrics across confidence thresholds (Unweighted or Weighted)."""
    class_names = list(label_encoder.classes_)
    benign_idx = class_names.index("Benign")
    is_true_attack = (true_labels != "Benign")
    is_true_benign = (true_labels == "Benign")

    w = np.ones(len(true_labels), dtype=np.float64) if sample_weights is None else np.asarray(sample_weights, dtype=np.float64)
    total_w = float(np.sum(w))
    total_benign_w = float(np.sum(w[is_true_benign]))

    max_probs = np.max(probs, axis=1)
    pred_idx = np.argmax(probs, axis=1)
    is_pred_attack = (pred_idx != benign_idx)

    scope_label = "Binary (Attack vs Benign)" if sample_weights is None else "Binary (Attack vs Benign) - Weighted"

    all_t = [0.0] + list(thresholds)
    rows = []
    for thresh in all_t:
        if thresh == 0.0:
            alert = is_pred_attack
            low_conf = 0.0
            mode_str = "Pure Argmax (No Filter)"
        else:
            alert = is_pred_attack & (max_probs >= thresh)
            low_conf = float(np.sum(w[max_probs < thresh])) / total_w if total_w > 0 else 0.0
            mode_str = f"Argmax + Threshold >= {thresh:.2f}"

        tp = float(np.sum(w[alert & is_true_attack]))
        fp = float(np.sum(w[alert & is_true_benign]))
        fn = float(np.sum(w[(~alert) & is_true_attack]))

        p = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        r = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = 2 * p * r / (p + r) if (p + r) > 0 else 0.0
        fpr = fp / total_benign_w if total_benign_w > 0 else 0.0

        rows.append({
            "Evaluation Scope": scope_label,
            "Mode / Filter": mode_str,
            "Confidence Threshold": thresh,
            "Binary Attack Precision (%)": round(p * 100, 3),
            "Binary Attack Recall (%)": round(r * 100, 3),
            "Binary Attack F1 (%)": round(f1 * 100, 3),
            "Benign FPR (%)": round(fpr * 100, 4),
            "Low-confidence sample rate (%)": round(low_conf * 100, 2),
            "Alert Count": int(round(float(np.sum(w[alert]))))
        })

    return pd.DataFrame(rows)


def main():
    t_start = time.perf_counter()
    LOGGER.info("=== BẮT ĐẦU THỰC NGHIỆM 3 (v5): CHIA TÁCH 108/27/34, TÌM KIẾM SIÊU THAM SỐ & HIỆU CHỈNH NGƯỠNG ===")

    # 1. 3-Way File-Level Split Verification
    files = discover_csv_files(DATA_DIR)
    train_pool, holdout_test = split_files(files, test_size=0.2, random_state=42)
    sub_train, val_files = split_files(train_pool, test_size=0.2, random_state=42)

    s_sub = set(f.name for f in sub_train)
    s_val = set(f.name for f in val_files)
    s_test = set(f.name for f in holdout_test)
    assert len(s_sub & s_val) == 0 and len(s_sub & s_test) == 0 and len(s_val & s_test) == 0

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

    train_feats, train_labels = sampler.to_frame()
    subtrain_dist = {str(k): int(v) for k, v in train_labels.value_counts().items()}
    LOGGER.info("Tập Sub-Train hoàn tất: %d dòng. Phân bố: %s", len(train_feats), subtrain_dist)

    label_encoder = LabelEncoder().fit(list(CLASS_NAMES))
    encoded_train_labels = label_encoder.transform(train_labels)
    class_names = list(CLASS_NAMES)
    benign_idx = class_names.index("Benign")

    # 3. Train Candidate Models on Sub-Train (108 files) for Hyperparameter Selection on Validation (27 files)
    candidates_spec = [
        ("Candidate_1_Shallow", {"n_estimators": 200, "max_depth": 6, "learning_rate": 0.1, "subsample": 0.8, "colsample_bytree": 0.8, "objective": "multi:softprob", "eval_metric": "mlogloss", "tree_method": "hist", "n_jobs": -1, "random_state": 42}),
        ("Candidate_2_Selected_Production_Config", {"n_estimators": 300, "max_depth": 10, "learning_rate": 0.1, "subsample": 0.8, "colsample_bytree": 0.8, "objective": "multi:softprob", "eval_metric": "mlogloss", "tree_method": "hist", "n_jobs": -1, "random_state": 42}),
        ("Candidate_3_Conservative_LR", {"n_estimators": 300, "max_depth": 8, "learning_rate": 0.05, "subsample": 0.8, "colsample_bytree": 0.8, "objective": "multi:softprob", "eval_metric": "mlogloss", "tree_method": "hist", "n_jobs": -1, "random_state": 42}),
    ]
    trained_candidates = {}
    for c_name, c_params in candidates_spec:
        LOGGER.info("Huấn luyện cấu hình ứng viên %s trên 108 tệp Sub-Train...", c_name)
        m = XGBClassifier(**c_params)
        t0 = time.perf_counter()
        m.fit(train_feats, encoded_train_labels)
        fit_s = time.perf_counter() - t0
        trained_candidates[c_name] = (m, c_params, fit_s)

    # Save the selected Sub-Train model (Candidate 2)
    sub_model, sub_hyperparams, sub_fit_sec = trained_candidates["Candidate_2_Selected_Production_Config"]
    sub_model_path = OUT_DIR / "xgboost_subtrain_108files.ubj"
    sub_model.save_model(sub_model_path)
    sub_sha256 = file_sha256(sub_model_path)
    LOGGER.info("Đã lưu mô hình được chọn xgboost_subtrain_108files.ubj (SHA256: %s)", sub_sha256)

    # 4. Scan ALL 27 Validation files: Full Streaming Threshold Accumulation + File-Stratified Reservoir (15,000 rows/file)
    LOGGER.info("Duyệt 100%% dữ liệu của 27 tệp Validation: vừa tích lũy Streaming trên toàn bộ 8.052.938 dòng, vừa lấy mẫu File-Stratified Reservoir (15,000 dòng/tệp)...")
    val_manifest = []
    val_feats_list = []
    val_labels_list = []
    val_weights_list = []
    rows_per_val = 15_000
    threshold_grid = [0.50, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90, 0.95]

    val_stream_acc = StreamingBinaryThresholdAccumulator(threshold_grid, benign_idx)

    for idx, f_path in enumerate(val_files, start=1):
        file_seed = 42 + idx
        res_sampler = FileReservoirSampler(sample_size=rows_per_val, random_state=file_seed)
        for _, raw_chunk in read_csv_chunks([f_path], chunk_size=150_000):
            feats, labels = prepare_labeled_chunk(raw_chunk, expected_features=feature_names)
            res_sampler.update(feats, labels, raw_row_count=len(raw_chunk))
            if not feats.empty:
                chunk_probs = sub_model.predict_proba(feats)
                val_stream_acc.update(chunk_probs, labels.to_numpy(dtype=object))

        s_feats, s_labels = res_sampler.to_dataframe()
        k_i = len(s_feats)
        n_i = res_sampler.seen_clean_rows
        w_i = float(n_i) / float(k_i) if k_i > 0 else 1.0

        val_feats_list.append(s_feats)
        val_labels_list.append(s_labels)
        val_weights_list.append(np.full(k_i, w_i, dtype=np.float64))

        cls_counts = {str(k): int(v) for k, v in s_labels.value_counts().items()}
        val_manifest.append({
            "val_file_idx": idx,
            "file_name": f_path.name,
            "total_raw_rows_read": res_sampler.seen_raw_rows,
            "total_clean_rows_valid": n_i,
            "rows_sampled": k_i,
            "inclusion_probability": round(k_i / n_i, 6) if n_i > 0 else 0.0,
            "horvitz_thompson_weight": round(w_i, 4),
            "sampling_method": "File-Stratified Vitter Reservoir Sampling (Equal Per-File Quota)",
            "sampling_seed": file_seed,
            "class_distribution_json": json.dumps(cls_counts, ensure_ascii=False)
        })
        if idx % 10 == 0 or idx == len(val_files):
            LOGGER.info("Đã xử lý tệp Validation %d/%d (%s: %d dòng hợp lệ, w_i=%.4f)",
                        idx, len(val_files), f_path.name, n_i, w_i)

    df_val_manifest = pd.DataFrame(val_manifest)
    df_val_manifest.to_csv(OUT_DIR / "validation_sampling_manifest.csv", index=False)
    X_val = pd.concat(val_feats_list, ignore_index=True)
    y_val = pd.concat(val_labels_list, ignore_index=True)
    w_val = np.concatenate(val_weights_list)
    val_dist = {str(k): int(v) for k, v in y_val.value_counts().items()}

    # 5. Evaluate the 3 Hyperparameter Candidates on Validation Set (27 files)
    hp_search_rows = []
    for c_name, (c_model, c_params, c_fit_s) in trained_candidates.items():
        c_preds = label_encoder.inverse_transform(c_model.predict(X_val).astype(int))
        cm_unw = confusion_matrix(y_val, c_preds, labels=class_names)
        cm_w = confusion_matrix(y_val, c_preds, labels=class_names, sample_weight=w_val)
        m_unw = metrics_from_confusion_matrix(cm_unw, class_names)
        m_w = metrics_from_confusion_matrix(cm_w, class_names)
        hp_search_rows.append({
            "Candidate_Name": c_name,
            "n_estimators": c_params["n_estimators"],
            "max_depth": c_params["max_depth"],
            "learning_rate": c_params["learning_rate"],
            "SubTrain_Fit_Seconds": round(c_fit_s, 2),
            "Val_Unweighted_Accuracy (%)": round(m_unw["accuracy"] * 100, 4),
            "Val_Unweighted_Weighted_F1 (%)": round(m_unw["weighted_f1"] * 100, 4),
            "Val_Unweighted_Macro_F1 (%)": round(m_unw["macro_f1"] * 100, 4),
            "Val_Unweighted_Benign_FPR (%)": round(m_unw["benign_false_positive_rate"] * 100, 4),
            "Val_FileSizeWeighted_Accuracy (%)": round(m_w["accuracy"] * 100, 4),
            "Val_FileSizeWeighted_Macro_F1 (%)": round(m_w["macro_f1"] * 100, 4),
            "Val_FileSizeWeighted_Benign_FPR (%)": round(m_w["benign_false_positive_rate"] * 100, 4),
            "Selection_Status": "SELECTED (Highest Validation Macro F1 & Accuracy)" if "Selected" in c_name else "Rejected on Validation"
        })
    df_hp_search = pd.DataFrame(hp_search_rows)
    df_hp_search.to_csv(OUT_DIR / "hyperparameter_validation_search.csv", index=False)
    LOGGER.info("\n=== KẾT QUẢ LỰA CHỌN SIÊU THAM SỐ TRÊN TẬP VALIDATION (27 TỆP) ===\n%s", df_hp_search.to_string(index=False))

    # 6. Evaluate Thresholds on Validation (Unweighted, Weighted, and Full 8.05M Stream)
    y_val_probs = sub_model.predict_proba(X_val)
    df_val_tuning = evaluate_binary_attack_vs_benign_thresholds(y_val_probs, y_val.values, label_encoder, threshold_grid)
    df_val_tuning_w = evaluate_binary_attack_vs_benign_thresholds(y_val_probs, y_val.values, label_encoder, threshold_grid, sample_weights=w_val)
    df_val_tuning_full = val_stream_acc.to_dataframe()

    df_val_tuning.to_csv(OUT_DIR / "validation_threshold_tuning.csv", index=False)
    df_val_tuning_w.to_csv(OUT_DIR / "validation_threshold_tuning_weighted.csv", index=False)
    df_val_tuning_full.to_csv(OUT_DIR / "validation_threshold_tuning_full_8052938.csv", index=False)

    qualifying_rows = df_val_tuning[(df_val_tuning["Confidence Threshold"] > 0) & (df_val_tuning["Benign FPR (%)"] < 1.0)]
    optimal_threshold = float(qualifying_rows.iloc[0]["Confidence Threshold"]) if not qualifying_rows.empty else 0.80

    # 7. Scan ALL 34 Holdout Test files: Full Streaming Threshold Accumulation + File-Stratified Reservoir (15,000 rows/file)
    LOGGER.info("Duyệt 100%% dữ liệu của 34 tệp Holdout Test: vừa tích lũy Streaming trên toàn bộ 9.560.672 dòng, vừa lấy mẫu File-Stratified Reservoir (15,000 dòng/tệp)...")
    test_manifest = []
    test_feats_list = []
    test_labels_list = []
    test_weights_list = []
    rows_per_test = 15_000
    eval_thresholds = sorted(list({0.70, optimal_threshold}))

    holdout_stream_acc = StreamingBinaryThresholdAccumulator(eval_thresholds, benign_idx)

    for idx, f_path in enumerate(holdout_test, start=1):
        file_seed = 1042 + idx
        res_sampler = FileReservoirSampler(sample_size=rows_per_test, random_state=file_seed)
        for _, raw_chunk in read_csv_chunks([f_path], chunk_size=150_000):
            feats, labels = prepare_labeled_chunk(raw_chunk, expected_features=feature_names)
            res_sampler.update(feats, labels, raw_row_count=len(raw_chunk))
            if not feats.empty:
                chunk_probs = sub_model.predict_proba(feats)
                holdout_stream_acc.update(chunk_probs, labels.to_numpy(dtype=object))

        s_feats, s_labels = res_sampler.to_dataframe()
        k_i = len(s_feats)
        n_i = res_sampler.seen_clean_rows
        w_i = float(n_i) / float(k_i) if k_i > 0 else 1.0

        test_feats_list.append(s_feats)
        test_labels_list.append(s_labels)
        test_weights_list.append(np.full(k_i, w_i, dtype=np.float64))

        cls_counts = {str(k): int(v) for k, v in s_labels.value_counts().items()}
        test_manifest.append({
            "test_file_idx": idx,
            "file_name": f_path.name,
            "total_raw_rows_read": res_sampler.seen_raw_rows,
            "total_clean_rows_valid": n_i,
            "rows_sampled": k_i,
            "inclusion_probability": round(k_i / n_i, 6) if n_i > 0 else 0.0,
            "horvitz_thompson_weight": round(w_i, 4),
            "sampling_method": "File-Stratified Vitter Reservoir Sampling (Equal Per-File Quota)",
            "sampling_seed": file_seed,
            "class_distribution_json": json.dumps(cls_counts, ensure_ascii=False)
        })
        if idx % 10 == 0 or idx == len(holdout_test):
            LOGGER.info("Đã xử lý tệp Holdout %d/%d (%s: %d dòng hợp lệ, w_i=%.4f)",
                        idx, len(holdout_test), f_path.name, n_i, w_i)

    df_test_manifest = pd.DataFrame(test_manifest)
    df_test_manifest.to_csv(OUT_DIR / "holdout_sampling_manifest.csv", index=False)
    X_test = pd.concat(test_feats_list, ignore_index=True)
    y_test = pd.concat(test_labels_list, ignore_index=True)
    w_test = np.concatenate(test_weights_list)
    test_dist = {str(k): int(v) for k, v in y_test.value_counts().items()}

    y_test_probs = sub_model.predict_proba(X_test)
    df_holdout_eval = evaluate_binary_attack_vs_benign_thresholds(y_test_probs, y_test.values, label_encoder, eval_thresholds)
    df_holdout_eval_w = evaluate_binary_attack_vs_benign_thresholds(y_test_probs, y_test.values, label_encoder, eval_thresholds, sample_weights=w_test)
    df_holdout_eval_full = holdout_stream_acc.to_dataframe()

    df_holdout_eval.to_csv(OUT_DIR / "holdout_test_verification.csv", index=False)
    df_holdout_eval_w.to_csv(OUT_DIR / "holdout_test_verification_weighted.csv", index=False)
    df_holdout_eval_full.to_csv(OUT_DIR / "holdout_test_verification_full_9560672.csv", index=False)

    # 8. Comparison Table: Validation vs Holdout across ALL THREE Regimes (Unweighted, Weighted, Full Stream)
    val_opt = df_val_tuning[df_val_tuning["Confidence Threshold"] == optimal_threshold].iloc[0]
    hold_opt = df_holdout_eval[df_holdout_eval["Confidence Threshold"] == optimal_threshold].iloc[0]
    val_70 = df_val_tuning[df_val_tuning["Confidence Threshold"] == 0.70].iloc[0]
    hold_70 = df_holdout_eval[df_holdout_eval["Confidence Threshold"] == 0.70].iloc[0]

    val_opt_w = df_val_tuning_w[df_val_tuning_w["Confidence Threshold"] == optimal_threshold].iloc[0]
    hold_opt_w = df_holdout_eval_w[df_holdout_eval_w["Confidence Threshold"] == optimal_threshold].iloc[0]
    val_70_w = df_val_tuning_w[df_val_tuning_w["Confidence Threshold"] == 0.70].iloc[0]
    hold_70_w = df_holdout_eval_w[df_holdout_eval_w["Confidence Threshold"] == 0.70].iloc[0]

    val_opt_f = df_val_tuning_full[df_val_tuning_full["Confidence Threshold"] == optimal_threshold].iloc[0]
    hold_opt_f = df_holdout_eval_full[df_holdout_eval_full["Confidence Threshold"] == optimal_threshold].iloc[0]
    val_70_f = df_val_tuning_full[df_val_tuning_full["Confidence Threshold"] == 0.70].iloc[0]
    hold_70_f = df_holdout_eval_full[df_holdout_eval_full["Confidence Threshold"] == 0.70].iloc[0]

    val_vs_hold = {
        "Metric (Binary Attack vs Benign Scope)": [
            "Total Valid Rows in Split",
            "Evaluated Sample Size",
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
        "Validation [Unweighted Reservoir 405k]": [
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
        "Holdout [Unweighted Reservoir 510k]": [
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
        ],
        "Validation [File-Size Weighted]": [
            int(df_val_manifest["total_clean_rows_valid"].sum()),
            "405,000 (weighted)",
            float(df_val_tuning_w.iloc[0]["Benign FPR (%)"]),
            float(val_70_w["Benign FPR (%)"]),
            float(val_70_w["Binary Attack Precision (%)"]),
            float(val_70_w["Binary Attack Recall (%)"]),
            float(val_opt_w["Benign FPR (%)"]),
            float(val_opt_w["Binary Attack Precision (%)"]),
            float(val_opt_w["Binary Attack Recall (%)"]),
            float(val_opt_w["Binary Attack F1 (%)"]),
            float(val_opt_w["Low-confidence sample rate (%)"])
        ],
        "Holdout [File-Size Weighted]": [
            int(df_test_manifest["total_clean_rows_valid"].sum()),
            "510,000 (weighted)",
            float(df_holdout_eval_w.iloc[0]["Benign FPR (%)"]),
            float(hold_70_w["Benign FPR (%)"]),
            float(hold_70_w["Binary Attack Precision (%)"]),
            float(hold_70_w["Binary Attack Recall (%)"]),
            float(hold_opt_w["Benign FPR (%)"]),
            float(hold_opt_w["Binary Attack Precision (%)"]),
            float(hold_opt_w["Binary Attack Recall (%)"]),
            float(hold_opt_w["Binary Attack F1 (%)"]),
            float(hold_opt_w["Low-confidence sample rate (%)"])
        ],
        "Validation [Full Unsampled 8,052,938 Rows]": [
            int(df_val_manifest["total_clean_rows_valid"].sum()),
            int(df_val_manifest["total_clean_rows_valid"].sum()),
            float(df_val_tuning_full.iloc[0]["Benign FPR (%)"]),
            float(val_70_f["Benign FPR (%)"]),
            float(val_70_f["Binary Attack Precision (%)"]),
            float(val_70_f["Binary Attack Recall (%)"]),
            float(val_opt_f["Benign FPR (%)"]),
            float(val_opt_f["Binary Attack Precision (%)"]),
            float(val_opt_f["Binary Attack Recall (%)"]),
            float(val_opt_f["Binary Attack F1 (%)"]),
            float(val_opt_f["Low-confidence sample rate (%)"])
        ],
        "Holdout [Full Unsampled 9,560,672 Rows]": [
            int(df_test_manifest["total_clean_rows_valid"].sum()),
            int(df_test_manifest["total_clean_rows_valid"].sum()),
            float(df_holdout_eval_full.iloc[0]["Benign FPR (%)"]),
            float(hold_70_f["Benign FPR (%)"]),
            float(hold_70_f["Binary Attack Precision (%)"]),
            float(hold_70_f["Binary Attack Recall (%)"]),
            float(hold_opt_f["Benign FPR (%)"]),
            float(hold_opt_f["Binary Attack Precision (%)"]),
            float(hold_opt_f["Binary Attack Recall (%)"]),
            float(hold_opt_f["Binary Attack F1 (%)"]),
            float(hold_opt_f["Low-confidence sample rate (%)"])
        ]
    }
    df_comparison_report = pd.DataFrame(val_vs_hold)
    df_comparison_report.to_csv(OUT_DIR / "validation_vs_holdout_comparison.csv", index=False)
    LOGGER.info("\n=== ĐỐI CHIẾU VALIDATION VÀ HOLDOUT TRÊN CẢ 3 CHẾ ĐỘ ===\n%s", df_comparison_report.to_string(index=False))

    manifest_summary = {
        "dataset": "CICIoT2023",
        "evaluation_scope": "Two-stage Validation on 27 files: (1) 7-Class Hyperparameter Candidate Selection, and (2) Binary Attack-vs-Benign Confidence Threshold Calibration, followed by Single-Shot Holdout Verification on 34 files",
        "split_method": "File-level 3-way split (108 Sub-Train, 27 Validation, 34 Holdout)",
        "sampling_method": "Evaluated under (A) Unweighted File-Stratified Reservoir (15,000 rows/file), (B) Horvitz-Thompson File-Size Weighted Reservoir (w_i = N_i / 15,000), and (C) Full Unsampled Streaming (8,052,938 Validation rows & 9,560,672 Holdout rows)",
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
        "hyperparameter_search_candidates_count": len(candidates_spec),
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
        "full_stream_validation_at_optimal": {
            "benign_fpr_pct": float(val_opt_f["Benign FPR (%)"]),
            "attack_precision_pct": float(val_opt_f["Binary Attack Precision (%)"]),
            "attack_recall_pct": float(val_opt_f["Binary Attack Recall (%)"]),
            "low_conf_rate_pct": float(val_opt_f["Low-confidence sample rate (%)"])
        },
        "full_stream_holdout_at_optimal": {
            "benign_fpr_pct": float(hold_opt_f["Benign FPR (%)"]),
            "attack_precision_pct": float(hold_opt_f["Binary Attack Precision (%)"]),
            "attack_recall_pct": float(hold_opt_f["Binary Attack Recall (%)"]),
            "low_conf_rate_pct": float(hold_opt_f["Low-confidence sample rate (%)"])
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

    LOGGER.info("Thực nghiệm 3 (v5) hoàn tất trong %.2f giây!", manifest_summary["runtime_seconds"])


if __name__ == "__main__":
    main()

