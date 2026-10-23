"""Train and evaluate the original XGBoost model on CICIoT2023."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import sys
import time

from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

from src.data.cleaner import prepare_labeled_chunk
from src.data.labels import CLASS_NAMES, EXCLUDED_SOURCE_LABELS
from src.data.loader import discover_csv_files, read_csv_chunks, split_files
from src.data.sampler import ClassReservoirSampler
from src.models.evaluate import evaluate_models_stream
from src.reporting import write_benchmark_report


LOGGER = logging.getLogger("ciciot2023.train")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Train the original unweighted XGBoost model on CICIoT2023."
    )
    parser.add_argument("--data-dir", type=Path, default=Path("data/raw"))
    parser.add_argument("--report-dir", type=Path, default=Path("report"))
    parser.add_argument("--artifact-dir", type=Path, default=Path("artifacts"))
    parser.add_argument("--chunk-size", type=int, default=100_000)
    parser.add_argument("--max-samples-per-class", type=int, default=100_000)
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--random-state", type=int, default=42)
    parser.add_argument("--xgb-n-estimators", type=int, default=300)
    parser.add_argument("--xgb-max-depth", type=int, default=10)
    parser.add_argument("--xgb-learning-rate", type=float, default=0.1)
    parser.add_argument("--n-jobs", type=int, default=-1)
    parser.add_argument(
        "--max-files",
        type=int,
        default=None,
        help="Optional deterministic file limit for a smoke run.",
    )
    return parser


def train(args: argparse.Namespace) -> dict[str, object]:
    files = discover_csv_files(args.data_dir)
    if args.max_files is not None:
        if args.max_files < 2:
            raise ValueError("--max-files must be at least 2")
        files = files[: args.max_files]
    train_files, test_files = split_files(
        files, test_size=args.test_size, random_state=args.random_state
    )
    LOGGER.info("File split: %d train / %d test", len(train_files), len(test_files))

    sampler = ClassReservoirSampler(
        max_samples_per_class=args.max_samples_per_class,
        random_state=args.random_state,
    )
    feature_names: list[str] | None = None
    for index, (source, raw_chunk) in enumerate(
        read_csv_chunks(train_files, chunk_size=args.chunk_size), start=1
    ):
        features, labels = prepare_labeled_chunk(
            raw_chunk, expected_features=feature_names
        )
        if feature_names is None and not features.empty:
            feature_names = list(features.columns)
        sampler.update(features, labels)
        if index % 25 == 0:
            LOGGER.info("Processed %d training chunks (latest: %s)", index, source.name)

    if feature_names is None:
        raise ValueError("No valid feature rows were found in the training files")
    train_features, train_labels = sampler.to_frame()
    sampled_counts = {
        str(name): int(count) for name, count in train_labels.value_counts().items()
    }
    LOGGER.info("Training rows sampled by class: %s", sampled_counts)

    label_encoder = LabelEncoder().fit(list(CLASS_NAMES))
    encoded_labels = label_encoder.transform(train_labels)
    model = XGBClassifier(
        n_estimators=args.xgb_n_estimators,
        max_depth=args.xgb_max_depth,
        learning_rate=args.xgb_learning_rate,
        subsample=0.8,
        colsample_bytree=0.8,
        objective="multi:softprob",
        eval_metric="mlogloss",
        tree_method="hist",
        n_jobs=args.n_jobs,
        random_state=args.random_state,
    )
    LOGGER.info("Fitting original XGBoost on %d rows", len(train_features))
    started = time.perf_counter()
    model.fit(train_features, encoded_labels)
    fit_seconds = time.perf_counter() - started
    LOGGER.info("Training completed in %.2f seconds", fit_seconds)

    args.artifact_dir.mkdir(parents=True, exist_ok=True)
    model_path = args.artifact_dir / "xgboost_original.ubj"
    manifest_path = args.artifact_dir / "manifest.json"
    model.save_model(model_path)
    manifest_path.write_text(
        json.dumps(
            {
                "format_version": 1,
                "model": "xgboost_original",
                "model_file": model_path.name,
                "feature_names": feature_names,
                "class_names": list(label_encoder.classes_),
                "excluded_source_labels": list(EXCLUDED_SOURCE_LABELS),
                "random_state": args.random_state,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    LOGGER.info("Model artifact written to %s", model_path)

    models = {"xgboost_original": model}
    LOGGER.info("Evaluating the unsampled CICIoT2023 test files after excluding Web")
    metrics = evaluate_models_stream(
        models,
        read_csv_chunks(test_files, chunk_size=args.chunk_size),
        feature_names,
        prediction_decoders={
            "xgboost_original": lambda values: label_encoder.inverse_transform(
                values.astype("int64")
            )
        },
    )
    metadata = {
        "dataset": "CICIoT2023",
        "task": "7-class classification (Web excluded)",
        "model": "Original unweighted XGBoost",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "random_state": args.random_state,
        "split_method": "file-level",
        "train_file_count": len(train_files),
        "test_file_count": len(test_files),
        "sample_method": "class reservoir cap; no weighting or augmentation",
        "excluded_source_labels": list(EXCLUDED_SOURCE_LABELS),
        "max_samples_per_class": args.max_samples_per_class,
        "chunk_size": args.chunk_size,
        "feature_count": len(feature_names),
        "training_rows": len(train_features),
        "training_rows_seen_by_class": sampler.seen_counts,
        "training_rows_by_class": sampled_counts,
        "xgboost": {
            "n_estimators": args.xgb_n_estimators,
            "max_depth": args.xgb_max_depth,
            "learning_rate": args.xgb_learning_rate,
            "subsample": 0.8,
            "colsample_bytree": 0.8,
            "class_weight": None,
            "training_seconds": fit_seconds,
        },
        "train_files": [str(path) for path in train_files],
        "test_files": [str(path) for path in test_files],
    }
    report_text = write_benchmark_report(
        report_dir=args.report_dir,
        models=models,
        model_display_names={"xgboost_original": "XGBoost original - 7 classes"},
        feature_names=feature_names,
        metrics_by_model=metrics,
        run_metadata=metadata,
        seen_counts=sampler.seen_counts,
        sampled_counts=sampled_counts,
    )
    model_metrics = metrics["xgboost_original"]
    conclusion = f"""# Kết luận

XGBoost nguyên bản được huấn luyện cho 7 lớp, không class weight và không augmentation.
Nhóm Web cùng {len(EXCLUDED_SOURCE_LABELS)} nhãn nguồn tương ứng đã bị loại khỏi cả train và test.

- Accuracy: {model_metrics['accuracy']:.6f}
- Macro-F1: {model_metrics['macro_f1']:.6f}
- Weighted-F1: {model_metrics['weighted_f1']:.6f}
- BruteForce-F1: {model_metrics['per_class']['BruteForce']['f1']:.6f}
- Benign FPR: {model_metrics['benign_false_positive_rate']:.6f}
- Test rows: {model_metrics['test_rows']:,}
"""
    (args.report_dir / "conclusion.md").write_text(conclusion, encoding="utf-8")
    print(report_text)
    print(f"Report written to: {args.report_dir.resolve()}")
    print(f"Model artifact written to: {model_path.resolve()}")
    return {"metrics": metrics, "metadata": metadata}


def main() -> int:
    args = build_parser().parse_args()
    args.report_dir.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler(
                args.report_dir / "training.log", mode="w", encoding="utf-8"
            ),
        ],
    )
    try:
        train(args)
    except (OSError, ValueError) as exc:
        LOGGER.error("Training failed: %s", exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
