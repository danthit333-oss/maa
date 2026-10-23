from pathlib import Path

import numpy as np

from src.data.labels import CLASS_NAMES
from src.models.evaluate import metrics_from_confusion_matrix
from src.reporting import write_benchmark_report


def test_metrics_and_report_assets(tmp_path: Path) -> None:
    matrix = np.diag([5, 4, 3, 2, 1, 2, 3])
    matrix[0, 1] = 1
    metrics = metrics_from_confusion_matrix(matrix)
    metrics["prediction_seconds"] = 0.01
    metrics["prediction_ms_per_row"] = 0.1

    class StubModel:
        feature_importances_ = np.array([0.7, 0.3])

    model = StubModel()
    report_text = write_benchmark_report(
        report_dir=tmp_path,
        models={"random_forest": model, "xgboost": model},
        model_display_names={
            "random_forest": "Random Forest",
            "xgboost": "XGBoost",
        },
        feature_names=["one", "two"],
        metrics_by_model={"random_forest": metrics, "xgboost": metrics},
        run_metadata={"test": True},
        seen_counts={name: 10 for name in CLASS_NAMES},
        sampled_counts={name: 5 for name in CLASS_NAMES},
    )

    assert "Accuracy" in report_text
    expected_root = {
        "run_metadata.json",
        "benchmark_report.txt",
        "model_comparison.csv",
        "model_comparison.png",
        "per_class_metrics.csv",
        "per_class_f1_comparison.png",
        "training_distribution.csv",
        "training_distribution.png",
        "random_forest",
        "xgboost",
    }
    assert expected_root == {path.name for path in tmp_path.iterdir()}
    expected_model_files = {
        "metrics.json",
        "classification_report.txt",
        "confusion_matrix.csv",
        "confusion_matrix.png",
        "class_metrics.png",
        "feature_importance.csv",
        "feature_importance.png",
    }
    for model_dir in ("random_forest", "xgboost"):
        assert expected_model_files == {
            path.name for path in (tmp_path / model_dir).iterdir()
        }
        assert all(
            (tmp_path / model_dir / name).stat().st_size > 0
            for name in expected_model_files
        )
