"""Bounded-memory model evaluation utilities."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
import time

import numpy as np
import pandas as pd
from sklearn.base import ClassifierMixin
from sklearn.metrics import confusion_matrix

from src.data.cleaner import prepare_labeled_chunk
from src.data.labels import CLASS_NAMES


def metrics_from_confusion_matrix(
    matrix: np.ndarray,
    class_names: Sequence[str] = CLASS_NAMES,
) -> dict[str, object]:
    """Calculate aggregate and per-class metrics from an accumulated matrix."""
    matrix = np.asarray(matrix, dtype=np.int64)
    expected_shape = (len(class_names), len(class_names))
    if matrix.shape != expected_shape:
        raise ValueError(f"Expected confusion matrix shape {expected_shape}, got {matrix.shape}")

    true_support = matrix.sum(axis=1)
    predicted_support = matrix.sum(axis=0)
    true_positive = np.diag(matrix)
    total = int(matrix.sum())

    precision = np.divide(
        true_positive,
        predicted_support,
        out=np.zeros_like(true_positive, dtype=float),
        where=predicted_support != 0,
    )
    recall = np.divide(
        true_positive,
        true_support,
        out=np.zeros_like(true_positive, dtype=float),
        where=true_support != 0,
    )
    f1 = np.divide(
        2 * precision * recall,
        precision + recall,
        out=np.zeros_like(precision, dtype=float),
        where=(precision + recall) != 0,
    )
    populated = true_support > 0
    weights = true_support / total if total else np.zeros_like(true_support, dtype=float)

    per_class = {
        name: {
            "precision": float(precision[index]),
            "recall": float(recall[index]),
            "f1": float(f1[index]),
            "support": int(true_support[index]),
        }
        for index, name in enumerate(class_names)
    }

    benign_index = list(class_names).index("Benign") if "Benign" in class_names else None
    benign_fpr = 0.0
    if benign_index is not None and true_support[benign_index]:
        benign_fpr = float(
            (true_support[benign_index] - true_positive[benign_index])
            / true_support[benign_index]
        )

    return {
        "accuracy": float(true_positive.sum() / total) if total else 0.0,
        "macro_precision": float(precision[populated].mean()) if populated.any() else 0.0,
        "macro_recall": float(recall[populated].mean()) if populated.any() else 0.0,
        "macro_f1": float(f1[populated].mean()) if populated.any() else 0.0,
        "weighted_f1": float((f1 * weights).sum()),
        "benign_false_positive_rate": benign_fpr,
        "test_rows": total,
        "per_class": per_class,
        "confusion_matrix": matrix.tolist(),
        "class_order": list(class_names),
    }


def evaluate_stream(
    model: ClassifierMixin,
    chunks: Iterable[tuple[Path, pd.DataFrame]],
    feature_names: Sequence[str],
) -> dict[str, object]:
    """Evaluate every valid test row while keeping only one chunk in memory."""
    return evaluate_models_stream(
        {"model": model}, chunks, feature_names
    )["model"]


def evaluate_models_stream(
    models: Mapping[str, ClassifierMixin],
    chunks: Iterable[tuple[Path, pd.DataFrame]],
    feature_names: Sequence[str],
    *,
    prediction_decoders: Mapping[str, Callable[[np.ndarray], np.ndarray]] | None = None,
) -> dict[str, dict[str, object]]:
    """Evaluate several models in one pass over the unsampled test files."""
    if not models:
        raise ValueError("At least one model is required for evaluation")
    class_names = list(CLASS_NAMES)
    accumulated = {
        name: np.zeros((len(class_names), len(class_names)), dtype=np.int64)
        for name in models
    }
    prediction_seconds = {name: 0.0 for name in models}
    decoders = prediction_decoders or {}

    for _, raw_chunk in chunks:
        features, labels = prepare_labeled_chunk(
            raw_chunk, expected_features=feature_names
        )
        if features.empty:
            continue
        for name, current_model in models.items():
            started = time.perf_counter()
            predictions = np.asarray(current_model.predict(features))
            prediction_seconds[name] += time.perf_counter() - started
            decoder = decoders.get(name)
            if decoder is not None:
                predictions = decoder(predictions)
            accumulated[name] += confusion_matrix(
                labels, predictions, labels=class_names
            )

    results: dict[str, dict[str, object]] = {}
    for name in models:
        metrics = metrics_from_confusion_matrix(accumulated[name], class_names)
        row_count = int(metrics["test_rows"])
        metrics["prediction_seconds"] = prediction_seconds[name]
        metrics["prediction_ms_per_row"] = (
            prediction_seconds[name] * 1000 / row_count if row_count else 0.0
        )
        results[name] = metrics
    return results
