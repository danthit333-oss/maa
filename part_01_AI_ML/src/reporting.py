"""Create machine-readable results, text summaries, and training charts."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402


def _write_json(path: Path, value: Any) -> None:
    path.write_text(
        json.dumps(value, indent=2, ensure_ascii=False), encoding="utf-8"
    )


def format_classification_report(
    metrics: dict[str, Any], model_display_name: str = "Model"
) -> str:
    """Format metrics in a layout similar to sklearn's report."""
    lines = [
        f"CICIoT2023 - {model_display_name} classification report",
        "",
        f"{'class':<14}{'precision':>12}{'recall':>12}{'f1-score':>12}{'support':>12}",
    ]
    per_class = metrics["per_class"]
    for name in metrics["class_order"]:
        values = per_class[name]
        lines.append(
            f"{name:<14}{values['precision']:>12.4f}{values['recall']:>12.4f}"
            f"{values['f1']:>12.4f}{values['support']:>12d}"
        )
    lines.extend(
        [
            "",
            f"Accuracy:                   {metrics['accuracy']:.4f}",
            f"Macro precision:            {metrics['macro_precision']:.4f}",
            f"Macro recall:               {metrics['macro_recall']:.4f}",
            f"Macro F1:                   {metrics['macro_f1']:.4f}",
            f"Weighted F1:                {metrics['weighted_f1']:.4f}",
            f"Benign false-positive rate: {metrics['benign_false_positive_rate']:.4f}",
            f"Prediction latency:         {metrics['prediction_ms_per_row']:.6f} ms/row",
            f"Test rows:                  {metrics['test_rows']:,}",
        ]
    )
    return "\n".join(lines) + "\n"


def _plot_confusion_matrix(metrics: dict[str, Any], output: Path) -> None:
    matrix = np.asarray(metrics["confusion_matrix"])
    names = metrics["class_order"]
    row_sums = matrix.sum(axis=1, keepdims=True)
    normalized = np.divide(
        matrix, row_sums, out=np.zeros_like(matrix, dtype=float), where=row_sums != 0
    )
    fig, axis = plt.subplots(figsize=(10, 8))
    image = axis.imshow(normalized, interpolation="nearest", cmap="Blues", vmin=0, vmax=1)
    fig.colorbar(image, ax=axis, fraction=0.046, pad=0.04, label="Ratio per true class")
    axis.set(
        xticks=np.arange(len(names)),
        yticks=np.arange(len(names)),
        xticklabels=names,
        yticklabels=names,
        xlabel="Predicted class",
        ylabel="True class",
        title="Normalized confusion matrix",
    )
    plt.setp(axis.get_xticklabels(), rotation=35, ha="right")
    for row in range(len(names)):
        for column in range(len(names)):
            value = normalized[row, column]
            axis.text(
                column,
                row,
                f"{value:.1%}\n({matrix[row, column]:,})",
                ha="center",
                va="center",
                fontsize=7,
                color="white" if value > 0.55 else "black",
            )
    fig.tight_layout()
    fig.savefig(output, dpi=180, bbox_inches="tight")
    plt.close(fig)


def _plot_class_metrics(metrics: dict[str, Any], output: Path) -> None:
    names = metrics["class_order"]
    per_class = metrics["per_class"]
    x_positions = np.arange(len(names))
    width = 0.25
    fig, axis = plt.subplots(figsize=(11, 6))
    for offset, metric_name in zip((-width, 0, width), ("precision", "recall", "f1")):
        axis.bar(
            x_positions + offset,
            [per_class[name][metric_name] for name in names],
            width,
            label=metric_name.capitalize(),
        )
    axis.set_ylim(0, 1.05)
    axis.set_ylabel("Score")
    axis.set_title("Precision, recall, and F1 by class")
    axis.set_xticks(x_positions, names, rotation=30, ha="right")
    axis.grid(axis="y", alpha=0.25)
    axis.legend()
    fig.tight_layout()
    fig.savefig(output, dpi=180, bbox_inches="tight")
    plt.close(fig)


def _plot_feature_importance(
    model: Any,
    feature_names: list[str],
    output: Path,
    *,
    model_display_name: str,
    limit: int = 20,
) -> pd.DataFrame:
    importance = pd.DataFrame(
        {"feature": feature_names, "importance": model.feature_importances_}
    ).sort_values("importance", ascending=False, ignore_index=True)
    displayed = importance.head(limit).sort_values("importance")
    fig, axis = plt.subplots(figsize=(10, 7))
    axis.barh(displayed["feature"], displayed["importance"], color="#3b82f6")
    axis.set_xlabel("Gini importance")
    axis.set_title(
        f"Top {min(limit, len(importance))} {model_display_name} features"
    )
    axis.grid(axis="x", alpha=0.25)
    fig.tight_layout()
    fig.savefig(output, dpi=180, bbox_inches="tight")
    plt.close(fig)
    return importance


def _plot_training_distribution(
    seen_counts: dict[str, int],
    sampled_counts: dict[str, int],
    output: Path,
) -> None:
    names = list(seen_counts)
    x_positions = np.arange(len(names))
    width = 0.36
    fig, axis = plt.subplots(figsize=(11, 6))
    axis.bar(
        x_positions - width / 2,
        [seen_counts[name] for name in names],
        width,
        label="Rows seen",
    )
    axis.bar(
        x_positions + width / 2,
        [sampled_counts.get(name, 0) for name in names],
        width,
        label="Rows used",
    )
    axis.set_yscale("log")
    axis.set_ylabel("Rows (log scale)")
    axis.set_title("Training distribution: source rows and sampled rows")
    axis.set_xticks(x_positions, names, rotation=30, ha="right")
    axis.grid(axis="y", alpha=0.25)
    axis.legend()
    fig.tight_layout()
    fig.savefig(output, dpi=180, bbox_inches="tight")
    plt.close(fig)


def _write_confusion_csv(destination: Path, metrics: dict[str, Any]) -> None:
    with destination.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["true\\predicted", *metrics["class_order"]])
        for name, row in zip(metrics["class_order"], metrics["confusion_matrix"]):
            writer.writerow([name, *row])


def _plot_model_comparison(summary: pd.DataFrame, output: Path) -> None:
    metric_columns = [
        "accuracy",
        "macro_precision",
        "macro_recall",
        "macro_f1",
        "weighted_f1",
    ]
    x_positions = np.arange(len(metric_columns))
    width = 0.8 / len(summary)
    fig, axis = plt.subplots(figsize=(12, 6))
    for index, row in summary.reset_index(drop=True).iterrows():
        offset = (index - (len(summary) - 1) / 2) * width
        bars = axis.bar(
            x_positions + offset,
            [row[column] for column in metric_columns],
            width,
            label=row["model"],
        )
        axis.bar_label(bars, fmt="%.3f", padding=2, fontsize=8)
    axis.set_ylim(0, 1.08)
    axis.set_ylabel("Score")
    axis.set_title("Model comparison - aggregate metrics")
    axis.set_xticks(
        x_positions,
        [column.replace("_", " ").title() for column in metric_columns],
        rotation=20,
        ha="right",
    )
    axis.grid(axis="y", alpha=0.25)
    axis.legend()
    fig.tight_layout()
    fig.savefig(output, dpi=180, bbox_inches="tight")
    plt.close(fig)


def _plot_per_class_f1(per_class: pd.DataFrame, output: Path) -> None:
    class_order = list(dict.fromkeys(per_class["class"]))
    model_order = list(dict.fromkeys(per_class["model"]))
    x_positions = np.arange(len(class_order))
    width = 0.8 / len(model_order)
    fig, axis = plt.subplots(figsize=(12, 6))
    for index, model_name in enumerate(model_order):
        values = (
            per_class[per_class["model"] == model_name]
            .set_index("class")
            .loc[class_order, "f1"]
        )
        offset = (index - (len(model_order) - 1) / 2) * width
        axis.bar(x_positions + offset, values, width, label=model_name)
    axis.set_ylim(0, 1.05)
    axis.set_ylabel("F1 score")
    axis.set_title("Per-class F1 comparison")
    axis.set_xticks(x_positions, class_order, rotation=30, ha="right")
    axis.grid(axis="y", alpha=0.25)
    axis.legend()
    fig.tight_layout()
    fig.savefig(output, dpi=180, bbox_inches="tight")
    plt.close(fig)


def write_benchmark_report(
    *,
    report_dir: str | Path,
    models: dict[str, Any],
    model_display_names: dict[str, str],
    feature_names: list[str],
    metrics_by_model: dict[str, dict[str, Any]],
    run_metadata: dict[str, Any],
    seen_counts: dict[str, int],
    sampled_counts: dict[str, int],
) -> str:
    """Write per-model assets and cross-model benchmark comparisons."""
    destination = Path(report_dir)
    destination.mkdir(parents=True, exist_ok=True)

    _write_json(destination / "run_metadata.json", run_metadata)
    distribution = pd.DataFrame(
        [
            {
                "class": name,
                "rows_seen": int(seen_counts[name]),
                "training_rows": int(sampled_counts.get(name, 0)),
            }
            for name in seen_counts
        ]
    )
    distribution.to_csv(destination / "training_distribution.csv", index=False)
    _plot_training_distribution(
        seen_counts,
        sampled_counts,
        destination / "training_distribution.png",
    )

    summary_rows: list[dict[str, Any]] = []
    per_class_rows: list[dict[str, Any]] = []
    text_sections = ["CICIoT2023 MODEL BENCHMARK", "=" * 80, ""]
    for slug, model in models.items():
        display_name = model_display_names[slug]
        metrics = metrics_by_model[slug]
        model_dir = destination / slug
        model_dir.mkdir(parents=True, exist_ok=True)
        _write_json(model_dir / "metrics.json", metrics)
        text_report = format_classification_report(metrics, display_name)
        (model_dir / "classification_report.txt").write_text(
            text_report, encoding="utf-8"
        )
        _write_confusion_csv(model_dir / "confusion_matrix.csv", metrics)
        _plot_confusion_matrix(metrics, model_dir / "confusion_matrix.png")
        _plot_class_metrics(metrics, model_dir / "class_metrics.png")
        importance = _plot_feature_importance(
            model,
            feature_names,
            model_dir / "feature_importance.png",
            model_display_name=display_name,
        )
        importance.to_csv(model_dir / "feature_importance.csv", index=False)
        summary_rows.append(
            {
                "model": display_name,
                "accuracy": metrics["accuracy"],
                "macro_precision": metrics["macro_precision"],
                "macro_recall": metrics["macro_recall"],
                "macro_f1": metrics["macro_f1"],
                "weighted_f1": metrics["weighted_f1"],
                "benign_false_positive_rate": metrics[
                    "benign_false_positive_rate"
                ],
                "prediction_ms_per_row": metrics["prediction_ms_per_row"],
                "test_rows": metrics["test_rows"],
            }
        )
        for class_name in metrics["class_order"]:
            values = metrics["per_class"][class_name]
            per_class_rows.append(
                {
                    "model": display_name,
                    "class": class_name,
                    "precision": values["precision"],
                    "recall": values["recall"],
                    "f1": values["f1"],
                    "support": values["support"],
                }
            )
        text_sections.extend([text_report.rstrip(), "", "-" * 80, ""])

    summary = pd.DataFrame(summary_rows)
    per_class = pd.DataFrame(per_class_rows)
    summary.to_csv(destination / "model_comparison.csv", index=False)
    per_class.to_csv(destination / "per_class_metrics.csv", index=False)
    _plot_model_comparison(summary, destination / "model_comparison.png")
    _plot_per_class_f1(per_class, destination / "per_class_f1_comparison.png")
    benchmark_text = "\n".join(text_sections).rstrip() + "\n"
    (destination / "benchmark_report.txt").write_text(
        benchmark_text, encoding="utf-8"
    )
    return benchmark_text
