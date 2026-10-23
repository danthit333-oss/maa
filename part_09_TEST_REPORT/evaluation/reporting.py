"""Compute evaluation metrics and generate JSON, Markdown, CSV, and PNG artifacts."""

from __future__ import annotations

import csv
from datetime import datetime
import json
from pathlib import Path
from statistics import mean
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from evaluation.scenarios import ExerciseResult, SCENARIOS


def _latency_ms(event: dict[str, Any]) -> float | None:
    try:
        observed = datetime.fromisoformat(event["observed_at"].replace("Z", "+00:00"))
        received = datetime.fromisoformat(event["received_at"].replace("Z", "+00:00"))
        return max(0.0, (received - observed).total_seconds() * 1000)
    except (KeyError, TypeError, ValueError):
        return None


def build_evaluation(exercises: list[ExerciseResult], events: list[dict[str, Any]], mode: str) -> dict[str, Any]:
    event_classes = {event.get("vulnerability") for event in events}
    rows = []
    for scenario in SCENARIOS:
        exercise = next((item for item in exercises if item.scenario_id == scenario.id), None)
        rows.append({
            "id": scenario.id,
            "title": scenario.title,
            "expected": scenario.vulnerability,
            "interaction_success": bool(exercise and exercise.success),
            "detected": scenario.vulnerability in event_classes,
            "http_elapsed_ms": exercise.elapsed_ms if exercise else None,
        })
    latencies = [value for event in events if (value := _latency_ms(event)) is not None]
    detected = sum(row["detected"] for row in rows)
    interacted = sum(row["interaction_success"] for row in rows)
    ordered = sorted(latencies)
    p95 = ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))] if ordered else None
    return {
        "mode": mode,
        "generated_at": datetime.now().astimezone().isoformat(),
        "scenario_count": len(rows),
        "interaction_success_count": interacted,
        "detected_count": detected,
        "detection_coverage": detected / len(rows),
        "mean_ingestion_latency_ms": mean(latencies) if latencies else None,
        "p95_ingestion_latency_ms": p95,
        "event_count": len(events),
        "scenarios": rows,
    }


def write_report(evaluation: dict[str, Any], destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "evaluation.json").write_text(json.dumps(evaluation, ensure_ascii=False, indent=2), encoding="utf-8")
    with (destination / "scenario_results.csv").open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=evaluation["scenarios"][0].keys())
        writer.writeheader()
        writer.writerows(evaluation["scenarios"])

    lines = [
        "# Báo cáo đánh giá hệ thống Honeypot",
        "",
        f"- Chế độ: `{evaluation['mode']}`",
        f"- Kịch bản thực hiện thành công: **{evaluation['interaction_success_count']}/{evaluation['scenario_count']}**",
        f"- Kịch bản được phát hiện: **{evaluation['detected_count']}/{evaluation['scenario_count']}**",
        f"- Detection coverage: **{evaluation['detection_coverage']:.1%}**",
        f"- Event dùng đánh giá: **{evaluation['event_count']}**",
        f"- P95 ingestion latency: **{evaluation['p95_ingestion_latency_ms']:.2f} ms**" if evaluation["p95_ingestion_latency_ms"] is not None else "- P95 ingestion latency: chưa có dữ liệu",
        "",
        "| Kịch bản | Expected class | HTTP thành công | Đã phát hiện |",
        "|---|---|---:|---:|",
    ]
    for row in evaluation["scenarios"]:
        lines.append(f"| {row['title']} | `{row['expected']}` | {row['interaction_success']} | {row['detected']} |")
    lines.extend([
        "",
        "## Diễn giải",
        "",
        "Coverage chỉ được xem là kết quả thực nghiệm khi chế độ là `live`. Chế độ `demonstration` chỉ kiểm tra pipeline sinh báo cáo, không phải bằng chứng hệ thống đã phát hiện tấn công thực tế.",
        "",
        "Các tương tác của Part 2 là containment: shell output, file hệ thống, RFI và XXE đều là dữ liệu mồi; không có lệnh hệ điều hành hoặc outbound request được thực thi.",
    ])
    (destination / "evaluation.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    labels = [row["title"] for row in evaluation["scenarios"]]
    values = [100 if row["detected"] else 0 for row in evaluation["scenarios"]]
    figure, axis = plt.subplots(figsize=(10, 5.6))
    axis.barh(labels, values, color=["#1f9d72" if value else "#c94b5f" for value in values])
    axis.set_xlim(0, 100)
    axis.set_xlabel("Phát hiện (%)")
    axis.set_title("Detection coverage theo kịch bản")
    axis.grid(axis="x", alpha=.2)
    figure.tight_layout()
    figure.savefig(destination / "detection_coverage.png", dpi=180)
    plt.close(figure)
