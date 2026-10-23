from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from evaluation.reporting import build_evaluation, write_report
from evaluation.run import require_safe_target
from evaluation.scenarios import ExerciseResult, SCENARIOS


def test_exactly_ten_unique_scenarios():
    assert len(SCENARIOS) == 10
    assert len({item.id for item in SCENARIOS}) == 10
    assert len({item.vulnerability for item in SCENARIOS}) == 10


def test_remote_target_requires_explicit_authorization_flag():
    require_safe_target("http://127.0.0.1:8080", False)
    require_safe_target("http://localhost:8080", False)
    with pytest.raises(ValueError, match="Refusing non-loopback"):
        require_safe_target("https://example.com", False)
    require_safe_target("https://example.com", True)


def test_report_distinguishes_detection_from_interaction(tmp_path):
    now = datetime.now(timezone.utc)
    exercises = [ExerciseResult(item.id, item.vulnerability, (200,), 12.0, True) for item in SCENARIOS]
    events = [
        {
            "id": f"event-{item.id}",
            "vulnerability": item.vulnerability,
            "observed_at": now.isoformat(),
            "received_at": (now + timedelta(milliseconds=250)).isoformat(),
        }
        for item in SCENARIOS[:8]
    ]
    evaluation = build_evaluation(exercises, events, "live")
    assert evaluation["interaction_success_count"] == 10
    assert evaluation["detected_count"] == 8
    assert evaluation["detection_coverage"] == 0.8
    assert evaluation["p95_ingestion_latency_ms"] == 250
    write_report(evaluation, tmp_path)
    assert (tmp_path / "evaluation.json").is_file()
    assert (tmp_path / "evaluation.md").is_file()
    assert (tmp_path / "scenario_results.csv").is_file()
    assert (tmp_path / "detection_coverage.png").stat().st_size > 1_000


def test_demonstration_mode_is_labeled_not_live(tmp_path):
    now = datetime.now(timezone.utc).isoformat()
    exercises = [ExerciseResult(item.id, item.vulnerability, (200,), 1.0, True) for item in SCENARIOS]
    events = [{"id": item.id, "vulnerability": item.vulnerability, "observed_at": now, "received_at": now} for item in SCENARIOS]
    evaluation = build_evaluation(exercises, events, "demonstration")
    write_report(evaluation, tmp_path)
    assert "Chế độ: `demonstration`" in (tmp_path / "evaluation.md").read_text(encoding="utf-8")
