from __future__ import annotations

from datetime import datetime, timedelta, timezone
import yaml

from siem.correlation import correlate
from siem.ecs import to_ecs


def event(identifier, seconds, vulnerability, path="/", event_type="attack", source="203.0.113.8"):
    observed = datetime(2026, 8, 8, tzinfo=timezone.utc) + timedelta(seconds=seconds)
    return {
        "id": identifier,
        "source_event_id": identifier,
        "sensor_id": "web-01",
        "observed_at": observed.isoformat(),
        "received_at": observed.isoformat(),
        "event_type": event_type,
        "vulnerability": vulnerability,
        "severity": "critical",
        "source_ip": source,
        "method": "GET",
        "path": path,
        "status_code": 200,
        "payload": "contained payload",
        "signals": ["test:1"],
        "outcome": "observed",
        "request_metadata": {},
        "event_sha256": "a" * 64,
    }


def test_ecs_mapping_keeps_security_context():
    document = to_ecs(event("one", 0, "sql_injection", "/auth/login"))
    assert document["event"]["kind"] == "alert"
    assert document["event"]["action"] == "sql_injection"
    assert document["source"]["ip"] == "203.0.113.8"
    assert document["honeypot"]["vulnerability"] == "sql_injection"


def test_multi_vector_and_sequence_correlation(tmp_path):
    rules = [
        {"id": "multi", "title": "multi", "type": "distinct", "field": "vulnerability", "count": 3, "window_seconds": 600, "severity": "critical", "description": "multi"},
        {"id": "sequence", "title": "sequence", "type": "sequence", "field": "vulnerability", "values": ["unrestricted_file_upload", "command_injection"], "window_seconds": 900, "severity": "critical", "description": "sequence"},
    ]
    events = [
        event("one", 0, "sql_injection"),
        event("two", 10, "unrestricted_file_upload"),
        event("three", 20, "command_injection"),
    ]
    alerts = correlate(events, rules)
    assert {alert.rule_id for alert in alerts} == {"multi", "sequence"}
    part3 = alerts[0].to_part3_event()
    assert part3["event_type"] == "alert"
    assert part3["source_event_id"].startswith("correlation-")


def test_threshold_respects_source_and_time_window():
    rule = {"id": "login", "title": "login", "type": "threshold", "field": "path", "equals": "/auth/login", "count": 5, "window_seconds": 60, "severity": "high", "description": "login"}
    matching = [event(str(index), index * 5, None, "/auth/login", "request") for index in range(5)]
    assert len(correlate(matching, [rule])) == 1
    spread = [event(str(index), index * 61, None, "/auth/login", "request") for index in range(5)]
    assert correlate(spread, [rule]) == []


def test_repository_rules_have_required_fields():
    rules = yaml.safe_load(open("rules/honeypot_correlation.yml", encoding="utf-8"))["rules"]
    assert len(rules) >= 4
    for rule in rules:
        assert {"id", "title", "type", "window_seconds", "severity", "description"} <= set(rule)
