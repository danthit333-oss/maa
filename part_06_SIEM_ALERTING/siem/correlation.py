"""Small deterministic correlation engine for honeypot sequences."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
from typing import Any


def parsed_time(value: str) -> datetime:
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return result if result.tzinfo else result.replace(tzinfo=timezone.utc)


@dataclass(frozen=True)
class CorrelationAlert:
    rule_id: str
    title: str
    severity: str
    source_ip: str
    observed_at: str
    evidence_ids: tuple[str, ...]
    description: str

    def to_part3_event(self) -> dict[str, object]:
        evidence = ",".join(self.evidence_ids)
        source_id = hashlib.sha256(f"{self.rule_id}|{self.source_ip}|{evidence}".encode()).hexdigest()
        return {
            "source_event_id": f"correlation-{source_id}",
            "observed_at": self.observed_at,
            "event_type": "alert",
            "vulnerability": self.rule_id,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "method": "CORRELATE",
            "path": "siem://correlation",
            "payload": self.description,
            "signals": [f"correlation:{self.rule_id}"],
            "outcome": "analyst_review_required",
            "request_metadata": {"title": self.title, "evidence_ids": list(self.evidence_ids)},
        }


def _group_by_source(events: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        groups[str(event.get("source_ip", "unknown"))].append(event)
    for values in groups.values():
        values.sort(key=lambda item: parsed_time(item["observed_at"]))
    return groups


def correlate(events: list[dict[str, Any]], rules: list[dict[str, Any]]) -> list[CorrelationAlert]:
    alerts: list[CorrelationAlert] = []
    for rule in rules:
        rule_type = rule["type"]
        window = timedelta(seconds=int(rule["window_seconds"]))
        for source_ip, source_events in _group_by_source(events).items():
            for end_index, end_event in enumerate(source_events):
                end_time = parsed_time(end_event["observed_at"])
                window_events = [
                    item for item in source_events[: end_index + 1]
                    if end_time - parsed_time(item["observed_at"]) <= window
                ]
                matched = False
                if rule_type == "threshold":
                    field = rule["field"]
                    equals = rule.get("equals")
                    candidates = [item for item in window_events if equals is None or item.get(field) == equals]
                    matched = len(candidates) >= int(rule["count"])
                    evidence = candidates[-int(rule["count"]):]
                elif rule_type == "distinct":
                    field = rule["field"]
                    candidates = [item for item in window_events if item.get(field)]
                    matched = len({item.get(field) for item in candidates}) >= int(rule["count"])
                    evidence = candidates
                elif rule_type == "sequence":
                    sequence = list(rule["values"])
                    field = rule["field"]
                    cursor = 0
                    evidence = []
                    for item in window_events:
                        if cursor < len(sequence) and item.get(field) == sequence[cursor]:
                            evidence.append(item)
                            cursor += 1
                    matched = cursor == len(sequence)
                else:
                    continue
                if matched:
                    ids = tuple(str(item["id"]) for item in evidence)
                    alerts.append(
                        CorrelationAlert(
                            rule_id=rule["id"], title=rule["title"], severity=rule["severity"],
                            source_ip=source_ip, observed_at=end_event["observed_at"], evidence_ids=ids,
                            description=rule["description"],
                        )
                    )
                    break
    return alerts
