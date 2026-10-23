"""Map the Part 3 event contract to Elastic Common Schema fields."""

from __future__ import annotations

from typing import Any


SEVERITY_NUMBER = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


def to_ecs(event: dict[str, Any]) -> dict[str, Any]:
    category = ["intrusion_detection"] if event.get("event_type") in {"attack", "alert"} else ["web"]
    kind = "alert" if event.get("event_type") in {"attack", "alert"} else "event"
    document = {
        "@timestamp": event["observed_at"],
        "event": {
            "id": event["id"],
            "kind": kind,
            "category": category,
            "type": ["info"],
            "action": event.get("vulnerability") or event.get("event_type", "observed"),
            "severity": SEVERITY_NUMBER.get(event.get("severity", "info"), 1),
            "dataset": "honeypot.events",
            "hash": event.get("event_sha256"),
            "outcome": "success",
        },
        "observer": {"name": event.get("sensor_id"), "type": "honeypot"},
        "source": {"ip": event.get("source_ip")},
        "http": {
            "request": {"method": event.get("method")},
            "response": {"status_code": event.get("status_code")},
        },
        "url": {"original": event.get("path")},
        "message": event.get("payload", ""),
        "tags": event.get("signals", []),
        "honeypot": {
            "vulnerability": event.get("vulnerability"),
            "severity": event.get("severity"),
            "outcome": event.get("outcome"),
            "source_event_id": event.get("source_event_id"),
            "metadata": event.get("request_metadata", {}),
        },
    }
    return document
