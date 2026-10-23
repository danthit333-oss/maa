"""Convert Suricata EVE and Zeek connection JSON into Part 3 events."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from typing import Any


SID_TO_VULNERABILITY = {
    9900001: "sql_injection",
    9900002: "reflected_xss",
    9900003: "path_traversal",
    9900004: "command_injection",
    9900005: "xxe",
    9900006: "remote_file_inclusion",
    9900007: "unrestricted_file_upload",
    9900008: "brute_force",
    9900009: "idor",
    9900010: "stored_xss",
}

MANAGEMENT_PATH_PREFIXES = ("/api", "/api-docs", "/dashboard")


def stable_id(prefix: str, record: dict[str, Any]) -> str:
    raw = json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return f"{prefix}-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:32]}"


def severity_from_suricata(value: object) -> str:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return "medium"
    return {1: "critical", 2: "high", 3: "medium", 4: "low"}.get(number, "medium")


def normalize_suricata(record: dict[str, Any]) -> dict[str, object] | None:
    event_type = str(record.get("event_type", ""))
    if event_type not in {"alert", "anomaly", "flow", "http", "fileinfo"}:
        return None
    alert = record.get("alert") if isinstance(record.get("alert"), dict) else {}
    http = record.get("http") if isinstance(record.get("http"), dict) else {}
    http_path = str(http.get("url") or "")
    if http_path.startswith(MANAGEMENT_PATH_PREFIXES):
        return None
    signature_id = alert.get("signature_id")
    vulnerability = SID_TO_VULNERABILITY.get(signature_id)
    path = http_path or f"network://{record.get('dest_ip', 'unknown')}"
    return {
        "source_event_id": stable_id("suricata", record),
        "observed_at": record.get("timestamp") or datetime.now(timezone.utc).isoformat(),
        "event_type": "alert" if event_type in {"alert", "anomaly"} else "request",
        "vulnerability": vulnerability,
        "severity": severity_from_suricata(alert.get("severity")) if alert else "info",
        "source_ip": str(record.get("src_ip", "unknown")),
        "method": str(http.get("http_method", "NETWORK")),
        "path": path[:2048],
        "status_code": http.get("status") if isinstance(http.get("status"), int) else None,
        "payload": str(alert.get("signature") or event_type)[:16_384],
        "signals": [f"suricata:sid:{signature_id}"] if signature_id else [f"suricata:{event_type}"],
        "outcome": "network_ids_observed",
        "request_metadata": {
            "source": "suricata_eve",
            "flow_id": record.get("flow_id"),
            "dest_ip": record.get("dest_ip"),
            "dest_port": record.get("dest_port"),
            "proto": record.get("proto"),
            "app_proto": record.get("app_proto"),
            "category": alert.get("category"),
        },
    }


def normalize_zeek(record: dict[str, Any]) -> dict[str, object]:
    source_ip = record.get("id.orig_h", "unknown")
    destination = record.get("id.resp_h", "unknown")
    timestamp = record.get("ts")
    if isinstance(timestamp, (int, float)):
        observed_at = datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
    else:
        observed_at = datetime.now(timezone.utc).isoformat()
    return {
        "source_event_id": stable_id("zeek", record),
        "observed_at": observed_at,
        "event_type": "request",
        "severity": "info",
        "source_ip": str(source_ip),
        "method": str(record.get("proto", "NETWORK")).upper(),
        "path": f"network://{destination}:{record.get('id.resp_p', 0)}",
        "payload": f"service={record.get('service', '-')} state={record.get('conn_state', '-')} ",
        "signals": ["zeek:conn"],
        "outcome": "network_flow_observed",
        "request_metadata": {
            "source": "zeek_conn",
            "uid": record.get("uid"),
            "duration": record.get("duration"),
            "orig_bytes": record.get("orig_bytes"),
            "resp_bytes": record.get("resp_bytes"),
            "orig_pkts": record.get("orig_pkts"),
            "resp_pkts": record.get("resp_pkts"),
            "ml_ready": False,
            "ml_reason": "conn.log does not contain all 46 CICIoT2023 features",
        },
    }
