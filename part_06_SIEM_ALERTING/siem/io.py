"""HTTP helpers for Part 3 and Elasticsearch."""

from __future__ import annotations

import json
from urllib.request import Request, urlopen


def get_part3_events(api_url: str, api_key: str, since: str | None = None) -> list[dict]:
    suffix = "?limit=200"
    if since:
        from urllib.parse import quote
        suffix += f"&since={quote(since)}"
    request = Request(api_url.rstrip("/") + "/api/v1/events" + suffix, headers={"X-API-Key": api_key})
    with urlopen(request, timeout=20) as response:
        return json.loads(response.read().decode("utf-8"))["items"]


def post_part3_alerts(api_url: str, api_key: str, events: list[dict], sensor_id: str = "siem-correlation-01") -> dict:
    request = Request(
        api_url.rstrip("/") + "/api/v1/events",
        data=json.dumps({"sensor_id": sensor_id, "events": events}).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-API-Key": api_key}, method="POST",
    )
    with urlopen(request, timeout=20) as response:
        return json.loads(response.read().decode("utf-8"))


def bulk_elastic(elastic_url: str, documents: list[dict], api_key: str = "") -> dict:
    lines = []
    for document in documents:
        # Re-running the exporter updates the same ECS event instead of creating
        # duplicates. Part 3 event identifiers are stable and globally unique.
        event_id = document.get("event", {}).get("id")
        action = {"_index": "honeypot-events"}
        if event_id:
            action["_id"] = str(event_id)
        lines.append(json.dumps({"index": action}))
        lines.append(json.dumps(document, ensure_ascii=False))
    headers = {"Content-Type": "application/x-ndjson"}
    if api_key:
        headers["Authorization"] = f"ApiKey {api_key}"
    request = Request(
        elastic_url.rstrip("/") + "/_bulk",
        data=("\n".join(lines) + "\n").encode("utf-8"), headers=headers, method="POST",
    )
    with urlopen(request, timeout=30) as response:
        return json.loads(response.read().decode("utf-8"))
