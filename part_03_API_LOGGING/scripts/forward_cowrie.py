"""Follow Cowrie JSON audit output and forward sanitized SSH events to Part 3."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


ATTACK_TYPES = {
    "cowrie.login.failed": ("ssh_login_attempt", "medium", "ssh_login_failed"),
    "cowrie.login.success": ("weak_credentials", "high", "ssh_decoy_shell_opened"),
    "cowrie.command.input": ("ssh_command", "high", "command_executed_in_emulated_shell"),
    "cowrie.command.failed": ("ssh_command", "medium", "unsupported_command_observed"),
    "cowrie.session.file_upload": ("ssh_file_transfer", "critical", "file_quarantined_by_cowrie"),
    "cowrie.session.file_download": ("ssh_file_transfer", "high", "download_attempt_observed"),
}


def normalize_cowrie(record: dict[str, object]) -> dict[str, object]:
    event_id = str(record.get("eventid", "cowrie.unknown"))[:128]
    vulnerability, severity, outcome = ATTACK_TYPES.get(
        event_id, ("ssh_activity", "info", "ssh_session_observed")
    )
    payload: dict[str, object] = {}
    for name in ("username", "input", "filename", "url", "shasum", "version"):
        if name in record:
            payload[name] = record[name]
    password = str(record.get("password", ""))
    if password:
        payload["password_sha256"] = hashlib.sha256(password.encode("utf-8")).hexdigest()
        payload["password_length"] = len(password)
    fingerprint = hashlib.sha256(
        json.dumps(record, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    metadata = {
        name: record[name]
        for name in ("session", "sensor", "protocol", "src_port", "dst_ip", "dst_port")
        if name in record
    }
    return {
        "source_event_id": f"cowrie-{fingerprint}",
        "observed_at": record.get("timestamp"),
        "event_type": "attack" if event_id in ATTACK_TYPES else "request",
        "vulnerability": vulnerability,
        "severity": severity,
        "source_ip": str(record.get("src_ip", "unknown")),
        "method": "SSH",
        "path": f"/ssh/{event_id}",
        "payload": json.dumps(payload, ensure_ascii=False),
        "signals": [event_id, "protocol:ssh"],
        "outcome": outcome,
        "request_metadata": metadata,
    }


def send_events(api_url: str, api_key: str, sensor_id: str, events: list[dict[str, object]]) -> dict:
    request = Request(
        api_url.rstrip("/") + "/api/v1/events",
        data=json.dumps({"sensor_id": sensor_id, "events": events}).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-API-Key": api_key},
        method="POST",
    )
    try:
        with urlopen(request, timeout=15) as response:
            return json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raise RuntimeError(f"Part 3 returned HTTP {exc.code}: {exc.read().decode()}") from exc
    except URLError as exc:
        raise RuntimeError(f"Cannot reach Part 3: {exc.reason}") from exc


def parser() -> argparse.ArgumentParser:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("source", type=Path)
    cli.add_argument("--api-url", default=os.getenv("PART3_API_URL", "http://127.0.0.1:8090"))
    cli.add_argument("--api-key", default=os.getenv("PART3_INGEST_API_KEY"))
    cli.add_argument("--api-key-file", type=Path, default=os.getenv("PART3_INGEST_API_KEY_FILE"))
    cli.add_argument("--sensor-id", default="ssh-honeypot-01")
    cli.add_argument("--follow", action="store_true")
    cli.add_argument("--interval", type=float, default=1.0)
    cli.add_argument("--dry-run", action="store_true")
    return cli


def main() -> None:
    args = parser().parse_args()
    if args.api_key_file:
        args.api_key = args.api_key_file.read_text(encoding="utf-8").strip()
    if not args.dry_run and not args.api_key:
        raise SystemExit("Set an ingest API key or pass --api-key-file")

    position = 0
    while True:
        if not args.source.exists():
            if not args.follow:
                raise SystemExit(f"Cowrie log not found: {args.source}")
            time.sleep(max(args.interval, 0.2))
            continue
        size = args.source.stat().st_size
        if size < position:
            position = 0
        with args.source.open("r", encoding="utf-8", errors="replace") as stream:
            stream.seek(position)
            lines = stream.readlines()
            position = stream.tell()
        events = []
        for line in lines:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(record, dict):
                events.append(normalize_cowrie(record))
        for offset in range(0, len(events), 200):
            batch = events[offset : offset + 200]
            if args.dry_run:
                print(json.dumps(batch, ensure_ascii=False, indent=2))
            else:
                result = send_events(args.api_url, args.api_key, args.sensor_id, batch)
                print(
                    f"cowrie accepted={result['accepted']} duplicates={result['duplicates']}",
                    flush=True,
                )
        if not args.follow:
            break
        time.sleep(max(args.interval, 0.2))


if __name__ == "__main__":
    main()
