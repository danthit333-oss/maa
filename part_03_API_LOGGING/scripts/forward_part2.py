"""Forward Part 2 SQLite events to the Part 3 ingestion API."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sqlite3
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


DEFAULT_DATABASE = Path(__file__).resolve().parents[2] / "part_02_WEB_HONEYPOT" / "runtime" / "honeypot.sqlite3"


def parse_json(value: str | None, fallback: Any) -> Any:
    try:
        return json.loads(value or "")
    except (json.JSONDecodeError, TypeError):
        return fallback


def row_to_event(row: sqlite3.Row) -> dict[str, object]:
    return {
        "source_event_id": row["id"],
        "observed_at": row["created_at"],
        "event_type": row["event_type"],
        "vulnerability": row["vulnerability"],
        "severity": row["severity"],
        "source_ip": row["source_ip"],
        "forwarded_for": row["forwarded_for"] or "",
        "method": row["method"],
        "path": row["path"],
        "status_code": row["status_code"],
        "payload": row["payload"] or "",
        "signals": parse_json(row["signals_json"], []),
        "outcome": row["outcome"] or "observed",
        "request_metadata": parse_json(row["request_meta_json"], {}),
    }


def read_batch(
    database: Path,
    *,
    cursor_time: str,
    cursor_id: str,
    limit: int,
) -> list[sqlite3.Row]:
    with sqlite3.connect(f"file:{database.as_posix()}?mode=ro", uri=True) as connection:
        connection.row_factory = sqlite3.Row
        return connection.execute(
            """
            SELECT * FROM events
            WHERE created_at > ? OR (created_at = ? AND id > ?)
            ORDER BY created_at, id
            LIMIT ?
            """,
            (cursor_time, cursor_time, cursor_id, limit),
        ).fetchall()


def send_batch(api_url: str, api_key: str, sensor_id: str, rows: list[sqlite3.Row]) -> dict:
    document = {
        "sensor_id": sensor_id,
        "events": [row_to_event(row) for row in rows],
    }
    request = Request(
        api_url.rstrip("/") + "/api/v1/events",
        data=json.dumps(document, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-API-Key": api_key},
        method="POST",
    )
    try:
        with urlopen(request, timeout=15) as response:
            return json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Part 3 API returned HTTP {exc.code}: {detail}") from exc
    except URLError as exc:
        raise RuntimeError(f"Cannot reach Part 3 API: {exc.reason}") from exc


def parser() -> argparse.ArgumentParser:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--database", type=Path, default=DEFAULT_DATABASE)
    cli.add_argument("--api-url", default=os.getenv("PART3_API_URL", "http://127.0.0.1:8090"))
    cli.add_argument("--api-key", default=os.getenv("PART3_INGEST_API_KEY"))
    cli.add_argument("--sensor-id", default="web-honeypot-01")
    cli.add_argument("--batch-size", type=int, default=200)
    cli.add_argument("--follow", action="store_true", help="Continue polling for new events")
    cli.add_argument("--interval", type=float, default=2.0)
    cli.add_argument("--dry-run", action="store_true")
    return cli


def main() -> None:
    args = parser().parse_args()
    database = args.database.resolve()
    if not database.is_file():
        raise SystemExit(f"Part 2 database not found: {database}")
    if not args.dry_run and not args.api_key:
        raise SystemExit("Set PART3_INGEST_API_KEY or pass --api-key")
    if not 1 <= args.batch_size <= 500:
        raise SystemExit("--batch-size must be between 1 and 500")

    cursor_time = ""
    cursor_id = ""
    total = 0
    while True:
        rows = read_batch(
            database,
            cursor_time=cursor_time,
            cursor_id=cursor_id,
            limit=args.batch_size,
        )
        if rows:
            if args.dry_run:
                result = {"accepted": len(rows), "duplicates": 0}
            else:
                result = send_batch(args.api_url, args.api_key, args.sensor_id, rows)
            total += len(rows)
            print(
                f"Forwarded={len(rows)} accepted={result['accepted']} "
                f"duplicates={result['duplicates']} total_read={total}"
            )
            cursor_time = rows[-1]["created_at"]
            cursor_id = rows[-1]["id"]
            continue
        if not args.follow:
            break
        time.sleep(max(args.interval, 0.2))


if __name__ == "__main__":
    main()
