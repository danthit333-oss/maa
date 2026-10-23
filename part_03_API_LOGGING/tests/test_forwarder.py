from __future__ import annotations

import json
import sqlite3

from scripts.forward_part2 import read_batch, row_to_event


def test_forwarder_reads_part2_shape_and_decodes_json(tmp_path):
    database = tmp_path / "part2.sqlite3"
    with sqlite3.connect(database) as connection:
        connection.execute(
            """CREATE TABLE events (
                id TEXT, created_at TEXT, event_type TEXT, vulnerability TEXT,
                severity TEXT, source_ip TEXT, forwarded_for TEXT, method TEXT,
                path TEXT, status_code INTEGER, payload TEXT, signals_json TEXT,
                outcome TEXT, request_meta_json TEXT
            )"""
        )
        connection.execute(
            "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "part2-event-1",
                "2026-08-07T12:00:00+00:00",
                "attack",
                "xxe",
                "critical",
                "127.0.0.1",
                "",
                "POST",
                "/xml/import",
                200,
                "<!DOCTYPE x>",
                json.dumps(["xxe:1"]),
                "decoy",
                json.dumps({"request_id": "req-1"}),
            ),
        )
    rows = read_batch(database, cursor_time="", cursor_id="", limit=10)
    event = row_to_event(rows[0])
    assert event["source_event_id"] == "part2-event-1"
    assert event["signals"] == ["xxe:1"]
    assert event["request_metadata"] == {"request_id": "req-1"}
