"""Read JSON-lines IDS output, optionally classify complete flows, and send Part 3 batches."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from ids_bridge.normalizers import normalize_suricata, normalize_zeek
from ids_bridge.predictor import ModelContractError, XGBoostPredictor


def send(api_url: str, api_key: str, sensor_id: str, events: list[dict[str, object]]) -> dict:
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


def enrich_ml(
    event: dict[str, object],
    source: dict[str, object],
    predictor: XGBoostPredictor | None,
) -> dict[str, object]:
    features = source.get("ciciot_features")
    if predictor is None or not isinstance(features, dict):
        return event
    try:
        prediction = predictor.predict(features)
    except ModelContractError as exc:
        event["request_metadata"] = {**dict(event["request_metadata"]), "ml_ready": False, "ml_reason": str(exc)}
        return event
    event["vulnerability"] = prediction.label
    event["event_type"] = "alert" if prediction.label != "Benign" else "request"
    event["severity"] = "high" if prediction.label != "Benign" else "info"
    event["signals"] = [*list(event["signals"]), f"ml:{prediction.model}"]
    event["request_metadata"] = {
        **dict(event["request_metadata"]),
        "ml_ready": True,
        "ml_label": prediction.label,
        "ml_confidence": prediction.confidence,
        "ml_probabilities": prediction.probabilities,
    }
    return event


def collect_file(
    source_path: Path,
    source_type: str,
    predictor: XGBoostPredictor | None,
    alerts_only: bool = False,
) -> list[dict[str, object]]:
    events = []
    with source_path.open("r", encoding="utf-8", errors="replace") as stream:
        for line in stream:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if alerts_only and source_type == "suricata" and record.get("event_type") not in {"alert", "anomaly"}:
                continue
            event = normalize_suricata(record) if source_type == "suricata" else normalize_zeek(record)
            if event:
                events.append(enrich_ml(event, record, predictor))
    return events


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("source", type=Path)
    cli.add_argument("--type", choices=("suricata", "zeek"), required=True)
    cli.add_argument("--api-url", default=os.getenv("PART5_PART3_API_URL", "http://127.0.0.1:8090"))
    cli.add_argument("--api-key", default=os.getenv("PART5_INGEST_API_KEY"))
    cli.add_argument("--api-key-file", type=Path, default=os.getenv("PART5_INGEST_API_KEY_FILE"))
    cli.add_argument("--sensor-id", default=os.getenv("PART5_SENSOR_ID", "ids-01"))
    cli.add_argument("--manifest", type=Path, default=os.getenv("PART5_MODEL_MANIFEST"))
    cli.add_argument("--dry-run", action="store_true")
    cli.add_argument("--follow", action="store_true")
    cli.add_argument(
        "--alerts-only",
        action="store_true",
        help="For Suricata, forward only alert/anomaly records instead of every flow",
    )
    cli.add_argument("--interval", type=float, default=1.0)
    args = cli.parse_args()
    predictor = XGBoostPredictor(args.manifest) if args.manifest else None
    if args.api_key_file:
        args.api_key = args.api_key_file.read_text(encoding="utf-8").strip()
    if args.follow:
        if not args.api_key:
            raise SystemExit("Set PART5_INGEST_API_KEY or pass --api-key-file")
        position = 0
        while True:
            if not args.source.exists():
                time.sleep(args.interval)
                continue
            with args.source.open("r", encoding="utf-8", errors="replace") as stream:
                stream.seek(position)
                records = stream.readlines()
                position = stream.tell()
            events = []
            for line in records:
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if args.alerts_only and args.type == "suricata" and record.get("event_type") not in {"alert", "anomaly"}:
                    continue
                event = normalize_suricata(record) if args.type == "suricata" else normalize_zeek(record)
                if event:
                    events.append(enrich_ml(event, record, predictor))
            for offset in range(0, len(events), 500):
                result = send(args.api_url, args.api_key, args.sensor_id, events[offset : offset + 500])
                print(f"accepted={result['accepted']} duplicates={result['duplicates']}", flush=True)
            time.sleep(args.interval)
        return
    events = collect_file(args.source, args.type, predictor, alerts_only=args.alerts_only)
    if args.dry_run:
        print(json.dumps(events, ensure_ascii=False, indent=2))
        return
    if not args.api_key:
        raise SystemExit("Set PART5_INGEST_API_KEY or pass --api-key")
    for offset in range(0, len(events), 500):
        result = send(args.api_url, args.api_key, args.sensor_id, events[offset : offset + 500])
        print(f"accepted={result['accepted']} duplicates={result['duplicates']}")


if __name__ == "__main__":
    main()
