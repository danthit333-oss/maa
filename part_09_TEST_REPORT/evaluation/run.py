"""Run authorized lab interactions or assess events already forwarded to Part 3."""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen

from evaluation.reporting import build_evaluation, write_report
from evaluation.scenarios import ExerciseResult, SCENARIOS, execute_scenario


def require_safe_target(url: str, allow_remote: bool) -> None:
    hostname = urlparse(url).hostname
    if not hostname:
        raise ValueError("Target URL has no hostname")
    try:
        safe = ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        safe = hostname == "localhost"
    if not safe and not allow_remote:
        raise ValueError("Refusing non-loopback target; use --allow-remote only for an authorized lab")


def fetch_events(api_url: str, api_key: str, since: str) -> list[dict]:
    request = Request(
        api_url.rstrip("/") + f"/api/v1/events?limit=200&since={quote(since)}",
        headers={"X-API-Key": api_key},
    )
    with urlopen(request, timeout=20) as response:
        return json.loads(response.read().decode("utf-8"))["items"]


def save_exercise(path: Path, started_at: str, results: list[ExerciseResult]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"started_at": started_at, "results": [asdict(item) for item in results]}, indent=2), encoding="utf-8")


def load_exercise(path: Path) -> tuple[str, list[ExerciseResult]]:
    document = json.loads(path.read_text(encoding="utf-8"))
    return document["started_at"], [ExerciseResult(**{**item, "status_codes": tuple(item["status_codes"])}) for item in document["results"]]


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--mode", choices=("exercise", "assess", "demonstration"), required=True)
    cli.add_argument("--honeypot-url", default=os.getenv("PART9_HONEYPOT_URL", "http://127.0.0.1:8080"))
    cli.add_argument("--part3-url", default=os.getenv("PART9_PART3_API_URL", "http://127.0.0.1:8090"))
    cli.add_argument("--analyst-key", default=os.getenv("PART9_ANALYST_API_KEY"))
    cli.add_argument("--exercise-file", type=Path, default=Path("runtime/exercise.json"))
    cli.add_argument("--report-dir", type=Path, default=Path("report/generated"))
    cli.add_argument("--allow-remote", action="store_true")
    args = cli.parse_args()

    if args.mode == "exercise":
        require_safe_target(args.honeypot_url, args.allow_remote)
        started_at = datetime.now(timezone.utc).isoformat()
        results = [execute_scenario(args.honeypot_url, scenario) for scenario in SCENARIOS]
        save_exercise(args.exercise_file, started_at, results)
        print(f"Executed {sum(item.success for item in results)}/{len(results)} scenarios")
        print(f"Exercise evidence: {args.exercise_file.resolve()}")
        return

    if args.mode == "demonstration":
        now = datetime.now(timezone.utc).isoformat()
        exercises = [ExerciseResult(item.id, item.vulnerability, (200,), 10.0, True) for item in SCENARIOS]
        events = [{"id": f"demo-{item.id}", "vulnerability": item.vulnerability, "observed_at": now, "received_at": now} for item in SCENARIOS]
        evaluation = build_evaluation(exercises, events, "demonstration")
    else:
        if not args.analyst_key:
            raise SystemExit("Set PART9_ANALYST_API_KEY")
        started_at, exercises = load_exercise(args.exercise_file)
        events = fetch_events(args.part3_url, args.analyst_key, started_at)
        evaluation = build_evaluation(exercises, events, "live")
    write_report(evaluation, args.report_dir)
    print(f"Report written to: {args.report_dir.resolve()}")


if __name__ == "__main__":
    main()
