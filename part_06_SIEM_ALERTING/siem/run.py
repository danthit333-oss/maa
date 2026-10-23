"""Synchronize Part 3 events to Elastic and emit deterministic correlation alerts."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

import yaml

from siem.correlation import correlate
from siem.ecs import to_ecs
from siem.io import bulk_elastic, get_part3_events, post_part3_alerts


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--rules", type=Path, default=Path("rules/honeypot_correlation.yml"))
    cli.add_argument("--part3-url", default=os.getenv("PART6_PART3_API_URL", "http://127.0.0.1:8090"))
    cli.add_argument("--analyst-key", default=os.getenv("PART6_ANALYST_API_KEY"))
    cli.add_argument("--ingest-key", default=os.getenv("PART6_INGEST_API_KEY"))
    cli.add_argument("--elastic-url", default=os.getenv("PART6_ELASTIC_URL", "http://127.0.0.1:9200"))
    cli.add_argument("--elastic-key", default=os.getenv("PART6_ELASTIC_API_KEY", ""))
    cli.add_argument("--no-elastic", action="store_true")
    cli.add_argument("--dry-run", action="store_true")
    args = cli.parse_args()
    if not args.analyst_key:
        raise SystemExit("Set PART6_ANALYST_API_KEY")
    events = get_part3_events(args.part3_url, args.analyst_key)
    rules = yaml.safe_load(args.rules.read_text(encoding="utf-8"))["rules"]
    alerts = correlate(events, rules)
    print(f"events={len(events)} correlation_alerts={len(alerts)}")
    if args.dry_run:
        for alert in alerts:
            print(alert)
        return
    if not args.no_elastic:
        result = bulk_elastic(args.elastic_url, [to_ecs(event) for event in events], args.elastic_key)
        print(f"elastic_errors={result.get('errors')}")
    if alerts:
        if not args.ingest_key:
            raise SystemExit("Set PART6_INGEST_API_KEY to persist correlation alerts")
        result = post_part3_alerts(args.part3_url, args.ingest_key, [alert.to_part3_event() for alert in alerts])
        print(f"alerts_accepted={result['accepted']} duplicates={result['duplicates']}")


if __name__ == "__main__":
    main()
