"""Aggregate telemetry for dashboards and reports."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import distinct, func, select
from sqlalchemy.orm import Session

from app.database import get_session
from app.models import Event
from app.schemas import SummaryOut
from app.security import require_analyst_key
from app.services import grouped_counts


router = APIRouter(prefix="/api/v1/stats", tags=["statistics"])
SessionDep = Annotated[Session, Depends(get_session)]


@router.get("/summary", response_model=SummaryOut, dependencies=[Depends(require_analyst_key)])
def summary(
    request: Request,
    session: SessionDep,
    hours: int = Query(default=24, ge=1, le=24 * 90),
) -> SummaryOut:
    cache_key = f"summary:v3:{hours}"
    cached = request.app.state.cache.get(cache_key)
    if cached is not None:
        return SummaryOut.model_validate(cached)
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    total = int(session.scalar(select(func.count(Event.id)).where(Event.observed_at >= since)) or 0)
    attacks = int(
        session.scalar(
            select(func.count(Event.id)).where(
                Event.observed_at >= since, Event.event_type.in_(("attack", "alert"))
            )
        )
        or 0
    )
    unique_ips = int(
        session.scalar(
            select(func.count(distinct(Event.source_ip))).where(Event.observed_at >= since)
        )
        or 0
    )
    ssh_events = int(
        session.scalar(
            select(func.count(Event.id)).where(
                Event.observed_at >= since, Event.method == "SSH"
            )
        )
        or 0
    )
    ssh_login_attempts = int(
        session.scalar(
            select(func.count(Event.id)).where(
                Event.observed_at >= since,
                Event.method == "SSH",
                Event.vulnerability.in_(("ssh_login_attempt", "weak_credentials")),
            )
        )
        or 0
    )
    ssh_commands = int(
        session.scalar(
            select(func.count(Event.id)).where(
                Event.observed_at >= since,
                Event.method == "SSH",
                Event.vulnerability == "ssh_command",
            )
        )
        or 0
    )

    network_rows = list(
        session.scalars(
            select(Event).where(
                Event.observed_at >= since,
                Event.sensor_id.like("ids-ml-%") | Event.sensor_id.like("suricata-%"),
            )
        )
    )
    ml_rows = [
        row for row in network_rows if bool((row.request_metadata or {}).get("ml_ready"))
    ]
    confidence_values = [
        float(row.request_metadata.get("ml_confidence", 0.0))
        for row in ml_rows
        if isinstance(row.request_metadata.get("ml_confidence"), (int, float))
    ]
    ml_labels = Counter(
        str(row.request_metadata.get("ml_label") or row.vulnerability or "Unclassified")
        for row in ml_rows
    )
    network_protocols = Counter(
        str(
            row.request_metadata.get("protocol")
            or row.request_metadata.get("proto")
            or "OTHER"
        ).upper()
        for row in network_rows
    )
    network_last_seen = max((row.observed_at for row in network_rows), default=None)

    dialect = session.get_bind().dialect.name
    if dialect == "sqlite":
        bucket = func.strftime("%Y-%m-%dT%H:00:00Z", Event.observed_at)
    else:
        bucket = func.date_trunc("hour", Event.observed_at)
    timeline_rows = session.execute(
        select(bucket, func.count(Event.id))
        .where(Event.observed_at >= since)
        .group_by(bucket)
        .order_by(bucket)
    )
    timeline = [
        {
            "timestamp": value.isoformat() if hasattr(value, "isoformat") else str(value),
            "count": int(count),
        }
        for value, count in timeline_rows
    ]

    result = SummaryOut(
        window_hours=hours,
        total_events=total,
        attack_events=attacks,
        unique_source_ips=unique_ips,
        ssh_events=ssh_events,
        ssh_login_attempts=ssh_login_attempts,
        ssh_commands=ssh_commands,
        network_events=len(network_rows),
        suricata_alerts=sum(
            1
            for row in network_rows
            if row.event_type == "alert"
            and (row.request_metadata or {}).get("source") == "suricata_eve"
        ),
        ml_inferences=len(ml_rows),
        ml_alerts=sum(1 for row in ml_rows if row.event_type == "alert"),
        ml_average_confidence=(
            sum(confidence_values) / len(confidence_values) if confidence_values else 0.0
        ),
        network_last_seen=network_last_seen.isoformat() if network_last_seen else None,
        by_ml_label=[
            {"name": name, "count": count}
            for name, count in ml_labels.most_common(10)
        ],
        by_network_protocol=[
            {"name": name, "count": count}
            for name, count in network_protocols.most_common(10)
        ],
        by_vulnerability=grouped_counts(
            session, Event.vulnerability, since=since, attack_only=True
        ),
        by_severity=grouped_counts(session, Event.severity, since=since),
        by_sensor=grouped_counts(session, Event.sensor_id, since=since),
        top_sources=grouped_counts(session, Event.source_ip, since=since, limit=10),
        top_paths=grouped_counts(session, Event.path, since=since, limit=10),
        timeline=timeline,
    )
    request.app.state.cache.set(cache_key, result.model_dump(mode="json"))
    return result
