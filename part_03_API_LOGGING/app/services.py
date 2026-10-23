"""Persistence and aggregation operations."""

from __future__ import annotations

from datetime import datetime
import hashlib
import json

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from app.models import Event
from app.schemas import EventIn


def event_fingerprint(event: EventIn) -> str:
    canonical = json.dumps(
        event.model_dump(mode="json"),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def ingest_event(session: Session, sensor_id: str, incoming: EventIn) -> tuple[Event, bool]:
    existing = session.scalar(
        select(Event).where(
            Event.sensor_id == sensor_id,
            Event.source_event_id == incoming.source_event_id,
        )
    )
    if existing is not None:
        return existing, False

    values = incoming.model_dump()
    row = Event(
        sensor_id=sensor_id,
        event_sha256=event_fingerprint(incoming),
        **values,
    )
    session.add(row)
    session.flush()
    return row, True


def event_filters(
    statement: Select,
    *,
    event_type: str | None = None,
    vulnerability: str | None = None,
    severity: str | None = None,
    sensor_id: str | None = None,
    source_ip: str | None = None,
    query: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> Select:
    if event_type:
        statement = statement.where(Event.event_type == event_type)
    if vulnerability:
        statement = statement.where(Event.vulnerability == vulnerability)
    if severity:
        statement = statement.where(Event.severity == severity)
    if sensor_id:
        statement = statement.where(Event.sensor_id == sensor_id)
    if source_ip:
        statement = statement.where(Event.source_ip == source_ip)
    if query:
        escaped = query.replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped}%"
        statement = statement.where(
            Event.path.ilike(pattern, escape="\\") | Event.payload.ilike(pattern, escape="\\")
        )
    if since:
        statement = statement.where(Event.observed_at >= since)
    if until:
        statement = statement.where(Event.observed_at <= until)
    return statement


def grouped_counts(
    session: Session,
    column,
    *,
    since: datetime,
    limit: int = 20,
    attack_only: bool = False,
) -> list[dict[str, int | str]]:
    statement = (
        select(column, func.count(Event.id))
        .where(Event.observed_at >= since)
        .group_by(column)
        .order_by(func.count(Event.id).desc())
        .limit(limit)
    )
    if attack_only:
        statement = statement.where(Event.event_type.in_(("attack", "alert")))
    return [
        {"name": str(name if name not in (None, "") else "unclassified"), "count": int(count)}
        for name, count in session.execute(statement)
    ]
