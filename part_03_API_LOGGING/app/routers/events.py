"""Event ingestion, querying, detail, and CSV export."""

from __future__ import annotations

import csv
from datetime import datetime
from io import StringIO
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_session
from app.models import Event
from app.schemas import EventBatchIn, EventOut, EventPage, IngestResult
from app.security import require_analyst_key, require_export_key, require_ingest_key
from app.services import event_filters, ingest_event


router = APIRouter(prefix="/api/v1/events", tags=["events"])
SessionDep = Annotated[Session, Depends(get_session)]


def csv_safe(value: object) -> object:
    """Prevent attacker-controlled cells from becoming spreadsheet formulas."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


@router.post(
    "",
    response_model=IngestResult,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_ingest_key)],
)
def ingest_batch(payload: EventBatchIn, request: Request, session: SessionDep) -> IngestResult:
    if len(payload.events) > request.app.state.settings.max_batch_size:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Batch exceeds {request.app.state.settings.max_batch_size} events",
        )

    accepted = 0
    duplicates = 0
    event_ids: list[str] = []
    for incoming in payload.events:
        row, created = ingest_event(session, payload.sensor_id, incoming)
        event_ids.append(row.id)
        if created:
            accepted += 1
        else:
            duplicates += 1
    session.commit()
    request.app.state.metrics.ingested.labels(result="accepted").inc(accepted)
    request.app.state.metrics.ingested.labels(result="duplicate").inc(duplicates)
    request.app.state.cache.invalidate_summaries()
    return IngestResult(accepted=accepted, duplicates=duplicates, event_ids=event_ids)


@router.get("", response_model=EventPage, dependencies=[Depends(require_analyst_key)])
def list_events(
    session: SessionDep,
    event_type: str | None = None,
    vulnerability: str | None = None,
    severity: str | None = None,
    sensor_id: str | None = None,
    source_ip: str | None = None,
    q: str | None = Query(default=None, max_length=200),
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> EventPage:
    kwargs = {
        "event_type": event_type,
        "vulnerability": vulnerability,
        "severity": severity,
        "sensor_id": sensor_id,
        "source_ip": source_ip,
        "query": q,
        "since": since,
        "until": until,
    }
    rows_statement = event_filters(select(Event), **kwargs)
    rows = session.scalars(
        rows_statement.order_by(Event.observed_at.desc()).limit(limit).offset(offset)
    ).all()
    count_statement = event_filters(select(func.count(Event.id)), **kwargs)
    total = int(session.scalar(count_statement) or 0)
    return EventPage(items=list(rows), total=total, limit=limit, offset=offset)


@router.get("/export.csv", dependencies=[Depends(require_export_key)])
def export_events_csv(
    session: SessionDep,
    event_type: str | None = None,
    vulnerability: str | None = None,
    severity: str | None = None,
    sensor_id: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> Response:
    statement = event_filters(
        select(Event),
        event_type=event_type,
        vulnerability=vulnerability,
        severity=severity,
        sensor_id=sensor_id,
        since=since,
        until=until,
    ).order_by(Event.observed_at.desc()).limit(10_000)
    rows = session.scalars(statement).all()
    stream = StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(
        [
            "id",
            "observed_at",
            "sensor_id",
            "event_type",
            "vulnerability",
            "severity",
            "source_ip",
            "method",
            "path",
            "status_code",
            "outcome",
            "event_sha256",
        ]
    )
    for row in rows:
        writer.writerow(
            [
                csv_safe(row.id),
                row.observed_at.isoformat(),
                csv_safe(row.sensor_id),
                csv_safe(row.event_type),
                csv_safe(row.vulnerability or ""),
                csv_safe(row.severity),
                csv_safe(row.source_ip),
                csv_safe(row.method),
                csv_safe(row.path),
                row.status_code or "",
                csv_safe(row.outcome),
                row.event_sha256,
            ]
        )
    return Response(
        content="\ufeff" + stream.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="honeypot-events.csv"'},
    )


@router.get("/{event_id}", response_model=EventOut, dependencies=[Depends(require_analyst_key)])
def event_detail(event_id: str, session: SessionDep) -> Event:
    row = session.get(Event, event_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
    return row
