"""Normalized database entities for honeypot telemetry."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import DateTime, Index, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Event(Base):
    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint("sensor_id", "source_event_id", name="uq_sensor_source_event"),
        Index("ix_events_observed_at", "observed_at"),
        Index("ix_events_vulnerability", "vulnerability"),
        Index("ix_events_source_ip", "source_ip"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    sensor_id: Mapped[str] = mapped_column(String(64), nullable=False)
    source_event_id: Mapped[str] = mapped_column(String(128), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    vulnerability: Mapped[str | None] = mapped_column(String(64))
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    source_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    forwarded_for: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    path: Mapped[str] = mapped_column(String(2_048), nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer)
    payload: Mapped[str] = mapped_column(Text, default="", nullable=False)
    signals: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    outcome: Mapped[str] = mapped_column(String(256), default="observed", nullable=False)
    request_metadata: Mapped[dict[str, object]] = mapped_column(JSON, default=dict, nullable=False)
    event_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
