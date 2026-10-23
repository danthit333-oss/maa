"""Validated API contracts."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated, Literal

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator


Severity = Literal["info", "low", "medium", "high", "critical"]
EventType = Literal["request", "attack", "alert", "system"]


class EventIn(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    source_event_id: str = Field(
        min_length=1,
        max_length=128,
        validation_alias=AliasChoices("source_event_id", "id"),
    )
    observed_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        validation_alias=AliasChoices("observed_at", "created_at"),
    )
    event_type: EventType
    vulnerability: str | None = Field(default=None, max_length=64)
    severity: Severity = "info"
    source_ip: str = Field(default="unknown", min_length=1, max_length=64)
    forwarded_for: str = Field(default="", max_length=500)
    method: str = Field(default="GET", min_length=1, max_length=16)
    path: str = Field(default="/", min_length=1, max_length=2_048)
    status_code: int | None = Field(default=None, ge=100, le=599)
    payload: str = Field(default="", max_length=16_384)
    signals: list[Annotated[str, Field(max_length=128)]] = Field(default_factory=list, max_length=64)
    outcome: str = Field(default="observed", max_length=256)
    request_metadata: dict[str, object] = Field(
        default_factory=dict,
        validation_alias=AliasChoices("request_metadata", "request_meta"),
    )

    @field_validator("method")
    @classmethod
    def normalize_method(cls, value: str) -> str:
        return value.upper()

    @field_validator("observed_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


class EventBatchIn(BaseModel):
    sensor_id: str = Field(min_length=1, max_length=64)
    events: list[EventIn] = Field(min_length=1)


class IngestResult(BaseModel):
    accepted: int
    duplicates: int
    event_ids: list[str]


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    sensor_id: str
    source_event_id: str
    observed_at: datetime
    received_at: datetime
    event_type: str
    vulnerability: str | None
    severity: str
    source_ip: str
    forwarded_for: str
    method: str
    path: str
    status_code: int | None
    payload: str
    signals: list[str]
    outcome: str
    request_metadata: dict[str, object]
    event_sha256: str


class EventPage(BaseModel):
    items: list[EventOut]
    total: int
    limit: int
    offset: int


class NamedCount(BaseModel):
    name: str
    count: int


class TimeBucket(BaseModel):
    timestamp: str
    count: int


class SummaryOut(BaseModel):
    window_hours: int
    total_events: int
    attack_events: int
    unique_source_ips: int
    ssh_events: int = 0
    ssh_login_attempts: int = 0
    ssh_commands: int = 0
    network_events: int = 0
    suricata_alerts: int = 0
    ml_inferences: int = 0
    ml_alerts: int = 0
    ml_average_confidence: float = 0.0
    network_last_seen: str | None = None
    by_ml_label: list[NamedCount] = Field(default_factory=list)
    by_network_protocol: list[NamedCount] = Field(default_factory=list)
    by_vulnerability: list[NamedCount]
    by_severity: list[NamedCount]
    by_sensor: list[NamedCount] = Field(default_factory=list)
    top_sources: list[NamedCount]
    top_paths: list[NamedCount]
    timeline: list[TimeBucket]
