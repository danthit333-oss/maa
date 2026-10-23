from __future__ import annotations

from datetime import datetime, timezone

from fastapi.testclient import TestClient
import pytest

from app.config import Settings
from app.main import create_app


INGEST_HEADERS = {"X-API-Key": "test-ingest-key-123"}
ANALYST_HEADERS = {"X-API-Key": "test-analyst-key-123"}


@pytest.fixture()
def client(tmp_path):
    settings = Settings(
        database_url=f"sqlite:///{(tmp_path / 'events.sqlite3').as_posix()}",
        ingest_api_key=INGEST_HEADERS["X-API-Key"],
        analyst_api_key=ANALYST_HEADERS["X-API-Key"],
        max_batch_size=3,
    )
    application = create_app(settings)
    with TestClient(application) as test_client:
        yield test_client
    application.state.engine.dispose()


def sample_event(event_id: str = "source-1", **overrides):
    event = {
        "source_event_id": event_id,
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "event_type": "attack",
        "vulnerability": "sql_injection",
        "severity": "critical",
        "source_ip": "203.0.113.10",
        "forwarded_for": "",
        "method": "post",
        "path": "/auth/login",
        "status_code": 200,
        "payload": "username=admin' OR '1'='1",
        "signals": ["sqli:1"],
        "outcome": "simulated_authentication_bypass",
        "request_metadata": {"user_agent": "pytest"},
    }
    event.update(overrides)
    return event


def ingest(client, *events, sensor_id="web-honeypot-01"):
    return client.post(
        "/api/v1/events",
        headers=INGEST_HEADERS,
        json={"sensor_id": sensor_id, "events": list(events)},
    )


def test_health_and_openapi_are_public(client):
    assert client.get("/healthz").json()["status"] == "ok"
    assert client.get("/docs").status_code == 200


def test_docs_use_configured_reverse_proxy_root_path(tmp_path):
    settings = Settings(
        database_url=f"sqlite:///{(tmp_path / 'proxy-docs.sqlite3').as_posix()}",
        ingest_api_key=INGEST_HEADERS["X-API-Key"],
        analyst_api_key=ANALYST_HEADERS["X-API-Key"],
        root_path="/api-docs",
    )
    application = create_app(settings)
    with TestClient(application) as proxy_client:
        response = proxy_client.get("/docs")
    application.state.engine.dispose()
    assert response.status_code == 200
    assert "url: '/api-docs/openapi.json'" in response.text


def test_ingest_requires_sensor_key(client):
    response = client.post(
        "/api/v1/events", json={"sensor_id": "sensor", "events": [sample_event()]}
    )
    assert response.status_code == 401


def test_ingest_is_idempotent_per_sensor(client):
    first = ingest(client, sample_event())
    second = ingest(client, sample_event())
    assert first.status_code == 201
    assert first.json()["accepted"] == 1
    assert second.json()["accepted"] == 0
    assert second.json()["duplicates"] == 1
    assert first.json()["event_ids"] == second.json()["event_ids"]


def test_same_source_id_from_different_sensor_is_accepted(client):
    assert ingest(client, sample_event(), sensor_id="sensor-a").json()["accepted"] == 1
    assert ingest(client, sample_event(), sensor_id="sensor-b").json()["accepted"] == 1


def test_list_filter_search_and_detail_require_analyst_key(client):
    created = ingest(client, sample_event()).json()["event_ids"][0]
    assert client.get("/api/v1/events").status_code == 401
    page = client.get(
        "/api/v1/events?vulnerability=sql_injection&q=auth", headers=ANALYST_HEADERS
    )
    assert page.status_code == 200
    assert page.json()["total"] == 1
    assert page.json()["items"][0]["method"] == "POST"
    detail = client.get(f"/api/v1/events/{created}", headers=ANALYST_HEADERS)
    assert detail.json()["event_sha256"]


def test_summary_aggregates_attack_dimensions(client):
    response = ingest(
        client,
        sample_event("one"),
        sample_event(
            "two",
            vulnerability="stored_xss",
            severity="high",
            source_ip="203.0.113.11",
            path="/gop-y",
        ),
    )
    assert response.status_code == 201
    stats = client.get("/api/v1/stats/summary?hours=24", headers=ANALYST_HEADERS)
    body = stats.json()
    assert body["total_events"] == 2
    assert body["attack_events"] == 2
    assert body["unique_source_ips"] == 2
    assert {item["name"] for item in body["by_vulnerability"]} == {
        "sql_injection",
        "stored_xss",
    }
    assert "ssh_events" in body
    assert "ssh_login_attempts" in body
    assert "ssh_commands" in body
    assert {item["name"] for item in body["by_sensor"]} == {"web-honeypot-01"}
    assert body["timeline"]


def test_summary_exposes_suricata_and_xgboost_dashboard_metrics(client):
    ml_event = sample_event(
        "ml-one",
        event_type="alert",
        vulnerability="Recon",
        method="NETWORK",
        path="network://192.0.2.20:443",
        request_metadata={
            "source": "windows_live_flow",
            "ml_ready": True,
            "ml_label": "Recon",
            "ml_confidence": 0.96,
            "protocol": "TCP",
        },
    )
    assert ingest(client, ml_event, sensor_id="ids-ml-windows-01").status_code == 201
    stats = client.get("/api/v1/stats/summary?hours=24", headers=ANALYST_HEADERS).json()
    assert stats["attack_events"] == 1
    assert stats["network_events"] == 1
    assert stats["ml_inferences"] == 1
    assert stats["ml_alerts"] == 1
    assert stats["ml_average_confidence"] == pytest.approx(0.96)
    assert stats["by_ml_label"] == [{"name": "Recon", "count": 1}]
    assert stats["by_network_protocol"] == [{"name": "TCP", "count": 1}]
    assert stats["network_last_seen"]


def test_csv_export_contains_normalized_fields(client):
    ingest(client, sample_event(path="=HYPERLINK(\"https://attacker.invalid\")"))
    response = client.get("/api/v1/events/export.csv", headers=ANALYST_HEADERS)
    assert response.status_code == 200
    assert "honeypot-events.csv" in response.headers["content-disposition"]
    assert "sql_injection" in response.text
    assert "event_sha256" in response.text
    assert "'=HYPERLINK" in response.text


def test_batch_limit_and_schema_validation(client):
    too_many = ingest(client, *(sample_event(str(index)) for index in range(4)))
    assert too_many.status_code == 413
    invalid = sample_event("invalid", severity="urgent")
    assert ingest(client, invalid).status_code == 422


def test_part2_aliases_are_accepted(client):
    event = sample_event()
    event["id"] = event.pop("source_event_id")
    event["created_at"] = event.pop("observed_at")
    event["request_meta"] = event.pop("request_metadata")
    response = ingest(client, event)
    assert response.status_code == 201
    assert response.json()["accepted"] == 1
