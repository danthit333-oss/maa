from __future__ import annotations

import json

import numpy as np
import pytest

from ids_bridge.collector import collect_file, enrich_ml
from ids_bridge.features import FEATURE_NAMES, validate_feature_map
from ids_bridge.normalizers import normalize_suricata, normalize_zeek
from ids_bridge.predictor import ModelContractError, XGBoostPredictor


def test_feature_contract_has_exact_part1_shape():
    assert len(FEATURE_NAMES) == 46
    assert "IAT" in FEATURE_NAMES
    assert "Protocol_Type" in FEATURE_NAMES


def test_complete_numeric_feature_vector_is_ready():
    values = {name: index for index, name in enumerate(FEATURE_NAMES)}
    result = validate_feature_map(values)
    assert result.ready
    assert result.values.shape == (1, 46)
    assert np.isfinite(result.values).all()


def test_missing_extra_and_non_finite_features_are_rejected():
    values = {name: 1 for name in FEATURE_NAMES}
    values.pop("IAT")
    values["invented"] = 2
    result = validate_feature_map(values)
    assert not result.ready
    assert result.missing == ("IAT",)
    assert result.extra == ("invented",)
    values = {name: 1 for name in FEATURE_NAMES}
    values["IAT"] = float("inf")
    assert not validate_feature_map(values).ready


def test_suricata_alert_maps_sid_and_context():
    record = {
        "timestamp": "2026-08-08T00:00:00+00:00",
        "event_type": "alert",
        "flow_id": 42,
        "src_ip": "203.0.113.5",
        "dest_ip": "172.20.0.10",
        "dest_port": 8080,
        "proto": "TCP",
        "alert": {"signature_id": 9900001, "severity": 1, "signature": "SQLi"},
        "http": {"http_method": "GET", "url": "/tra-cuu?q=demo", "status": 200},
    }
    event = normalize_suricata(record)
    assert event["vulnerability"] == "sql_injection"
    assert event["severity"] == "critical"
    assert event["signals"] == ["suricata:sid:9900001"]


@pytest.mark.parametrize("path", ["/api/v1/events", "/api-docs/docs", "/dashboard/"])
def test_suricata_ignores_management_paths(path):
    event = normalize_suricata(
        {
            "event_type": "alert",
            "src_ip": "127.0.0.1",
            "dest_port": 8088,
            "alert": {"signature_id": 9900001, "severity": 1},
            "http": {"http_method": "GET", "url": path},
        }
    )
    assert event is None


def test_zeek_flow_is_explicitly_not_ml_ready():
    event = normalize_zeek(
        {
            "ts": 1_786_147_200.0,
            "uid": "C123",
            "id.orig_h": "192.0.2.1",
            "id.resp_h": "172.20.0.2",
            "id.resp_p": 80,
            "proto": "tcp",
            "duration": 0.4,
        }
    )
    assert event["source_ip"] == "192.0.2.1"
    assert event["request_metadata"]["ml_ready"] is False
    assert "46" in event["request_metadata"]["ml_reason"]


def test_collector_skips_invalid_json_and_unknown_suricata_records(tmp_path):
    source = tmp_path / "eve.json"
    source.write_text(
        "not-json\n" + json.dumps({"event_type": "stats"}) + "\n" + json.dumps({"event_type": "flow", "src_ip": "127.0.0.1"}),
        encoding="utf-8",
    )
    events = collect_file(source, "suricata", None)
    assert len(events) == 1
    assert events[0]["signals"] == ["suricata:flow"]


def test_suricata_alerts_only_drops_background_flow_records(tmp_path):
    source = tmp_path / "eve.json"
    source.write_text(
        json.dumps({"event_type": "flow", "src_ip": "127.0.0.1"})
        + "\n"
        + json.dumps(
            {
                "event_type": "alert",
                "src_ip": "127.0.0.1",
                "alert": {"signature_id": 9900008, "severity": 2},
            }
        ),
        encoding="utf-8",
    )
    events = collect_file(source, "suricata", None, alerts_only=True)
    assert len(events) == 1
    assert events[0]["event_type"] == "alert"


def test_incomplete_custom_features_do_not_generate_fake_prediction():
    class RejectingPredictor:
        def predict(self, features):
            raise ModelContractError("Feature vector incomplete")

    event = normalize_zeek({"id.orig_h": "127.0.0.1", "id.resp_h": "127.0.0.1"})
    enriched = enrich_ml(event, {"ciciot_features": {"IAT": 1}}, RejectingPredictor())
    assert enriched["request_metadata"]["ml_ready"] is False
    assert "vulnerability" not in enriched


def test_manifest_mismatch_fails_closed(tmp_path):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"feature_names": ["wrong"], "class_names": ["Benign"], "model_file": "missing.ubj"}), encoding="utf-8")
    with pytest.raises(ModelContractError, match="feature contract"):
        XGBoostPredictor(manifest)
