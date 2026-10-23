from __future__ import annotations

import pytest

from ids_bridge.features import FEATURE_NAMES, validate_feature_map
from ids_bridge.flow_features import FlowAccumulator, FlowTable, PacketObservation
from ids_bridge.live_sensor import prediction_event, severity_for
from ids_bridge.predictor import Prediction


def packet(
    timestamp: float,
    *,
    source: str = "192.0.2.10",
    destination: str = "192.0.2.20",
    source_port: int = 51000,
    destination_port: int = 443,
    length: int = 60,
    flags: str = "S",
) -> PacketObservation:
    return PacketObservation(
        timestamp=timestamp,
        source_ip=source,
        destination_ip=destination,
        source_port=source_port,
        destination_port=destination_port,
        protocol="TCP",
        protocol_number=6,
        packet_length=length,
        header_length=54,
        ttl=64,
        tcp_flags=frozenset(flags),
    )


def test_flow_builds_complete_finite_46_feature_contract():
    flow = FlowAccumulator(packet(100.0))
    flow.add(packet(100.1, length=100, flags="A"))
    flow.add(
        packet(
            100.2,
            source="192.0.2.20",
            destination="192.0.2.10",
            source_port=443,
            destination_port=51000,
            length=80,
            flags="SA",
        )
    )
    features = flow.feature_map()
    assert tuple(features) == FEATURE_NAMES
    assert validate_feature_map(features).ready
    assert features["Number"] == 3
    assert features["Srate"] == pytest.approx(10)
    assert features["Drate"] == pytest.approx(5)
    assert features["HTTPS"] == 1
    assert features["TCP"] == 1
    assert features["syn_count"] == 2
    assert features["ack_count"] == 2
    assert 99_999 <= features["IAT"] <= 100_001


def test_bidirectional_packets_share_one_flow_and_flush():
    table = FlowTable()
    table.add(packet(10.0))
    table.add(
        packet(
            10.1,
            source="192.0.2.20",
            destination="192.0.2.10",
            source_port=443,
            destination_port=51000,
            flags="SA",
        )
    )
    assert len(table) == 1
    assert table.pop_ready(20.0, idle_timeout=5, active_timeout=30, max_packets=20)[0].packet_count == 2
    assert len(table) == 0


def test_prediction_event_contains_dashboard_metadata():
    flow = FlowAccumulator(packet(100.0))
    prediction = Prediction(
        label="Recon",
        confidence=0.96,
        probabilities={"Benign": 0.04, "Recon": 0.96},
        model="xgboost_original",
    )
    event = prediction_event(flow, prediction, 0.70)
    assert event["event_type"] == "alert"
    assert event["severity"] == "critical"
    assert event["vulnerability"] == "Recon"
    assert event["request_metadata"]["ml_ready"] is True
    assert len(event["request_metadata"]["ciciot_features"]) == 46


def test_low_confidence_non_benign_prediction_is_observation():
    prediction = Prediction(
        label="DDoS",
        confidence=0.55,
        probabilities={"Benign": 0.45, "DDoS": 0.55},
        model="xgboost_original",
    )
    assert severity_for(prediction, 0.70) == "info"
    event = prediction_event(FlowAccumulator(packet(100.0)), prediction, 0.70)
    assert event["event_type"] == "request"
    assert event["outcome"] == "ml_network_observed"


def test_dashboard_and_api_paths_are_not_honeypot_flows():
    management = PacketObservation(
        timestamp=100.0,
        source_ip="127.0.0.1",
        destination_ip="127.0.0.1",
        source_port=51000,
        destination_port=8088,
        protocol="TCP",
        protocol_number=6,
        packet_length=120,
        header_length=54,
        ttl=128,
        tcp_flags=frozenset("PA"),
        http_path="/dashboard/",
    )
    lure = PacketObservation(
        timestamp=100.0,
        source_ip="127.0.0.1",
        destination_ip="127.0.0.1",
        source_port=51001,
        destination_port=8088,
        protocol="TCP",
        protocol_number=6,
        packet_length=120,
        header_length=54,
        ttl=128,
        tcp_flags=frozenset("PA"),
        http_path="/auth/login",
    )
    assert FlowAccumulator(management).is_management_flow
    assert not FlowAccumulator(lure).is_management_flow
