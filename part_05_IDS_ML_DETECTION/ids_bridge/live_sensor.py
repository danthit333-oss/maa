"""Capture Windows traffic with Npcap, aggregate flows and run Part 1 XGBoost."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import threading
import time
from typing import Any, Iterable

from ids_bridge.collector import send
from ids_bridge.flow_features import FlowAccumulator, FlowTable, PacketObservation
from ids_bridge.predictor import Prediction, XGBoostPredictor


FEATURE_PROFILE = "ciciot2023-live-pcap-v1"


def severity_for(prediction: Prediction, threshold: float) -> str:
    if prediction.label == "Benign" or prediction.confidence < threshold:
        return "info"
    if prediction.confidence >= 0.95:
        return "critical"
    if prediction.confidence >= 0.85:
        return "high"
    return "medium"


def prediction_event(
    flow: FlowAccumulator,
    prediction: Prediction,
    confidence_threshold: float,
) -> dict[str, object]:
    malicious = prediction.label != "Benign" and prediction.confidence >= confidence_threshold
    features = flow.feature_map()
    identity = json.dumps(
        {"flow": flow.flow_key, "first": flow.timestamps[0], "last": flow.last_seen},
        sort_keys=True,
    )
    source_event_id = "ml-flow-" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:32]
    destination = flow.first.destination_ip
    destination_port = flow.first.destination_port
    return {
        "source_event_id": source_event_id,
        "observed_at": datetime.fromtimestamp(flow.last_seen, timezone.utc).isoformat(),
        "event_type": "alert" if malicious else "request",
        "vulnerability": prediction.label,
        "severity": severity_for(prediction, confidence_threshold),
        "source_ip": flow.first.source_ip,
        "method": "NETWORK",
        "path": f"network://{destination}:{destination_port}",
        "payload": (
            f"XGBoost={prediction.label}; confidence={prediction.confidence:.4f}; "
            f"packets={flow.packet_count}; protocol={flow.first.protocol}"
        ),
        "signals": ["network:npcap", "features:ciciot2023:46", f"ml:{prediction.model}"],
        "outcome": "ml_network_alert" if malicious else "ml_network_observed",
        "request_metadata": {
            "source": "windows_live_flow",
            "feature_profile": FEATURE_PROFILE,
            "ml_ready": True,
            "ml_model": prediction.model,
            "ml_label": prediction.label,
            "ml_confidence": prediction.confidence,
            "ml_probabilities": prediction.probabilities,
            "confidence_threshold": confidence_threshold,
            "flow_key": flow.flow_key,
            "destination_ip": destination,
            "destination_port": destination_port,
            "source_port": flow.first.source_port,
            "protocol": flow.first.protocol,
            "packet_count": flow.packet_count,
            "forward_packets": flow.forward_packets,
            "reverse_packets": flow.reverse_packets,
            "flow_duration_seconds": features["flow_duration"],
            "ciciot_features": features,
        },
    }


def packet_observation(packet: Any) -> PacketObservation | None:
    """Convert a Scapy packet without leaking Scapy types into the core module."""

    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import ARP
    from scapy.packet import Raw

    source_port = destination_port = 0
    flags: frozenset[str] = frozenset()
    protocol = "OTHER"
    protocol_number = 0
    ttl = 0
    is_ipv = False

    if IP in packet:
        network = packet[IP]
        source_ip = str(network.src)
        destination_ip = str(network.dst)
        protocol_number = int(network.proto)
        ttl = int(network.ttl)
        is_ipv = True
    elif IPv6 in packet:
        network = packet[IPv6]
        source_ip = str(network.src)
        destination_ip = str(network.dst)
        protocol_number = int(network.nh)
        ttl = int(network.hlim)
        is_ipv = True
    elif ARP in packet:
        network = packet[ARP]
        source_ip = str(network.psrc)
        destination_ip = str(network.pdst)
        protocol = "ARP"
    else:
        return None

    if TCP in packet:
        transport = packet[TCP]
        protocol = "TCP"
        protocol_number = 6
        source_port = int(transport.sport)
        destination_port = int(transport.dport)
        flags = frozenset(str(transport.flags))
    elif UDP in packet:
        transport = packet[UDP]
        protocol = "UDP"
        protocol_number = 17
        source_port = int(transport.sport)
        destination_port = int(transport.dport)
    elif ICMP in packet:
        protocol = "ICMP"
        protocol_number = 1
    elif IPv6 in packet and protocol_number == 58:
        protocol = "ICMPV6"

    packet_length = int(len(packet))
    raw_payload = bytes(packet[Raw].load) if Raw in packet else b""
    payload_length = len(raw_payload)
    http_path = None
    if raw_payload:
        first_line = raw_payload.split(b"\r\n", 1)[0]
        parts = first_line.split(b" ", 2)
        if len(parts) >= 2 and parts[0] in {
            b"GET", b"POST", b"PUT", b"PATCH", b"DELETE", b"HEAD", b"OPTIONS"
        }:
            http_path = parts[1].decode("utf-8", errors="replace")[:2048]
    return PacketObservation(
        timestamp=float(packet.time),
        source_ip=source_ip,
        destination_ip=destination_ip,
        source_port=source_port,
        destination_port=destination_port,
        protocol=protocol,
        protocol_number=protocol_number,
        packet_length=packet_length,
        header_length=max(packet_length - payload_length, 0),
        ttl=ttl,
        tcp_flags=flags,
        is_ipv=is_ipv,
        is_llc=True,
        http_path=http_path,
    )


def list_interfaces() -> None:
    from scapy.all import conf

    print("Windows/Npcap interfaces:")
    for index, interface in enumerate(conf.ifaces.values(), start=1):
        name = getattr(interface, "name", "")
        description = getattr(interface, "description", "")
        guid = getattr(interface, "network_name", "")
        print(f"  {index}. name={name!s} | description={description!s} | id={guid!s}")


class LiveFlowSensor:
    def __init__(
        self,
        predictor: XGBoostPredictor,
        *,
        api_url: str,
        api_key: str,
        sensor_id: str,
        confidence_threshold: float,
        idle_timeout: float,
        active_timeout: float,
        max_packets: int,
        dry_run: bool,
    ) -> None:
        self.predictor = predictor
        self.api_url = api_url
        self.api_key = api_key
        self.sensor_id = sensor_id
        self.confidence_threshold = confidence_threshold
        self.idle_timeout = idle_timeout
        self.active_timeout = active_timeout
        self.max_packets = max_packets
        self.dry_run = dry_run
        self.flows = FlowTable()
        self.lock = threading.Lock()

    def observe(self, packet: Any) -> None:
        observation = packet_observation(packet)
        if observation is None:
            return
        with self.lock:
            self.flows.add(observation)

    def _events(self, flows: Iterable[FlowAccumulator]) -> list[dict[str, object]]:
        events = []
        for flow in flows:
            if flow.is_management_flow:
                continue
            prediction = self.predictor.predict(flow.feature_map())
            events.append(prediction_event(flow, prediction, self.confidence_threshold))
        return events

    def flush_ready(self, now: float | None = None, *, all_flows: bool = False) -> int:
        with self.lock:
            flows = self.flows.pop_all() if all_flows else self.flows.pop_ready(
                now or time.time(),
                idle_timeout=self.idle_timeout,
                active_timeout=self.active_timeout,
                max_packets=self.max_packets,
            )
        events = self._events(flows)
        if not events:
            return 0
        if self.dry_run:
            for event in events:
                print(json.dumps(event, ensure_ascii=False), flush=True)
            return len(events)
        for offset in range(0, len(events), 200):
            result = send(
                self.api_url,
                self.api_key,
                self.sensor_id,
                events[offset : offset + 200],
            )
            print(
                f"flows={len(events[offset:offset + 200])} "
                f"accepted={result['accepted']} duplicates={result['duplicates']}",
                flush=True,
            )
        return len(events)


def capture_live(args: argparse.Namespace, sensor: LiveFlowSensor) -> None:
    from scapy.all import AsyncSniffer

    sniffer = AsyncSniffer(
        iface=args.interface,
        filter=args.capture_filter or None,
        prn=sensor.observe,
        store=False,
    )
    print(
        f"Capturing interface={args.interface!r}; sensor={args.sensor_id}; "
        f"profile={FEATURE_PROFILE}; press Ctrl+C to stop",
        flush=True,
    )
    sniffer.start()
    try:
        while True:
            time.sleep(args.flush_interval)
            sensor.flush_ready()
    except KeyboardInterrupt:
        print("Stopping capture and flushing remaining flows...", flush=True)
    finally:
        if sniffer.running:
            sniffer.stop()
        sensor.flush_ready(all_flows=True)


def capture_pcap(path: Path, sensor: LiveFlowSensor) -> None:
    from scapy.utils import PcapReader

    with PcapReader(str(path)) as reader:
        for packet in reader:
            sensor.observe(packet)
    sensor.flush_ready(all_flows=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list-interfaces", action="store_true")
    parser.add_argument("--interface", help="Npcap interface name, description or GUID")
    parser.add_argument("--pcap", type=Path, help="Process an authorized PCAP instead of live capture")
    parser.add_argument("--capture-filter", default="", help="Optional BPF capture filter")
    parser.add_argument("--manifest", type=Path, default=os.getenv("PART5_MODEL_MANIFEST"))
    parser.add_argument("--api-url", default=os.getenv("PART5_PART3_API_URL", "http://127.0.0.1:8090"))
    parser.add_argument("--api-key", default=os.getenv("PART5_INGEST_API_KEY"))
    parser.add_argument("--api-key-file", type=Path, default=os.getenv("PART5_INGEST_API_KEY_FILE"))
    parser.add_argument("--sensor-id", default=os.getenv("PART5_SENSOR_ID", "ids-ml-windows-01"))
    parser.add_argument("--confidence-threshold", type=float, default=0.70)
    parser.add_argument("--idle-timeout", type=float, default=5.0)
    parser.add_argument("--active-timeout", type=float, default=30.0)
    parser.add_argument("--max-packets", type=int, default=256)
    parser.add_argument("--flush-interval", type=float, default=1.0)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    if args.list_interfaces:
        list_interfaces()
        return
    if not args.interface and not args.pcap:
        parser.error("pass --interface for live capture or --pcap for offline validation")
    if not args.manifest:
        parser.error("pass --manifest or set PART5_MODEL_MANIFEST")
    if args.api_key_file:
        args.api_key = args.api_key_file.read_text(encoding="utf-8").strip()
    if not args.dry_run and not args.api_key:
        parser.error("pass --api-key-file, --api-key or set PART5_INGEST_API_KEY")
    if not 0.0 < args.confidence_threshold <= 1.0:
        parser.error("--confidence-threshold must be in (0, 1]")

    sensor = LiveFlowSensor(
        XGBoostPredictor(args.manifest),
        api_url=args.api_url,
        api_key=args.api_key or "dry-run",
        sensor_id=args.sensor_id,
        confidence_threshold=args.confidence_threshold,
        idle_timeout=args.idle_timeout,
        active_timeout=args.active_timeout,
        max_packets=args.max_packets,
        dry_run=args.dry_run,
    )
    if args.pcap:
        capture_pcap(args.pcap, sensor)
    else:
        capture_live(args, sensor)


if __name__ == "__main__":
    main()
