"""Build CICIoT2023-compatible feature vectors from packet observations.

The original dataset was produced from packet captures with DPKT.  Suricata EVE
flow records do not retain packet lengths, inter-arrival times or every TCP flag,
so those values must be accumulated while packets are visible on the sensor.
This module is capture-library agnostic; the Windows adapter lives in
``live_sensor.py`` and feeds normalized observations into these accumulators.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
import statistics
from typing import Iterable

from ids_bridge.features import FEATURE_NAMES


TCP_FLAG_NAMES = ("F", "S", "R", "P", "A", "E", "C", "U")
SERVICE_PORTS = {
    "HTTP": {80, 8080, 8000, 8888},
    "HTTPS": {443, 8443},
    "DNS": {53},
    "Telnet": {23},
    "SMTP": {25, 465, 587},
    "SSH": {22, 2222},
    "IRC": {194, 6660, 6661, 6662, 6663, 6664, 6665, 6666, 6667, 6668, 6669, 6697},
    "DHCP": {67, 68},
}


@dataclass(frozen=True)
class PacketObservation:
    timestamp: float
    source_ip: str
    destination_ip: str
    source_port: int = 0
    destination_port: int = 0
    protocol: str = "OTHER"
    protocol_number: int = 0
    packet_length: int = 0
    header_length: int = 0
    ttl: int = 0
    tcp_flags: frozenset[str] = frozenset()
    is_ipv: bool = True
    is_llc: bool = True
    http_path: str | None = None


def _mean(values: Iterable[float]) -> float:
    materialized = list(values)
    return float(statistics.fmean(materialized)) if materialized else 0.0


def _population_std(values: list[float]) -> float:
    return float(statistics.pstdev(values)) if len(values) > 1 else 0.0


def _covariance(left: list[float], right: list[float]) -> float:
    count = min(len(left), len(right))
    if count < 2:
        return 0.0
    x = left[-count:]
    y = right[-count:]
    x_mean = _mean(x)
    y_mean = _mean(y)
    return float(sum((a - x_mean) * (b - y_mean) for a, b in zip(x, y)) / count)


@dataclass
class FlowAccumulator:
    """Bidirectional flow with the first packet defining the forward direction."""

    first: PacketObservation
    last_seen: float = field(init=False)
    packet_lengths: list[float] = field(default_factory=list)
    timestamps: list[float] = field(default_factory=list)
    header_total: float = 0.0
    ttl_values: list[float] = field(default_factory=list)
    forward_packets: int = 0
    reverse_packets: int = 0
    flag_counts: dict[str, int] = field(
        default_factory=lambda: {name: 0 for name in TCP_FLAG_NAMES}
    )
    services: set[str] = field(default_factory=set)
    http_paths: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        self.last_seen = self.first.timestamp
        first = self.first
        self.packet_lengths = []
        self.timestamps = []
        self.add(first)

    @property
    def packet_count(self) -> int:
        return len(self.packet_lengths)

    @property
    def flow_key(self) -> str:
        return (
            f"{self.first.protocol}:{self.first.source_ip}:{self.first.source_port}"
            f"->{self.first.destination_ip}:{self.first.destination_port}"
        )

    def is_forward(self, packet: PacketObservation) -> bool:
        return (
            packet.source_ip == self.first.source_ip
            and packet.source_port == self.first.source_port
            and packet.destination_ip == self.first.destination_ip
            and packet.destination_port == self.first.destination_port
        )

    def add(self, packet: PacketObservation) -> None:
        self.last_seen = max(self.last_seen, packet.timestamp)
        self.timestamps.append(float(packet.timestamp))
        self.packet_lengths.append(float(max(packet.packet_length, 0)))
        self.header_total += float(max(packet.header_length, 0))
        if packet.ttl:
            self.ttl_values.append(float(packet.ttl))
        if self.is_forward(packet):
            self.forward_packets += 1
        else:
            self.reverse_packets += 1
        for flag in packet.tcp_flags:
            if flag in self.flag_counts:
                self.flag_counts[flag] += 1
        ports = {packet.source_port, packet.destination_port}
        for service, known_ports in SERVICE_PORTS.items():
            if ports.intersection(known_ports):
                self.services.add(service)
        if packet.http_path:
            self.http_paths.add(packet.http_path)

    @property
    def is_management_flow(self) -> bool:
        prefixes = ("/api", "/api-docs", "/dashboard")
        return any(path.startswith(prefixes) for path in self.http_paths)

    def feature_map(self) -> dict[str, float]:
        """Return all 46 features in the exact Part 1 manifest contract.

        Packet lengths include the link header, matching the PCAP-level extractor.
        IAT is expressed in microseconds.  Composite statistical fields follow the
        CIC feature descriptions and remain finite for single-packet flows.
        """

        duration = max(self.last_seen - self.timestamps[0], 0.0)
        safe_duration = max(duration, 1e-6)
        packet_count = self.packet_count
        rate = min(packet_count / safe_duration, 8_388_608.0)
        source_rate = min(self.forward_packets / safe_duration, 8_388_608.0)
        destination_rate = min(self.reverse_packets / safe_duration, 8_388_608.0)
        minimum = min(self.packet_lengths, default=0.0)
        maximum = max(self.packet_lengths, default=0.0)
        average = _mean(self.packet_lengths)
        deviation = _population_std(self.packet_lengths)
        inter_arrivals = [
            max((later - earlier) * 1_000_000.0, 0.0)
            for earlier, later in zip(self.timestamps, self.timestamps[1:])
        ]
        average_iat = _mean(inter_arrivals)
        paired_lengths = self.packet_lengths[1:]
        covariance = _covariance(paired_lengths, inter_arrivals)
        normalized_variance = (
            min((deviation / average) ** 2, 1.0) if average > 0 else 0.0
        )
        protocol = self.first.protocol.upper()
        flags = self.flag_counts
        values = {
            "flow_duration": duration,
            "Header_Length": self.header_total,
            "Protocol_Type": float(self.first.protocol_number),
            "Duration": _mean(self.ttl_values),
            "Rate": rate,
            "Srate": source_rate,
            "Drate": destination_rate,
            "fin_flag_number": float(flags["F"] > 0),
            "syn_flag_number": float(flags["S"] > 0),
            "rst_flag_number": float(flags["R"] > 0),
            "psh_flag_number": float(flags["P"] > 0),
            "ack_flag_number": float(flags["A"] > 0),
            "ece_flag_number": float(flags["E"] > 0),
            "cwr_flag_number": float(flags["C"] > 0),
            "ack_count": float(flags["A"]),
            "syn_count": float(flags["S"]),
            "fin_count": float(flags["F"]),
            "urg_count": float(flags["U"]),
            "rst_count": float(flags["R"]),
            "HTTP": float("HTTP" in self.services),
            "HTTPS": float("HTTPS" in self.services),
            "DNS": float("DNS" in self.services),
            "Telnet": float("Telnet" in self.services),
            "SMTP": float("SMTP" in self.services),
            "SSH": float("SSH" in self.services),
            "IRC": float("IRC" in self.services),
            "TCP": float(protocol == "TCP"),
            "UDP": float(protocol == "UDP"),
            "DHCP": float("DHCP" in self.services),
            "ARP": float(protocol == "ARP"),
            "ICMP": float(protocol in {"ICMP", "ICMPV6"}),
            "IPv": float(self.first.is_ipv),
            "LLC": float(self.first.is_llc),
            "Tot_sum": float(sum(self.packet_lengths)),
            "Min": minimum,
            "Max": maximum,
            "AVG": average,
            "Std": deviation,
            # CICIoT2023's Tot size behaves as the mean observed packet size.
            "Tot_size": average,
            "IAT": average_iat,
            "Number": float(packet_count),
            "Magnitue": math.sqrt(max(average + average, 0.0)),
            "Radius": math.sqrt(2.0) * deviation,
            "Covariance": covariance,
            "Variance": normalized_variance,
            # Preserve information for one-way floods instead of returning zero.
            "Weight": float(packet_count * max(self.forward_packets, self.reverse_packets)),
        }
        if tuple(values) != FEATURE_NAMES:
            raise RuntimeError("Live feature extractor no longer matches the model manifest")
        return values


class FlowTable:
    def __init__(self) -> None:
        self._flows: dict[tuple[object, ...], FlowAccumulator] = {}

    @staticmethod
    def canonical_key(packet: PacketObservation) -> tuple[object, ...]:
        endpoints = sorted(
            ((packet.source_ip, packet.source_port), (packet.destination_ip, packet.destination_port))
        )
        return (packet.protocol.upper(), endpoints[0], endpoints[1])

    def add(self, packet: PacketObservation) -> FlowAccumulator:
        key = self.canonical_key(packet)
        flow = self._flows.get(key)
        if flow is None:
            flow = FlowAccumulator(packet)
            self._flows[key] = flow
        else:
            flow.add(packet)
        return flow

    def pop_ready(
        self,
        now: float,
        *,
        idle_timeout: float,
        active_timeout: float,
        max_packets: int,
    ) -> list[FlowAccumulator]:
        ready_keys = [
            key
            for key, flow in self._flows.items()
            if now - flow.last_seen >= idle_timeout
            or flow.last_seen - flow.timestamps[0] >= active_timeout
            or flow.packet_count >= max_packets
        ]
        return [self._flows.pop(key) for key in ready_keys]

    def pop_all(self) -> list[FlowAccumulator]:
        flows = list(self._flows.values())
        self._flows.clear()
        return flows

    def __len__(self) -> int:
        return len(self._flows)
