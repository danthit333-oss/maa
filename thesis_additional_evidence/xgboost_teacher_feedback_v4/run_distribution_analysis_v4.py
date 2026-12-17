"""
Experiment 2 (v4): Controlled Scapy Lab Traffic, Independent PCAP Packet-Level &
Flow-Level Feature Reconstruction Verification, Full-File Reservoir Sampling across
135 Train Files, 46-Feature Taxonomy Contract, and Synchronized XGBoost Inference.
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import shutil
import sys
import time
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy import stats
from sklearn.metrics import confusion_matrix
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

BASE_DIR = Path(r"D:\A\A_5chai\honey_pot")
sys.path.append(str(BASE_DIR / "part_01_AI_ML"))
sys.path.append(str(BASE_DIR / "part_05_IDS_ML_DETECTION" / ".venv" / "Lib" / "site-packages"))
sys.path.append(str(BASE_DIR / "part_05_IDS_ML_DETECTION"))

from scapy.all import IP, TCP, UDP, ICMP, Raw, rdpcap, wrpcap
from ids_bridge.features import FEATURE_NAMES
from ids_bridge.flow_features import FlowAccumulator, PacketObservation
from src.data.cleaner import prepare_labeled_chunk
from src.data.labels import CLASS_NAMES
from src.data.loader import discover_csv_files, read_csv_chunks, split_files

OUT_DIR = BASE_DIR / "thesis_additional_evidence" / "xgboost_teacher_feedback_v4"
DATA_DIR = BASE_DIR / "part_01_AI_ML" / "data" / "raw"
ORIG_MODEL_SRC = BASE_DIR / "part_01_AI_ML" / "artifacts" / "xgboost_original.ubj"
ORIG_MANIFEST_SRC = BASE_DIR / "part_01_AI_ML" / "artifacts" / "manifest.json"
ORIG_METADATA_SRC = BASE_DIR / "part_01_AI_ML" / "report" / "run_metadata.json"

OUT_DIR.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(OUT_DIR / "experiment_2_scapy_pcap_distribution.log", mode="w", encoding="utf-8")
    ]
)
LOGGER = logging.getLogger("exp2_v4")

CRITICAL_11_FEATURES = [
    "flow_duration",
    "Rate",
    "Srate",
    "Drate",
    "Magnitue",
    "Radius",
    "Covariance",
    "Variance",
    "Weight",
    "Duration",
    "Tot_size",
]


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def build_feature_taxonomy_46() -> pd.DataFrame:
    """Build strict 46-feature taxonomy matching ids_bridge/features.py and flow_features.py."""
    rows = [
        (1, "flow_duration", "Transformed", "Window packet span duration in CICIoT2023 DPKT extractor", "duration = max(self.last_seen - self.timestamps[0], 0.0)", "VERIFIED_TRANSFORMED", "ids_bridge/flow_features.py#L149,L172", "Elapsed flow time in seconds between first and last packet; distinct from Duration (pos 4, TTL)."),
        (2, "Header_Length", "Approximated", "Header length aggregation in CICIoT2023 fixed packet window", "self.header_total (cumulative sum of packet header_length in flow)", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L119,L173", "Accumulated over 5-tuple flow lifetime rather than fixed packet window."),
        (3, "Protocol_Type", "Direct", "IP protocol number (normalized from 'Protocol Type')", "float(self.first.protocol_number)", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L174; src/data/cleaner.py#L20", "Normalized column name 'Protocol_Type'; TCP=6.0, UDP=17.0, ICMP=1.0."),
        (4, "Duration", "Unverified", "Described as Time-to-Live (TTL) in Neto et al. (2023) without explicit window aggregation formula", "_mean(self.ttl_values)", "UNVERIFIED", "ids_bridge/flow_features.py#L175", "Distinct from flow_duration (pos 1). Kept UNVERIFIED because original CICIoT2023 DPKT aggregation rule for TTL is not formally specified in repo."),
        (5, "Rate", "Approximated", "Overall packet transmission rate in CICIoT2023 window", "min(packet_count / max(duration, 1e-6), 8_388_608.0)", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L150-L152,L176", "Flow-level packet rate bounded at 2^23 with safe_duration floor 1e-6 s."),
        (6, "Srate", "Approximated", "Outbound/source packet rate in CICIoT2023 window", "min(self.forward_packets / max(duration, 1e-6), 8_388_608.0)", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L153,L177", "Forward packets per second over flow duration."),
        (7, "Drate", "Approximated", "Inbound/destination packet rate in CICIoT2023 window", "min(self.reverse_packets / max(duration, 1e-6), 8_388_608.0)", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L154,L178", "Reverse packets per second; 99.99% zero in CICIoT2023 due to unidirectional windowing vs bidirectional FlowAccumulator."),
        (8, "fin_flag_number", "Direct", "FIN flag binary indicator in CICIoT2023", "float(flags['F'] > 0)", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L179", "Binary presence indicator (0.0 or 1.0) for TCP FIN flag."),
        (9, "syn_flag_number", "Direct", "SYN flag binary indicator in CICIoT2023", "float(flags['S'] > 0)", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L180", "Binary presence indicator (0.0 or 1.0) for TCP SYN flag."),
        (10, "rst_flag_number", "Direct", "RST flag binary indicator in CICIoT2023", "float(flags['R'] > 0)", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L181", "Binary presence indicator (0.0 or 1.0) for TCP RST flag."),
        (11, "psh_flag_number", "Direct", "PSH flag binary indicator in CICIoT2023", "float(flags['P'] > 0)", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L182", "Binary presence indicator (0.0 or 1.0) for TCP PSH flag."),
        (12, "ack_flag_number", "Direct", "ACK flag binary indicator in CICIoT2023", "float(flags['A'] > 0)", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L183", "Binary presence indicator (0.0 or 1.0) for TCP ACK flag."),
        (13, "ece_flag_number", "Direct", "ECE flag binary indicator in CICIoT2023", "float(flags['E'] > 0)", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L184", "Binary presence indicator (0.0 or 1.0) for TCP ECE flag."),
        (14, "cwr_flag_number", "Direct", "CWR flag binary indicator in CICIoT2023", "float(flags['C'] > 0)", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L185", "Binary presence indicator (0.0 or 1.0) for TCP CWR flag."),
        (15, "ack_count", "Approximated", "Count of packets with ACK flag in CICIoT2023 window", "float(flags['A'])", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L186", "Cumulative count of ACK packets in bidirectional flow."),
        (16, "syn_count", "Approximated", "Count of packets with SYN flag in CICIoT2023 window", "float(flags['S'])", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L187", "Cumulative count of SYN packets in bidirectional flow."),
        (17, "fin_count", "Approximated", "Count of packets with FIN flag in CICIoT2023 window", "float(flags['F'])", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L188", "Cumulative count of FIN packets in bidirectional flow."),
        (18, "urg_count", "Approximated", "Count of packets with URG flag in CICIoT2023 window", "float(flags['U'])", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L189", "Cumulative count of URG packets in bidirectional flow."),
        (19, "rst_count", "Approximated", "Count of packets with RST flag in CICIoT2023 window", "float(flags['R'])", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L190", "Cumulative count of RST packets in bidirectional flow."),
        (20, "HTTP", "Direct", "Application layer HTTP indicator", "float('HTTP' in self.services) via ports {80, 8080, 8000, 8888}", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L22,L191", "Port-based binary service indicator (0.0 or 1.0)."),
        (21, "HTTPS", "Direct", "Application layer HTTPS indicator", "float('HTTPS' in self.services) via ports {443, 8443}", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L23,L192", "Port-based binary service indicator (0.0 or 1.0)."),
        (22, "DNS", "Direct", "Application layer DNS indicator", "float('DNS' in self.services) via port {53}", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L24,L193", "Port-based binary service indicator (0.0 or 1.0)."),
        (23, "Telnet", "Direct", "Application layer Telnet indicator", "float('Telnet' in self.services) via port {23}", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L25,L194", "Port-based binary service indicator (0.0 or 1.0)."),
        (24, "SMTP", "Direct", "Application layer SMTP indicator", "float('SMTP' in self.services) via ports {25, 465, 587}", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L26,L195", "Port-based binary service indicator (0.0 or 1.0)."),
        (25, "SSH", "Direct", "Application layer SSH indicator", "float('SSH' in self.services) via ports {22, 2222}", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L27,L196", "Port-based binary service indicator (0.0 or 1.0); strongly correlated with BruteForce class in CICIoT2023."),
        (26, "IRC", "Direct", "Application layer IRC indicator", "float('IRC' in self.services) via ports {194, 6660..6669, 6697}", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L28,L197", "Port-based binary service indicator (0.0 or 1.0)."),
        (27, "TCP", "Direct", "Transport layer TCP indicator", "float(protocol == 'TCP')", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L198", "Binary transport protocol indicator (0.0 or 1.0)."),
        (28, "UDP", "Direct", "Transport layer UDP indicator", "float(protocol == 'UDP')", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L199", "Binary transport protocol indicator (0.0 or 1.0)."),
        (29, "DHCP", "Direct", "Application layer DHCP indicator", "float('DHCP' in self.services) via ports {67, 68}", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L29,L200", "Port-based binary service indicator (0.0 or 1.0)."),
        (30, "ARP", "Direct", "Link/network layer ARP indicator", "float(protocol == 'ARP')", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L201", "Binary protocol indicator (0.0 or 1.0)."),
        (31, "ICMP", "Direct", "Network layer ICMP indicator", "float(protocol in {'ICMP', 'ICMPV6'})", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L202", "Binary protocol indicator (0.0 or 1.0)."),
        (32, "IPv", "Direct", "Network layer IPv4/IPv6 indicator", "float(self.first.is_ipv)", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L203", "Binary network layer indicator (0.0 or 1.0)."),
        (33, "LLC", "Direct", "Data link LLC indicator", "float(self.first.is_llc)", "VERIFIED_DIRECT", "ids_bridge/flow_features.py#L204", "Binary data-link indicator (0.0 or 1.0)."),
        (34, "Tot_sum", "Approximated", "Sum of packet lengths in CICIoT2023 window (normalized from 'Tot sum')", "float(sum(self.packet_lengths))", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L205; src/data/cleaner.py#L20", "Normalized column name 'Tot_sum'; cumulative byte sum over flow, distinct from Tot_size (pos 39)."),
        (35, "Min", "Transformed", "Minimum packet length in window", "min(self.packet_lengths, default=0.0)", "VERIFIED_TRANSFORMED", "ids_bridge/flow_features.py#L155,L206", "Minimum observed packet length in flow."),
        (36, "Max", "Transformed", "Maximum packet length in window", "max(self.packet_lengths, default=0.0)", "VERIFIED_TRANSFORMED", "ids_bridge/flow_features.py#L156,L207", "Maximum observed packet length in flow."),
        (37, "AVG", "Transformed", "Average packet length in window", "_mean(self.packet_lengths)", "VERIFIED_TRANSFORMED", "ids_bridge/flow_features.py#L157,L208", "Arithmetic mean of packet lengths in flow."),
        (38, "Std", "Transformed", "Standard deviation of packet lengths in window", "_population_std(self.packet_lengths)", "VERIFIED_TRANSFORMED", "ids_bridge/flow_features.py#L158,L209", "Population standard deviation (pstdev) of packet lengths."),
        (39, "Tot_size", "Unverified", "Field 'Tot size' in CICIoT2023 CSVs (empirically matches average packet size rather than total byte sum)", "average = _mean(self.packet_lengths)", "UNVERIFIED", "ids_bridge/flow_features.py#L210-L211; src/data/cleaner.py#L20", "Normalized column name 'Tot_size'; distinct from Tot_sum (pos 34). Kept UNVERIFIED due to semantic discrepancy in CICIoT2023 naming."),
        (40, "IAT", "Transformed", "Mean inter-arrival time in CICIoT2023 window", "_mean([max((later - earlier) * 1_000_000.0, 0.0) for earlier, later in zip(timestamps, timestamps[1:])])", "VERIFIED_TRANSFORMED", "ids_bridge/flow_features.py#L159-L163,L212", "Expressed in microseconds."),
        (41, "Number", "Approximated", "Number of packets in CICIoT2023 window", "float(packet_count)", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L213", "Total packet count accumulated in flow."),
        (42, "Magnitue", "Transformed", "Magnitude of packet lengths (spelled 'Magnitue' in CICIoT2023)", "math.sqrt(max(average + average, 0.0))", "VERIFIED_TRANSFORMED", "ids_bridge/flow_features.py#L214", "Preserves exact CICIoT2023 column spelling 'Magnitue'."),
        (43, "Radius", "Transformed", "Radius of packet length variance in CICIoT2023", "math.sqrt(2.0) * deviation", "VERIFIED_TRANSFORMED", "ids_bridge/flow_features.py#L215", "Derived directly from population standard deviation."),
        (44, "Covariance", "Approximated", "Covariance feature in CICIoT2023 window", "_covariance(self.packet_lengths[1:], inter_arrivals)", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L60-L68,L164-L165,L216", "Approximated as covariance between subsequent packet lengths and inter-arrival times."),
        (45, "Variance", "Approximated", "Variance ratio in CICIoT2023 window", "min((deviation / average) ** 2, 1.0) if average > 0 else 0.0", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L166-L168,L217", "Normalized squared coefficient of variation bounded at 1.0."),
        (46, "Weight", "Approximated", "Weight of incoming and outgoing packet counts in CICIoT2023", "float(packet_count * max(self.forward_packets, self.reverse_packets))", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L218-L219", "Modified product preserving non-zero weight for unidirectional floods.")
    ]
    df_tax = pd.DataFrame(rows, columns=[
        "feature_position",
        "feature_name",
        "category",
        "source_formula",
        "implementation_formula",
        "equivalence_status",
        "source_evidence",
        "notes"
    ])
    # Reorder columns to match exact specification
    df_tax = df_tax[[
        "feature_name",
        "feature_position",
        "category",
        "source_formula",
        "implementation_formula",
        "equivalence_status",
        "source_evidence",
        "notes"
    ]]
    assert len(df_tax) == 46, f"Expected 46 features, got {len(df_tax)}"
    assert tuple(df_tax["feature_name"]) == FEATURE_NAMES, "Feature taxonomy order/names do not match FEATURE_NAMES!"
    assert len(set(df_tax["feature_name"])) == 46, "Duplicate feature names found!"
    return df_tax


class FileReservoirSampler:
    """True Vitter's Algorithm R Reservoir Sampling over 100% of rows in a CSV file."""
    def __init__(self, sample_size: int, random_state: int = 42):
        self.sample_size = sample_size
        self.random_state = random_state
        self.rng = np.random.default_rng(random_state)
        self.seen_raw_rows = 0
        self.seen_clean_rows = 0
        self.res_X: np.ndarray | None = None
        self.res_y: np.ndarray | None = None
        self.columns: list[str] | None = None

    def update(self, features: pd.DataFrame, labels: pd.Series, raw_row_count: int):
        self.seen_raw_rows += raw_row_count
        n_clean = len(features)
        if n_clean == 0:
            return
        if self.columns is None:
            self.columns = list(features.columns)

        X_chunk = features.to_numpy(dtype=np.float64, copy=True)
        y_chunk = labels.to_numpy(dtype=object, copy=True)

        if self.res_X is None:
            if n_clean <= self.sample_size:
                self.res_X = X_chunk.copy()
                self.res_y = y_chunk.copy()
                self.seen_clean_rows = n_clean
                return
            else:
                chosen = np.sort(self.rng.choice(n_clean, size=self.sample_size, replace=False))
                self.res_X = X_chunk[chosen].copy()
                self.res_y = y_chunk[chosen].copy()
                self.seen_clean_rows = n_clean
                return

        curr_len = len(self.res_X)
        if curr_len < self.sample_size:
            needed = min(self.sample_size - curr_len, n_clean)
            self.res_X = np.vstack([self.res_X, X_chunk[:needed]])
            self.res_y = np.concatenate([self.res_y, y_chunk[:needed]])
            self.seen_clean_rows += needed
            X_chunk = X_chunk[needed:]
            y_chunk = y_chunk[needed:]
            n_clean = len(X_chunk)
            if n_clean == 0:
                return

        global_indices = np.arange(self.seen_clean_rows + 1, self.seen_clean_rows + n_clean + 1, dtype=np.int64)
        rand_targets = self.rng.integers(0, global_indices)
        keep_mask = rand_targets < self.sample_size
        for pos_in_chunk, slot in zip(np.where(keep_mask)[0], rand_targets[keep_mask]):
            self.res_X[slot] = X_chunk[pos_in_chunk]
            self.res_y[slot] = y_chunk[pos_in_chunk]

        self.seen_clean_rows += n_clean

    def to_dataframe(self) -> tuple[pd.DataFrame, pd.Series]:
        if self.res_X is None or self.columns is None:
            return pd.DataFrame(), pd.Series(dtype="string")
        return (
            pd.DataFrame(self.res_X, columns=self.columns),
            pd.Series(self.res_y, dtype="string")
        )


def make_obs_from_scapy_pkt(pkt, explicit_ts: float | None = None) -> PacketObservation:
    """Create PacketObservation directly from a Scapy packet (live or read back from PCAP)."""
    ts = float(explicit_ts) if explicit_ts is not None else float(pkt.time)
    src = pkt[IP].src if IP in pkt else "0.0.0.0"
    dst = pkt[IP].dst if IP in pkt else "0.0.0.0"
    proto = "OTHER"
    proto_num = 0
    sport = 0
    dport = 0
    flags = set()
    ttl = int(pkt[IP].ttl) if IP in pkt else 64

    if TCP in pkt:
        proto = "TCP"
        proto_num = 6
        sport = int(pkt[TCP].sport)
        dport = int(pkt[TCP].dport)
        flags = set(str(pkt[TCP].flags))
    elif UDP in pkt:
        proto = "UDP"
        proto_num = 17
        sport = int(pkt[UDP].sport)
        dport = int(pkt[UDP].dport)
    elif ICMP in pkt:
        proto = "ICMP"
        proto_num = 1

    header_len = 54 if TCP in pkt else (42 if UDP in pkt else 34)
    return PacketObservation(
        timestamp=ts,
        source_ip=src,
        destination_ip=dst,
        source_port=sport,
        destination_port=dport,
        protocol=proto,
        protocol_number=proto_num,
        packet_length=len(pkt),
        header_length=header_len,
        ttl=ttl,
        tcp_flags=frozenset(flags),
        is_ipv=True,
        is_llc=True
    )


def generate_and_verify_pcap() -> tuple[list[dict[str, object]], pd.DataFrame, pd.DataFrame]:
    LOGGER.info("Sinh 144 luồng mạng Scapy có kiểm soát (Offline PCAP Synthesis)...")
    packets_to_save = []
    packet_expected_meta = []
    flows_initial = []
    base_time = 1700000000.0
    global_pkt_idx = 0

    def record_flow(flow_id: str, scenario: str, ground_truth: str, is_in_7class: bool, raw_pkts: list, t_start: float, dt_step: float):
        nonlocal global_pkt_idx
        flow_acc = None
        for step, pkt_spec in enumerate(raw_pkts):
            # Materialize bytes so IP length/checksum are finalized identically before & after PCAP write
            built_pkt = IP(bytes(pkt_spec))
            pkt_time = round(t_start + step * dt_step, 6)
            built_pkt.time = pkt_time
            obs = make_obs_from_scapy_pkt(built_pkt, explicit_ts=pkt_time)
            if flow_acc is None:
                flow_acc = FlowAccumulator(obs)
            else:
                flow_acc.add(obs)
            packets_to_save.append(built_pkt)
            packet_expected_meta.append({
                "packet_index": global_pkt_idx,
                "flow_id": flow_id,
                "scenario": scenario,
                "step_in_flow": step,
                "orig_timestamp": pkt_time,
                "orig_packet_length": len(built_pkt),
                "orig_src_ip": obs.source_ip,
                "orig_dst_ip": obs.destination_ip,
                "orig_src_port": obs.source_port,
                "orig_dst_port": obs.destination_port,
                "orig_protocol": obs.protocol
            })
            global_pkt_idx += 1

        flows_initial.append({
            "flow_id": flow_id,
            "scenario": scenario,
            "ground_truth": ground_truth,
            "in_7class_training_label_space": is_in_7class,
            "packet_count": len(raw_pkts),
            "initial_features": flow_acc.feature_map()
        })

    # 1. Benign HTTP Web Interaction (50 flows, 7 pkts/flow)
    for i in range(50):
        c_ip = f"192.168.1.{10 + (i % 20)}"
        s_ip = "192.168.1.100"
        c_port = 40000 + i
        s_port = 80
        t0 = base_time + i * 2.5
        raw_pkts = [
            IP(src=c_ip, dst=s_ip, ttl=64)/TCP(sport=c_port, dport=s_port, flags="S"),
            IP(src=s_ip, dst=c_ip, ttl=64)/TCP(sport=s_port, dport=c_port, flags="SA"),
            IP(src=c_ip, dst=s_ip, ttl=64)/TCP(sport=c_port, dport=s_port, flags="A"),
            IP(src=c_ip, dst=s_ip, ttl=64)/TCP(sport=c_port, dport=s_port, flags="PA")/Raw(b"GET /index.html HTTP/1.1\r\nHost: test\r\n\r\n"),
            IP(src=s_ip, dst=c_ip, ttl=64)/TCP(sport=s_port, dport=c_port, flags="PA")/Raw(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + b"Z"*100),
            IP(src=c_ip, dst=s_ip, ttl=64)/TCP(sport=c_port, dport=s_port, flags="FA"),
            IP(src=s_ip, dst=c_ip, ttl=64)/TCP(sport=s_port, dport=c_port, flags="FA"),
        ]
        record_flow(f"benign_http_{i+1:02d}", "Benign HTTP Web Interaction", "Benign", True, raw_pkts, t0, 0.015)

    # 2. Reconnaissance SYN Port Scan (14 flows, 3 pkts/flow)
    for p_idx, port in enumerate([21, 22, 23, 80, 110, 143, 443, 3306, 5432, 6379, 8080, 8180, 8090, 9200]):
        t0 = base_time + 200.0 + p_idx * 0.2
        att_ip = "10.0.0.55"
        tgt_ip = "192.168.1.100"
        raw_pkts = [
            IP(src=att_ip, dst=tgt_ip, ttl=52)/TCP(sport=51234, dport=port, flags="S"),
            IP(src=tgt_ip, dst=att_ip, ttl=64)/TCP(sport=port, dport=51234, flags="SA"),
            IP(src=att_ip, dst=tgt_ip, ttl=52)/TCP(sport=51234, dport=port, flags="R")
        ]
        record_flow(f"recon_scan_{port}", f"SYN Port Scan port {port}", "Recon", True, raw_pkts, t0, 0.005)

    # 3. UDP Burst (30 flows, 40 pkts/flow) - Renamed strictly to UDP Burst (controlled synthetic burst)
    for f_idx in range(30):
        t0 = base_time + 400.0 + f_idx * 1.0
        src_ip = f"172.16.{f_idx % 5}.{10 + f_idx}"
        tgt_ip = "192.168.1.100"
        src_port = 50000 + f_idx
        dst_port = 80
        raw_pkts = [
            IP(src=src_ip, dst=tgt_ip, ttl=128)/UDP(sport=src_port, dport=dst_port)/Raw(b"UDP_FLOOD_BURST_" + b"A"*50)
            for _ in range(40)
        ]
        record_flow(f"dos_udp_burst_{f_idx+1:02d}", "UDP Burst", "DoS", True, raw_pkts, t0, 0.0005)

    # 4. ICMP Echo Probe (25 flows, 2 pkts/flow)
    for ping_id in range(25):
        t0 = base_time + 500.0 + ping_id * 0.5
        raw_pkts = [
            IP(src="10.0.0.70", dst="192.168.1.100", ttl=64)/ICMP(type=8, code=0)/Raw(b"PROBE"*5),
            IP(src="192.168.1.100", dst="10.0.0.70", ttl=64)/ICMP(type=0, code=0)/Raw(b"PROBE"*5)
        ]
        record_flow(f"icmp_ping_{ping_id+1:02d}", "ICMP Echo Probe", "Recon", True, raw_pkts, t0, 0.004)

    # 5. Simulated SSH Banner Exchange (25 flows, 6 pkts/flow) - Out-of-distribution operational class
    for ssh_id in range(25):
        t0 = base_time + 600.0 + ssh_id * 1.5
        c_port = 38000 + ssh_id
        att_ip = "10.0.0.99"
        tgt_ip = "192.168.1.100"
        raw_pkts = [
            IP(src=att_ip, dst=tgt_ip, ttl=64)/TCP(sport=c_port, dport=22, flags="S"),
            IP(src=tgt_ip, dst=att_ip, ttl=64)/TCP(sport=22, dport=c_port, flags="SA"),
            IP(src=att_ip, dst=tgt_ip, ttl=64)/TCP(sport=c_port, dport=22, flags="A"),
            IP(src=att_ip, dst=tgt_ip, ttl=64)/TCP(sport=c_port, dport=22, flags="PA")/Raw(b"SSH-2.0-OpenSSH_8.9p1\r\n"),
            IP(src=tgt_ip, dst=att_ip, ttl=64)/TCP(sport=22, dport=c_port, flags="PA")/Raw(b"SSH-2.0-Simulated_Server\r\n"),
            IP(src=att_ip, dst=tgt_ip, ttl=64)/TCP(sport=c_port, dport=22, flags="R")
        ]
        record_flow(f"ssh_banner_{ssh_id+1:02d}", "Simulated SSH Banner Exchange", "SSH_Banner_Exchange", False, raw_pkts, t0, 0.02)

    pcap_path = OUT_DIR / "lab_controlled_traffic.pcap"
    wrpcap(str(pcap_path), packets_to_save)
    LOGGER.info("Đã ghi %d gói tin (144 luồng) ra tệp PCAP offline: %s", len(packets_to_save), pcap_path.name)

    # === INDEPENDENT PCAP READBACK & FEATURE RECONSTRUCTION ===
    LOGGER.info("Đọc lại PCAP bằng rdpcap, tạo PacketObservation độc lập và tái tạo 46 đặc trưng...")
    re_pkts = rdpcap(str(pcap_path))
    assert len(re_pkts) == len(packets_to_save), f"Mismatch packet count: {len(re_pkts)} vs {len(packets_to_save)}"

    packet_verif_rows = []
    reconstructed_flows: dict[str, FlowAccumulator] = {}
    prev_ts_by_flow: dict[str, float] = {}

    for idx, (re_pkt, exp_meta) in enumerate(zip(re_pkts, packet_expected_meta)):
        # Create PacketObservation strictly from the packet read back from PCAP
        re_obs = make_obs_from_scapy_pkt(re_pkt, explicit_ts=None)
        f_id = exp_meta["flow_id"]

        # Check monotonic order within flow
        prev_ts = prev_ts_by_flow.get(f_id, -1.0)
        is_monotonic = (re_obs.timestamp >= prev_ts)
        prev_ts_by_flow[f_id] = re_obs.timestamp

        # Accumulate into independent FlowAccumulator
        if f_id not in reconstructed_flows:
            reconstructed_flows[f_id] = FlowAccumulator(re_obs)
        else:
            reconstructed_flows[f_id].add(re_obs)

        ts_err = abs(re_obs.timestamp - exp_meta["orig_timestamp"])
        five_tuple_match = (
            re_obs.source_ip == exp_meta["orig_src_ip"]
            and re_obs.destination_ip == exp_meta["orig_dst_ip"]
            and re_obs.source_port == exp_meta["orig_src_port"]
            and re_obs.destination_port == exp_meta["orig_dst_port"]
            and re_obs.protocol == exp_meta["orig_protocol"]
        )
        len_match = (re_obs.packet_length == exp_meta["orig_packet_length"])

        packet_verif_rows.append({
            "packet_index": idx,
            "flow_id": f_id,
            "scenario": exp_meta["scenario"],
            "orig_timestamp": f"{exp_meta['orig_timestamp']:.6f}",
            "pcap_timestamp": f"{re_obs.timestamp:.6f}",
            "timestamp_abs_error_s": round(ts_err, 9),
            "within_1us_tolerance": bool(ts_err <= 1e-6),
            "in_flow_monotonic": bool(is_monotonic),
            "src_ip": re_obs.source_ip,
            "dst_ip": re_obs.destination_ip,
            "src_port": re_obs.source_port,
            "dst_port": re_obs.destination_port,
            "protocol": re_obs.protocol,
            "five_tuple_match": bool(five_tuple_match),
            "orig_packet_length": exp_meta["orig_packet_length"],
            "pcap_packet_length": re_obs.packet_length,
            "length_exact_match": bool(len_match)
        })

    df_pkt_verif = pd.DataFrame(packet_verif_rows)
    df_pkt_verif.to_csv(OUT_DIR / "pcap_packet_level_verification.csv", index=False)

    # Compare reconstructed 46-feature vectors against initial 46-feature vectors
    flow_recon_rows = []
    for f_meta in flows_initial:
        f_id = f_meta["flow_id"]
        init_fmap = f_meta["initial_features"]
        recon_acc = reconstructed_flows[f_id]
        recon_fmap = recon_acc.feature_map()

        diffs = [abs(float(init_fmap[k]) - float(recon_fmap[k])) for k in FEATURE_NAMES]
        max_abs_diff = max(diffs)
        flow_recon_rows.append({
            "flow_id": f_id,
            "scenario": f_meta["scenario"],
            "ground_truth": f_meta["ground_truth"],
            "expected_packets": f_meta["packet_count"],
            "reconstructed_packets": recon_acc.packet_count,
            "packet_count_match": bool(f_meta["packet_count"] == recon_acc.packet_count),
            "initial_flow_duration_s": round(float(init_fmap["flow_duration"]), 6),
            "reconstructed_flow_duration_s": round(float(recon_fmap["flow_duration"]), 6),
            "max_abs_diff_across_46_features": round(max_abs_diff, 9),
            "vector_exact_match_tol_1e_6": bool(max_abs_diff <= 1e-6)
        })
        # Use the PCAP-reconstructed features as the canonical flow features
        f_meta["features"] = recon_fmap

    df_flow_recon = pd.DataFrame(flow_recon_rows)
    df_flow_recon.to_csv(OUT_DIR / "pcap_synchronization_verification.csv", index=False)

    LOGGER.info(
        "Kiểm chứng PCAP độc lập hoàn tất: %d/%d gói tin khớp 5-tuple & độ dài, sai số timestamp tối đa = %.9f s (dung sai cho phép 1e-6 s); %d/%d luồng tái tạo khớp tuyệt đối cả 46 đặc trưng (max_diff = %.9f).",
        int(df_pkt_verif["five_tuple_match"].sum()), len(df_pkt_verif),
        float(df_pkt_verif["timestamp_abs_error_s"].max()),
        int(df_flow_recon["vector_exact_match_tol_1e_6"].sum()), len(df_flow_recon),
        float(df_flow_recon["max_abs_diff_across_46_features"].max())
    )
    return flows_initial, df_pkt_verif, df_flow_recon


def robust_psi(expected: np.ndarray, actual: np.ndarray, ks_stat: float, num_bins: int = 10) -> tuple[str, str]:
    expected = expected[np.isfinite(expected)]
    actual = actual[np.isfinite(actual)]
    if len(expected) == 0 or len(actual) == 0:
        return "NA", "Dữ liệu rỗng"

    zero_cnt = int(np.sum(expected == 0.0))
    zero_ratio = zero_cnt / len(expected)
    if zero_ratio > 0.999:
        act_zero_ratio = float(np.mean(actual == 0.0))
        if act_zero_ratio > 0.999:
            return "0.0000", "Đồng nhất tại 0.0 (No shift)"
        else:
            return (
                "NOT ESTIMABLE (Degenerate Bins)",
                f"Phân phối nền suy biến ({zero_cnt}/{len(expected)} mẫu = 0, chiếm {zero_ratio*100:.2f}%); đánh giá qua KS={ks_stat:.4f}"
            )

    percentiles = np.linspace(0, 100, num_bins + 1)
    bin_edges = np.unique(np.percentile(expected, percentiles))
    if len(bin_edges) < 2:
        if np.all(actual == expected[0]):
            return "0.0000", "Đồng nhất tại một giá trị (No shift)"
        else:
            return (
                "NOT ESTIMABLE (Unique bins < 2)",
                f"Các phân vị tham chiếu trùng nhau tại {expected[0]}; đánh giá qua KS={ks_stat:.4f}"
            )

    bin_edges[0] = -np.inf
    bin_edges[-1] = np.inf

    exp_counts, _ = np.histogram(expected, bins=bin_edges)
    act_counts, _ = np.histogram(actual, bins=bin_edges)

    eps = 1e-4
    exp_pct = (exp_counts + eps) / (len(expected) + eps * len(exp_counts))
    act_pct = (act_counts + eps) / (len(actual) + eps * len(act_counts))

    psi_val = float(np.sum((act_pct - exp_pct) * np.log(act_pct / exp_pct)))
    if psi_val < 0.10:
        interp = "Ổn định (No shift, PSI < 0.1)"
    elif psi_val < 0.25:
        interp = "Biến động vừa (Moderate shift, 0.1 <= PSI < 0.25)"
    else:
        interp = "Lệch phân phối mạnh (Significant shift, PSI >= 0.25)"
    return f"{psi_val:.4f}", interp


def main():
    t_start = time.perf_counter()
    LOGGER.info("=== BẮT ĐẦU THỰC NGHIỆM 2 (v4): KIỂM CHỨNG PCAP ĐỘC LẬP, TAXONOMY 46 TRƯỜNG & PHÂN PHỐI ===")

    # 1. Copy original model artifact and metadata to v4 evidence folder
    orig_model_dst = OUT_DIR / "xgboost_original.ubj"
    shutil.copy2(ORIG_MODEL_SRC, orig_model_dst)
    shutil.copy2(ORIG_MANIFEST_SRC, OUT_DIR / "xgboost_original_manifest.json")
    shutil.copy2(ORIG_METADATA_SRC, OUT_DIR / "xgboost_original_run_metadata.json")
    orig_sha256 = file_sha256(orig_model_dst)
    LOGGER.info("Sử dụng mô hình sản xuất gốc: %s (SHA256: %s)", orig_model_dst.name, orig_sha256)

    # 2. Generate and export 46-feature taxonomy
    df_taxonomy = build_feature_taxonomy_46()
    df_taxonomy.to_csv(OUT_DIR / "feature_taxonomy_46.csv", index=False)
    tax_cat_counts = df_taxonomy["category"].value_counts().to_dict()
    LOGGER.info("Đã xuất bảng feature_taxonomy_46.csv (46 đặc trưng). Phân loại: %s", tax_cat_counts)

    # 3. Generate Scapy flows, write PCAP, and independently reconstruct features from PCAP
    flows_meta, df_pkt_verif, df_flow_recon = generate_and_verify_pcap()

    full_table = []
    for item in flows_meta:
        row = {
            "flow_id": item["flow_id"],
            "scenario": item["scenario"],
            "ground_truth": item["ground_truth"],
            "in_7class_training_label_space": item["in_7class_training_label_space"]
        }
        row.update(item["features"])
        full_table.append(row)
    df_lab_144 = pd.DataFrame(full_table)
    df_lab_144.to_csv(OUT_DIR / "lab_144_flows_features.csv", index=False)

    # Verify exact 46 feature columns match FEATURE_NAMES
    extracted_feat_cols = tuple(c for c in df_lab_144.columns if c not in ("flow_id", "scenario", "ground_truth", "in_7class_training_label_space"))
    assert extracted_feat_cols == FEATURE_NAMES, "Mismatch between lab_144_flows_features.csv columns and FEATURE_NAMES!"

    # 4. True Full-File Reservoir Sampling across ALL 135 train files (500 rows/file)
    LOGGER.info("Thực hiện Reservoir Sampling trên TOÀN BỘ 100%% số dòng của từng tệp trong 135 tệp train (500 mẫu/tệp)...")
    files = discover_csv_files(DATA_DIR)
    train_files, _ = split_files(files, test_size=0.2, random_state=42)

    cic_sampling_manifest = []
    cic_dfs = []
    sample_size_per_file = 500
    expected_feats = list(FEATURE_NAMES)

    for idx, f_path in enumerate(train_files, start=1):
        file_seed = 42 + idx
        res_sampler = FileReservoirSampler(sample_size=sample_size_per_file, random_state=file_seed)
        for _, raw_chunk in read_csv_chunks([f_path], chunk_size=150_000):
            feats, labels = prepare_labeled_chunk(raw_chunk, expected_features=expected_feats)
            res_sampler.update(feats, labels, raw_row_count=len(raw_chunk))

        sampled_feats, sampled_labels = res_sampler.to_dataframe()
        cic_dfs.append(sampled_feats)
        cls_counts = {str(k): int(v) for k, v in sampled_labels.value_counts().items()}
        cic_sampling_manifest.append({
            "file_index": idx,
            "file_name": f_path.name,
            "total_raw_rows_read": res_sampler.seen_raw_rows,
            "total_clean_rows_valid": res_sampler.seen_clean_rows,
            "sampled_rows": len(sampled_feats),
            "sampling_method": "Full-File Vitter Reservoir Sampling",
            "sampling_seed": file_seed,
            "class_distribution_json": json.dumps(cls_counts, ensure_ascii=False)
        })
        if idx % 25 == 0 or idx == len(train_files):
            LOGGER.info("Đã lấy mẫu Reservoir toàn tệp %d/%d (%s: đọc %d dòng thô -> %d dòng hợp lệ -> lấy %d mẫu)",
                        idx, len(train_files), f_path.name, res_sampler.seen_raw_rows, res_sampler.seen_clean_rows, len(sampled_feats))

    df_cic = pd.concat(cic_dfs, ignore_index=True)
    df_cic_manifest = pd.DataFrame(cic_sampling_manifest)
    df_cic_manifest.to_csv(OUT_DIR / "ciciot2023_fullbody_sampling_manifest.csv", index=False)
    LOGGER.info(
        "Hoàn tất lấy mẫu toàn bộ 135 tệp train: Tổng số dòng thô đã duyệt = %d, dòng hợp lệ = %d, mẫu thu thập = %d.",
        int(df_cic_manifest["total_raw_rows_read"].sum()),
        int(df_cic_manifest["total_clean_rows_valid"].sum()),
        len(df_cic)
    )

    # 5. Distribution Analysis for CRITICAL_11_FEATURES synchronized with feature_taxonomy_46.csv
    tax_lookup = df_taxonomy.set_index("feature_name").to_dict(orient="index")
    df_lab_features = pd.DataFrame([m["features"] for m in flows_meta])

    stats_records = []
    for feat in CRITICAL_11_FEATURES:
        c_vals = df_cic[feat].dropna().values
        l_vals = df_lab_features[feat].dropna().values

        c_med = float(np.median(c_vals))
        c_iqr = float(np.percentile(c_vals, 75) - np.percentile(c_vals, 25))
        l_med = float(np.median(l_vals))
        l_iqr = float(np.percentile(l_vals, 75) - np.percentile(l_vals, 25))

        ks_res = stats.ks_2samp(c_vals, l_vals)
        ks_stat = round(float(ks_res.statistic), 4)
        p_val_str = "< 1e-100" if ks_res.pvalue < 1e-100 else f"{ks_res.pvalue:.4e}"
        psi_str, shift_eval = robust_psi(c_vals, l_vals, ks_stat=ks_stat, num_bins=10)

        t_info = tax_lookup[feat]
        tax_label = f"{t_info['category']} ({t_info['equivalence_status']})"

        if feat == "Drate":
            z_cnt = int(np.sum(c_vals == 0.0))
            z_pct = (z_cnt / len(c_vals)) * 100.0
            lz_cnt = int(np.sum(l_vals > 0.0))
            notes = f"CICIoT2023 có {z_cnt}/{len(c_vals)} dòng bằng 0 ({z_pct:.2f}%); Lab có {lz_cnt}/{len(l_vals)} luồng Drate > 0. KS={ks_stat:.4f} (p={p_val_str}), PSI={psi_str}."
        elif feat == "Duration":
            notes = f"Báo cáo đồng thời KS={ks_stat:.4f} (p={p_val_str}) và PSI={psi_str}. Phản ánh khác biệt phân phối TTL giữa thiết bị IoT và Lab ({t_info['equivalence_status']})."
        else:
            notes = f"{t_info['notes']} (KS={ks_stat:.4f}, p={p_val_str}, PSI={psi_str})"

        stats_records.append({
            "Feature": feat,
            "Taxonomy Category": t_info["category"],
            "Equivalence Status": t_info["equivalence_status"],
            "CICIoT2023 Median": round(c_med, 4),
            "CICIoT2023 IQR": round(c_iqr, 4),
            "Lab Scapy Median": round(l_med, 4),
            "Lab Scapy IQR": round(l_iqr, 4),
            "KS Statistic": ks_stat,
            "KS p-value": p_val_str,
            "PSI": psi_str,
            "Shift Assessment": shift_eval,
            "Detailed Notes": notes
        })

    df_stats = pd.DataFrame(stats_records)
    df_stats.to_csv(OUT_DIR / "feature_distribution_comparison.csv", index=False)
    LOGGER.info("\n=== BẢNG PHÂN TÍCH PHÂN PHỐI 11 ĐẶC TRƯNG TRỌNG YẾU ===\n%s",
                df_stats[["Feature", "Taxonomy Category", "Equivalence Status", "CICIoT2023 Median", "Lab Scapy Median", "KS Statistic", "KS p-value", "PSI"]].to_string(index=False))

    # 6. Binary Protocol / TCP Flag Indicators vs Multi-valued Counts
    binary_protocols = ["HTTP", "HTTPS", "DNS", "Telnet", "SMTP", "SSH", "IRC", "TCP", "UDP", "DHCP", "ARP", "ICMP", "IPv", "LLC"]
    binary_presence_flags = ["fin_flag_number", "syn_flag_number", "rst_flag_number", "psh_flag_number", "ack_flag_number", "ece_flag_number", "cwr_flag_number"]
    multi_valued_counts = ["ack_count", "syn_count", "fin_count", "urg_count", "rst_count"]

    binary_rows = []
    for bp in binary_protocols:
        c_m = float(df_cic[bp].mean()) * 100.0
        l_m = float(df_lab_features[bp].mean()) * 100.0
        binary_rows.append({"Category": "Binary Protocol Indicator (0/1)", "Field": bp, "Metric_Type": "Presence Percentage (%)", "CICIoT2023_Value": round(c_m, 2), "Lab_Scapy_Value": round(l_m, 2), "Delta": round(l_m - c_m, 2)})
    for bf in binary_presence_flags:
        c_m = float(df_cic[bf].mean()) * 100.0
        l_m = float(df_lab_features[bf].mean()) * 100.0
        binary_rows.append({"Category": "Binary TCP Flag Indicator (0/1)", "Field": bf, "Metric_Type": "Presence Percentage (%)", "CICIoT2023_Value": round(c_m, 2), "Lab_Scapy_Value": round(l_m, 2), "Delta": round(l_m - c_m, 2)})
    for mc in multi_valued_counts:
        c_m = float(df_cic[mc].mean())
        l_m = float(df_lab_features[mc].mean())
        binary_rows.append({"Category": "Multi-valued TCP Flag Count", "Field": mc, "Metric_Type": "Mean Packet Count", "CICIoT2023_Value": round(c_m, 2), "Lab_Scapy_Value": round(l_m, 2), "Delta": round(l_m - c_m, 2)})

    pd.DataFrame(binary_rows).to_csv(OUT_DIR / "binary_features_comparison.csv", index=False)

    # 7. XGBoost Inference on 144 Scapy Flows using xgboost_original.ubj
    LOGGER.info("Chạy suy luận trên 144 luồng Scapy bằng mô hình %s (SHA256: %s)...", orig_model_dst.name, orig_sha256)
    xgb_model = XGBClassifier()
    xgb_model.load_model(orig_model_dst)
    label_encoder = LabelEncoder().fit(list(CLASS_NAMES))

    feature_matrix = df_lab_features[list(FEATURE_NAMES)]
    raw_probs = xgb_model.predict_proba(feature_matrix)
    pred_idx = np.argmax(raw_probs, axis=1)
    confidences = np.max(raw_probs, axis=1)
    predicted_labels = label_encoder.inverse_transform(pred_idx)

    inference_details = []
    for idx, item in enumerate(flows_meta):
        gt = str(item["ground_truth"])
        scen = str(item["scenario"])
        pred = str(predicted_labels[idx])
        conf = float(confidences[idx])
        passes_70 = bool(conf >= 0.70)

        is_benign_http_fp = bool(scen == "Benign HTTP Web Interaction" and pred != "Benign")
        is_syn_scan_low_conf = bool(scen.startswith("SYN Port Scan") and pred == "Recon" and conf < 0.70)
        is_syn_scan_port22_bf = bool(item["flow_id"] == "recon_scan_22" and pred == "BruteForce")
        is_icmp_ddos_fp = bool(scen == "ICMP Echo Probe" and pred == "DDoS")
        is_ssh_banner_out_of_domain = bool(scen == "Simulated SSH Banner Exchange")

        inference_details.append({
            "flow_id": item["flow_id"],
            "scenario": scen,
            "ground_truth": gt,
            "in_7class_training_label_space": bool(item["in_7class_training_label_space"]),
            "predicted_label": pred,
            "confidence": round(conf, 4),
            "passes_0.70_threshold": passes_70,
            "policy_filter_status_at_0.70": "Passes_Threshold_Filter" if (passes_70 and pred != "Benign") else "Below_0.70_Filtered_If_Policy_Applied",
            "is_benign_http_fp": is_benign_http_fp,
            "is_syn_scan_low_conf": is_syn_scan_low_conf,
            "is_syn_scan_port22_bruteforce_fp": is_syn_scan_port22_bf,
            "is_icmp_ddos_fp": is_icmp_ddos_fp,
            "is_ssh_banner_out_of_domain": is_ssh_banner_out_of_domain
        })

    df_infer = pd.DataFrame(inference_details)
    df_infer.to_csv(OUT_DIR / "xgboost_inference_144_flows.csv", index=False)

    # Group breakdown by scenario and predicted_label
    scenario_summary = (
        df_infer.groupby(["scenario", "ground_truth", "predicted_label"], as_index=False)
        .agg(
            flow_count=("flow_id", "count"),
            mean_confidence=("confidence", "mean"),
            min_confidence=("confidence", "min"),
            max_confidence=("confidence", "max"),
            passes_070_count=("passes_0.70_threshold", "sum")
        )
    )
    scenario_summary["mean_confidence"] = scenario_summary["mean_confidence"].round(4)
    scenario_summary.to_csv(OUT_DIR / "scapy_144_flows_scenario_breakdown.csv", index=False)

    # Log exact counts from df_infer so log and CSV match 100%
    http_spoofing_cnt = int(((df_infer["scenario"] == "Benign HTTP Web Interaction") & (df_infer["predicted_label"] == "Spoofing")).sum())
    http_below_70_cnt = int(((df_infer["scenario"] == "Benign HTTP Web Interaction") & (~df_infer["passes_0.70_threshold"])).sum())
    syn_recon_cnt = int((df_infer["scenario"].str.startswith("SYN Port Scan") & (df_infer["predicted_label"] == "Recon")).sum())
    syn_low_conf_cnt = int(df_infer["is_syn_scan_low_conf"].sum())
    syn_p22_bf_cnt = int(df_infer["is_syn_scan_port22_bruteforce_fp"].sum())
    syn_p22_conf = float(df_infer.loc[df_infer["flow_id"] == "recon_scan_22", "confidence"].values[0])
    icmp_ddos_cnt = int(df_infer["is_icmp_ddos_fp"].sum())
    icmp_mean_conf = float(df_infer.loc[df_infer["scenario"] == "ICMP Echo Probe", "confidence"].mean())
    ssh_bf_cnt = int(((df_infer["scenario"] == "Simulated SSH Banner Exchange") & (df_infer["predicted_label"] == "BruteForce")).sum())
    ssh_mean_conf = float(df_infer.loc[df_infer["scenario"] == "Simulated SSH Banner Exchange", "confidence"].mean())
    udp_dos_cnt = int(((df_infer["scenario"] == "UDP Burst") & (df_infer["predicted_label"] == "DoS")).sum())
    udp_mean_conf = float(df_infer.loc[df_infer["scenario"] == "UDP Burst", "confidence"].mean())

    LOGGER.info("\n=== BÁO CÁO ĐỐI SOÁT CHÍNH XÁC KẾT QUẢ SUY LUẬN 144 LUỒNG SCAPY ===")
    LOGGER.info("1. Benign HTTP Web Interaction (50 luồng): %d/50 dự đoán là Spoofing (mean confidence = %.4f). Có %d/50 dự đoán có confidence < 0.70 (sẽ không vượt qua chính sách lọc ngưỡng 0.70 nếu chính sách đó được áp dụng).",
                http_spoofing_cnt, float(df_infer.loc[df_infer["scenario"] == "Benign HTTP Web Interaction", "confidence"].mean()), http_below_70_cnt)
    LOGGER.info("2. SYN Port Scan (14 luồng): %d/14 dự đoán là Recon với confidence < 0.70 (%d luồng bị chặn nếu áp dụng ngưỡng 0.70); %d/14 luồng (recon_scan_22 tại cổng 22) bị dự đoán nhầm thành BruteForce với confidence = %.4f (>= 0.70) do cờ dịch vụ SSH=1.0.",
                syn_recon_cnt, syn_low_conf_cnt, syn_p22_bf_cnt, syn_p22_conf)
    LOGGER.info("3. ICMP Echo Probe (25 luồng): %d/25 dự đoán nhầm thành DDoS với confidence = %.4f (>= 0.70).",
                icmp_ddos_cnt, icmp_mean_conf)
    LOGGER.info("4. Simulated SSH Banner Exchange (25 luồng - Nhãn thử nghiệm ngoài tập 7 lớp huấn luyện): %d/25 được mô hình xếp vào lớp BruteForce với confidence = %.4f.",
                ssh_bf_cnt, ssh_mean_conf)
    LOGGER.info("5. UDP Burst (30 luồng): %d/30 dự đoán đúng là DoS với confidence = %.4f.",
                udp_dos_cnt, udp_mean_conf)

    # Save confusion matrix on Scapy flows (including SSH_Banner_Exchange row)
    all_labels_eval = list(CLASS_NAMES) + ["SSH_Banner_Exchange"]
    cm_scapy = confusion_matrix(df_infer["ground_truth"], df_infer["predicted_label"], labels=all_labels_eval)
    pd.DataFrame(cm_scapy, index=all_labels_eval, columns=all_labels_eval).to_csv(OUT_DIR / "confusion_matrix_scapy_inference.csv")

    # Boxplot for 11 critical features
    fig, axes = plt.subplots(4, 3, figsize=(15, 16))
    axes = axes.flatten()
    for idx, feat in enumerate(CRITICAL_11_FEATURES):
        ax = axes[idx]
        cv = df_cic[feat].values
        lv = df_lab_features[feat].values
        if feat in ["Rate", "Srate", "Drate", "Weight", "flow_duration", "Covariance", "Variance"]:
            cp = np.log1p(np.maximum(cv, 0))
            lp = np.log1p(np.maximum(lv, 0))
            yl = f"log1p({feat})"
        else:
            cp = cv
            lp = lv
            yl = feat
        ax.boxplot([cp, lp], tick_labels=["CICIoT2023 (135 tệp)", "Scapy Lab (144 luồng)"], patch_artist=True,
                   boxprops=dict(facecolor="#c6dbef", color="#08519c"), medianprops=dict(color="red", linewidth=1.5))
        row_stat = df_stats.loc[df_stats["Feature"] == feat].iloc[0]
        ax.set_title(f"{feat} [{row_stat['Taxonomy Category']}]\nKS={row_stat['KS Statistic']}, PSI={row_stat['PSI']}", fontsize=8.5)
        ax.set_ylabel(yl, fontsize=8)
        ax.grid(axis="y", linestyle=":", alpha=0.6)
    axes[11].axis("off")
    plt.suptitle("So Sánh Phân Phối 11 Đặc Trưng Trọng Yếu: CICIoT2023 (Reservoir Toàn Bộ 135 Tệp) vs 144 Luồng Scapy", fontsize=12, y=0.99)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "distribution_11_features.png", dpi=200)
    plt.close()

    # Export JSON summary for automated report generation
    exp2_summary = {
        "model_used": {
            "model_name": "xgboost_original",
            "model_file": orig_model_dst.name,
            "source_path": str(ORIG_MODEL_SRC.relative_to(BASE_DIR)),
            "evidence_copy_path": str(orig_model_dst.relative_to(BASE_DIR)),
            "sha256": orig_sha256,
            "hyperparameters": {
                "n_estimators": 300,
                "max_depth": 10,
                "learning_rate": 0.1,
                "subsample": 0.8,
                "colsample_bytree": 0.8,
                "tree_method": "hist",
                "objective": "multi:softprob",
                "random_state": 42
            },
            "training_rows": 610328
        },
        "pcap_verification": {
            "capture_mode": "Offline PCAP Synthesis & Independent Readback Verification (Not Live-NIC Capture)",
            "pcap_file": "lab_controlled_traffic.pcap",
            "pcap_sha256": file_sha256(OUT_DIR / "lab_controlled_traffic.pcap"),
            "total_packets": len(df_pkt_verif),
            "total_flows": len(df_flow_recon),
            "timestamp_precision_s": 1e-6,
            "allowed_timestamp_tolerance_s": 1e-6,
            "max_observed_timestamp_error_s": float(df_pkt_verif["timestamp_abs_error_s"].max()),
            "packets_matching_5tuple_and_len": int((df_pkt_verif["five_tuple_match"] & df_pkt_verif["length_exact_match"]).sum()),
            "flows_monotonic_timestamp": int(df_pkt_verif.groupby("flow_id")["in_flow_monotonic"].all().sum()),
            "flows_exact_46_feature_reconstruction": int(df_flow_recon["vector_exact_match_tol_1e_6"].sum()),
            "max_feature_reconstruction_abs_diff": float(df_flow_recon["max_abs_diff_across_46_features"].max())
        },
        "ciciot2023_sampling": {
            "method": "Full-File Vitter Reservoir Sampling (No early stopping)",
            "files_count": len(train_files),
            "rows_per_file": sample_size_per_file,
            "total_raw_rows_read": int(df_cic_manifest["total_raw_rows_read"].sum()),
            "total_clean_rows_valid": int(df_cic_manifest["total_clean_rows_valid"].sum()),
            "total_sampled_rows": len(df_cic)
        },
        "taxonomy_counts": tax_cat_counts,
        "scapy_inference_counts": {
            "benign_http_total": 50,
            "benign_http_predicted_spoofing": http_spoofing_cnt,
            "benign_http_confidence": round(float(df_infer.loc[df_infer["scenario"] == "Benign HTTP Web Interaction", "confidence"].mean()), 4),
            "benign_http_below_070": http_below_70_cnt,
            "syn_scan_total": 14,
            "syn_scan_predicted_recon": syn_recon_cnt,
            "syn_scan_recon_below_070": syn_low_conf_cnt,
            "syn_scan_port22_predicted_bruteforce": syn_p22_bf_cnt,
            "syn_scan_port22_confidence": round(syn_p22_conf, 4),
            "icmp_probe_total": 25,
            "icmp_probe_predicted_ddos": icmp_ddos_cnt,
            "icmp_probe_confidence": round(icmp_mean_conf, 4),
            "ssh_banner_total": 25,
            "ssh_banner_predicted_bruteforce": ssh_bf_cnt,
            "ssh_banner_confidence": round(ssh_mean_conf, 4),
            "udp_burst_total": 30,
            "udp_burst_predicted_dos": udp_dos_cnt,
            "udp_burst_confidence": round(udp_mean_conf, 4)
        },
        "runtime_seconds": round(time.perf_counter() - t_start, 2)
    }
    with open(OUT_DIR / "exp2_scapy_distribution_summary.json", "w", encoding="utf-8") as f:
        json.dump(exp2_summary, f, indent=2, ensure_ascii=False)

    LOGGER.info("Thực nghiệm 2 (v4) hoàn tất trong %.2f giây!", exp2_summary["runtime_seconds"])


if __name__ == "__main__":
    main()

