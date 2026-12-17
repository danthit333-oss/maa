"""
Experiment 2 (v5):
1. Fix 25 ICMP flows to have 25 distinct 5-tuples (source IPs 10.0.0.70..10.0.0.94) so all 144 flows have unique canonical keys.
2. Independent PCAP readback via rdpcap grouped strictly by FlowTable.canonical_key(obs) without using flow_id metadata.
3. Fix make_obs_from_scapy_pkt: include full Ethernet II framing, compute exact layer-by-layer header lengths (eth + ip + transport == packet_length - payload_length <= packet_length), and inspect actual packet layers for is_ipv and is_llc (no hardcoding).
4. Fix service indicators: ensure UDP Burst does not trigger HTTP=1.0, and conduct an experimental audit comparing MAA's Port-Only Heuristic vs Protocol- & Payload-Aware Service Detection.
5. Reconcile 46-Feature Taxonomy (explaining 27/8/9/2 -> 22/8/14/2 via 5 TCP flag count features) and separate Implementation Verification from Upstream Source Equivalence.
6. File-Stratified Reservoir Sampling across 135 train files with both Unweighted and Horvitz-Thompson File-Size Weighted (w_i = N_i / k_i) statistics, plus full mathematical specification of PSI.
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

from scapy.all import Ether, IP, IPv6, TCP, UDP, ICMP, Raw, rdpcap, wrpcap
from scapy.layers.l2 import LLC
from ids_bridge.features import FEATURE_NAMES
from ids_bridge.flow_features import FlowAccumulator, FlowTable, PacketObservation
from src.data.cleaner import prepare_labeled_chunk
from src.data.labels import CLASS_NAMES
from src.data.loader import discover_csv_files, read_csv_chunks, split_files

OUT_DIR = BASE_DIR / "thesis_additional_evidence" / "xgboost_teacher_feedback_v5"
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
LOGGER = logging.getLogger("exp2_v5")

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


def weighted_quantile(values: np.ndarray, quantiles: list[float], sample_weight: np.ndarray) -> np.ndarray:
    """Compute weighted percentiles using Horvitz-Thompson inverse-probability weights."""
    values = np.asarray(values, dtype=np.float64)
    sample_weight = np.asarray(sample_weight, dtype=np.float64)
    sorter = np.argsort(values)
    v_sorted = values[sorter]
    w_sorted = sample_weight[sorter]
    cum_w = np.cumsum(w_sorted) - 0.5 * w_sorted
    cum_w /= np.sum(w_sorted)
    return np.interp(quantiles, cum_w, v_sorted)


def build_feature_taxonomy_46() -> tuple[pd.DataFrame, pd.DataFrame]:
    """
    Build strict 46-feature taxonomy separating:
    - implementation_status: Verified formula in MAA code (ids_bridge/flow_features.py)
    - source_equivalence_status: Relationship to CICIoT2023 (Direct definition, Mathematical statistic, Window-to-Flow approximation, or Unverified upstream formula)
    Also build reconciliation table explaining V3 (27/8/9/2) -> V4/V5 (22/8/14/2).
    """
    rows = [
        (1, "flow_duration", "Transformed", "Window packet span duration in CICIoT2023 DPKT extractor", "duration = max(self.last_seen - self.timestamps[0], 0.0)", "IMPLEMENTATION_VERIFIED", "TRANSFORMED_TIME_SPAN", "ids_bridge/flow_features.py#L149,L172", "Elapsed flow time in seconds between first and last packet; distinct from Duration (pos 4, TTL)."),
        (2, "Header_Length", "Approximated", "Header length aggregation in CICIoT2023 fixed packet window", "self.header_total (cumulative sum of packet header_length in flow)", "IMPLEMENTATION_VERIFIED", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L119,L173; live_sensor.py#L148", "Accumulated over 5-tuple flow lifetime rather than fixed packet window."),
        (3, "Protocol_Type", "Direct", "IP protocol number (normalized from 'Protocol Type')", "float(self.first.protocol_number)", "IMPLEMENTATION_VERIFIED", "DIRECT_PROTOCOL_DEFINITION", "ids_bridge/flow_features.py#L174; src/data/cleaner.py#L20", "Normalized column name 'Protocol_Type'; TCP=6.0, UDP=17.0, ICMP=1.0."),
        (4, "Duration", "Unverified", "Described as Time-to-Live (TTL) in Neto et al. (2023) without upstream DPKT code in repo", "_mean(self.ttl_values)", "IMPLEMENTATION_VERIFIED", "UNVERIFIED_UPSTREAM_FORMULA", "ids_bridge/flow_features.py#L175", "Distinct from flow_duration (pos 1). Kept UNVERIFIED_UPSTREAM_FORMULA because original CICIoT2023 DPKT aggregation rule for TTL is not in repo."),
        (5, "Rate", "Approximated", "Overall packet transmission rate in CICIoT2023 window", "min(packet_count / max(duration, 1e-6), 8_388_608.0)", "IMPLEMENTATION_VERIFIED", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L150-L152,L176", "Flow-level packet rate bounded at 2^23 with safe_duration floor 1e-6 s."),
        (6, "Srate", "Approximated", "Outbound/source packet rate in CICIoT2023 window", "min(self.forward_packets / max(duration, 1e-6), 8_388_608.0)", "IMPLEMENTATION_VERIFIED", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L153,L177", "Forward packets per second over flow duration."),
        (7, "Drate", "Approximated", "Inbound/destination packet rate in CICIoT2023 window", "min(self.reverse_packets / max(duration, 1e-6), 8_388_608.0)", "IMPLEMENTATION_VERIFIED", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L154,L178", "Reverse packets per second; 99.99% zero in CICIoT2023 due to unidirectional windowing vs bidirectional FlowAccumulator."),
        (8, "fin_flag_number", "Direct", "FIN flag binary indicator in CICIoT2023", "float(flags['F'] > 0)", "IMPLEMENTATION_VERIFIED", "DIRECT_PROTOCOL_DEFINITION", "ids_bridge/flow_features.py#L179", "Binary presence indicator (0.0 or 1.0) for TCP FIN flag."),
        (9, "syn_flag_number", "Direct", "SYN flag binary indicator in CICIoT2023", "float(flags['S'] > 0)", "IMPLEMENTATION_VERIFIED", "DIRECT_PROTOCOL_DEFINITION", "ids_bridge/flow_features.py#L180", "Binary presence indicator (0.0 or 1.0) for TCP SYN flag."),
        (10, "rst_flag_number", "Direct", "RST flag binary indicator in CICIoT2023", "float(flags['R'] > 0)", "IMPLEMENTATION_VERIFIED", "DIRECT_PROTOCOL_DEFINITION", "ids_bridge/flow_features.py#L181", "Binary presence indicator (0.0 or 1.0) for TCP RST flag."),
        (11, "psh_flag_number", "Direct", "PSH flag binary indicator in CICIoT2023", "float(flags['P'] > 0)", "IMPLEMENTATION_VERIFIED", "DIRECT_PROTOCOL_DEFINITION", "ids_bridge/flow_features.py#L182", "Binary presence indicator (0.0 or 1.0) for TCP PSH flag."),
        (12, "ack_flag_number", "Direct", "ACK flag binary indicator in CICIoT2023", "float(flags['A'] > 0)", "IMPLEMENTATION_VERIFIED", "DIRECT_PROTOCOL_DEFINITION", "ids_bridge/flow_features.py#L183", "Binary presence indicator (0.0 or 1.0) for TCP ACK flag."),
        (13, "ece_flag_number", "Direct", "ECE flag binary indicator in CICIoT2023", "float(flags['E'] > 0)", "IMPLEMENTATION_VERIFIED", "DIRECT_PROTOCOL_DEFINITION", "ids_bridge/flow_features.py#L184", "Binary presence indicator (0.0 or 1.0) for TCP ECE flag."),
        (14, "cwr_flag_number", "Direct", "CWR flag binary indicator in CICIoT2023", "float(flags['C'] > 0)", "IMPLEMENTATION_VERIFIED", "DIRECT_PROTOCOL_DEFINITION", "ids_bridge/flow_features.py#L185", "Binary presence indicator (0.0 or 1.0) for TCP CWR flag."),
        (15, "ack_count", "Approximated", "Count of packets with ACK flag in CICIoT2023 fixed packet window", "float(flags['A'])", "IMPLEMENTATION_VERIFIED", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L186", "Reclassified from Direct (V3) to Approximated (V4/V5): cumulative count over flow lifetime vs fixed packet window."),
        (16, "syn_count", "Approximated", "Count of packets with SYN flag in CICIoT2023 fixed packet window", "float(flags['S'])", "IMPLEMENTATION_VERIFIED", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L187", "Reclassified from Direct (V3) to Approximated (V4/V5): cumulative count over flow lifetime vs fixed packet window."),
        (17, "fin_count", "Approximated", "Count of packets with FIN flag in CICIoT2023 fixed packet window", "float(flags['F'])", "IMPLEMENTATION_VERIFIED", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L188", "Reclassified from Direct (V3) to Approximated (V4/V5): cumulative count over flow lifetime vs fixed packet window."),
        (18, "urg_count", "Approximated", "Count of packets with URG flag in CICIoT2023 fixed packet window", "float(flags['U'])", "IMPLEMENTATION_VERIFIED", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L189", "Reclassified from Direct (V3) to Approximated (V4/V5): cumulative count over flow lifetime vs fixed packet window."),
        (19, "rst_count", "Approximated", "Count of packets with RST flag in CICIoT2023 fixed packet window", "float(flags['R'])", "IMPLEMENTATION_VERIFIED", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L190", "Reclassified from Direct (V3) to Approximated (V4/V5): cumulative count over flow lifetime vs fixed packet window."),
        (20, "HTTP", "Direct", "Application layer HTTP indicator", "float('HTTP' in self.services) via port-based heuristic {80, 8080, 8000, 8888}", "IMPLEMENTATION_VERIFIED", "PORT_BASED_HEURISTIC_DIRECT", "ids_bridge/flow_features.py#L22,L191", "Port-based heuristic in MAA (does not inspect L4 protocol or L7 payload)."),
        (21, "HTTPS", "Direct", "Application layer HTTPS indicator", "float('HTTPS' in self.services) via port-based heuristic {443, 8443}", "IMPLEMENTATION_VERIFIED", "PORT_BASED_HEURISTIC_DIRECT", "ids_bridge/flow_features.py#L23,L192", "Port-based heuristic in MAA (triggered even on 3-packet SYN scan to port 443)."),
        (22, "DNS", "Direct", "Application layer DNS indicator", "float('DNS' in self.services) via port-based heuristic {53}", "IMPLEMENTATION_VERIFIED", "PORT_BASED_HEURISTIC_DIRECT", "ids_bridge/flow_features.py#L24,L193", "Port-based binary service indicator (0.0 or 1.0)."),
        (23, "Telnet", "Direct", "Application layer Telnet indicator", "float('Telnet' in self.services) via port-based heuristic {23}", "IMPLEMENTATION_VERIFIED", "PORT_BASED_HEURISTIC_DIRECT", "ids_bridge/flow_features.py#L25,L194", "Port-based binary service indicator (0.0 or 1.0)."),
        (24, "SMTP", "Direct", "Application layer SMTP indicator", "float('SMTP' in self.services) via port-based heuristic {25, 465, 587}", "IMPLEMENTATION_VERIFIED", "PORT_BASED_HEURISTIC_DIRECT", "ids_bridge/flow_features.py#L26,L195", "Port-based binary service indicator (0.0 or 1.0)."),
        (25, "SSH", "Direct", "Application layer SSH indicator", "float('SSH' in self.services) via port-based heuristic {22, 2222}", "IMPLEMENTATION_VERIFIED", "PORT_BASED_HEURISTIC_DIRECT", "ids_bridge/flow_features.py#L27,L196", "Port-based binary service indicator (0.0 or 1.0); triggers BruteForce shortcut on port 22 SYN scan."),
        (26, "IRC", "Direct", "Application layer IRC indicator", "float('IRC' in self.services) via port-based heuristic {194, 6660..6669, 6697}", "IMPLEMENTATION_VERIFIED", "PORT_BASED_HEURISTIC_DIRECT", "ids_bridge/flow_features.py#L28,L197", "Port-based binary service indicator (0.0 or 1.0)."),
        (27, "TCP", "Direct", "Transport layer TCP indicator", "float(protocol == 'TCP')", "IMPLEMENTATION_VERIFIED", "DIRECT_PROTOCOL_DEFINITION", "ids_bridge/flow_features.py#L198", "Binary transport protocol indicator (0.0 or 1.0)."),
        (28, "UDP", "Direct", "Transport layer UDP indicator", "float(protocol == 'UDP')", "IMPLEMENTATION_VERIFIED", "DIRECT_PROTOCOL_DEFINITION", "ids_bridge/flow_features.py#L199", "Binary transport protocol indicator (0.0 or 1.0)."),
        (29, "DHCP", "Direct", "Application layer DHCP indicator", "float('DHCP' in self.services) via port-based heuristic {67, 68}", "IMPLEMENTATION_VERIFIED", "PORT_BASED_HEURISTIC_DIRECT", "ids_bridge/flow_features.py#L29,L200", "Port-based binary service indicator (0.0 or 1.0)."),
        (30, "ARP", "Direct", "Link/network layer ARP indicator", "float(protocol == 'ARP')", "IMPLEMENTATION_VERIFIED", "DIRECT_PROTOCOL_DEFINITION", "ids_bridge/flow_features.py#L201", "Binary protocol indicator (0.0 or 1.0)."),
        (31, "ICMP", "Direct", "Network layer ICMP indicator", "float(protocol in {'ICMP', 'ICMPV6'})", "IMPLEMENTATION_VERIFIED", "DIRECT_PROTOCOL_DEFINITION", "ids_bridge/flow_features.py#L202", "Binary protocol indicator (0.0 or 1.0)."),
        (32, "IPv", "Direct", "Network layer IPv4/IPv6 indicator", "float(self.first.is_ipv) via (IP in pkt or IPv6 in pkt)", "IMPLEMENTATION_VERIFIED", "DIRECT_PROTOCOL_DEFINITION", "ids_bridge/flow_features.py#L203; live_sensor.py#L164", "Binary network layer indicator (0.0 or 1.0)."),
        (33, "LLC", "Direct", "Data link IEEE 802.2 LLC indicator", "float(self.first.is_llc) (live_sensor.py#L165 hardcodes True; V5 inspects LLC in pkt)", "IMPLEMENTATION_VERIFIED", "DIRECT_PROTOCOL_DEFINITION", "ids_bridge/flow_features.py#L204; live_sensor.py#L165", "Standard Ethernet II frames have LLC=0.0; live_sensor.py hardcodes True (1.0). V5 audits both."),
        (34, "Tot_sum", "Approximated", "Sum of packet lengths in CICIoT2023 window (normalized from 'Tot sum')", "float(sum(self.packet_lengths))", "IMPLEMENTATION_VERIFIED", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L205; src/data/cleaner.py#L20", "Normalized column name 'Tot_sum'; cumulative byte sum over flow, distinct from Tot_size (pos 39)."),
        (35, "Min", "Transformed", "Minimum packet length in window", "min(self.packet_lengths, default=0.0)", "IMPLEMENTATION_VERIFIED", "TRANSFORMED_SUMMARY_STATISTIC", "ids_bridge/flow_features.py#L155,L206", "Minimum observed packet length in flow."),
        (36, "Max", "Transformed", "Maximum packet length in window", "max(self.packet_lengths, default=0.0)", "IMPLEMENTATION_VERIFIED", "TRANSFORMED_SUMMARY_STATISTIC", "ids_bridge/flow_features.py#L156,L207", "Maximum observed packet length in flow."),
        (37, "AVG", "Transformed", "Average packet length in window", "_mean(self.packet_lengths)", "IMPLEMENTATION_VERIFIED", "TRANSFORMED_SUMMARY_STATISTIC", "ids_bridge/flow_features.py#L157,L208", "Arithmetic mean of packet lengths in flow."),
        (38, "Std", "Transformed", "Standard deviation of packet lengths in window", "_population_std(self.packet_lengths)", "IMPLEMENTATION_VERIFIED", "TRANSFORMED_SUMMARY_STATISTIC", "ids_bridge/flow_features.py#L158,L209", "Population standard deviation (pstdev) of packet lengths."),
        (39, "Tot_size", "Unverified", "Field 'Tot size' in CICIoT2023 CSVs (empirically matches average packet size rather than total byte sum)", "average = _mean(self.packet_lengths)", "IMPLEMENTATION_VERIFIED", "UNVERIFIED_UPSTREAM_FORMULA", "ids_bridge/flow_features.py#L210-L211; src/data/cleaner.py#L20", "Normalized column name 'Tot_size'; distinct from Tot_sum (pos 34). Kept UNVERIFIED_UPSTREAM_FORMULA due to semantic discrepancy in CICIoT2023 naming."),
        (40, "IAT", "Transformed", "Mean inter-arrival time in CICIoT2023 window", "_mean([max((later - earlier) * 1_000_000.0, 0.0) for earlier, later in zip(timestamps, timestamps[1:])])", "IMPLEMENTATION_VERIFIED", "TRANSFORMED_UNIT_CONVERSION", "ids_bridge/flow_features.py#L159-L163,L212", "Expressed in microseconds."),
        (41, "Number", "Approximated", "Number of packets in CICIoT2023 window", "float(packet_count)", "IMPLEMENTATION_VERIFIED", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L213", "Total packet count accumulated in flow vs fixed window size."),
        (42, "Magnitue", "Transformed", "Magnitude of packet lengths (spelled 'Magnitue' in CICIoT2023)", "math.sqrt(max(average + average, 0.0))", "IMPLEMENTATION_VERIFIED", "TRANSFORMED_SUMMARY_STATISTIC", "ids_bridge/flow_features.py#L214", "Preserves exact CICIoT2023 column spelling 'Magnitue'."),
        (43, "Radius", "Transformed", "Radius of packet length variance in CICIoT2023", "math.sqrt(2.0) * deviation", "IMPLEMENTATION_VERIFIED", "TRANSFORMED_SUMMARY_STATISTIC", "ids_bridge/flow_features.py#L215", "Derived directly from population standard deviation."),
        (44, "Covariance", "Approximated", "Covariance feature in CICIoT2023 window", "_covariance(self.packet_lengths[1:], inter_arrivals)", "IMPLEMENTATION_VERIFIED", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L60-L68,L164-L165,L216", "Approximated as covariance between subsequent packet lengths and inter-arrival times."),
        (45, "Variance", "Approximated", "Variance ratio in CICIoT2023 window", "min((deviation / average) ** 2, 1.0) if average > 0 else 0.0", "IMPLEMENTATION_VERIFIED", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L166-L168,L217", "Normalized squared coefficient of variation bounded at 1.0."),
        (46, "Weight", "Approximated", "Weight of incoming and outgoing packet counts in CICIoT2023", "float(packet_count * max(self.forward_packets, self.reverse_packets))", "IMPLEMENTATION_VERIFIED", "APPROXIMATED_WINDOW_TO_FLOW", "ids_bridge/flow_features.py#L218-L219", "Modified product preserving non-zero weight for unidirectional floods.")
    ]
    df_tax = pd.DataFrame(rows, columns=[
        "feature_position",
        "feature_name",
        "category",
        "source_formula",
        "implementation_formula",
        "implementation_status",
        "source_equivalence_status",
        "source_evidence",
        "notes"
    ])
    df_tax = df_tax[[
        "feature_name",
        "feature_position",
        "category",
        "source_formula",
        "implementation_formula",
        "implementation_status",
        "source_equivalence_status",
        "source_evidence",
        "notes"
    ]]
    assert len(df_tax) == 46
    assert tuple(df_tax["feature_name"]) == FEATURE_NAMES
    assert len(set(df_tax["feature_name"])) == 46

    reconcil_rows = [
        {
            "Category": "Direct",
            "V3_Count": 27,
            "V4_V5_Count": 22,
            "Delta": -5,
            "Features_Changed": "ack_count, syn_count, fin_count, urg_count, rst_count (positions 15..19)",
            "Technical_Justification": "In V3, the 5 multi-valued TCP flag packet counters (*_count) were grouped with the 7 binary TCP flag presence indicators (*_flag_number) under Direct (27). However, while binary presence indicators (0 or 1) are invariant definitions, multi-valued packet counts depend on the aggregation window: CICIoT2023 counts flags within a fixed packet window, whereas FlowAccumulator accumulates counts across the full bidirectional 5-tuple flow lifetime. Hence they were reclassified to Approximated in V4/V5 (27 - 5 = 22 Direct)."
        },
        {
            "Category": "Transformed",
            "V3_Count": 8,
            "V4_V5_Count": 8,
            "Delta": 0,
            "Features_Changed": "None (flow_duration, Min, Max, AVG, Std, IAT, Magnitue, Radius)",
            "Technical_Justification": "Unchanged across V3, V4, and V5: summary statistics and unit conversions with explicit mathematical formulas."
        },
        {
            "Category": "Approximated",
            "V3_Count": 9,
            "V4_V5_Count": 14,
            "Delta": +5,
            "Features_Changed": "+5 features added: ack_count, syn_count, fin_count, urg_count, rst_count (joining Header_Length, Rate, Srate, Drate, Tot_sum, Number, Covariance, Variance, Weight)",
            "Technical_Justification": "Increased from 9 to 14 by incorporating the 5 cumulative TCP flag count features (*_count) whose values scale with flow packet count rather than a fixed-size packet window."
        },
        {
            "Category": "Unverified",
            "V3_Count": 2,
            "V4_V5_Count": 2,
            "Delta": 0,
            "Features_Changed": "None (Duration [pos 4], Tot_size [pos 39])",
            "Technical_Justification": "Unchanged across V3, V4, and V5: kept as Unverified upstream equivalence because Neto et al. (2023) DPKT source code is not included in the repository to verify why Duration represents TTL and Tot_size behaves as mean packet size."
        }
    ]
    df_reconcil = pd.DataFrame(reconcil_rows)
    return df_tax, df_reconcil


class FileReservoirSampler:
    """File-Stratified Vitter's Algorithm R Reservoir Sampling over 100% of rows in a single CSV file."""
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


def inspect_packet_layers(pkt) -> dict[str, int | bool]:
    """
    Decompose actual packet lengths at Ethernet (L2), IP (L3), Transport (L4), and Payload (L7)
    without any hardcoded constants, matching live_sensor.py's header_length = packet_length - payload_length.
    """
    pkt_total_len = int(len(pkt))
    payload_bytes = bytes(pkt[Raw].load) if Raw in pkt else b""
    payload_len = len(payload_bytes)

    eth_header_len = 14 if Ether in pkt else 0
    if IP in pkt:
        ip_header_len = int(pkt[IP].ihl * 4) if getattr(pkt[IP], "ihl", None) else 20
    elif IPv6 in pkt:
        ip_header_len = 40
    else:
        ip_header_len = 0

    if TCP in pkt:
        transport_header_len = int(pkt[TCP].dataofs * 4) if getattr(pkt[TCP], "dataofs", None) else 20
    elif UDP in pkt:
        transport_header_len = 8
    elif ICMP in pkt:
        transport_header_len = 8
    else:
        transport_header_len = 0

    computed_header_len = eth_header_len + ip_header_len + transport_header_len
    live_sensor_header_len = max(pkt_total_len - payload_len, 0)
    assert computed_header_len == live_sensor_header_len, (
        f"Header mismatch: L2+L3+L4={computed_header_len} vs pkt_len-payload={live_sensor_header_len}"
    )
    assert computed_header_len <= pkt_total_len, (
        f"Invalid header_length {computed_header_len} > packet_length {pkt_total_len}"
    )

    is_ipv_actual = bool((IP in pkt) or (IPv6 in pkt))
    is_llc_actual = bool(LLC in pkt)

    return {
        "packet_length": pkt_total_len,
        "eth_header_len": eth_header_len,
        "ip_header_len": ip_header_len,
        "transport_header_len": transport_header_len,
        "header_length": computed_header_len,
        "payload_length": payload_len,
        "header_plus_payload_equals_total": bool(computed_header_len + payload_len == pkt_total_len),
        "header_le_packet_length": bool(computed_header_len <= pkt_total_len),
        "is_ipv_actual": is_ipv_actual,
        "is_llc_actual": is_llc_actual,
    }


def make_obs_from_scapy_pkt(pkt, explicit_ts: float | None = None, emulate_live_sensor_llc: bool = False) -> PacketObservation:
    """
    Construct PacketObservation from actual Scapy packet header fields and lengths.
    - No hardcoded 54/42/34 constants: computes exact header_length from packet layers.
    - Checks (IP in pkt or IPv6 in pkt) for is_ipv, and (LLC in pkt) for is_llc unless emulate_live_sensor_llc=True.
    """
    ts = float(explicit_ts) if explicit_ts is not None else float(pkt.time)
    layer_info = inspect_packet_layers(pkt)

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

    return PacketObservation(
        timestamp=ts,
        source_ip=src,
        destination_ip=dst,
        source_port=sport,
        destination_port=dport,
        protocol=proto,
        protocol_number=proto_num,
        packet_length=int(layer_info["packet_length"]),
        header_length=int(layer_info["header_length"]),
        ttl=ttl,
        tcp_flags=frozenset(flags),
        is_ipv=bool(layer_info["is_ipv_actual"]),
        is_llc=True if emulate_live_sensor_llc else bool(layer_info["is_llc_actual"]),
    )


def compute_protocol_and_payload_aware_services(pkts: list) -> dict[str, float]:
    """
    Protocol- and L7-payload-aware service indicator calculation:
    - HTTP, HTTPS, SSH, Telnet, SMTP, IRC require protocol == TCP AND actual L7 payload bytes > 0
      (so a 3-packet SYN/SYN-ACK/RST scan or UDP packet never falsely activates TCP application indicators).
    - DHCP requires protocol == UDP and port in {67, 68}.
    - DNS allows TCP or UDP on port 53 with payload > 0.
    """
    services_found: set[str] = set()
    tcp_service_ports = {
        "HTTP": {80, 8080, 8000, 8888},
        "HTTPS": {443, 8443},
        "Telnet": {23},
        "SMTP": {25, 465, 587},
        "SSH": {22, 2222},
        "IRC": {194, *range(6660, 6670), 6697},
    }
    for p in pkts:
        payload_len = len(bytes(p[Raw].load)) if Raw in p else 0
        if TCP in p:
            ports = {int(p[TCP].sport), int(p[TCP].dport)}
            if payload_len > 0:
                for s_name, s_ports in tcp_service_ports.items():
                    if ports & s_ports:
                        services_found.add(s_name)
                if ports & {53}:
                    services_found.add("DNS")
        elif UDP in p:
            ports = {int(p[UDP].sport), int(p[UDP].dport)}
            if ports & {67, 68}:
                services_found.add("DHCP")
            if ports & {53} and payload_len > 0:
                services_found.add("DNS")

    return {
        s: float(s in services_found)
        for s in ["HTTP", "HTTPS", "DNS", "Telnet", "SMTP", "SSH", "IRC", "DHCP"]
    }


def generate_and_verify_pcap(xgb_model: XGBClassifier, label_encoder: LabelEncoder):
    LOGGER.info("Sinh 144 luồng mạng Scapy có khung Ethernet II chuẩn và 144 khóa 5-tuple (canonical_key) phân biệt...")
    packets_to_save = []
    packet_expected_meta = []
    flows_initial = []
    base_time = 1700000000.0
    global_pkt_idx = 0

    clt_mac = "00:11:22:33:44:55"
    srv_mac = "aa:bb:cc:dd:ee:ff"

    def record_flow(flow_id: str, scenario: str, ground_truth: str, is_in_7class: bool, raw_pkts: list, t_start: float, dt_step: float):
        nonlocal global_pkt_idx
        flow_acc = None
        flow_acc_live_llc = None
        built_pkts_in_flow = []
        canonical_keys_in_flow = set()

        for step, pkt_spec in enumerate(raw_pkts):
            # Materialize full Ethernet II frame so all L2/L3/L4 headers and checksums are finalized
            built_pkt = Ether(bytes(pkt_spec))
            pkt_time = round(t_start + step * dt_step, 6)
            built_pkt.time = pkt_time
            built_pkts_in_flow.append(built_pkt)

            obs = make_obs_from_scapy_pkt(built_pkt, explicit_ts=pkt_time, emulate_live_sensor_llc=False)
            obs_live_llc = make_obs_from_scapy_pkt(built_pkt, explicit_ts=pkt_time, emulate_live_sensor_llc=True)
            layer_decomp = inspect_packet_layers(built_pkt)

            ckey = FlowTable.canonical_key(obs)
            canonical_keys_in_flow.add(ckey)

            if flow_acc is None:
                flow_acc = FlowAccumulator(obs)
                flow_acc_live_llc = FlowAccumulator(obs_live_llc)
            else:
                flow_acc.add(obs)
                flow_acc_live_llc.add(obs_live_llc)

            packets_to_save.append(built_pkt)
            packet_expected_meta.append({
                "packet_index": global_pkt_idx,
                "expected_flow_id": flow_id,
                "expected_canonical_key": str(ckey),
                "scenario": scenario,
                "step_in_flow": step,
                "orig_timestamp": pkt_time,
                "orig_packet_length": int(layer_decomp["packet_length"]),
                "orig_eth_header_len": int(layer_decomp["eth_header_len"]),
                "orig_ip_header_len": int(layer_decomp["ip_header_len"]),
                "orig_transport_header_len": int(layer_decomp["transport_header_len"]),
                "orig_header_length": int(layer_decomp["header_length"]),
                "orig_payload_length": int(layer_decomp["payload_length"]),
                "orig_src_ip": obs.source_ip,
                "orig_dst_ip": obs.destination_ip,
                "orig_src_port": obs.source_port,
                "orig_dst_port": obs.destination_port,
                "orig_protocol": obs.protocol,
                "orig_is_ipv": obs.is_ipv,
                "orig_is_llc": obs.is_llc,
            })
            global_pkt_idx += 1

        assert len(canonical_keys_in_flow) == 1, f"Flow {flow_id} spanned multiple canonical keys: {canonical_keys_in_flow}"
        only_ckey = next(iter(canonical_keys_in_flow))

        flows_initial.append({
            "flow_id": flow_id,
            "canonical_key": only_ckey,
            "canonical_key_str": str(only_ckey),
            "scenario": scenario,
            "ground_truth": ground_truth,
            "in_7class_training_label_space": is_in_7class,
            "packet_count": len(raw_pkts),
            "t_start": round(t_start, 6),
            "t_end": round(t_start + (len(raw_pkts) - 1) * dt_step, 6),
            "initial_features": flow_acc.feature_map(),
            "live_sensor_llc_features": flow_acc_live_llc.feature_map(),
            "protocol_aware_services": compute_protocol_and_payload_aware_services(built_pkts_in_flow),
        })

    # 1. Benign HTTP Web Interaction (50 flows, 7 pkts/flow)
    for i in range(50):
        c_ip = f"192.168.1.{10 + (i % 20)}"
        s_ip = "192.168.1.100"
        c_port = 40000 + i
        s_port = 80
        t0 = base_time + i * 2.5
        raw_pkts = [
            Ether(src=clt_mac, dst=srv_mac)/IP(src=c_ip, dst=s_ip, ttl=64)/TCP(sport=c_port, dport=s_port, flags="S"),
            Ether(src=srv_mac, dst=clt_mac)/IP(src=s_ip, dst=c_ip, ttl=64)/TCP(sport=s_port, dport=c_port, flags="SA"),
            Ether(src=clt_mac, dst=srv_mac)/IP(src=c_ip, dst=s_ip, ttl=64)/TCP(sport=c_port, dport=s_port, flags="A"),
            Ether(src=clt_mac, dst=srv_mac)/IP(src=c_ip, dst=s_ip, ttl=64)/TCP(sport=c_port, dport=s_port, flags="PA")/Raw(b"GET /index.html HTTP/1.1\r\nHost: test\r\n\r\n"),
            Ether(src=srv_mac, dst=clt_mac)/IP(src=s_ip, dst=c_ip, ttl=64)/TCP(sport=s_port, dport=c_port, flags="PA")/Raw(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + b"Z"*100),
            Ether(src=clt_mac, dst=srv_mac)/IP(src=c_ip, dst=s_ip, ttl=64)/TCP(sport=c_port, dport=s_port, flags="FA"),
            Ether(src=srv_mac, dst=clt_mac)/IP(src=s_ip, dst=c_ip, ttl=64)/TCP(sport=s_port, dport=c_port, flags="FA"),
        ]
        record_flow(f"benign_http_{i+1:02d}", "Benign HTTP Web Interaction", "Benign", True, raw_pkts, t0, 0.015)

    # 2. Reconnaissance SYN Port Scan (14 flows, 3 pkts/flow)
    for p_idx, port in enumerate([21, 22, 23, 80, 110, 143, 443, 3306, 5432, 6379, 8080, 8180, 8090, 9200]):
        t0 = base_time + 200.0 + p_idx * 0.2
        att_ip = "10.0.0.55"
        tgt_ip = "192.168.1.100"
        raw_pkts = [
            Ether(src=clt_mac, dst=srv_mac)/IP(src=att_ip, dst=tgt_ip, ttl=52)/TCP(sport=51234, dport=port, flags="S"),
            Ether(src=srv_mac, dst=clt_mac)/IP(src=tgt_ip, dst=att_ip, ttl=64)/TCP(sport=port, dport=51234, flags="SA"),
            Ether(src=clt_mac, dst=srv_mac)/IP(src=att_ip, dst=tgt_ip, ttl=52)/TCP(sport=51234, dport=port, flags="R")
        ]
        record_flow(f"recon_scan_{port}", f"SYN Port Scan port {port}", "Recon", True, raw_pkts, t0, 0.005)

    # 3. UDP Burst (30 flows, 40 pkts/flow)
    # Using non-HTTP UDP destination port 12345 so UDP traffic never falsely triggers HTTP=1.0
    for f_idx in range(30):
        t0 = base_time + 400.0 + f_idx * 1.0
        src_ip = f"172.16.{f_idx % 5}.{10 + f_idx}"
        tgt_ip = "192.168.1.100"
        src_port = 50000 + f_idx
        dst_port = 12345
        raw_pkts = [
            Ether(src=clt_mac, dst=srv_mac)/IP(src=src_ip, dst=tgt_ip, ttl=128)/UDP(sport=src_port, dport=dst_port)/Raw(b"UDP_FLOOD_BURST_" + b"A"*50)
            for _ in range(40)
        ]
        record_flow(f"dos_udp_burst_{f_idx+1:02d}", "UDP Burst", "DoS", True, raw_pkts, t0, 0.0005)

    # 4. ICMP Echo Probe (25 flows, 2 pkts/flow)
    # Fixed in V5: Each ICMP flow uses a distinct source IP (10.0.0.70 .. 10.0.0.94) so all 25 flows have unique 5-tuples!
    for ping_id in range(25):
        t0 = base_time + 500.0 + ping_id * 0.5
        probe_src_ip = f"10.0.0.{70 + ping_id}"
        probe_dst_ip = "192.168.1.100"
        raw_pkts = [
            Ether(src=clt_mac, dst=srv_mac)/IP(src=probe_src_ip, dst=probe_dst_ip, ttl=64)/ICMP(type=8, code=0, id=1000 + ping_id, seq=1)/Raw(b"PROBE"*5),
            Ether(src=srv_mac, dst=clt_mac)/IP(src=probe_dst_ip, dst=probe_src_ip, ttl=64)/ICMP(type=0, code=0, id=1000 + ping_id, seq=1)/Raw(b"PROBE"*5)
        ]
        record_flow(f"icmp_ping_{ping_id+1:02d}", "ICMP Echo Probe", "Recon", True, raw_pkts, t0, 0.004)

    # 5. Simulated SSH Banner Exchange (25 flows, 6 pkts/flow)
    for ssh_id in range(25):
        t0 = base_time + 600.0 + ssh_id * 1.5
        c_port = 38000 + ssh_id
        att_ip = "10.0.0.99"
        tgt_ip = "192.168.1.100"
        raw_pkts = [
            Ether(src=clt_mac, dst=srv_mac)/IP(src=att_ip, dst=tgt_ip, ttl=64)/TCP(sport=c_port, dport=22, flags="S"),
            Ether(src=srv_mac, dst=clt_mac)/IP(src=tgt_ip, dst=att_ip, ttl=64)/TCP(sport=22, dport=c_port, flags="SA"),
            Ether(src=clt_mac, dst=srv_mac)/IP(src=att_ip, dst=tgt_ip, ttl=64)/TCP(sport=c_port, dport=22, flags="A"),
            Ether(src=clt_mac, dst=srv_mac)/IP(src=att_ip, dst=tgt_ip, ttl=64)/TCP(sport=c_port, dport=22, flags="PA")/Raw(b"SSH-2.0-OpenSSH_8.9p1\r\n"),
            Ether(src=srv_mac, dst=clt_mac)/IP(src=tgt_ip, dst=att_ip, ttl=64)/TCP(sport=22, dport=c_port, flags="PA")/Raw(b"SSH-2.0-Simulated_Server\r\n"),
            Ether(src=clt_mac, dst=srv_mac)/IP(src=att_ip, dst=tgt_ip, ttl=64)/TCP(sport=c_port, dport=22, flags="R")
        ]
        record_flow(f"ssh_banner_{ssh_id+1:02d}", "Simulated SSH Banner Exchange", "SSH_Banner_Exchange", False, raw_pkts, t0, 0.02)

    # Verify all 144 flows have 144 distinct canonical keys
    all_init_ckeys = [f["canonical_key"] for f in flows_initial]
    assert len(set(all_init_ckeys)) == 144, f"Expected 144 unique canonical keys, got {len(set(all_init_ckeys))}"

    pcap_path = OUT_DIR / "lab_controlled_traffic.pcap"
    wrpcap(str(pcap_path), packets_to_save)
    LOGGER.info("Đã ghi %d gói tin (144 luồng với 144 khóa canonical_key phân biệt) ra tệp PCAP: %s", len(packets_to_save), pcap_path.name)

    # === INDEPENDENT PCAP READBACK & FLOWTABLE CANONICAL-KEY GROUPING ===
    LOGGER.info("Đọc lại PCAP bằng rdpcap và phân nhóm tự động bằng FlowTable.add(obs) dựa trên canonical_key (KHÔNG dùng flow_id metadata)...")
    re_pkts = rdpcap(str(pcap_path))
    assert len(re_pkts) == len(packets_to_save)

    flow_table = FlowTable()
    prev_ts_by_ckey: dict[tuple[object, ...], float] = {}
    packet_verif_rows = []

    for idx, (re_pkt, exp_meta) in enumerate(zip(re_pkts, packet_expected_meta)):
        re_obs = make_obs_from_scapy_pkt(re_pkt, explicit_ts=None, emulate_live_sensor_llc=False)
        re_layer = inspect_packet_layers(re_pkt)
        ckey = FlowTable.canonical_key(re_obs)
        ckey_str = str(ckey)

        prev_ts = prev_ts_by_ckey.get(ckey, -1.0)
        is_monotonic = (re_obs.timestamp >= prev_ts)
        prev_ts_by_ckey[ckey] = re_obs.timestamp

        # Group strictly by FlowTable.canonical_key(re_obs) — no flow_id used!
        flow_table.add(re_obs)

        ts_err = abs(re_obs.timestamp - exp_meta["orig_timestamp"])
        five_tuple_match = (
            re_obs.source_ip == exp_meta["orig_src_ip"]
            and re_obs.destination_ip == exp_meta["orig_dst_ip"]
            and re_obs.source_port == exp_meta["orig_src_port"]
            and re_obs.destination_port == exp_meta["orig_dst_port"]
            and re_obs.protocol == exp_meta["orig_protocol"]
            and ckey_str == exp_meta["expected_canonical_key"]
        )
        len_match = (re_obs.packet_length == exp_meta["orig_packet_length"])
        hdr_match = (re_obs.header_length == exp_meta["orig_header_length"])

        packet_verif_rows.append({
            "packet_index": idx,
            "canonical_key": ckey_str,
            "expected_flow_id": exp_meta["expected_flow_id"],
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
            "five_tuple_and_ckey_match": bool(five_tuple_match),
            "orig_packet_length": exp_meta["orig_packet_length"],
            "pcap_packet_length": re_obs.packet_length,
            "eth_header_len": int(re_layer["eth_header_len"]),
            "ip_header_len": int(re_layer["ip_header_len"]),
            "transport_header_len": int(re_layer["transport_header_len"]),
            "header_length": re_obs.header_length,
            "payload_length": int(re_layer["payload_length"]),
            "header_plus_payload_eq_pkt_len": bool(re_layer["header_plus_payload_equals_total"]),
            "header_le_packet_length": bool(re_layer["header_le_packet_length"]),
            "length_and_header_exact_match": bool(len_match and hdr_match),
            "is_ipv_inspected": re_obs.is_ipv,
            "is_llc_inspected": re_obs.is_llc,
        })

    df_pkt_verif = pd.DataFrame(packet_verif_rows)
    df_pkt_verif.to_csv(OUT_DIR / "pcap_packet_level_verification.csv", index=False)

    assert len(flow_table) == 144, f"FlowTable grouped {len(flow_table)} flows instead of 144!"

    # Verify each of the 144 flows reconstructed by FlowTable against initial flows via canonical_key
    flow_recon_rows = []
    llc_audit_rows = []
    service_audit_rows = []
    le_classes = list(label_encoder.classes_)

    for f_meta in flows_initial:
        ckey = f_meta["canonical_key"]
        assert ckey in flow_table._flows, f"Canonical key {ckey} missing from FlowTable!"
        recon_acc = flow_table._flows[ckey]
        recon_fmap = recon_acc.feature_map()
        init_fmap = f_meta["initial_features"]

        diffs = [abs(float(init_fmap[k]) - float(recon_fmap[k])) for k in FEATURE_NAMES]
        max_abs_diff = max(diffs)

        flow_recon_rows.append({
            "canonical_key": f_meta["canonical_key_str"],
            "flow_id": f_meta["flow_id"],
            "scenario": f_meta["scenario"],
            "ground_truth": f_meta["ground_truth"],
            "expected_packets": f_meta["packet_count"],
            "flowtable_grouped_packets": recon_acc.packet_count,
            "packet_count_match": bool(f_meta["packet_count"] == recon_acc.packet_count),
            "expected_start_ts": f"{f_meta['t_start']:.6f}",
            "flowtable_start_ts": f"{recon_acc.timestamps[0]:.6f}",
            "expected_end_ts": f"{f_meta['t_end']:.6f}",
            "flowtable_end_ts": f"{recon_acc.last_seen:.6f}",
            "initial_flow_duration_s": round(float(init_fmap["flow_duration"]), 6),
            "flowtable_flow_duration_s": round(float(recon_fmap["flow_duration"]), 6),
            "max_abs_diff_across_46_features": round(max_abs_diff, 9),
            "vector_exact_match_tol_1e_6": bool(max_abs_diff <= 1e-6)
        })
        f_meta["features"] = recon_fmap

        # Audit 1: Inspected LLC (0.0 for Ethernet II) vs live_sensor.py hardcoded LLC (1.0)
        fmap_llc0 = recon_fmap
        fmap_llc1 = f_meta["live_sensor_llc_features"]
        X_llc = pd.DataFrame([fmap_llc0, fmap_llc1])[list(FEATURE_NAMES)]
        probs_llc = xgb_model.predict_proba(X_llc)
        pred_llc0 = le_classes[int(np.argmax(probs_llc[0]))]
        pred_llc1 = le_classes[int(np.argmax(probs_llc[1]))]
        conf_llc0 = float(np.max(probs_llc[0]))
        conf_llc1 = float(np.max(probs_llc[1]))
        llc_audit_rows.append({
            "flow_id": f_meta["flow_id"],
            "scenario": f_meta["scenario"],
            "llc_inspected_val": fmap_llc0["LLC"],
            "pred_with_inspected_llc": pred_llc0,
            "conf_with_inspected_llc": round(conf_llc0, 6),
            "llc_live_sensor_hardcoded_val": fmap_llc1["LLC"],
            "pred_with_hardcoded_llc": pred_llc1,
            "conf_with_hardcoded_llc": round(conf_llc1, 6),
            "abs_confidence_diff": round(abs(conf_llc0 - conf_llc1), 9),
            "label_identical": bool(pred_llc0 == pred_llc1)
        })

        # Audit 2: MAA Port-Only Service Heuristic vs Protocol- & Payload-Aware Service Detection
        fmap_proto_aware = dict(recon_fmap)
        for s_col, s_val in f_meta["protocol_aware_services"].items():
            fmap_proto_aware[s_col] = s_val
        X_srv = pd.DataFrame([recon_fmap, fmap_proto_aware])[list(FEATURE_NAMES)]
        probs_srv = xgb_model.predict_proba(X_srv)
        pred_maa = le_classes[int(np.argmax(probs_srv[0]))]
        conf_maa = float(np.max(probs_srv[0]))
        pred_pa = le_classes[int(np.argmax(probs_srv[1]))]
        conf_pa = float(np.max(probs_srv[1]))

        changed_services = [
            s for s in ["HTTP", "HTTPS", "DNS", "Telnet", "SMTP", "SSH", "IRC", "DHCP"]
            if recon_fmap[s] != fmap_proto_aware[s]
        ]
        service_audit_rows.append({
            "flow_id": f_meta["flow_id"],
            "scenario": f_meta["scenario"],
            "ground_truth": f_meta["ground_truth"],
            "protocol": recon_acc.first.protocol,
            "dst_port": recon_acc.first.destination_port,
            "maa_port_heuristic_active_services": ",".join(
                s for s in ["HTTP", "HTTPS", "DNS", "Telnet", "SMTP", "SSH", "IRC", "DHCP"] if recon_fmap[s] > 0
            ) or "None",
            "protocol_payload_aware_active_services": ",".join(
                s for s in ["HTTP", "HTTPS", "DNS", "Telnet", "SMTP", "SSH", "IRC", "DHCP"] if fmap_proto_aware[s] > 0
            ) or "None",
            "changed_service_flags": ",".join(changed_services) or "None",
            "pred_maa_port_heuristic": pred_maa,
            "conf_maa_port_heuristic": round(conf_maa, 4),
            "pred_protocol_payload_aware": pred_pa,
            "conf_protocol_payload_aware": round(conf_pa, 4),
            "prediction_changed": bool(pred_maa != pred_pa)
        })

    df_flow_recon = pd.DataFrame(flow_recon_rows)
    df_flow_recon.to_csv(OUT_DIR / "pcap_synchronization_verification.csv", index=False)
    df_flow_recon.to_csv(OUT_DIR / "pcap_flow_grouping_verification.csv", index=False)

    df_llc_audit = pd.DataFrame(llc_audit_rows)
    df_llc_audit.to_csv(OUT_DIR / "llc_and_header_sensitivity_audit.csv", index=False)

    df_service_audit = pd.DataFrame(service_audit_rows)
    df_service_audit.to_csv(OUT_DIR / "service_indicator_heuristic_audit.csv", index=False)

    LOGGER.info(
        "Kiểm chứng FlowTable & PCAP hoàn tất: FlowTable tự gom nhóm chính xác %d/144 luồng từ %d gói tin (không dùng flow_id); 100%% gói tin thỏa mãn header_length + payload_length == packet_length; %d/144 luồng tái tạo khớp tuyệt đối 46 đặc trưng.",
        len(flow_table), len(df_pkt_verif), int(df_flow_recon["vector_exact_match_tol_1e_6"].sum())
    )
    return flows_initial, df_pkt_verif, df_flow_recon, df_llc_audit, df_service_audit


def robust_psi(expected: np.ndarray, actual: np.ndarray, ks_stat: float, num_bins: int = 10, eps: float = 1e-4) -> tuple[str, str, int]:
    """
    Explicitly specified Population Stability Index (PSI):
    - Reference bins: deciles (0, 10, ..., 100 percentiles) of expected (CICIoT2023) distribution.
    - Duplicate edges collapsed via np.unique; effective bin count K = len(bin_edges) - 1.
    - Outer edges extended to (-inf, +inf).
    - Degeneracy rule: if >99.9% of expected values equal 0.0 or K < 1, return 'NOT ESTIMABLE (Degenerate Bins)'.
    - Laplace smoothing: eps = 1e-4 added to each bin count:
      p_i = (c_exp_i + eps) / (N_exp + K * eps), q_i = (c_act_i + eps) / (N_act + K * eps)
      PSI = sum_{i=1}^K (q_i - p_i) * ln(q_i / p_i).
    """
    expected = expected[np.isfinite(expected)]
    actual = actual[np.isfinite(actual)]
    if len(expected) == 0 or len(actual) == 0:
        return "NA", "Dữ liệu rỗng", 0

    zero_cnt = int(np.sum(expected == 0.0))
    zero_ratio = zero_cnt / len(expected)
    if zero_ratio > 0.999:
        act_zero_ratio = float(np.mean(actual == 0.0))
        if act_zero_ratio > 0.999:
            return "0.0000", "Đồng nhất tại 0.0 (No shift)", 1
        else:
            return (
                "NOT ESTIMABLE (Degenerate Bins)",
                f"Phân phối nền suy biến ({zero_cnt}/{len(expected)} mẫu = 0, chiếm {zero_ratio*100:.2f}%); đánh giá qua KS={ks_stat:.4f}",
                0
            )

    percentiles = np.linspace(0, 100, num_bins + 1)
    bin_edges = np.unique(np.percentile(expected, percentiles))
    if len(bin_edges) < 2:
        if np.all(actual == expected[0]):
            return "0.0000", "Đồng nhất tại một giá trị (No shift)", 1
        else:
            return (
                "NOT ESTIMABLE (Unique bins < 2)",
                f"Các phân vị tham chiếu trùng nhau tại {expected[0]}; đánh giá qua KS={ks_stat:.4f}",
                0
            )

    k_bins = len(bin_edges) - 1
    bin_edges[0] = -np.inf
    bin_edges[-1] = np.inf

    exp_counts, _ = np.histogram(expected, bins=bin_edges)
    act_counts, _ = np.histogram(actual, bins=bin_edges)

    exp_pct = (exp_counts + eps) / (len(expected) + eps * k_bins)
    act_pct = (act_counts + eps) / (len(actual) + eps * k_bins)

    psi_val = float(np.sum((act_pct - exp_pct) * np.log(act_pct / exp_pct)))
    if psi_val < 0.10:
        interp = "Ổn định (No shift, PSI < 0.1)"
    elif psi_val < 0.25:
        interp = "Biến động vừa (Moderate shift, 0.1 <= PSI < 0.25)"
    else:
        interp = "Lệch phân phối mạnh (Significant shift, PSI >= 0.25)"
    return f"{psi_val:.4f}", interp, k_bins


def main():
    t_start = time.perf_counter()
    LOGGER.info("=== BẮT ĐẦU THỰC NGHIỆM 2 (v5): FLOWTABLE GROUPING, PACKET HEADER AUDIT, SERVICE HEURISTIC & TAXONOMY ===")

    # 1. Copy original model artifact and metadata to v5 evidence folder
    orig_model_dst = OUT_DIR / "xgboost_original.ubj"
    shutil.copy2(ORIG_MODEL_SRC, orig_model_dst)
    shutil.copy2(ORIG_MANIFEST_SRC, OUT_DIR / "xgboost_original_manifest.json")
    shutil.copy2(ORIG_METADATA_SRC, OUT_DIR / "xgboost_original_run_metadata.json")
    orig_sha256 = file_sha256(orig_model_dst)

    xgb_model = XGBClassifier()
    xgb_model.load_model(orig_model_dst)
    label_encoder = LabelEncoder().fit(list(CLASS_NAMES))

    # 2. Generate and export 46-feature taxonomy and V3->V4/V5 reconciliation table
    df_taxonomy, df_tax_reconcil = build_feature_taxonomy_46()
    df_taxonomy.to_csv(OUT_DIR / "feature_taxonomy_46.csv", index=False)
    df_tax_reconcil.to_csv(OUT_DIR / "taxonomy_reconciliation_v3_v4_v5.csv", index=False)
    tax_cat_counts = df_taxonomy["category"].value_counts().to_dict()
    LOGGER.info("Đã xuất feature_taxonomy_46.csv (%s) và bảng đối chiếu taxonomy_reconciliation_v3_v4_v5.csv.", tax_cat_counts)

    # 3. Generate Scapy flows, write PCAP, and independently group + reconstruct via FlowTable
    flows_meta, df_pkt_verif, df_flow_recon, df_llc_audit, df_service_audit = generate_and_verify_pcap(xgb_model, label_encoder)

    full_table = []
    for item in flows_meta:
        row = {
            "flow_id": item["flow_id"],
            "canonical_key": item["canonical_key_str"],
            "scenario": item["scenario"],
            "ground_truth": item["ground_truth"],
            "in_7class_training_label_space": item["in_7class_training_label_space"]
        }
        row.update(item["features"])
        full_table.append(row)
    df_lab_144 = pd.DataFrame(full_table)
    df_lab_144.to_csv(OUT_DIR / "lab_144_flows_features.csv", index=False)

    extracted_feat_cols = tuple(
        c for c in df_lab_144.columns
        if c not in ("flow_id", "canonical_key", "scenario", "ground_truth", "in_7class_training_label_space")
    )
    assert extracted_feat_cols == FEATURE_NAMES

    # Verify UDP Burst has HTTP == 0.0
    udp_http_sum = float(df_lab_144.loc[df_lab_144["scenario"] == "UDP Burst", "HTTP"].sum())
    assert udp_http_sum == 0.0, f"Expected HTTP=0.0 on all UDP Burst flows, got {udp_http_sum}"
    LOGGER.info("Xác nhận: Toàn bộ 30 luồng UDP Burst có HTTP = 0.0 (không bật HTTP=1 cho lưu lượng UDP).")

    # 4. File-Stratified Reservoir Sampling across ALL 135 train files (500 rows/file) + Horvitz-Thompson Weights
    LOGGER.info("Thực hiện File-Stratified Reservoir Sampling (500 mẫu/tệp) trên 100%% số dòng của 135 tệp train kèm trọng số kích thước tệp w_i = N_i / k_i...")
    files = discover_csv_files(DATA_DIR)
    train_files, _ = split_files(files, test_size=0.2, random_state=42)

    cic_sampling_manifest = []
    cic_dfs = []
    sample_weights_list = []
    sample_size_per_file = 500
    expected_feats = list(FEATURE_NAMES)

    for idx, f_path in enumerate(train_files, start=1):
        file_seed = 42 + idx
        res_sampler = FileReservoirSampler(sample_size=sample_size_per_file, random_state=file_seed)
        for _, raw_chunk in read_csv_chunks([f_path], chunk_size=150_000):
            feats, labels = prepare_labeled_chunk(raw_chunk, expected_features=expected_feats)
            res_sampler.update(feats, labels, raw_row_count=len(raw_chunk))

        sampled_feats, sampled_labels = res_sampler.to_dataframe()
        k_i = len(sampled_feats)
        n_i = res_sampler.seen_clean_rows
        w_i = float(n_i) / float(k_i) if k_i > 0 else 1.0

        cic_dfs.append(sampled_feats)
        sample_weights_list.append(np.full(k_i, w_i, dtype=np.float64))

        cls_counts = {str(k): int(v) for k, v in sampled_labels.value_counts().items()}
        cic_sampling_manifest.append({
            "file_index": idx,
            "file_name": f_path.name,
            "total_raw_rows_read": res_sampler.seen_raw_rows,
            "total_clean_rows_valid": n_i,
            "sampled_rows": k_i,
            "inclusion_probability": round(k_i / n_i, 6) if n_i > 0 else 0.0,
            "horvitz_thompson_weight": round(w_i, 4),
            "sampling_method": "File-Stratified Vitter Reservoir Sampling (Equal Per-File Quota)",
            "sampling_seed": file_seed,
            "class_distribution_json": json.dumps(cls_counts, ensure_ascii=False)
        })
        if idx % 25 == 0 or idx == len(train_files):
            LOGGER.info("Đã lấy mẫu File-Stratified Reservoir tệp %d/%d (%s: %d dòng hợp lệ, w_i=%.2f)",
                        idx, len(train_files), f_path.name, n_i, w_i)

    df_cic = pd.concat(cic_dfs, ignore_index=True)
    cic_weights = np.concatenate(sample_weights_list)
    df_cic_manifest = pd.DataFrame(cic_sampling_manifest)
    df_cic_manifest.to_csv(OUT_DIR / "ciciot2023_fullbody_sampling_manifest.csv", index=False)

    # 5. Distribution Analysis for CRITICAL_11_FEATURES (with both Unweighted and File-Size Weighted Medians/IQRs)
    tax_lookup = df_taxonomy.set_index("feature_name").to_dict(orient="index")
    df_lab_features = pd.DataFrame([m["features"] for m in flows_meta])

    stats_records = []
    for feat in CRITICAL_11_FEATURES:
        valid_mask = df_cic[feat].notna().to_numpy()
        c_vals = df_cic.loc[valid_mask, feat].to_numpy(dtype=np.float64)
        c_w = cic_weights[valid_mask]
        l_vals = df_lab_features[feat].dropna().to_numpy(dtype=np.float64)

        c_med_unw = float(np.median(c_vals))
        c_iqr_unw = float(np.percentile(c_vals, 75) - np.percentile(c_vals, 25))

        w_q25, w_q50, w_q75 = weighted_quantile(c_vals, [0.25, 0.50, 0.75], c_w)
        c_med_w = float(w_q50)
        c_iqr_w = float(w_q75 - w_q25)

        l_med = float(np.median(l_vals))
        l_iqr = float(np.percentile(l_vals, 75) - np.percentile(l_vals, 25))

        ks_res = stats.ks_2samp(c_vals, l_vals)
        ks_stat = round(float(ks_res.statistic), 4)
        p_val_str = "< 1e-100" if ks_res.pvalue < 1e-100 else f"{ks_res.pvalue:.4e}"
        psi_str, shift_eval, eff_bins = robust_psi(c_vals, l_vals, ks_stat=ks_stat, num_bins=10, eps=1e-4)

        t_info = tax_lookup[feat]
        if feat == "Drate":
            z_cnt = int(np.sum(c_vals == 0.0))
            z_pct = (z_cnt / len(c_vals)) * 100.0
            lz_cnt = int(np.sum(l_vals > 0.0))
            notes = f"CICIoT2023 (packet-window) có {z_cnt}/{len(c_vals)} dòng bằng 0 ({z_pct:.2f}%); Lab (bidirectional flow) có {lz_cnt}/{len(l_vals)} luồng Drate > 0. KS={ks_stat:.4f} (p={p_val_str}), PSI={psi_str}."
        elif feat == "Duration":
            notes = f"Báo cáo đồng thời KS={ks_stat:.4f} (p={p_val_str}) và PSI={psi_str} (K={eff_bins} bins). Sự khác biệt là hiệu ứng tổng hợp (confounded) giữa phân phối TTL môi trường và công thức gom luồng ({t_info['source_equivalence_status']})."
        else:
            notes = f"{t_info['notes']} (KS={ks_stat:.4f}, p={p_val_str}, PSI={psi_str}, K={eff_bins} bins; hiệu ứng tổng hợp giữa Domain Shift và Packet-Window vs Flow-Level Aggregation)."

        stats_records.append({
            "Feature": feat,
            "Taxonomy Category": t_info["category"],
            "Implementation Status": t_info["implementation_status"],
            "Source Equivalence Status": t_info["source_equivalence_status"],
            "CICIoT2023 Unweighted Median": round(c_med_unw, 4),
            "CICIoT2023 Unweighted IQR": round(c_iqr_unw, 4),
            "CICIoT2023 Weighted Median": round(c_med_w, 4),
            "CICIoT2023 Weighted IQR": round(c_iqr_w, 4),
            "Lab Scapy Median": round(l_med, 4),
            "Lab Scapy IQR": round(l_iqr, 4),
            "KS Statistic": ks_stat,
            "KS p-value": p_val_str,
            "PSI": psi_str,
            "PSI Effective Bins": eff_bins,
            "Shift Assessment": shift_eval,
            "Detailed Notes": notes
        })

    df_stats = pd.DataFrame(stats_records)
    df_stats.to_csv(OUT_DIR / "feature_distribution_comparison.csv", index=False)

    # 6. Binary Protocol / TCP Flag Indicators vs Multi-valued Counts
    binary_protocols = ["HTTP", "HTTPS", "DNS", "Telnet", "SMTP", "SSH", "IRC", "TCP", "UDP", "DHCP", "ARP", "ICMP", "IPv", "LLC"]
    binary_presence_flags = ["fin_flag_number", "syn_flag_number", "rst_flag_number", "psh_flag_number", "ack_flag_number", "ece_flag_number", "cwr_flag_number"]
    multi_valued_counts = ["ack_count", "syn_count", "fin_count", "urg_count", "rst_count"]

    binary_rows = []
    for bp in binary_protocols:
        c_m = float(df_cic[bp].mean()) * 100.0
        c_mw = float(np.average(df_cic[bp].to_numpy(dtype=np.float64), weights=cic_weights)) * 100.0
        l_m = float(df_lab_features[bp].mean()) * 100.0
        binary_rows.append({"Category": "Binary Protocol Indicator (0/1)", "Field": bp, "Metric_Type": "Presence Percentage (%)", "CICIoT2023_Unweighted_Value": round(c_m, 2), "CICIoT2023_Weighted_Value": round(c_mw, 2), "Lab_Scapy_Value": round(l_m, 2), "Delta_vs_Weighted": round(l_m - c_mw, 2)})
    for bf in binary_presence_flags:
        c_m = float(df_cic[bf].mean()) * 100.0
        c_mw = float(np.average(df_cic[bf].to_numpy(dtype=np.float64), weights=cic_weights)) * 100.0
        l_m = float(df_lab_features[bf].mean()) * 100.0
        binary_rows.append({"Category": "Binary TCP Flag Indicator (0/1)", "Field": bf, "Metric_Type": "Presence Percentage (%)", "CICIoT2023_Unweighted_Value": round(c_m, 2), "CICIoT2023_Weighted_Value": round(c_mw, 2), "Lab_Scapy_Value": round(l_m, 2), "Delta_vs_Weighted": round(l_m - c_mw, 2)})
    for mc in multi_valued_counts:
        c_m = float(df_cic[mc].mean())
        c_mw = float(np.average(df_cic[mc].to_numpy(dtype=np.float64), weights=cic_weights))
        l_m = float(df_lab_features[mc].mean())
        binary_rows.append({"Category": "Multi-valued TCP Flag Count", "Field": mc, "Metric_Type": "Mean Packet Count", "CICIoT2023_Unweighted_Value": round(c_m, 2), "CICIoT2023_Weighted_Value": round(c_mw, 2), "Lab_Scapy_Value": round(l_m, 2), "Delta_vs_Weighted": round(l_m - c_mw, 2)})

    pd.DataFrame(binary_rows).to_csv(OUT_DIR / "binary_features_comparison.csv", index=False)

    # 7. XGBoost Inference on 144 Scapy Flows using xgboost_original.ubj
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
            "canonical_key": item["canonical_key_str"],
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

    http_spoofing_cnt = int(((df_infer["scenario"] == "Benign HTTP Web Interaction") & (df_infer["predicted_label"] == "Spoofing")).sum())
    http_below_70_cnt = int(((df_infer["scenario"] == "Benign HTTP Web Interaction") & (~df_infer["passes_0.70_threshold"])).sum())
    syn_recon_cnt = int((df_infer["scenario"].str.startswith("SYN Port Scan") & (df_infer["predicted_label"] == "Recon")).sum())
    syn_low_conf_cnt = int(df_infer["is_syn_scan_low_conf"].sum())
    syn_p22_bf_cnt = int(df_infer["is_syn_scan_port22_bruteforce_fp"].sum())
    syn_p22_conf = float(df_infer.loc[df_infer["flow_id"] == "recon_scan_22", "confidence"].values[0])
    icmp_recon_cnt = int(((df_infer["scenario"] == "ICMP Echo Probe") & (df_infer["predicted_label"] == "Recon")).sum())
    icmp_ddos_cnt = int(df_infer["is_icmp_ddos_fp"].sum())
    icmp_below_70_cnt = int(((df_infer["scenario"] == "ICMP Echo Probe") & (~df_infer["passes_0.70_threshold"])).sum())
    icmp_mean_conf = float(df_infer.loc[df_infer["scenario"] == "ICMP Echo Probe", "confidence"].mean())
    ssh_bf_cnt = int(((df_infer["scenario"] == "Simulated SSH Banner Exchange") & (df_infer["predicted_label"] == "BruteForce")).sum())
    ssh_mean_conf = float(df_infer.loc[df_infer["scenario"] == "Simulated SSH Banner Exchange", "confidence"].mean())
    udp_dos_cnt = int(((df_infer["scenario"] == "UDP Burst") & (df_infer["predicted_label"] == "DoS")).sum())
    udp_mean_conf = float(df_infer.loc[df_infer["scenario"] == "UDP Burst", "confidence"].mean())

    # Check protocol-aware service detection impact on recon_scan_22
    recon22_audit = df_service_audit.loc[df_service_audit["flow_id"] == "recon_scan_22"].iloc[0]

    LOGGER.info("\n=== BÁO CÁO ĐỐI SOÁT CHÍNH XÁC KẾT QUẢ SUY LUẬN 144 LUỒNG SCAPY (V5) ===")
    LOGGER.info("1. Benign HTTP Web Interaction (50 luồng): %d/50 dự đoán là Spoofing (mean confidence = %.4f, %d/50 < 0.70).",
                http_spoofing_cnt, float(df_infer.loc[df_infer["scenario"] == "Benign HTTP Web Interaction", "confidence"].mean()), http_below_70_cnt)
    LOGGER.info("2. SYN Port Scan (14 luồng): %d/14 dự đoán là Recon (< 0.70); %d/14 (recon_scan_22) dự đoán là BruteForce (conf = %.4f) dưới heuristic cổng của MAA, nhưng chuyển thành %s (conf = %.4f) nếu kiểm tra payload tầng ứng dụng!",
                syn_recon_cnt, syn_p22_bf_cnt, syn_p22_conf, recon22_audit["pred_protocol_payload_aware"], float(recon22_audit["conf_protocol_payload_aware"]))
    LOGGER.info("3. ICMP Echo Probe (25 luồng, 25 IP nguồn phân biệt 10.0.0.70..94): %d/25 dự đoán đúng nhãn Recon với confidence = %.4f (%d/25 < 0.70; %d/25 dự đoán DDoS sau khi sửa khung Ethernet II 14B và header_length=42B).",
                icmp_recon_cnt, icmp_mean_conf, icmp_below_70_cnt, icmp_ddos_cnt)
    LOGGER.info("4. Simulated SSH Banner Exchange (25 luồng ngoài tập 7 lớp): %d/25 xếp vào BruteForce (conf = %.4f).",
                ssh_bf_cnt, ssh_mean_conf)
    LOGGER.info("5. UDP Burst (30 luồng, dst_port=12345, HTTP=0.0): %d/30 dự đoán đúng là DoS (conf = %.4f).",
                udp_dos_cnt, udp_mean_conf)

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
    plt.suptitle("So Sánh Phân Phối 11 Đặc Trưng Trọng Yếu: CICIoT2023 (Packet-Window) vs 144 Luồng Scapy (Flow-Level)", fontsize=12, y=0.99)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "distribution_11_features.png", dpi=200)
    plt.close()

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
            "capture_mode": "Offline PCAP Synthesis with Full Ethernet II Framing & FlowTable Canonical-Key Grouping Verification (Not Live-NIC Capture)",
            "pcap_file": "lab_controlled_traffic.pcap",
            "pcap_sha256": file_sha256(OUT_DIR / "lab_controlled_traffic.pcap"),
            "total_packets": len(df_pkt_verif),
            "expected_unique_5tuple_flows": 144,
            "flowtable_grouped_flows_count": len(df_flow_recon),
            "icmp_flows_unique_source_ips": "10.0.0.70 .. 10.0.0.94 (25 distinct 5-tuples)",
            "timestamp_precision_s": 1e-6,
            "allowed_timestamp_tolerance_s": 1e-6,
            "max_observed_timestamp_error_s": float(df_pkt_verif["timestamp_abs_error_s"].max()),
            "packets_matching_5tuple_and_len": int((df_pkt_verif["five_tuple_and_ckey_match"] & df_pkt_verif["length_and_header_exact_match"]).sum()),
            "packets_satisfying_header_plus_payload_eq_total": int(df_pkt_verif["header_plus_payload_eq_pkt_len"].sum()),
            "packets_satisfying_header_le_packet_length": int(df_pkt_verif["header_le_packet_length"].sum()),
            "flows_monotonic_timestamp": int(df_pkt_verif.groupby("canonical_key")["in_flow_monotonic"].all().sum()),
            "flows_exact_46_feature_reconstruction": int(df_flow_recon["vector_exact_match_tol_1e_6"].sum()),
            "max_feature_reconstruction_abs_diff": float(df_flow_recon["max_abs_diff_across_46_features"].max()),
            "llc_inspected_vs_hardcoded_max_prob_diff": float(df_llc_audit["abs_confidence_diff"].max()),
            "llc_inspected_vs_hardcoded_identical_labels_count": int(df_llc_audit["label_identical"].sum())
        },
        "service_heuristic_audit": {
            "udp_burst_dst_port": 12345,
            "udp_burst_http_active_count": int(udp_http_sum),
            "flows_with_changed_service_flags_under_protocol_payload_check": int((df_service_audit["changed_service_flags"] != "None").sum()),
            "recon_scan_22_maa_port_heuristic_pred": str(recon22_audit["pred_maa_port_heuristic"]),
            "recon_scan_22_maa_port_heuristic_conf": float(recon22_audit["conf_maa_port_heuristic"]),
            "recon_scan_22_protocol_payload_aware_pred": str(recon22_audit["pred_protocol_payload_aware"]),
            "recon_scan_22_protocol_payload_aware_conf": float(recon22_audit["conf_protocol_payload_aware"])
        },
        "ciciot2023_sampling": {
            "method": "File-Stratified Vitter Reservoir Sampling (Equal Per-File Quota of 500 rows/file across all 135 train files) with Horvitz-Thompson File-Size Weights w_i = N_i / 500",
            "files_count": len(train_files),
            "rows_per_file": sample_size_per_file,
            "total_raw_rows_read": int(df_cic_manifest["total_raw_rows_read"].sum()),
            "total_clean_rows_valid": int(df_cic_manifest["total_clean_rows_valid"].sum()),
            "total_sampled_rows": len(df_cic)
        },
        "psi_methodology_spec": {
            "target_bins": 10,
            "binning_strategy": "Reference deciles (0, 10, ..., 100th percentiles) computed on CICIoT2023 reference sample; duplicate edges collapsed via np.unique",
            "boundary_handling": "Outer edges extended to (-inf, +inf) so 100% of target samples fall into valid bins",
            "degeneracy_rule": "If >99.9% of reference samples equal 0.0 (e.g., Drate) or unique bins < 1, PSI is marked 'NOT ESTIMABLE (Degenerate Bins)' and evaluated via two-sample KS test",
            "smoothing_constant_eps": 1e-4,
            "formula": "p_i = (c_exp_i + eps)/(N_exp + K*eps); q_i = (c_act_i + eps)/(N_act + K*eps); PSI = sum((q_i - p_i) * ln(q_i / p_i))"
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
            "icmp_probe_predicted_recon": icmp_recon_cnt,
            "icmp_probe_predicted_ddos": icmp_ddos_cnt,
            "icmp_probe_below_070": icmp_below_70_cnt,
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

    LOGGER.info("Thực nghiệm 2 (v5) hoàn tất trong %.2f giây!", exp2_summary["runtime_seconds"])


if __name__ == "__main__":
    main()

