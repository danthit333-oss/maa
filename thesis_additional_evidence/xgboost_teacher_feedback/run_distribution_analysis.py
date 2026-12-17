"""
Experiment 2: Controlled Lab Traffic Generation & 46-Feature Distribution Shift Analysis.
- Uses MAA's exact ids_bridge.flow_features.FlowAccumulator
- Generates controlled lab network flows (Benign TCP, HTTP, UDP, Ping, SYN Scan, UDP Flood)
- Computes 46 features for lab flows and extracts sample of CICIoT2023 train features
- Compares distributions for 11 critical features + binary flags
- Computes Median, IQR, Percentiles, Kolmogorov-Smirnov (KS) test, Population Stability Index (PSI)
- Saves PCAP of lab traffic and output comparison tables & figures.
"""
from __future__ import annotations

import json
import logging
import math
import sys
import time
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy import stats

# Add paths for Scapy and MAA flow features
sys.path.append(r"D:\A\A_5chai\honey_pot\part_01_AI_ML")
sys.path.append(r"D:\A\A_5chai\honey_pot\part_05_IDS_ML_DETECTION\.venv\Lib\site-packages")
sys.path.append(r"D:\A\A_5chai\honey_pot\part_05_IDS_ML_DETECTION")

from scapy.all import IP, TCP, UDP, ICMP, Ether, wrpcap
from ids_bridge.features import FEATURE_NAMES
from ids_bridge.flow_features import FlowAccumulator, PacketObservation
from src.data.cleaner import prepare_labeled_chunk
from src.data.loader import discover_csv_files, read_csv_chunks, split_files

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
LOGGER = logging.getLogger("distribution_analysis")

OUT_DIR = Path(r"D:\A\A_5chai\honey_pot\thesis_additional_evidence\xgboost_teacher_feedback")
DATA_DIR = Path(r"D:\A\A_5chai\honey_pot\part_01_AI_ML\data\raw")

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

def calculate_psi(expected: np.ndarray, actual: np.ndarray, num_bins: int = 10) -> float:
    """Calculate Population Stability Index (PSI) between two empirical distributions."""
    expected = expected[np.isfinite(expected)]
    actual = actual[np.isfinite(actual)]
    if len(expected) == 0 or len(actual) == 0:
        return 0.0

    # Create quantile bins based on expected distribution
    percentiles = np.linspace(0, 100, num_bins + 1)
    bin_edges = np.percentile(expected, percentiles)
    bin_edges = np.unique(bin_edges)
    if len(bin_edges) < 2:
        return 0.0

    bin_edges[0] = -np.inf
    bin_edges[-1] = np.inf

    expected_counts, _ = np.histogram(expected, bins=bin_edges)
    actual_counts, _ = np.histogram(actual, bins=bin_edges)

    # Add small epsilon to avoid division by zero
    expected_pct = (expected_counts + 1e-4) / (len(expected) + 1e-4 * len(expected_counts))
    actual_pct = (actual_counts + 1e-4) / (len(actual) + 1e-4 * len(actual_counts))

    psi_val = np.sum((actual_pct - expected_pct) * np.log(actual_pct / expected_pct))
    return float(psi_val)

def generate_controlled_lab_flows() -> tuple[list[dict[str, float]], list]:
    """Generate controlled test traffic mimicking lab and honeypot attack/benign scenarios."""
    LOGGER.info("Generating controlled lab traffic scenarios via Scapy...")
    packets_to_save = []
    accumulated_flows = []
    
    base_time = time.time()
    
    # Helper to convert Scapy pkt to PacketObservation
    def to_observation(pkt, ts: float) -> PacketObservation:
        src_ip = pkt[IP].src if IP in pkt else "0.0.0.0"
        dst_ip = pkt[IP].dst if IP in pkt else "0.0.0.0"
        proto = "OTHER"
        proto_num = 0
        sport = 0
        dport = 0
        flags = set()
        ttl = pkt[IP].ttl if IP in pkt else 64
        
        if TCP in pkt:
            proto = "TCP"
            proto_num = 6
            sport = pkt[TCP].sport
            dport = pkt[TCP].dport
            f_str = str(pkt[TCP].flags)
            flags = set(f_str)
        elif UDP in pkt:
            proto = "UDP"
            proto_num = 17
            sport = pkt[UDP].sport
            dport = pkt[UDP].dport
        elif ICMP in pkt:
            proto = "ICMP"
            proto_num = 1
            
        header_len = 54 if TCP in pkt else (42 if UDP in pkt else 34)
        return PacketObservation(
            timestamp=ts,
            source_ip=src_ip,
            destination_ip=dst_ip,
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

    # Scenario 1: Benign HTTP Client-Server Transactions (Normal traffic to honeypot / web service)
    # 50 simulated normal HTTP GET requests and responses
    for i in range(50):
        client_ip = f"192.168.1.{10 + (i % 20)}"
        server_ip = "192.168.1.100"
        c_port = 40000 + i
        s_port = 80
        t = base_time + i * 2.5
        
        p1 = IP(src=client_ip, dst=server_ip, ttl=64)/TCP(sport=c_port, dport=s_port, flags="S")
        p2 = IP(src=server_ip, dst=client_ip, ttl=64)/TCP(sport=s_port, dport=c_port, flags="SA")
        p3 = IP(src=client_ip, dst=server_ip, ttl=64)/TCP(sport=c_port, dport=s_port, flags="A")
        p4 = IP(src=client_ip, dst=server_ip, ttl=64)/TCP(sport=c_port, dport=s_port, flags="PA")/("GET /index.html HTTP/1.1\r\nHost: test\r\n\r\n")
        p5 = IP(src=server_ip, dst=client_ip, ttl=64)/TCP(sport=s_port, dport=c_port, flags="PA")/("HTTP/1.1 200 OK\r\nContent-Length: 128\r\n\r\n" + "X"*128)
        p6 = IP(src=client_ip, dst=server_ip, ttl=64)/TCP(sport=c_port, dport=s_port, flags="FA")
        p7 = IP(src=server_ip, dst=client_ip, ttl=64)/TCP(sport=s_port, dport=c_port, flags="FA")
        
        pkts = [p1, p2, p3, p4, p5, p6, p7]
        flow = None
        for step, pkt in enumerate(pkts):
            pkt_time = t + step * 0.015
            obs = to_observation(pkt, pkt_time)
            if flow is None:
                flow = FlowAccumulator(obs)
            else:
                flow.add(obs)
            packets_to_save.append(pkt)
        accumulated_flows.append(flow.feature_map())

    # Scenario 2: Reconnaissance Port Scanning (SYN Scan & Connect Scan across ports)
    # Attacker scanning honeypot ports 21, 22, 23, 80, 443, 3306, 8080
    attacker_ip = "10.0.0.55"
    target_ip = "192.168.1.100"
    for port in [21, 22, 23, 80, 110, 143, 443, 3306, 5432, 6379, 8080, 8180, 8090, 9200]:
        t = base_time + 200.0 + port * 0.1
        # Half-open SYN scan: SYN -> SYN/ACK -> RST
        p1 = IP(src=attacker_ip, dst=target_ip, ttl=52)/TCP(sport=51234, dport=port, flags="S")
        p2 = IP(src=target_ip, dst=attacker_ip, ttl=64)/TCP(sport=port, dport=51234, flags="SA")
        p3 = IP(src=attacker_ip, dst=target_ip, ttl=52)/TCP(sport=51234, dport=port, flags="R")
        
        flow = FlowAccumulator(to_observation(p1, t))
        flow.add(to_observation(p2, t + 0.005))
        flow.add(to_observation(p3, t + 0.006))
        accumulated_flows.append(flow.feature_map())
        packets_to_save.extend([p1, p2, p3])

    # Scenario 3: DoS / DDoS High Rate Flooding (SYN Flood & UDP Flood bursts)
    # Burst flows with very high rates and short durations
    for flood_id in range(30):
        src_bot = f"172.16.{flood_id % 5}.{10 + flood_id}"
        t = base_time + 400.0 + flood_id * 1.0
        # Rapid UDP flood burst: 50 packets in 0.02s
        flow = None
        for p_idx in range(40):
            pkt = IP(src=src_bot, dst=target_ip, ttl=128)/UDP(sport=49152+p_idx, dport=80)/("FLOOD_PAYLOAD_" + "A"*60)
            obs = to_observation(pkt, t + p_idx * 0.0005)
            if flow is None:
                flow = FlowAccumulator(obs)
            else:
                flow.add(obs)
            packets_to_save.append(pkt)
        accumulated_flows.append(flow.feature_map())

    # Scenario 4: ICMP Ping & Reconnaissance
    for ping_id in range(25):
        t = base_time + 500.0 + ping_id * 0.5
        p1 = IP(src="10.0.0.70", dst=target_ip, ttl=64)/ICMP(type=8, code=0)/("PING_PROBE"*4)
        p2 = IP(src=target_ip, dst="10.0.0.70", ttl=64)/ICMP(type=0, code=0)/("PING_PROBE"*4)
        flow = FlowAccumulator(to_observation(p1, t))
        flow.add(to_observation(p2, t + 0.004))
        accumulated_flows.append(flow.feature_map())
        packets_to_save.extend([p1, p2])

    # Scenario 5: Brute Force SSH / Telnet Attempts (Short interactive bursts)
    for bf_id in range(25):
        t = base_time + 600.0 + bf_id * 1.5
        c_port = 38000 + bf_id
        p1 = IP(src="10.0.0.99", dst=target_ip, ttl=64)/TCP(sport=c_port, dport=22, flags="S")
        p2 = IP(src=target_ip, dst="10.0.0.99", ttl=64)/TCP(sport=22, dport=c_port, flags="SA")
        p3 = IP(src="10.0.0.99", dst=target_ip, ttl=64)/TCP(sport=c_port, dport=22, flags="A")
        p4 = IP(src="10.0.0.99", dst=target_ip, ttl=64)/TCP(sport=c_port, dport=22, flags="PA")/("SSH-2.0-OpenSSH_8.9p1\r\n")
        p5 = IP(src=target_ip, dst="10.0.0.99", ttl=64)/TCP(sport=22, dport=c_port, flags="PA")/("SSH-2.0-Cowrie_Honeypot\r\n")
        p6 = IP(src="10.0.0.99", dst=target_ip, ttl=64)/TCP(sport=c_port, dport=22, flags="R")
        
        flow = FlowAccumulator(to_observation(p1, t))
        for step, pkt in enumerate([p2, p3, p4, p5, p6], start=1):
            flow.add(to_observation(pkt, t + step * 0.02))
            packets_to_save.append(pkt)
        accumulated_flows.append(flow.feature_map())

    LOGGER.info("Generated %d controlled lab flows (%d raw packets).", len(accumulated_flows), len(packets_to_save))
    
    # Save PCAP file
    pcap_path = OUT_DIR / "lab_controlled_traffic.pcap"
    wrpcap(str(pcap_path), packets_to_save)
    LOGGER.info("Saved PCAP to %s", pcap_path)

    return accumulated_flows, packets_to_save

def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Generate Lab Controlled Traffic and extract 46 features
    lab_flows, _ = generate_controlled_lab_flows()
    df_lab = pd.DataFrame(lab_flows)

    # 2. Extract Sample from CICIoT2023 Training Files
    LOGGER.info("Extracting representative sample from CICIoT2023 train set...")
    files = discover_csv_files(DATA_DIR)
    train_files, _ = split_files(files, test_size=0.2, random_state=42)
    
    cic_chunks = []
    total_cic_rows = 0
    target_cic_rows = 50_000 # 50k rows provides accurate distribution baselines
    
    for src, raw_chunk in read_csv_chunks(train_files[:10], chunk_size=20_000):
        feats, _ = prepare_labeled_chunk(raw_chunk)
        if not feats.empty:
            cic_chunks.append(feats)
            total_cic_rows += len(feats)
            if total_cic_rows >= target_cic_rows:
                break
    df_cic = pd.concat(cic_chunks, ignore_index=True).iloc[:target_cic_rows]
    LOGGER.info("Extracted %d rows of CICIoT2023 train features.", len(df_cic))

    # 3. Compare Distribution for 11 Key Continuous Features
    LOGGER.info("Analyzing distribution divergence for 11 key features...")
    stats_comparison = []

    for feat in CRITICAL_11_FEATURES:
        cic_vals = df_cic[feat].dropna().values
        lab_vals = df_lab[feat].dropna().values
        
        # Median and IQR
        cic_med = float(np.median(cic_vals))
        cic_q25, cic_q75 = float(np.percentile(cic_vals, 25)), float(np.percentile(cic_vals, 75))
        cic_iqr = cic_q75 - cic_q25
        
        lab_med = float(np.median(lab_vals))
        lab_q25, lab_q75 = float(np.percentile(lab_vals, 25)), float(np.percentile(lab_vals, 75))
        lab_iqr = lab_q75 - lab_q25
        
        # KS-Test
        ks_stat, ks_pval = stats.ks_2samp(cic_vals, lab_vals)
        
        # PSI
        psi = calculate_psi(cic_vals, lab_vals, num_bins=10)
        
        # Interpretation
        if psi < 0.1:
            psi_interpret = "No shift (on dinh)"
        elif psi < 0.25:
            psi_interpret = "Moderate shift (bien dong vua)"
        else:
            psi_interpret = "Significant shift (lech phan phoi manh)"

        stats_comparison.append({
            "Feature": feat,
            "CICIoT2023 Median": round(cic_med, 4),
            "CICIoT2023 IQR": round(cic_iqr, 4),
            "Lab Traffic Median": round(lab_med, 4),
            "Lab Traffic IQR": round(lab_iqr, 4),
            "KS Statistic": round(ks_stat, 4),
            "KS p-value": f"{ks_pval:.2e}",
            "PSI": round(psi, 4),
            "Shift Assessment": psi_interpret
        })

    df_stats = pd.DataFrame(stats_comparison)
    df_stats.to_csv(OUT_DIR / "feature_distribution_comparison.csv", index=False)
    LOGGER.info("\n%s", df_stats.to_string(index=False))

    # 4. Binary Features Presence Proportion Comparison
    LOGGER.info("Analyzing binary flags proportion...")
    binary_features = [
        "HTTP", "HTTPS", "DNS", "Telnet", "SMTP", "SSH", "IRC", "TCP", "UDP", "DHCP", "ARP", "ICMP", "IPv", "LLC",
        "fin_flag_number", "syn_flag_number", "rst_flag_number", "psh_flag_number", "ack_flag_number"
    ]
    binary_comp = []
    for bf in binary_features:
        cic_pct = float(df_cic[bf].mean()) * 100 if bf in df_cic else 0.0
        lab_pct = float(df_lab[bf].mean()) * 100 if bf in df_lab else 0.0
        binary_comp.append({
            "Binary Feature": bf,
            "CICIoT2023 Occurrence (%)": round(cic_pct, 2),
            "Lab Traffic Occurrence (%)": round(lab_pct, 2),
            "Delta (%)": round(lab_pct - cic_pct, 2)
        })
    df_binary = pd.DataFrame(binary_comp)
    df_binary.to_csv(OUT_DIR / "binary_features_comparison.csv", index=False)

    # 5. Plotting Boxplot & Distribution Graphs for 11 Key Features
    fig, axes = plt.subplots(4, 3, figsize=(15, 16))
    axes = axes.flatten()

    for idx, feat in enumerate(CRITICAL_11_FEATURES):
        ax = axes[idx]
        cic_vals = df_cic[feat].values
        lab_vals = df_lab[feat].values
        
        # Take log1p for heavily skewed features to display nicely
        if feat in ["Rate", "Srate", "Drate", "Weight", "flow_duration", "Covariance", "Variance"]:
            cic_plot = np.log1p(np.maximum(cic_vals, 0))
            lab_plot = np.log1p(np.maximum(lab_vals, 0))
            y_label = f"log1p({feat})"
        else:
            cic_plot = cic_vals
            lab_plot = lab_vals
            y_label = feat

        ax.boxplot([cic_plot, lab_plot], tick_labels=["CICIoT2023", "Lab Traffic"], patch_artist=True,
                    boxprops=dict(facecolor="#ccebc5", color="#2b8cbe"),
                    medianprops=dict(color="red", linewidth=1.5))
        ax.set_title(f"{feat} (PSI={df_stats.loc[df_stats['Feature']==feat, 'PSI'].values[0]})", fontsize=10)
        ax.set_ylabel(y_label, fontsize=8)
        ax.grid(axis="y", linestyle=":", alpha=0.6)

    # Hide 12th unused subplot
    axes[11].axis("off")
    plt.suptitle("So Sánh Phân Phối 11 Đặc Trưng Trọng Yếu: CICIoT2023 vs Lưu Lượng Lab Thực Nghiệm", fontsize=14, y=0.99)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "distribution_11_features.png", dpi=200)
    plt.close()

    LOGGER.info("Nhiệm vụ 2 hoàn tất thành công! Đã lưu kết quả tại %s", OUT_DIR)

if __name__ == "__main__":
    main()

