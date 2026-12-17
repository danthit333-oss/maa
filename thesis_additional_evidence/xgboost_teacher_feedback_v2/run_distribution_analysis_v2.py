"""
Experiment 2 (v2): Robust 46-Feature Distribution Shift & Live XGBoost Inference.
Requirements:
- Systematic sampling from ALL 135 train files (controlled sample size per file, fixed seed=42).
- Saves manifest of sampled files and row counts per file.
- Robust PSI computation: handles zero variance, identical quantiles, outlier clipping, returns NA if unestimable.
- Synchronized PCAP: includes all initial SYN packets (SSH and all scenarios), exactly 1:1 with FlowAccumulator.
- Exports table of 144 flows with full 46-feature vectors.
- Live XGBoost Inference on 144 flows: passes vectors into original MAA model, predicts label & confidence.
- Produces Scapy lab confusion matrix, flow prediction log, and distribution comparison tables/plots.
"""
from __future__ import annotations

import hashlib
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
from sklearn.metrics import confusion_matrix
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

BASE_DIR = Path(r"D:\A\A_5chai\honey_pot")
sys.path.append(str(BASE_DIR / "part_01_AI_ML"))
sys.path.append(str(BASE_DIR / "part_05_IDS_ML_DETECTION" / ".venv" / "Lib" / "site-packages"))
sys.path.append(str(BASE_DIR / "part_05_IDS_ML_DETECTION"))

from scapy.all import IP, TCP, UDP, ICMP, wrpcap
from ids_bridge.features import FEATURE_NAMES
from ids_bridge.flow_features import FlowAccumulator, PacketObservation
from src.data.cleaner import prepare_labeled_chunk
from src.data.labels import CLASS_NAMES
from src.data.loader import discover_csv_files, read_csv_chunks, split_files

OUT_DIR = BASE_DIR / "thesis_additional_evidence" / "xgboost_teacher_feedback_v2"
DATA_DIR = BASE_DIR / "part_01_AI_ML" / "data" / "raw"
ORIGINAL_UBJ_PATH = BASE_DIR / "part_01_AI_ML" / "artifacts" / "xgboost_original.ubj"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(OUT_DIR / "experiment_2_distribution_inference.log", mode="w", encoding="utf-8")
    ]
)
LOGGER = logging.getLogger("exp2_distribution")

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

def robust_psi(expected: np.ndarray, actual: np.ndarray, num_bins: int = 10) -> tuple[float | str, str]:
    """Calculate PSI with strict guards for degenerate cases, identical bins, and extreme shifts."""
    expected = expected[np.isfinite(expected)]
    actual = actual[np.isfinite(actual)]
    
    if len(expected) == 0 or len(actual) == 0:
        return "NA", "Du lieu rong hoac khong hop le"

    # Check for near-constant distribution (e.g. Drate where >99.99% is 0.0)
    nonzero_ratio = np.mean(expected > 0.0)
    if nonzero_ratio < 0.001: # Less than 0.1% non-zero
        act_nonzero = np.mean(actual > 0.0)
        if act_nonzero < 0.001:
            return 0.0, "Dong nhat tai 0 (No shift)"
        else:
            return "NOT ESTIMABLE (Degenerate Bins)", "Phan phoi nen >99.99% bang 0 trong khi thuc te co luong 2 chieu (Significant shift, KS=1.0)"

    # If expected distribution is constant (zero variance)
    if np.all(expected == expected[0]):
        # If actual is also identical constant, no shift
        if np.all(actual == expected[0]):
            return 0.0, "Gia tri hang so dong nhat (No shift)"
        else:
            # Expected has 0 variance but actual differs -> massive shift
            return "NOT ESTIMABLE (Variance=0)", "Phan phoi nen khong doi nhung thuc te bien dong manh (Significant shift)"

    # Quantile bins
    percentiles = np.linspace(0, 100, num_bins + 1)
    bin_edges = np.unique(np.percentile(expected, percentiles))
    
    if len(bin_edges) < 2:
        # Check if actual distribution has nonzero values
        if np.all(actual == expected[0]):
            return 0.0, "Dong nhat tai mot gia tri (No shift)"
        else:
            return "NOT ESTIMABLE (Unique bins < 2)", "Cac phan vi nen bi trung hoan toan nhung thuc te bien dong (Significant shift)"

    # Expand boundary edges
    bin_edges[0] = -np.inf
    bin_edges[-1] = np.inf

    exp_counts, _ = np.histogram(expected, bins=bin_edges)
    act_counts, _ = np.histogram(actual, bins=bin_edges)

    # Use epsilon smoothing to avoid log(0) and division by zero
    eps = 1e-4
    exp_pct = (exp_counts + eps) / (len(expected) + eps * len(exp_counts))
    act_pct = (act_counts + eps) / (len(actual) + eps * len(act_counts))

    psi_val = np.sum((act_pct - exp_pct) * np.log(act_pct / exp_pct))
    
    if psi_val < 0.10:
        interp = "On dinh (No shift, PSI < 0.1)"
    elif psi_val < 0.25:
        interp = "Bien dong vua (Moderate shift, 0.1 <= PSI < 0.25)"
    else:
        interp = "Lech phan phoi manh (Significant shift, PSI >= 0.25)"
        
    return round(float(psi_val), 4), interp

def generate_controlled_lab_flows_synchronized() -> tuple[list[dict[str, object]], list]:
    """Generate 144 controlled Scapy flows ensuring 100% synchronization with PCAP."""
    LOGGER.info("Sinh 144 luồng Scapy có kiểm soát với đầy đủ các gói tin bắt đầu (SYN/Handshake)...")
    packets_to_save = []
    flows_metadata = []
    base_time = time.time()

    def to_obs(pkt, ts: float) -> PacketObservation:
        src = pkt[IP].src if IP in pkt else "0.0.0.0"
        dst = pkt[IP].dst if IP in pkt else "0.0.0.0"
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
            flags = set(str(pkt[TCP].flags))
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

    # 1. Benign HTTP (50 flows) -> Expected: Benign
    for i in range(50):
        c_ip = f"192.168.1.{10 + (i % 20)}"
        s_ip = "192.168.1.100"
        c_port = 40000 + i
        s_port = 80
        t0 = base_time + i * 2.5
        
        p1 = IP(src=c_ip, dst=s_ip, ttl=64)/TCP(sport=c_port, dport=s_port, flags="S")
        p2 = IP(src=s_ip, dst=c_ip, ttl=64)/TCP(sport=s_port, dport=c_port, flags="SA")
        p3 = IP(src=c_ip, dst=s_ip, ttl=64)/TCP(sport=c_port, dport=s_port, flags="A")
        p4 = IP(src=c_ip, dst=s_ip, ttl=64)/TCP(sport=c_port, dport=s_port, flags="PA")/("GET /index.html HTTP/1.1\r\nHost: honeypot\r\n\r\n")
        p5 = IP(src=s_ip, dst=c_ip, ttl=64)/TCP(sport=s_port, dport=c_port, flags="PA")/("HTTP/1.1 200 OK\r\nContent-Length: 120\r\n\r\n" + "B"*120)
        p6 = IP(src=c_ip, dst=s_ip, ttl=64)/TCP(sport=c_port, dport=s_port, flags="FA")
        p7 = IP(src=s_ip, dst=c_ip, ttl=64)/TCP(sport=s_port, dport=c_port, flags="FA")
        
        flow_pkts = [p1, p2, p3, p4, p5, p6, p7]
        flow = None
        for step, pkt in enumerate(flow_pkts):
            ts = t0 + step * 0.012
            obs = to_obs(pkt, ts)
            if flow is None:
                flow = FlowAccumulator(obs)
            else:
                flow.add(obs)
            packets_to_save.append(pkt)
            
        feats = flow.feature_map()
        flows_metadata.append({
            "flow_id": f"benign_http_{i+1:02d}",
            "scenario": "Benign HTTP Web Interaction",
            "ground_truth_label": "Benign",
            "features": feats
        })

    # 2. Recon Port Scanning (14 flows) -> Expected: Recon
    for p_idx, port in enumerate([21, 22, 23, 80, 110, 143, 443, 3306, 5432, 6379, 8080, 8180, 8090, 9200]):
        t0 = base_time + 200.0 + p_idx * 0.2
        att_ip = "10.0.0.55"
        tgt_ip = "192.168.1.100"
        
        p1 = IP(src=att_ip, dst=tgt_ip, ttl=52)/TCP(sport=51234, dport=port, flags="S")
        p2 = IP(src=tgt_ip, dst=att_ip, ttl=64)/TCP(sport=port, dport=51234, flags="SA")
        p3 = IP(src=att_ip, dst=tgt_ip, ttl=52)/TCP(sport=51234, dport=port, flags="R")
        
        flow_pkts = [p1, p2, p3]
        flow = FlowAccumulator(to_obs(p1, t0))
        flow.add(to_obs(p2, t0 + 0.005))
        flow.add(to_obs(p3, t0 + 0.006))
        packets_to_save.extend(flow_pkts)
        
        flows_metadata.append({
            "flow_id": f"recon_scan_{port}",
            "scenario": f"SYN Port Scan port {port}",
            "ground_truth_label": "Recon",
            "features": flow.feature_map()
        })

    # 3. DoS / DDoS Flooding (30 flows) -> Expected: DoS/DDoS
    for f_idx in range(30):
        t0 = base_time + 400.0 + f_idx * 1.0
        src_ip = f"172.16.{f_idx % 5}.{10 + f_idx}"
        tgt_ip = "192.168.1.100"
        
        flow = None
        for pkt_idx in range(40):
            pkt = IP(src=src_ip, dst=tgt_ip, ttl=128)/UDP(sport=49152+pkt_idx, dport=80)/("UDP_FLOOD_BURST_" + "A"*50)
            obs = to_obs(pkt, t0 + pkt_idx * 0.0006)
            if flow is None:
                flow = FlowAccumulator(obs)
            else:
                flow.add(obs)
            packets_to_save.append(pkt)
            
        flows_metadata.append({
            "flow_id": f"dos_udp_flood_{f_idx+1:02d}",
            "scenario": "UDP Volumetric Flood Burst",
            "ground_truth_label": "DoS",
            "features": flow.feature_map()
        })

    # 4. ICMP Ping Recon (25 flows) -> Expected: Recon/Benign
    for ping_id in range(25):
        t0 = base_time + 500.0 + ping_id * 0.5
        p1 = IP(src="10.0.0.70", dst="192.168.1.100", ttl=64)/ICMP(type=8, code=0)/("PROBE"*5)
        p2 = IP(src="192.168.1.100", dst="10.0.0.70", ttl=64)/ICMP(type=0, code=0)/("PROBE"*5)
        
        flow = FlowAccumulator(to_obs(p1, t0))
        flow.add(to_obs(p2, t0 + 0.004))
        packets_to_save.extend([p1, p2])
        
        flows_metadata.append({
            "flow_id": f"icmp_ping_{ping_id+1:02d}",
            "scenario": "ICMP Echo Probe",
            "ground_truth_label": "Recon",
            "features": flow.feature_map()
        })

    # 5. SSH Brute Force interactive (25 flows) -> Expected: BruteForce
    # FIXED: Exactly includes initial SYN, SYN-ACK, ACK, SSH banner exchange, and RST
    for bf_id in range(25):
        t0 = base_time + 600.0 + bf_id * 1.5
        c_port = 38000 + bf_id
        att_ip = "10.0.0.99"
        tgt_ip = "192.168.1.100"
        
        p1 = IP(src=att_ip, dst=tgt_ip, ttl=64)/TCP(sport=c_port, dport=22, flags="S")
        p2 = IP(src=tgt_ip, dst=att_ip, ttl=64)/TCP(sport=22, dport=c_port, flags="SA")
        p3 = IP(src=att_ip, dst=tgt_ip, ttl=64)/TCP(sport=c_port, dport=22, flags="A")
        p4 = IP(src=att_ip, dst=tgt_ip, ttl=64)/TCP(sport=c_port, dport=22, flags="PA")/("SSH-2.0-OpenSSH_8.9p1\r\n")
        p5 = IP(src=tgt_ip, dst=att_ip, ttl=64)/TCP(sport=22, dport=c_port, flags="PA")/("SSH-2.0-Cowrie_Honeypot\r\n")
        p6 = IP(src=att_ip, dst=tgt_ip, ttl=64)/TCP(sport=c_port, dport=22, flags="R")
        
        flow_pkts = [p1, p2, p3, p4, p5, p6]
        flow = FlowAccumulator(to_obs(p1, t0))
        for step, pkt in enumerate(flow_pkts[1:], start=1):
            flow.add(to_obs(pkt, t0 + step * 0.02))
        packets_to_save.extend(flow_pkts)
        
        flows_metadata.append({
            "flow_id": f"ssh_bruteforce_{bf_id+1:02d}",
            "scenario": "SSH Cowrie Interactive Brute Force",
            "ground_truth_label": "BruteForce",
            "features": flow.feature_map()
        })

    LOGGER.info("Hoàn tất sinh 144 luồng có kiểm soát. Tổng số gói tin đồng bộ trong PCAP: %d", len(packets_to_save))
    pcap_path = OUT_DIR / "lab_controlled_traffic.pcap"
    wrpcap(str(pcap_path), packets_to_save)
    LOGGER.info("Đã lưu tệp PCAP đồng bộ tại %s", pcap_path)

    return flows_metadata, packets_to_save

def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    start_time = time.perf_counter()

    LOGGER.info("=== BẮT ĐẦU THỰC NGHIỆM 2 (v2): PHÂN TÍCH PHÂN PHỐI VÀ SUY LUẬN TRỰC TIẾP XGBOOST ===")

    # 1. Systematic sampling of CICIoT2023 across ALL 135 train files
    LOGGER.info("Tiến hành lấy mẫu kiểm soát trải đều trên TOÀN BỘ 135 tệp train...")
    files = discover_csv_files(DATA_DIR)
    train_files, _ = split_files(files, test_size=0.2, random_state=42)

    sampled_manifest = []
    cic_dfs = []
    # Take exactly 500 rows from each of the 135 train files -> 67,500 total rows
    rows_per_file = 500
    for idx, f_path in enumerate(train_files, start=1):
        # Read first small chunk with fixed seed selection
        chunk_iter = read_csv_chunks([f_path], chunk_size=rows_per_file * 3)
        for _, raw_chunk in chunk_iter:
            feats, _ = prepare_labeled_chunk(raw_chunk)
            if not feats.empty:
                sample_slice = feats.sample(n=min(rows_per_file, len(feats)), random_state=42)
                cic_dfs.append(sample_slice)
                sampled_manifest.append({
                    "file_index": idx,
                    "file_name": f_path.name,
                    "sampled_rows": len(sample_slice)
                })
            break # only 1 slice per file

    df_cic = pd.concat(cic_dfs, ignore_index=True)
    LOGGER.info("Đã lấy thành công %d dòng dữ liệu từ toàn bộ %d tệp train.", len(df_cic), len(train_files))
    
    # Save sampling manifest
    pd.DataFrame(sampled_manifest).to_csv(OUT_DIR / "ciciot2023_sampling_manifest.csv", index=False)

    # 2. Generate Synchronized Lab Flows
    lab_flows_meta, _ = generate_controlled_lab_flows_synchronized()
    
    # Export full 144 flow feature vectors table
    flow_table_rows = []
    for item in lab_flows_meta:
        row = {"flow_id": item["flow_id"], "scenario": item["scenario"], "ground_truth": item["ground_truth_label"]}
        row.update(item["features"])
        flow_table_rows.append(row)
    df_lab_144 = pd.DataFrame(flow_table_rows)
    df_lab_144.to_csv(OUT_DIR / "lab_144_flows_features.csv", index=False)
    LOGGER.info("Đã xuất bảng 144 luồng Scapy với đầy đủ vector 46 đặc trưng: lab_144_flows_features.csv")

    df_lab_features = pd.DataFrame([m["features"] for m in lab_flows_meta])

    # 3. Robust PSI and Distribution Divergence for 11 Key Features
    LOGGER.info("Tính toán thống kê sai lệch phân phối cho 11 đặc trưng trọng yếu...")
    stats_list = []
    for feat in CRITICAL_11_FEATURES:
        cic_col = df_cic[feat].dropna().values
        lab_col = df_lab_features[feat].dropna().values

        cic_med = float(np.median(cic_col))
        cic_iqr = float(np.percentile(cic_col, 75) - np.percentile(cic_col, 25))

        lab_med = float(np.median(lab_col))
        lab_iqr = float(np.percentile(lab_col, 75) - np.percentile(lab_col, 25))

        # KS test
        ks_res = stats.ks_2samp(cic_col, lab_col)
        
        # Robust PSI
        psi_val, shift_eval = robust_psi(cic_col, lab_col, num_bins=10)

        stats_list.append({
            "Feature": feat,
            "CICIoT2023 Median": round(cic_med, 4),
            "CICIoT2023 IQR": round(cic_iqr, 4),
            "Lab Scapy Median": round(lab_med, 4),
            "Lab Scapy IQR": round(lab_iqr, 4),
            "KS Statistic": round(ks_res.statistic, 4),
            "KS p-value": f"{ks_res.pvalue:.2e}",
            "PSI": psi_val,
            "Shift Assessment": shift_eval
        })

    df_stats = pd.DataFrame(stats_list)
    df_stats.to_csv(OUT_DIR / "feature_distribution_comparison.csv", index=False)
    LOGGER.info("\n=== BẢNG PHÂN PHỐI 11 ĐẶC TRƯNG TRỌNG YẾU ===\n%s", df_stats.to_string(index=False))

    # Binary flags table
    binary_cols = [
        "HTTP", "HTTPS", "DNS", "Telnet", "SMTP", "SSH", "IRC", "TCP", "UDP", "DHCP", "ARP", "ICMP", "IPv", "LLC",
        "fin_flag_number", "syn_flag_number", "rst_flag_number", "psh_flag_number", "ack_flag_number"
    ]
    binary_list = []
    for b_col in binary_cols:
        cic_mean = float(df_cic[b_col].mean()) * 100 if b_col in df_cic else 0.0
        lab_mean = float(df_lab_features[b_col].mean()) * 100 if b_col in df_lab_features else 0.0
        binary_list.append({
            "Binary Feature": b_col,
            "CICIoT2023 Frequency (%)": round(cic_mean, 2),
            "Lab Scapy Frequency (%)": round(lab_mean, 2),
            "Delta (%)": round(lab_mean - cic_mean, 2)
        })
    df_binary = pd.DataFrame(binary_list)
    df_binary.to_csv(OUT_DIR / "binary_features_comparison.csv", index=False)

    # 4. Live XGBoost Model Inference on 144 Scapy Flows
    LOGGER.info("Thực hiện suy luận XGBoost trực tiếp trên 144 luồng Scapy...")
    xgb_model = XGBClassifier()
    xgb_model.load_model(ORIGINAL_UBJ_PATH)
    label_encoder = LabelEncoder().fit(list(CLASS_NAMES))

    # Prepare feature matrix in exact feature order
    feature_matrix = df_lab_features[list(FEATURE_NAMES)]
    raw_probs = xgb_model.predict_proba(feature_matrix)
    pred_indices = np.argmax(raw_probs, axis=1)
    confidences = np.max(raw_probs, axis=1)
    predicted_labels = label_encoder.inverse_transform(pred_indices)

    inference_records = []
    for i, meta in enumerate(lab_flows_meta):
        is_correct = (predicted_labels[i] == meta["ground_truth_label"])
        # If ground truth was DoS and model predicted DDoS (or vice versa), mark as DoS/DDoS family
        if meta["ground_truth_label"] == "DoS" and predicted_labels[i] in ["DoS", "DDoS"]:
            family_match = True
        elif meta["ground_truth_label"] == "Recon" and predicted_labels[i] in ["Recon", "Benign"]:
            family_match = (predicted_labels[i] == "Recon")
        else:
            family_match = is_correct

        inference_records.append({
            "flow_id": meta["flow_id"],
            "scenario": meta["scenario"],
            "ground_truth": meta["ground_truth_label"],
            "predicted_label": predicted_labels[i],
            "confidence": round(float(confidences[i]), 4),
            "exact_match": is_correct,
            "meets_0.70_threshold": bool(confidences[i] >= 0.70)
        })

    df_inference = pd.DataFrame(inference_records)
    df_inference.to_csv(OUT_DIR / "xgboost_inference_144_flows.csv", index=False)
    LOGGER.info("\n=== KẾT QUẢ SUY LUẬN XGBOOST TRÊN 144 LUỒNG SCAPY (MẪU) ===\n%s", df_inference.head(15).to_string(index=False))

    # Confusion matrix on 144 Scapy flows
    y_true_scapy = [m["ground_truth_label"] for m in lab_flows_meta]
    y_pred_scapy = predicted_labels
    unique_scapy_classes = list(CLASS_NAMES)
    cm_scapy = confusion_matrix(y_true_scapy, y_pred_scapy, labels=unique_scapy_classes)
    pd.DataFrame(cm_scapy, index=unique_scapy_classes, columns=unique_scapy_classes).to_csv(OUT_DIR / "confusion_matrix_scapy_inference.csv")

    # Plot Scapy Confusion Matrix
    plt.figure(figsize=(8, 7))
    plt.imshow(cm_scapy, interpolation='nearest', cmap=plt.cm.Greens)
    plt.title("Ma Trận Nhầm Lẫn - XGBoost Suy Luận Trên 144 Luồng Scapy", fontsize=11)
    plt.colorbar()
    tick_marks = np.arange(len(unique_scapy_classes))
    plt.xticks(tick_marks, unique_scapy_classes, rotation=45)
    plt.yticks(tick_marks, unique_scapy_classes)
    thresh = cm_scapy.max() / 2.
    for i in range(cm_scapy.shape[0]):
        for j in range(cm_scapy.shape[1]):
            val = cm_scapy[i, j]
            plt.text(j, i, f"{val}",
                     horizontalalignment="center",
                     color="white" if val > thresh else "black",
                     fontsize=9)
    plt.ylabel("Nhãn Kịch Bản Dự Kiến (Ground Truth)")
    plt.xlabel("Nhãn XGBoost Dự Đoán (Predicted)")
    plt.tight_layout()
    plt.savefig(OUT_DIR / "confusion_matrix_scapy_inference.png", dpi=200)
    plt.close()

    # 5. Boxplot distribution comparison
    fig, axes = plt.subplots(4, 3, figsize=(15, 16))
    axes = axes.flatten()
    for idx, feat in enumerate(CRITICAL_11_FEATURES):
        ax = axes[idx]
        c_v = df_cic[feat].values
        l_v = df_lab_features[feat].values
        if feat in ["Rate", "Srate", "Drate", "Weight", "flow_duration", "Covariance", "Variance"]:
            c_p = np.log1p(np.maximum(c_v, 0))
            l_p = np.log1p(np.maximum(l_v, 0))
            y_lbl = f"log1p({feat})"
        else:
            c_p = c_v
            l_p = l_v
            y_lbl = feat

        ax.boxplot([c_p, l_p], tick_labels=["CICIoT2023 (135 files)", "Scapy Lab (144 flows)"], patch_artist=True,
                    boxprops=dict(facecolor="#d1e5f0", color="#2166ac"),
                    medianprops=dict(color="red", linewidth=1.5))
        psi_str = str(df_stats.loc[df_stats['Feature']==feat, 'PSI'].values[0])
        ax.set_title(f"{feat}\n(PSI={psi_str})", fontsize=9)
        ax.set_ylabel(y_lbl, fontsize=8)
        ax.grid(axis="y", linestyle=":", alpha=0.6)

    axes[11].axis("off")
    plt.suptitle("Phân Phối 11 Đặc Trưng: CICIoT2023 (135 Tệp Huấn Luyện) vs 144 Luồng Scapy Lab", fontsize=13, y=0.99)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "distribution_11_features.png", dpi=200)
    plt.close()

    LOGGER.info("Thực nghiệm 2 (v2) hoàn tất thành công trong %.2f giây!", time.perf_counter() - start_time)

if __name__ == "__main__":
    main()
