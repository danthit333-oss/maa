"""
Final Documentation Patch V5.1.1 Builder & Audit Runner for CP21 XGBoost Evidence Package.
Creates `thesis_additional_evidence/xgboost_teacher_feedback_v5_1_1/` and
`thesis_additional_evidence/XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1_1.zip`
while preserving `xgboost_teacher_feedback_v5` and `xgboost_teacher_feedback_v5_1` untouched.

Supports configurable BASE_DIR via `--base-dir <path>` or `MAA_BASE_DIR` environment variable
(defaults to repository root derived from `__file__`, avoiding hardcoded drive letters).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import sys
import time
from pathlib import Path


def resolve_base_dir() -> Path:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--base-dir", type=str, default=None)
    args, _ = parser.parse_known_args()
    if args.base_dir:
        return Path(args.base_dir).resolve()
    env_dir = os.environ.get("MAA_BASE_DIR")
    if env_dir:
        return Path(env_dir).resolve()
    return Path(__file__).resolve().parents[2]


BASE_DIR = resolve_base_dir()
sys.path.append(str(BASE_DIR / "part_01_AI_ML"))
sys.path.append(str(BASE_DIR / "part_05_IDS_ML_DETECTION" / ".venv" / "Lib" / "site-packages"))
sys.path.append(str(BASE_DIR / "part_05_IDS_ML_DETECTION"))

import joblib
import matplotlib
import numpy as np
import pandas as pd
import scapy
import scipy
import sklearn
import xgboost as xgb
from scapy.all import Ether, IP, IPv6, TCP, UDP, ICMP, Raw, wrpcap
from scapy.layers.l2 import LLC

from ids_bridge.flow_features import FlowAccumulator, PacketObservation

V4_DIR = BASE_DIR / "thesis_additional_evidence" / "xgboost_teacher_feedback_v4"
V5_DIR = BASE_DIR / "thesis_additional_evidence" / "xgboost_teacher_feedback_v5"
V5_1_DIR = BASE_DIR / "thesis_additional_evidence" / "xgboost_teacher_feedback_v5_1"
OUT_DIR = BASE_DIR / "thesis_additional_evidence" / "xgboost_teacher_feedback_v5_1_1"


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def inspect_packet_layers(pkt) -> dict[str, int | bool | str]:
    raw_bytes = bytes(pkt)
    packet_length = len(raw_bytes)
    eth_header_len = 14 if Ether in pkt else 0
    is_llc = bool(LLC in pkt)
    is_ipv = bool((IP in pkt) or (IPv6 in pkt))

    ip_header_len = 0
    ttl = 64
    src_ip = "0.0.0.0"
    dst_ip = "0.0.0.0"
    if IP in pkt:
        ip_layer = pkt[IP]
        ip_header_len = int(ip_layer.ihl * 4) if getattr(ip_layer, "ihl", None) else 20
        ttl = int(ip_layer.ttl)
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)

    transport_header_len = 0
    payload_length = 0
    protocol = "OTHER"
    sport = 0
    dport = 0
    tcp_flags = ""

    if TCP in pkt:
        protocol = "TCP"
        tcp_layer = pkt[TCP]
        sport = int(tcp_layer.sport)
        dport = int(tcp_layer.dport)
        transport_header_len = int(tcp_layer.dataofs * 4) if getattr(tcp_layer, "dataofs", None) else 20
        payload_length = len(bytes(tcp_layer.payload)) if tcp_layer.payload else 0
        flag_str = str(tcp_layer.flags)
        for ch in ["F", "S", "R", "P", "A", "U", "E", "C"]:
            if ch in flag_str:
                tcp_flags += ch
    elif UDP in pkt:
        protocol = "UDP"
        udp_layer = pkt[UDP]
        sport = int(udp_layer.sport)
        dport = int(udp_layer.dport)
        transport_header_len = 8
        payload_length = len(bytes(udp_layer.payload)) if udp_layer.payload else 0
    elif ICMP in pkt:
        protocol = "ICMP"
        transport_header_len = 8
        icmp_layer = pkt[ICMP]
        payload_length = len(bytes(icmp_layer.payload)) if icmp_layer.payload else 0

    header_length = eth_header_len + ip_header_len + transport_header_len
    assert header_length + payload_length == packet_length
    assert header_length <= packet_length
    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "sport": sport,
        "dport": dport,
        "protocol": protocol,
        "ttl": ttl,
        "packet_length": packet_length,
        "eth_header_len": eth_header_len,
        "ip_header_len": ip_header_len,
        "transport_header_len": transport_header_len,
        "header_length": header_length,
        "payload_length": payload_length,
        "tcp_flags": tcp_flags,
        "is_ipv": is_ipv,
        "is_llc": is_llc,
    }


def make_obs_from_scapy_pkt(
    pkt, explicit_ts: float | None = None, emulate_live_sensor_llc: bool = False
) -> tuple[PacketObservation, int]:
    ts = float(explicit_ts) if explicit_ts is not None else float(pkt.time)
    info = inspect_packet_layers(pkt)
    pkt.time = ts
    proto = str(info["protocol"])
    proto_num = 6 if proto == "TCP" else (17 if proto == "UDP" else (1 if proto == "ICMP" else 0))
    return (
        PacketObservation(
            timestamp=ts,
            source_ip=str(info["src_ip"]),
            destination_ip=str(info["dst_ip"]),
            source_port=int(info["sport"]),
            destination_port=int(info["dport"]),
            protocol=proto,
            protocol_number=proto_num,
            packet_length=int(info["packet_length"]),
            header_length=int(info["header_length"]),
            ttl=int(info["ttl"]),
            tcp_flags=frozenset(str(info["tcp_flags"])),
            is_ipv=bool(info["is_ipv"]),
            is_llc=True if emulate_live_sensor_llc else bool(info["is_llc"]),
        ),
        int(info["payload_length"]),
    )


def tcp_and_payload_presence_port_heuristic(acc: FlowAccumulator, payload_bytes_total: int) -> set[str]:
    """
    Mode B: TCP + Payload Presence Port Heuristic (Standalone Experimental Audit Only).
    - Checks transport protocol == 'TCP', payload_bytes_total > 0, and service port membership
      for HTTP, HTTPS, SSH, Telnet, SMTP, IRC.
    - Does NOT parse HTTP, TLS, or SSH application-layer syntax (NOT L7 DPI).
    - NOT deployed in production MAA.
    """
    if acc.first is None:
        return set()
    proto = acc.first.protocol.upper()
    ports = {acc.first.source_port, acc.first.destination_port}
    valid_services: set[str] = set()
    if proto == "TCP" and payload_bytes_total > 0:
        if ports.intersection({80, 8080, 8000, 8888}):
            valid_services.add("HTTP")
        if ports.intersection({443, 8443}):
            valid_services.add("HTTPS")
        if ports.intersection({22, 2222}):
            valid_services.add("SSH")
        if ports.intersection({23}):
            valid_services.add("Telnet")
        if ports.intersection({25, 465, 587}):
            valid_services.add("SMTP")
        if ports.intersection({194, *range(6660, 6670), 6697}):
            valid_services.add("IRC")
    elif proto == "UDP" and payload_bytes_total > 0:
        if ports.intersection({67, 68}):
            valid_services.add("DHCP")
    if proto in {"UDP", "TCP"} and payload_bytes_total > 0:
        if ports.intersection({53}):
            valid_services.add("DNS")
    return valid_services


def float_metrics_from_rounded_csv_cm(matrix: np.ndarray, class_names: list[str]) -> dict[str, object]:
    """
    Compute aggregate and per-class metrics from the 2-decimal rounded floating-point
    weighted confusion matrix CSV without casting cells to int64.
    """
    m = np.asarray(matrix, dtype=np.float64)
    true_support = m.sum(axis=1)
    predicted_support = m.sum(axis=0)
    true_positive = np.diag(m)
    total = float(m.sum())

    precision = np.divide(
        true_positive,
        predicted_support,
        out=np.zeros_like(true_positive, dtype=np.float64),
        where=predicted_support != 0,
    )
    recall = np.divide(
        true_positive,
        true_support,
        out=np.zeros_like(true_positive, dtype=np.float64),
        where=true_support != 0,
    )
    f1 = np.divide(
        2.0 * precision * recall,
        precision + recall,
        out=np.zeros_like(precision, dtype=np.float64),
        where=(precision + recall) != 0,
    )
    populated = true_support > 0
    weights = true_support / total if total > 0 else np.zeros_like(true_support, dtype=np.float64)

    per_class = {
        name: {
            "precision": float(precision[idx]),
            "recall": float(recall[idx]),
            "f1": float(f1[idx]),
            "weighted_support_rounded_2dec": round(float(true_support[idx]), 2),
        }
        for idx, name in enumerate(class_names)
    }
    benign_idx = class_names.index("Benign")
    benign_fpr = float((true_support[benign_idx] - true_positive[benign_idx]) / true_support[benign_idx])
    return {
        "matrix_source_type": "Floating-point matrix rounded to 2 decimals (from confusion_matrix_*_weighted.csv)",
        "accuracy": float(true_positive.sum() / total),
        "macro_precision": float(precision[populated].mean()),
        "macro_recall": float(recall[populated].mean()),
        "macro_f1": float(f1[populated].mean()),
        "weighted_f1": float((f1 * weights).sum()),
        "benign_false_positive_rate": benign_fpr,
        "csv_matrix_sum_rows": round(total, 2),
        "per_class": per_class,
        "confusion_matrix_float_rounded_2dec": np.round(m, 2).tolist(),
        "class_order": list(class_names),
    }


def main():
    t0 = time.perf_counter()
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # 0. Copy all existing V5.1 files into V5_1_1 (excluding report/manifest/scripts we regenerate)
    skip_names = {
        "ARTIFACTS_MANIFEST_SHA256.csv",
        "REPORT_XGBOOST_TEACHER_FEEDBACK.md",
        "build_v5_1.py",
        "generate_report_and_manifest_v5_1.py",
        "teacher_feedback_v5_1_checklist.csv",
    }
    for item in V5_1_DIR.iterdir():
        if item.is_file() and item.name not in skip_names:
            shutil.copy2(item, OUT_DIR / item.name)

    # =========================================================================
    # ITEM 6: INCLUDE V4 FEATURE CSV DEPENDENCY (lab_144_flows_features_v4.csv)
    # =========================================================================
    v4_bundled_csv = OUT_DIR / "lab_144_flows_features_v4.csv"
    if not v4_bundled_csv.exists():
        v4_src_csv = V4_DIR / "lab_144_flows_features.csv"
        if not v4_src_csv.exists():
            raise FileNotFoundError(
                f"Required V4 input feature table not found at {v4_bundled_csv} or {v4_src_csv}"
            )
        shutil.copy2(v4_src_csv, v4_bundled_csv)
    print(f"[Item 6] Bundled V4 dependency: {v4_bundled_csv.name} (SHA256={file_sha256(v4_bundled_csv)})")

    manifest_data = json.loads((OUT_DIR / "xgboost_original_manifest.json").read_text(encoding="utf-8"))
    manifest_features: list[str] = manifest_data["feature_names"]
    class_names: list[str] = manifest_data["class_names"]

    booster = xgb.Booster()
    booster.load_model(str(OUT_DIR / "xgboost_original.ubj"))

    def predict_booster(vec_46: list[float] | np.ndarray) -> tuple[str, float, dict[str, float]]:
        arr = np.asarray(vec_46, dtype=np.float32).reshape(1, 46)
        dm = xgb.DMatrix(arr, feature_names=manifest_features)
        probs = booster.predict(dm)[0]
        pred_idx = int(np.argmax(probs))
        pred_label = class_names[pred_idx]
        max_prob = float(probs[pred_idx])
        prob_dict = {class_names[i]: round(float(probs[i]), 6) for i in range(len(class_names))}
        return pred_label, max_prob, prob_dict

    # =========================================================================
    # ITEM 5 & TASK 1: STANDARDIZE MODE B NAME TO TCP + Payload Presence Port Heuristic
    # =========================================================================
    print("[Item 5] Updating Mode B terminology to 'TCP + Payload Presence Port Heuristic'...")
    udp80_scenarios = [
        {
            "flow_id": "udp_port80_test_01",
            "src_ip": "10.0.0.201",
            "dst_ip": "192.168.1.100",
            "sport": 50000,
            "dport": 80,
            "pkt_count": 5,
            "payload": b"UDP_PORT80_TEST_NON_HTTP_PAYLOAD_36B",
            "inter_pkt_gap": 0.010,
            "description": "5-packet unidirectional Ethernet II / IPv4 / UDP flow (sport=50000 -> dport=80) with 36B non-HTTP payload",
        },
        {
            "flow_id": "udp_port80_test_02",
            "src_ip": "10.0.0.202",
            "dst_ip": "192.168.1.100",
            "sport": 50000,
            "dport": 80,
            "pkt_count": 1,
            "payload": b"UDP_PORT80_SINGLE_PROBE_PAYLOAD_32B!",
            "inter_pkt_gap": 0.010,
            "description": "Single-packet Ethernet II / IPv4 / UDP probe (sport=50000 -> dport=80) with 36B non-HTTP payload",
        },
        {
            "flow_id": "udp_port80_test_03",
            "src_ip": "10.0.0.203",
            "dst_ip": "192.168.1.100",
            "sport": 50000,
            "dport": 80,
            "pkt_count": 10,
            "payload": b"U" * 64,
            "inter_pkt_gap": 0.005,
            "description": "10-packet Ethernet II / IPv4 / UDP stream (sport=50000 -> dport=80) with 64B non-HTTP payload",
        },
        {
            "flow_id": "udp_port80_test_04",
            "src_ip": "10.0.0.204",
            "dst_ip": "192.168.1.100",
            "sport": 50000,
            "dport": 80,
            "pkt_count": 20,
            "payload": b"X" * 128,
            "inter_pkt_gap": 0.002,
            "description": "20-packet Ethernet II / IPv4 / UDP burst (sport=50000 -> dport=80) with 128B non-HTTP payload",
        },
        {
            "flow_id": "udp_port80_test_05_bidir",
            "src_ip": "10.0.0.205",
            "dst_ip": "192.168.1.100",
            "sport": 50000,
            "dport": 80,
            "pkt_count": 6,
            "payload": b"CUSTOM_UDP_REQUEST_AND_REPLY_PAYLOAD_40B",
            "inter_pkt_gap": 0.015,
            "bidirectional": True,
            "description": "6-packet bidirectional Ethernet II / IPv4 / UDP exchange (sport=50000 <-> dport=80) with 40B non-HTTP payload",
        },
    ]

    udp80_rows = []
    udp80_pcap_pkts = []
    base_ts = 1_700_005_000.0
    service_flag_names = ["HTTP", "HTTPS", "DNS", "Telnet", "SMTP", "SSH", "IRC", "DHCP"]

    for idx_s, sc in enumerate(udp80_scenarios):
        acc = None
        curr_ts = base_ts + idx_s * 10.0
        total_payload_bytes = 0
        for p_i in range(sc["pkt_count"]):
            is_reverse = bool(sc.get("bidirectional", False) and (p_i % 2 == 1))
            if not is_reverse:
                pkt_spec = (
                    Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff")
                    / IP(src=sc["src_ip"], dst=sc["dst_ip"], ttl=64)
                    / UDP(sport=sc["sport"], dport=sc["dport"])
                    / Raw(load=sc["payload"])
                )
            else:
                pkt_spec = (
                    Ether(src="aa:bb:cc:dd:ee:ff", dst="00:11:22:33:44:55")
                    / IP(src=sc["dst_ip"], dst=sc["src_ip"], ttl=64)
                    / UDP(sport=sc["dport"], dport=sc["sport"])
                    / Raw(load=sc["payload"])
                )
            pkt = Ether(bytes(pkt_spec))
            obs, pay_len = make_obs_from_scapy_pkt(pkt, explicit_ts=curr_ts, emulate_live_sensor_llc=False)
            if acc is None:
                acc = FlowAccumulator(obs)
            else:
                acc.add(obs)
            udp80_pcap_pkts.append(pkt)
            total_payload_bytes += pay_len
            curr_ts += sc["inter_pkt_gap"]

        # Mode A: MAA Port-Only Heuristic
        fmap_a = acc.feature_map()
        vec_a = [float(fmap_a[f]) for f in manifest_features]
        services_a = sorted(acc.services)
        pred_a, max_prob_a, probs_a = predict_booster(vec_a)

        # Mode B: TCP + Payload Presence Port Heuristic
        acc_b_services = tcp_and_payload_presence_port_heuristic(acc, total_payload_bytes)
        orig_services = set(acc.services)
        acc.services = set(acc_b_services)
        fmap_b = acc.feature_map()
        vec_b = [float(fmap_b[f]) for f in manifest_features]
        acc.services = orig_services
        services_b = sorted(acc_b_services)
        pred_b, max_prob_b, probs_b = predict_booster(vec_b)

        for mode_code, mode_desc, vec, svcs, pred_lbl, max_p, probs_map in [
            (
                "A_MAA_Port_Only_Heuristic",
                "MAA Original FlowAccumulator (Port-Only Heuristic: checks port in SERVICE_PORTS without L4 protocol check)",
                vec_a,
                services_a,
                pred_a,
                max_prob_a,
                probs_a,
            ),
            (
                "B_TCP_Payload_Presence_Port_Heuristic",
                "Standalone Audit Heuristic (TCP + Payload Presence Port Heuristic: checks TCP protocol + payload > 0 + service port; NOT L7 DPI parser; NOT deployed in production MAA)",
                vec_b,
                services_b,
                pred_b,
                max_prob_b,
                probs_b,
            ),
        ]:
            f_map = {manifest_features[i]: float(vec[i]) for i in range(46)}
            row_dict = {
                "flow_id": sc["flow_id"],
                "description": sc["description"],
                "ground_truth": "UDP_Test_Traffic (Non-HTTP)",
                "heuristic_mode": mode_code,
                "heuristic_description": mode_desc,
                "production_deployment_status": (
                    "DEPLOYED_IN_MAA_FLOW_FEATURES_PY"
                    if mode_code.startswith("A_")
                    else "STANDALONE_EXPERIMENTAL_AUDIT_ONLY (Not deployed in production MAA; not L7 DPI)"
                ),
                "framing": "Ethernet_II/IPv4/UDP",
                "src_ip": sc["src_ip"],
                "dst_ip": sc["dst_ip"],
                "src_port": sc["sport"],
                "dst_port": sc["dport"],
                "packet_count": sc["pkt_count"],
                "payload_bytes_per_pkt": len(sc["payload"]),
                "total_payload_bytes": total_payload_bytes,
                "HTTP_feature": f_map["HTTP"],
                "UDP_feature": f_map["UDP"],
                "TCP_feature": f_map["TCP"],
                "active_service_flags": ",".join(svcs) if svcs else "None",
                "service_flags_json": json.dumps({s: f_map[s] for s in service_flag_names}),
                "predicted_label": pred_lbl,
                "max_predicted_class_probability": round(max_p, 6),
                "prediction_changed_A_vs_B": (pred_a != pred_b),
                "max_prob_abs_diff_A_vs_B": round(abs(max_prob_a - max_prob_b), 9),
                "class_probabilities_json": json.dumps(probs_map),
                "feature_vector_46_json": json.dumps({k: round(v, 6) for k, v in f_map.items()}),
            }
            for f_name in manifest_features:
                row_dict[f"feat_{f_name}"] = round(f_map[f_name], 6)
            udp80_rows.append(row_dict)

    wrpcap(str(OUT_DIR / "udp_port80_test_traffic.pcap"), udp80_pcap_pkts)
    pd.DataFrame(udp80_rows).to_csv(OUT_DIR / "udp_port80_heuristic_audit.csv", index=False)

    # Re-create header_length_ablation_icmp_25flows.csv explicitly from bundled lab_144_flows_features_v4.csv
    df_v4_144 = pd.read_csv(v4_bundled_csv).set_index("flow_id")
    df_v5_144 = pd.read_csv(OUT_DIR / "lab_144_flows_features.csv").set_index("flow_id")
    icmp_flow_ids = [f"icmp_ping_{i:02d}" for i in range(1, 26)]
    icmp_ablation_rows = []
    hl_idx = manifest_features.index("Header_Length")
    llc_idx = manifest_features.index("LLC")
    pkt_size_cols = ["Tot_sum", "Min", "Max", "AVG", "Tot_size", "Magnitue"]
    pkt_size_indices = [manifest_features.index(c) for c in pkt_size_cols]

    for fid in icmp_flow_ids:
        v4_vec = df_v4_144.loc[fid, manifest_features].values.astype(np.float64)
        v5_vec = df_v5_144.loc[fid, manifest_features].values.astype(np.float64)

        p_v5_lbl, p_v5_prob, p_v5_dist = predict_booster(v5_vec)

        vec_v5_hl68 = v5_vec.copy()
        vec_v5_hl68[hl_idx] = v4_vec[hl_idx]
        p_v5_hl68_lbl, p_v5_hl68_prob, p_v5_hl68_dist = predict_booster(vec_v5_hl68)

        p_v4_lbl, p_v4_prob, _ = predict_booster(v4_vec)

        vec_v4_hl84 = v4_vec.copy()
        vec_v4_hl84[hl_idx] = v5_vec[hl_idx]
        p_v4_hl84_lbl, p_v4_hl84_prob, _ = predict_booster(vec_v4_hl84)

        vec_v5_pkt53 = v5_vec.copy()
        for idx_p in pkt_size_indices:
            vec_v5_pkt53[idx_p] = v4_vec[idx_p]
        p_v5_pkt53_lbl, p_v5_pkt53_prob, _ = predict_booster(vec_v5_pkt53)

        icmp_ablation_rows.append({
            "flow_id": fid,
            "scenario": "ICMP Echo Probe",
            "ground_truth": "Recon",
            "canonical_key_v5": df_v5_144.loc[fid, "canonical_key"],
            "v4_input_source_file": "lab_144_flows_features_v4.csv",
            "v5_input_source_file": "lab_144_flows_features.csv",
            "v5_Header_Length": float(v5_vec[hl_idx]),
            "v4_Header_Length": float(v4_vec[hl_idx]),
            "v5_AVG_packet_size": float(v5_vec[manifest_features.index("AVG")]),
            "v4_AVG_packet_size": float(v4_vec[manifest_features.index("AVG")]),
            "v5_LLC": float(v5_vec[llc_idx]),
            "v4_LLC": float(v4_vec[llc_idx]),
            "pred_V5_baseline_HL84_Pkt67_LLC0": p_v5_lbl,
            "max_prob_V5_baseline_HL84_Pkt67_LLC0": round(p_v5_prob, 6),
            "pred_ablation_45V5_plus_V4_HL68": p_v5_hl68_lbl,
            "max_prob_ablation_45V5_plus_V4_HL68": round(p_v5_hl68_prob, 6),
            "hl_only_ablation_on_v5_label_changed": (p_v5_lbl != p_v5_hl68_lbl),
            "hl_only_ablation_on_v5_prob_diff": round(p_v5_hl68_prob - p_v5_prob, 6),
            "pred_V4_baseline_HL68_Pkt53_LLC1": p_v4_lbl,
            "max_prob_V4_baseline_HL68_Pkt53_LLC1": round(p_v4_prob, 6),
            "pred_ablation_45V4_plus_V5_HL84": p_v4_hl84_lbl,
            "max_prob_ablation_45V4_plus_V5_HL84": round(p_v4_hl84_prob, 6),
            "hl_only_ablation_on_v4_label_changed": (p_v4_lbl != p_v4_hl84_lbl),
            "hl_only_ablation_on_v4_prob_diff": round(p_v4_hl84_prob - p_v4_prob, 6),
            "pred_ablation_V5_HL84_with_V4_PktSize53": p_v5_pkt53_lbl,
            "max_prob_ablation_V5_HL84_with_V4_PktSize53": round(p_v5_pkt53_prob, 6),
            "pktsize_group_ablation_label_changed": (p_v5_lbl != p_v5_pkt53_lbl),
            "v5_probs_json": json.dumps(p_v5_dist),
            "v5_with_v4_hl68_probs_json": json.dumps(p_v5_hl68_dist),
        })
    pd.DataFrame(icmp_ablation_rows).to_csv(OUT_DIR / "header_length_ablation_icmp_25flows.csv", index=False)

    # =========================================================================
    # ITEM 2: FIX WEIGHTED METRICS JSON (Separate legacy_int64 vs float_csv)
    # =========================================================================
    print("[Item 2] Restructuring comparison_metrics.json with separate legacy_int64 and float_csv objects...")
    v5_orig_comp = json.loads((V5_DIR / "comparison_metrics.json").read_text(encoding="utf-8"))
    cm_xgb_w_df = pd.read_csv(OUT_DIR / "confusion_matrix_xgboost_weighted.csv", index_col=0)
    cm_rf_w_df = pd.read_csv(OUT_DIR / "confusion_matrix_rf_weighted.csv", index_col=0)

    xgb_float_csv_obj = float_metrics_from_rounded_csv_cm(cm_xgb_w_df.values, class_names)
    rf_float_csv_obj = float_metrics_from_rounded_csv_cm(cm_rf_w_df.values, class_names)

    xgb_legacy_int64_obj = dict(v5_orig_comp["xgboost"]["metrics_weighted_680k"])
    xgb_legacy_int64_obj["matrix_source_type"] = (
        "Legacy int64-truncated weighted confusion matrix from part_01_AI_ML/src/models/evaluate.py#L23 "
        "(int64 matrix sum = 9,560,658)"
    )

    rf_legacy_int64_obj = dict(v5_orig_comp["random_forest"]["metrics_weighted_680k"])
    rf_legacy_int64_obj["matrix_source_type"] = (
        "Legacy int64-truncated weighted confusion matrix from part_01_AI_ML/src/models/evaluate.py#L23 "
        "(int64 matrix sum = 9,560,656)"
    )

    comp_v5_1_1 = dict(v5_orig_comp)
    comp_v5_1_1["primary_official_benchmark_regime"] = (
        "Regime C: Full Unsampled Dataset Streaming Evaluation (9,560,672 valid rows across all 34 test files). "
        "Weighted reservoir metrics are secondary diagnostic estimates only."
    )
    comp_v5_1_1["xgboost"] = dict(v5_orig_comp["xgboost"])
    del comp_v5_1_1["xgboost"]["metrics_weighted_680k"]
    comp_v5_1_1["xgboost"]["metrics_weighted_680k_legacy_int64"] = xgb_legacy_int64_obj
    comp_v5_1_1["xgboost"]["metrics_weighted_680k_float_csv"] = xgb_float_csv_obj

    comp_v5_1_1["random_forest"] = dict(v5_orig_comp["random_forest"])
    del comp_v5_1_1["random_forest"]["metrics_weighted_680k"]
    comp_v5_1_1["random_forest"]["metrics_weighted_680k_legacy_int64"] = rf_legacy_int64_obj
    comp_v5_1_1["random_forest"]["metrics_weighted_680k_float_csv"] = rf_float_csv_obj

    (OUT_DIR / "comparison_metrics.json").write_text(
        json.dumps(comp_v5_1_1, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    # Update weighted_metrics_reconciliation_v5_1.csv with exact "Floating-point matrix rounded to 2 decimals" naming
    xgb_f = comp_v5_1_1["xgboost"]["metrics_full_9560672"]
    rf_f = comp_v5_1_1["random_forest"]["metrics_full_9560672"]
    xgb_u = comp_v5_1_1["xgboost"]["metrics_unweighted_680k"]
    rf_u = comp_v5_1_1["random_forest"]["metrics_unweighted_680k"]

    reconcil_rows = [
        {
            "Model": "XGBoost (xgboost_retrained_identical)",
            "Regime": "Official Primary Benchmark: Full-Stream Unsampled (9,560,672 rows)",
            "JSON_Object_Key": "metrics_full_9560672",
            "Matrix_Type": "Exact Integer Counts (confusion_matrix_xgboost_full_9560672.csv)",
            "Matrix_Sum_Rows": 9560672.0,
            "Accuracy_pct": round(xgb_f["accuracy"] * 100, 4),
            "Weighted_F1_pct": round(xgb_f["weighted_f1"] * 100, 4),
            "Macro_Precision_pct": round(xgb_f["macro_precision"] * 100, 4),
            "Macro_Recall_pct": round(xgb_f["macro_recall"] * 100, 4),
            "Macro_F1_pct": round(xgb_f["macro_f1"] * 100, 4),
            "Benign_FPR_pct": round(xgb_f["benign_false_positive_rate"] * 100, 4),
            "Macro_F1_Diff_vs_Full_pct_pts": 0.0000,
        },
        {
            "Model": "XGBoost (xgboost_retrained_identical)",
            "Regime": "Weighted Reservoir (evaluate.py legacy int64-cast matrix)",
            "JSON_Object_Key": "metrics_weighted_680k_legacy_int64",
            "Matrix_Type": "Truncated int64 from weighted matrix (evaluate.py#L23; sum = 9,560,658)",
            "Matrix_Sum_Rows": float(xgb_legacy_int64_obj["test_rows"]),
            "Accuracy_pct": round(xgb_legacy_int64_obj["accuracy"] * 100, 4),
            "Weighted_F1_pct": round(xgb_legacy_int64_obj["weighted_f1"] * 100, 4),
            "Macro_Precision_pct": round(xgb_legacy_int64_obj["macro_precision"] * 100, 4),
            "Macro_Recall_pct": round(xgb_legacy_int64_obj["macro_recall"] * 100, 4),
            "Macro_F1_pct": round(xgb_legacy_int64_obj["macro_f1"] * 100, 4),
            "Benign_FPR_pct": round(xgb_legacy_int64_obj["benign_false_positive_rate"] * 100, 4),
            "Macro_F1_Diff_vs_Full_pct_pts": round((xgb_legacy_int64_obj["macro_f1"] - xgb_f["macro_f1"]) * 100, 4),
        },
        {
            "Model": "XGBoost (xgboost_retrained_identical)",
            "Regime": "Weighted Reservoir (Floating-point matrix rounded to 2 decimals)",
            "JSON_Object_Key": "metrics_weighted_680k_float_csv",
            "Matrix_Type": "Floating-point matrix rounded to 2 decimals (confusion_matrix_xgboost_weighted.csv; sum = 9,560,671.99)",
            "Matrix_Sum_Rows": xgb_float_csv_obj["csv_matrix_sum_rows"],
            "Accuracy_pct": round(xgb_float_csv_obj["accuracy"] * 100, 4),
            "Weighted_F1_pct": round(xgb_float_csv_obj["weighted_f1"] * 100, 4),
            "Macro_Precision_pct": round(xgb_float_csv_obj["macro_precision"] * 100, 4),
            "Macro_Recall_pct": round(xgb_float_csv_obj["macro_recall"] * 100, 4),
            "Macro_F1_pct": round(xgb_float_csv_obj["macro_f1"] * 100, 4),
            "Benign_FPR_pct": round(xgb_float_csv_obj["benign_false_positive_rate"] * 100, 4),
            "Macro_F1_Diff_vs_Full_pct_pts": round((xgb_float_csv_obj["macro_f1"] - xgb_f["macro_f1"]) * 100, 4),
        },
        {
            "Model": "XGBoost (xgboost_retrained_identical)",
            "Regime": "Unweighted File-Stratified Reservoir (680,000 rows)",
            "JSON_Object_Key": "metrics_unweighted_680k",
            "Matrix_Type": "Exact Integer Counts (confusion_matrix_xgboost.csv)",
            "Matrix_Sum_Rows": 680000.0,
            "Accuracy_pct": round(xgb_u["accuracy"] * 100, 4),
            "Weighted_F1_pct": round(xgb_u["weighted_f1"] * 100, 4),
            "Macro_Precision_pct": round(xgb_u["macro_precision"] * 100, 4),
            "Macro_Recall_pct": round(xgb_u["macro_recall"] * 100, 4),
            "Macro_F1_pct": round(xgb_u["macro_f1"] * 100, 4),
            "Benign_FPR_pct": round(xgb_u["benign_false_positive_rate"] * 100, 4),
            "Macro_F1_Diff_vs_Full_pct_pts": round((xgb_u["macro_f1"] - xgb_f["macro_f1"]) * 100, 4),
        },
        {
            "Model": "Random Forest Baseline (random_forest_identical)",
            "Regime": "Official Primary Benchmark: Full-Stream Unsampled (9,560,672 rows)",
            "JSON_Object_Key": "metrics_full_9560672",
            "Matrix_Type": "Exact Integer Counts (confusion_matrix_rf_full_9560672.csv)",
            "Matrix_Sum_Rows": 9560672.0,
            "Accuracy_pct": round(rf_f["accuracy"] * 100, 4),
            "Weighted_F1_pct": round(rf_f["weighted_f1"] * 100, 4),
            "Macro_Precision_pct": round(rf_f["macro_precision"] * 100, 4),
            "Macro_Recall_pct": round(rf_f["macro_recall"] * 100, 4),
            "Macro_F1_pct": round(rf_f["macro_f1"] * 100, 4),
            "Benign_FPR_pct": round(rf_f["benign_false_positive_rate"] * 100, 4),
            "Macro_F1_Diff_vs_Full_pct_pts": 0.0000,
        },
        {
            "Model": "Random Forest Baseline (random_forest_identical)",
            "Regime": "Weighted Reservoir (evaluate.py legacy int64-cast matrix)",
            "JSON_Object_Key": "metrics_weighted_680k_legacy_int64",
            "Matrix_Type": "Truncated int64 from weighted matrix (evaluate.py#L23; sum = 9,560,656)",
            "Matrix_Sum_Rows": float(rf_legacy_int64_obj["test_rows"]),
            "Accuracy_pct": round(rf_legacy_int64_obj["accuracy"] * 100, 4),
            "Weighted_F1_pct": round(rf_legacy_int64_obj["weighted_f1"] * 100, 4),
            "Macro_Precision_pct": round(rf_legacy_int64_obj["macro_precision"] * 100, 4),
            "Macro_Recall_pct": round(rf_legacy_int64_obj["macro_recall"] * 100, 4),
            "Macro_F1_pct": round(rf_legacy_int64_obj["macro_f1"] * 100, 4),
            "Benign_FPR_pct": round(rf_legacy_int64_obj["benign_false_positive_rate"] * 100, 4),
            "Macro_F1_Diff_vs_Full_pct_pts": round((rf_legacy_int64_obj["macro_f1"] - rf_f["macro_f1"]) * 100, 4),
        },
        {
            "Model": "Random Forest Baseline (random_forest_identical)",
            "Regime": "Weighted Reservoir (Floating-point matrix rounded to 2 decimals)",
            "JSON_Object_Key": "metrics_weighted_680k_float_csv",
            "Matrix_Type": "Floating-point matrix rounded to 2 decimals (confusion_matrix_rf_weighted.csv; sum = 9,560,672.00)",
            "Matrix_Sum_Rows": rf_float_csv_obj["csv_matrix_sum_rows"],
            "Accuracy_pct": round(rf_float_csv_obj["accuracy"] * 100, 4),
            "Weighted_F1_pct": round(rf_float_csv_obj["weighted_f1"] * 100, 4),
            "Macro_Precision_pct": round(rf_float_csv_obj["macro_precision"] * 100, 4),
            "Macro_Recall_pct": round(rf_float_csv_obj["macro_recall"] * 100, 4),
            "Macro_F1_pct": round(rf_float_csv_obj["macro_f1"] * 100, 4),
            "Benign_FPR_pct": round(rf_float_csv_obj["benign_false_positive_rate"] * 100, 4),
            "Macro_F1_Diff_vs_Full_pct_pts": round((rf_float_csv_obj["macro_f1"] - rf_f["macro_f1"]) * 100, 4),
        },
        {
            "Model": "Random Forest Baseline (random_forest_identical)",
            "Regime": "Unweighted File-Stratified Reservoir (680,000 rows)",
            "JSON_Object_Key": "metrics_unweighted_680k",
            "Matrix_Type": "Exact Integer Counts (confusion_matrix_rf.csv)",
            "Matrix_Sum_Rows": 680000.0,
            "Accuracy_pct": round(rf_u["accuracy"] * 100, 4),
            "Weighted_F1_pct": round(rf_u["weighted_f1"] * 100, 4),
            "Macro_Precision_pct": round(rf_u["macro_precision"] * 100, 4),
            "Macro_Recall_pct": round(rf_u["macro_recall"] * 100, 4),
            "Macro_F1_pct": round(rf_u["macro_f1"] * 100, 4),
            "Benign_FPR_pct": round(rf_u["benign_false_positive_rate"] * 100, 4),
            "Macro_F1_Diff_vs_Full_pct_pts": round((rf_u["macro_f1"] - rf_f["macro_f1"]) * 100, 4),
        },
    ]
    pd.DataFrame(reconcil_rows).to_csv(OUT_DIR / "weighted_metrics_reconciliation_v5_1.csv", index=False)

    # =========================================================================
    # ITEM 1 & ITEM 7: UPDATE VALIDATION & HOLDOUT DESCRIPTIONS IN JSON
    # =========================================================================
    print("[Item 1 & 7] Updating Validation and Holdout protocol descriptions in confidence_tuning_summary.json...")
    conf_summary = json.loads((OUT_DIR / "confidence_tuning_summary.json").read_text(encoding="utf-8"))
    conf_summary["validation_and_holdout_protocol"] = {
        "step_1_validation_reservoir_selection": (
            "Validation Reservoir (405,000 rows sampled across the 27 Validation files): "
            "used for initial hyperparameter comparison across the 3 candidate configurations and initial selection of threshold 0.80."
        ),
        "step_2_full_stream_validation_check": (
            "Full-Stream Validation (all 8,052,938 valid rows of the exact same 27 Validation files): "
            "full-split evaluation on the same Validation split (contains the 405,000-row Reservoir as a subset, hence NOT statistically independent of the Reservoir) "
            "confirming Benign FPR = 0.8251% across the complete Validation split."
        ),
        "step_3_final_holdout_evaluation": (
            "Final Holdout Evaluation Using Pre-Specified Thresholds (all 9,560,672 valid rows across the 34 independent Holdout files): "
            "threshold 0.80 was locked on Validation prior to Holdout evaluation; reference thresholds (0.0 Pure Argmax and 0.70 legacy baseline) "
            "are reported strictly for baseline comparison, with zero threshold tuning on Holdout."
        ),
        "threshold_transfer_restriction": (
            "Threshold 0.80 applies strictly to xgboost_subtrain_108files.ubj and MUST NOT be transferred to xgboost_original.ubj."
        ),
    }
    (OUT_DIR / "confidence_tuning_summary.json").write_text(
        json.dumps(conf_summary, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    # =========================================================================
    # ITEM 3 & ITEM 6: FIX SOURCE PROVENANCE (9 Python + 2 JSON = 11 entries)
    # =========================================================================
    print("[Item 3 & 6] Updating maa_source_files_sha256.csv and source_and_environment_provenance.json...")
    df_maa_src = pd.read_csv(OUT_DIR / "maa_source_files_sha256.csv")
    entry_types = []
    for rel_p in df_maa_src["repository_relative_path"]:
        if str(rel_p).endswith(".py"):
            entry_types.append("Python_Source_File")
        else:
            entry_types.append("JSON_Metadata_Artifact")
    df_maa_src.insert(1, "entry_type", entry_types)
    assert len(df_maa_src) == 11
    assert (df_maa_src["entry_type"] == "Python_Source_File").sum() == 9
    assert (df_maa_src["entry_type"] == "JSON_Metadata_Artifact").sum() == 2
    df_maa_src.to_csv(OUT_DIR / "maa_source_files_sha256.csv", index=False)

    prov_json = json.loads((OUT_DIR / "source_and_environment_provenance.json").read_text(encoding="utf-8"))
    prov_json["imported_maa_entries_summary"] = "9 Python source files + 2 JSON metadata/artifact files = 11 entries"
    prov_json["imported_maa_source_and_metadata_entries"] = df_maa_src.to_dict(orient="records")
    if "imported_maa_source_files" in prov_json:
        del prov_json["imported_maa_source_files"]
    prov_json["v4_ablation_input_dependency"] = {
        "file_name": "lab_144_flows_features_v4.csv",
        "origin_path": "thesis_additional_evidence/xgboost_teacher_feedback_v4/lab_144_flows_features.csv",
        "bundled_in_v5_1_1": True,
        "size_bytes": v4_bundled_csv.stat().st_size,
        "sha256": file_sha256(v4_bundled_csv),
    }
    prov_json["reproducibility_scope_disclaimer"] = (
        "1. The standalone ZIP archive (XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V5_1_1.zip) allows direct inspection and verification "
        "of all packaged results, confusion matrices, audit CSV/JSON tables, PCAP files, and trained model binaries (.ubj/.joblib). "
        "2. Reproducing the Header_Length ablation (header_length_ablation_icmp_25flows.csv) requires the V4 feature CSV "
        "(lab_144_flows_features_v4.csv), which is now bundled directly inside xgboost_teacher_feedback_v5_1_1/ and verified in ARTIFACTS_MANIFEST_SHA256.csv. "
        "3. Re-running the full training and 9,560,672-row streaming pipeline from scratch requires the external MAA repository modules "
        "(9 Python source files + 2 JSON metadata/artifact files = 11 entries in maa_source_files_sha256.csv) and the raw CICIoT2023 dataset "
        "(169 CSV files, 13.754 GB, indexed in ciciot2023_raw_169_files_sha256.csv)."
    )
    (OUT_DIR / "source_and_environment_provenance.json").write_text(
        json.dumps(prov_json, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(f"[Done] build_v5_1.py completed in {time.perf_counter() - t0:.2f}s")


if __name__ == "__main__":
    main()

