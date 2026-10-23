"""Kiểm thử đơn vị độc lập 46 đặc trưng CICIoT2023 so với FlowAccumulator."""

import csv
import math
import statistics
import sys
from pathlib import Path

# Thêm part_05_IDS_ML_DETECTION vào sys.path để import ids_bridge
part5_path = Path("part_05_IDS_ML_DETECTION").resolve()
sys.path.insert(0, str(part5_path))

from ids_bridge.flow_features import FlowAccumulator, PacketObservation
from ids_bridge.features import FEATURE_NAMES

def run_tests():
    csv_rows = []

    # ==========================================
    # FLOW 1: TCP flow đơn giản 3 packet (Forward + Reverse + Forward)
    # ==========================================
    # P1: t=100.0, 192.168.1.10:45000 -> 192.168.1.20:80, len=100, hdr=40, ttl=64, flags={'S'}
    # P2: t=100.05, 192.168.1.20:80 -> 192.168.1.10:45000, len=200, hdr=40, ttl=128, flags={'S', 'A'}
    # P3: t=100.15, 192.168.1.10:45000 -> 192.168.1.20:80, len=300, hdr=52, ttl=64, flags={'A', 'P'}
    
    p1 = PacketObservation(
        timestamp=100.0, source_ip="192.168.1.10", destination_ip="192.168.1.20",
        source_port=45000, destination_port=80, protocol="TCP", protocol_number=6,
        packet_length=100, header_length=40, ttl=64, tcp_flags=frozenset({"S"}),
        is_ipv=True, is_llc=True, http_path=None
    )
    p2 = PacketObservation(
        timestamp=100.05, source_ip="192.168.1.20", destination_ip="192.168.1.10",
        source_port=80, destination_port=45000, protocol="TCP", protocol_number=6,
        packet_length=200, header_length=40, ttl=128, tcp_flags=frozenset({"S", "A"}),
        is_ipv=True, is_llc=True, http_path=None
    )
    p3 = PacketObservation(
        timestamp=100.15, source_ip="192.168.1.10", destination_ip="192.168.1.20",
        source_port=45000, destination_port=80, protocol="TCP", protocol_number=6,
        packet_length=300, header_length=52, ttl=64, tcp_flags=frozenset({"A", "P"}),
        is_ipv=True, is_llc=True, http_path=None
    )

    acc1 = FlowAccumulator(p1)
    acc1.add(p2)
    acc1.add(p3)
    fmap1 = acc1.feature_map()

    # Tính toán độc lập (Independent Calculation) cho Flow 1:
    f1_dur = 100.15 - 100.0 # 0.15s
    f1_hdr = 40.0 + 40.0 + 52.0 # 132.0
    f1_proto = 6.0
    f1_ttl = (64.0 + 128.0 + 64.0) / 3.0 # 85.33333333333333
    f1_rate = 3.0 / f1_dur # 20.0
    f1_srate = 2.0 / f1_dur # 13.333333333333334
    f1_drate = 1.0 / f1_dur # 6.666666666666667
    f1_tot_sum = 100.0 + 200.0 + 300.0 # 600.0
    f1_min = 100.0
    f1_max = 300.0
    f1_avg = 200.0
    f1_std = statistics.pstdev([100.0, 200.0, 300.0]) # sqrt(((100-200)^2 + 0 + (300-200)^2)/3) = sqrt(20000/3) = 81.64965809277261
    f1_iat1 = (100.05 - 100.0) * 1_000_000.0 # 50000.0 us
    f1_iat2 = (100.15 - 100.05) * 1_000_000.0 # 100000.0 us
    f1_avg_iat = (50000.0 + 100000.0) / 2.0 # 75000.0 us
    # covariance: paired_lengths = [200.0, 300.0], inter_arrivals = [50000.0, 100000.0]
    # x_mean = 250.0, y_mean = 75000.0
    # cov = ((200 - 250)*(50000 - 75000) + (300 - 250)*(100000 - 75000)) / 2
    #     = ((-50)*(-25000) + (50)*(25000)) / 2 = (1250000 + 1250000) / 2 = 1250000.0
    f1_cov = 1250000.0
    f1_var = min((f1_std / f1_avg) ** 2, 1.0) # (81.649658 / 200)^2 = (20000/3)/40000 = 1/6 = 0.16666666666666666
    f1_weight = 3.0 * max(2, 1) # 6.0
    f1_magnitude = math.sqrt(200.0 + 200.0) # 20.0
    f1_radius = math.sqrt(2.0) * f1_std # sqrt(2) * 81.649658 = 115.47005383792515

    flow1_checks = {
        "flow_duration": (f1_dur, fmap1["flow_duration"]),
        "Header_Length": (f1_hdr, fmap1["Header_Length"]),
        "Protocol_Type": (f1_proto, fmap1["Protocol_Type"]),
        "Duration": (f1_ttl, fmap1["Duration"]),
        "Rate": (f1_rate, fmap1["Rate"]),
        "Srate": (f1_srate, fmap1["Srate"]),
        "Drate": (f1_drate, fmap1["Drate"]),
        "HTTP": (1.0, fmap1["HTTP"]),
        "TCP": (1.0, fmap1["TCP"]),
        "UDP": (0.0, fmap1["UDP"]),
        "syn_flag_number": (1.0, fmap1["syn_flag_number"]),
        "syn_count": (2.0, fmap1["syn_count"]),
        "ack_flag_number": (1.0, fmap1["ack_flag_number"]),
        "ack_count": (2.0, fmap1["ack_count"]),
        "psh_flag_number": (1.0, fmap1["psh_flag_number"]),
        "fin_count": (0.0, fmap1["fin_count"]),
        "Tot_sum": (f1_tot_sum, fmap1["Tot_sum"]),
        "Min": (f1_min, fmap1["Min"]),
        "Max": (f1_max, fmap1["Max"]),
        "AVG": (f1_avg, fmap1["AVG"]),
        "Std": (f1_std, fmap1["Std"]),
        "Tot_size": (f1_avg, fmap1["Tot_size"]),
        "IAT": (f1_avg_iat, fmap1["IAT"]),
        "Number": (3.0, fmap1["Number"]),
        "Magnitue": (f1_magnitude, fmap1["Magnitue"]),
        "Radius": (f1_radius, fmap1["Radius"]),
        "Covariance": (f1_cov, fmap1["Covariance"]),
        "Variance": (f1_var, fmap1["Variance"]),
        "Weight": (f1_weight, fmap1["Weight"]),
    }

    for feat, (expected, actual) in flow1_checks.items():
        diff = abs(expected - actual)
        passed = diff < 1e-5
        csv_rows.append({
            "flow_id": "Flow_1_TCP_Simple",
            "protocol": "TCP",
            "feature": feat,
            "independent_calculated": f"{expected:.6f}",
            "accumulator_output": f"{actual:.6f}",
            "absolute_diff": f"{diff:.6e}",
            "status": "PASS" if passed else "FAIL"
        })

    # ==========================================
    # FLOW 2: UDP flow 2 packet (DNS Query/Response)
    # ==========================================
    u1 = PacketObservation(
        timestamp=200.0, source_ip="10.0.0.5", destination_ip="1.1.1.1",
        source_port=53535, destination_port=53, protocol="UDP", protocol_number=17,
        packet_length=65, header_length=28, ttl=64, tcp_flags=frozenset(),
        is_ipv=True, is_llc=True, http_path=None
    )
    u2 = PacketObservation(
        timestamp=200.025, source_ip="1.1.1.1", destination_ip="10.0.0.5",
        source_port=53, destination_port=53535, protocol="UDP", protocol_number=17,
        packet_length=145, header_length=28, ttl=56, tcp_flags=frozenset(),
        is_ipv=True, is_llc=True, http_path=None
    )
    acc2 = FlowAccumulator(u1)
    acc2.add(u2)
    fmap2 = acc2.feature_map()

    f2_dur = 0.025
    f2_hdr = 56.0
    f2_ttl = (64.0 + 56.0) / 2.0 # 60.0
    f2_rate = 2.0 / 0.025 # 80.0
    f2_srate = 1.0 / 0.025 # 40.0
    f2_drate = 1.0 / 0.025 # 40.0
    f2_avg = (65.0 + 145.0) / 2.0 # 105.0
    f2_std = statistics.pstdev([65.0, 145.0]) # 40.0
    f2_iat = 25000.0 # 0.025 * 1e6
    f2_cov = 0.0 # 1 điểm cặp -> count=1 < 2 -> 0.0
    f2_var = (40.0 / 105.0) ** 2 # 0.1451247
    f2_weight = 2.0 * max(1, 1) # 2.0

    flow2_checks = {
        "flow_duration": (f2_dur, fmap2["flow_duration"]),
        "Header_Length": (f2_hdr, fmap2["Header_Length"]),
        "Protocol_Type": (17.0, fmap2["Protocol_Type"]),
        "Duration": (f2_ttl, fmap2["Duration"]),
        "Rate": (f2_rate, fmap2["Rate"]),
        "Srate": (f2_srate, fmap2["Srate"]),
        "Drate": (f2_drate, fmap2["Drate"]),
        "DNS": (1.0, fmap2["DNS"]),
        "UDP": (1.0, fmap2["UDP"]),
        "TCP": (0.0, fmap2["TCP"]),
        "Tot_sum": (210.0, fmap2["Tot_sum"]),
        "Min": (65.0, fmap2["Min"]),
        "Max": (145.0, fmap2["Max"]),
        "AVG": (f2_avg, fmap2["AVG"]),
        "Std": (f2_std, fmap2["Std"]),
        "IAT": (f2_iat, fmap2["IAT"]),
        "Number": (2.0, fmap2["Number"]),
        "Covariance": (f2_cov, fmap2["Covariance"]),
        "Variance": (f2_var, fmap2["Variance"]),
        "Weight": (f2_weight, fmap2["Weight"]),
    }
    for feat, (expected, actual) in flow2_checks.items():
        diff = abs(expected - actual)
        passed = diff < 1e-5
        csv_rows.append({
            "flow_id": "Flow_2_UDP_DNS",
            "protocol": "UDP",
            "feature": feat,
            "independent_calculated": f"{expected:.6f}",
            "accumulator_output": f"{actual:.6f}",
            "absolute_diff": f"{diff:.6e}",
            "status": "PASS" if passed else "FAIL"
        })

    # ==========================================
    # FLOW 3: TCP Flow có SYN/ACK/FIN (Handshake + Teardown)
    # ==========================================
    # P1 (SYN): t=300.0, forward, len=60, hdr=40, flags={'S'}
    # P2 (SYN-ACK): t=300.01, reverse, len=60, hdr=40, flags={'S', 'A'}
    # P3 (ACK): t=300.02, forward, len=54, hdr=32, flags={'A'}
    # P4 (FIN-ACK): t=300.10, forward, len=54, hdr=32, flags={'F', 'A'}
    # P5 (FIN-ACK): t=300.11, reverse, len=54, hdr=32, flags={'F', 'A'}
    p_syn = PacketObservation(
        timestamp=300.0, source_ip="172.16.0.2", destination_ip="172.16.0.100",
        source_port=51234, destination_port=22, protocol="TCP", protocol_number=6,
        packet_length=60, header_length=40, ttl=64, tcp_flags=frozenset({"S"}),
        is_ipv=True, is_llc=True
    )
    p_synack = PacketObservation(
        timestamp=300.01, source_ip="172.16.0.100", destination_ip="172.16.0.2",
        source_port=22, destination_port=51234, protocol="TCP", protocol_number=6,
        packet_length=60, header_length=40, ttl=64, tcp_flags=frozenset({"S", "A"}),
        is_ipv=True, is_llc=True
    )
    p_ack = PacketObservation(
        timestamp=300.02, source_ip="172.16.0.2", destination_ip="172.16.0.100",
        source_port=51234, destination_port=22, protocol="TCP", protocol_number=6,
        packet_length=54, header_length=32, ttl=64, tcp_flags=frozenset({"A"}),
        is_ipv=True, is_llc=True
    )
    p_fin1 = PacketObservation(
        timestamp=300.10, source_ip="172.16.0.2", destination_ip="172.16.0.100",
        source_port=51234, destination_port=22, protocol="TCP", protocol_number=6,
        packet_length=54, header_length=32, ttl=64, tcp_flags=frozenset({"F", "A"}),
        is_ipv=True, is_llc=True
    )
    p_fin2 = PacketObservation(
        timestamp=300.11, source_ip="172.16.0.100", destination_ip="172.16.0.2",
        source_port=22, destination_port=51234, protocol="TCP", protocol_number=6,
        packet_length=54, header_length=32, ttl=64, tcp_flags=frozenset({"F", "A"}),
        is_ipv=True, is_llc=True
    )

    acc3 = FlowAccumulator(p_syn)
    acc3.add(p_synack)
    acc3.add(p_ack)
    acc3.add(p_fin1)
    acc3.add(p_fin2)
    fmap3 = acc3.feature_map()

    f3_dur = 300.11 - 300.0 # 0.11
    f3_hdr = 40.0 + 40.0 + 32.0 + 32.0 + 32.0 # 176.0
    f3_rate = 5.0 / 0.11
    f3_srate = 3.0 / 0.11
    f3_drate = 2.0 / 0.11
    f3_lengths = [60.0, 60.0, 54.0, 54.0, 54.0]
    f3_avg = sum(f3_lengths) / 5.0 # 282.0 / 5.0 = 56.4
    f3_std = statistics.pstdev(f3_lengths) # 2.9393876913398138
    f3_iats = [10000.0, 10000.0, 80000.0, 10000.0]
    f3_avg_iat = sum(f3_iats) / 4.0 # 110000 / 4 = 27500.0 us

    flow3_checks = {
        "flow_duration": (f3_dur, fmap3["flow_duration"]),
        "Header_Length": (f3_hdr, fmap3["Header_Length"]),
        "Protocol_Type": (6.0, fmap3["Protocol_Type"]),
        "Duration": (64.0, fmap3["Duration"]),
        "Rate": (f3_rate, fmap3["Rate"]),
        "Srate": (f3_srate, fmap3["Srate"]),
        "Drate": (f3_drate, fmap3["Drate"]),
        "SSH": (1.0, fmap3["SSH"]),
        "TCP": (1.0, fmap3["TCP"]),
        "syn_flag_number": (1.0, fmap3["syn_flag_number"]),
        "syn_count": (2.0, fmap3["syn_count"]),
        "ack_flag_number": (1.0, fmap3["ack_flag_number"]),
        "ack_count": (4.0, fmap3["ack_count"]),
        "fin_flag_number": (1.0, fmap3["fin_flag_number"]),
        "fin_count": (2.0, fmap3["fin_count"]),
        "Tot_sum": (282.0, fmap3["Tot_sum"]),
        "Min": (54.0, fmap3["Min"]),
        "Max": (60.0, fmap3["Max"]),
        "AVG": (f3_avg, fmap3["AVG"]),
        "Std": (f3_std, fmap3["Std"]),
        "IAT": (f3_avg_iat, fmap3["IAT"]),
        "Number": (5.0, fmap3["Number"]),
        "Weight": (5.0 * 3.0, fmap3["Weight"]),
    }

    for feat, (expected, actual) in flow3_checks.items():
        diff = abs(expected - actual)
        passed = diff < 1e-5
        csv_rows.append({
            "flow_id": "Flow_3_TCP_Handshake_Teardown",
            "protocol": "TCP",
            "feature": feat,
            "independent_calculated": f"{expected:.6f}",
            "accumulator_output": f"{actual:.6f}",
            "absolute_diff": f"{diff:.6e}",
            "status": "PASS" if passed else "FAIL"
        })

    out_csv = Path("thesis_additional_evidence/FEATURE_UNIT_TEST_RESULTS.csv")
    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=[
            "flow_id", "protocol", "feature", "independent_calculated",
            "accumulator_output", "absolute_diff", "status"
        ])
        writer.writeheader()
        writer.writerows(csv_rows)

    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
    print(f"Kiem thu hoan tat! Da kiem tra {len(csv_rows)} dac trung tren 3 flows.")
    failed = [r for r in csv_rows if r["status"] == "FAIL"]
    print(f"PASS: {len(csv_rows) - len(failed)}, FAIL: {len(failed)}")
    return len(failed) == 0

if __name__ == "__main__":
    if not run_tests():
        sys.exit(1)
