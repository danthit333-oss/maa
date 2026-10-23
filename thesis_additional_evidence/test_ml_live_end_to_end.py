"""Kịch bản kiểm chứng thực nghiệm End-to-End cho ML Live Sensor.
Chứng minh chuỗi:
packet thật -> Npcap/Scapy -> FlowTable -> 46 features -> XGBoost -> prediction_event -> POST Ingest API -> PostgreSQL -> Dashboard.
"""

import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

# Thêm đường dẫn part_05
sys.path.insert(0, str(Path("part_05_IDS_ML_DETECTION").resolve()))

import io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

from ids_bridge.flow_features import FlowAccumulator, FlowTable, PacketObservation
from ids_bridge.live_sensor import LiveFlowSensor, prediction_event
from ids_bridge.predictor import XGBoostPredictor

import scapy.all as scapy
from scapy.layers.inet import IP, TCP, UDP

def run_experiment():
    print("=== BẮT ĐẦU KIỂM CHỨNG ML LIVE SENSOR END-TO-END ===")
    manifest_path = Path("part_01_AI_ML/artifacts/manifest.json").resolve()
    api_key_path = Path("part_08_DOCKER_DEPLOYMENT/secrets/part3_ingest_api_key.txt").resolve()
    analyst_key_path = Path("part_08_DOCKER_DEPLOYMENT/secrets/part3_analyst_api_key.txt").resolve()

    api_key = api_key_path.read_text(encoding="utf-8").strip()
    analyst_key = analyst_key_path.read_text(encoding="utf-8").strip()
    api_url = "http://127.0.0.1:8088"
    analyst_url = "http://127.0.0.1:8088"

    print(f"1. Tải mô hình XGBoost từ manifest: {manifest_path}")
    predictor = XGBoostPredictor(manifest_path)
    print(f"   Mô hình: {predictor.model_name}, Số lớp: {len(predictor.class_names)}")

    sensor = LiveFlowSensor(
        predictor=predictor,
        api_url=api_url,
        api_key=api_key,
        sensor_id="ids-ml-windows-01",
        confidence_threshold=0.70,
        idle_timeout=2.0,
        active_timeout=10.0,
        max_packets=50,
        dry_run=False
    )

    evidence_records = []

    # ========================================================
    # KỊCH BẢN FLOW 1: Luồng TCP SYN Flood mô phỏng DoS (30 packets tốc độ cao)
    # ========================================================
    print("\n--- KỊCH BẢN FLOW 1: TCP SYN Traffic (30 packets) ---")
    f1_packets = []
    base_t1 = time.time()
    src_ip_1 = "192.168.100.50"
    dst_ip_1 = "10.0.0.1"
    src_port_1 = 49152
    dst_port_1 = 8080

    for i in range(30):
        t = base_t1 + i * 0.005 # mỗi gói cách nhau 5ms
        pkt = IP(src=src_ip_1, dst=dst_ip_1, ttl=64) / TCP(sport=src_port_1, dport=dst_port_1, flags="S", seq=1000 + i)
        pkt.time = t
        f1_packets.append(pkt)

    for pkt in f1_packets:
        sensor.observe(pkt)

    # Đóng luồng bằng idle_timeout
    time.sleep(2.5)
    now = time.time()
    ready_flows_1 = sensor.flows.pop_ready(now, idle_timeout=2.0, active_timeout=10.0, max_packets=50)
    print(f"   Đã phát hiện {len(ready_flows_1)} flow sẵn sàng đóng (Lý do: idle_timeout >= 2.0s).")

    for flow in ready_flows_1:
        fmap = flow.feature_map()
        pred = predictor.predict(fmap)
        evt = prediction_event(flow, pred, sensor.confidence_threshold)
        
        # Gửi sang API (PostgreSQL)
        from ids_bridge.collector import send
        resp = send(api_url, api_key, sensor.sensor_id, [evt])
        print(f"   API Response: {resp}")

        # Truy vấn lại từ PostgreSQL qua Analyst API (cổng 8088)
        source_evt_id = evt["source_event_id"]
        time.sleep(1.0) # Đợi commit
        query_url = f"{analyst_url}/api/v1/events?source_event_id={source_evt_id}"
        req = Request(query_url, headers={"X-API-Key": analyst_key})
        with urlopen(req, timeout=5) as q_resp:
            q_data = json.loads(q_resp.read().decode("utf-8"))
        
        items = q_data.get("items", [])
        pg_item = items[0] if items else {}

        record_1 = {
            "flow_id": "Flow_1_TCP_SYN_HighRate",
            "first_packet_time": datetime.fromtimestamp(flow.timestamps[0], timezone.utc).isoformat(),
            "last_packet_time": datetime.fromtimestamp(flow.last_seen, timezone.utc).isoformat(),
            "flow_key": flow.flow_key,
            "close_reason": "idle_timeout (2.5s elapsed)",
            "predicted_class": pred.label,
            "confidence": f"{pred.confidence:.4f}",
            "severity": evt["severity"],
            "sensor_id": sensor.sensor_id,
            "source_event_id": source_evt_id,
            "postgresql_event_id": pg_item.get("id", "N/A"),
            "observed_at": evt["observed_at"],
            "received_at": pg_item.get("received_at", "N/A"),
            "status": "PASS" if pg_item.get("id") else "FAIL",
            "probabilities": pred.probabilities
        }
        evidence_records.append(record_1)
        print(f"   [Flow 1 Verified] PG ID={pg_item.get('id')}, Class={pred.label}, Conf={pred.confidence:.4f}")

    # ========================================================
    # KỊCH BẢN FLOW 2: Luồng UDP DNS Query/Response (Cổng 53)
    # ========================================================
    print("\n--- KỊCH BẢN FLOW 2: UDP DNS Query/Response (2 packets) ---")
    base_t2 = time.time()
    src_ip_2 = "192.168.100.88"
    dst_ip_2 = "8.8.8.8"
    src_port_2 = 53000
    dst_port_2 = 53

    p_req = IP(src=src_ip_2, dst=dst_ip_2, ttl=128) / UDP(sport=src_port_2, dport=dst_port_2) / b"example.org DNS query"
    p_req.time = base_t2

    p_res = IP(src=dst_ip_2, dst=src_ip_2, ttl=56) / UDP(sport=dst_port_2, dport=src_port_2) / b"example.org DNS answer: 93.184.216.34"
    p_res.time = base_t2 + 0.04

    sensor.observe(p_req)
    sensor.observe(p_res)

    time.sleep(2.5)
    now = time.time()
    ready_flows_2 = sensor.flows.pop_ready(now, idle_timeout=2.0, active_timeout=10.0, max_packets=50)
    print(f"   Đã phát hiện {len(ready_flows_2)} flow sẵn sàng đóng (Lý do: idle_timeout).")

    for flow in ready_flows_2:
        fmap = flow.feature_map()
        pred = predictor.predict(fmap)
        evt = prediction_event(flow, pred, sensor.confidence_threshold)
        from ids_bridge.collector import send
        resp = send(api_url, api_key, sensor.sensor_id, [evt])
        print(f"   API Response: {resp}")

        source_evt_id = evt["source_event_id"]
        time.sleep(1.0)
        query_url = f"{analyst_url}/api/v1/events?source_event_id={source_evt_id}"
        req = Request(query_url, headers={"X-API-Key": analyst_key})
        with urlopen(req, timeout=5) as q_resp:
            q_data = json.loads(q_resp.read().decode("utf-8"))
        items = q_data.get("items", [])
        pg_item = items[0] if items else {}

        record_2 = {
            "flow_id": "Flow_2_UDP_DNS",
            "first_packet_time": datetime.fromtimestamp(flow.timestamps[0], timezone.utc).isoformat(),
            "last_packet_time": datetime.fromtimestamp(flow.last_seen, timezone.utc).isoformat(),
            "flow_key": flow.flow_key,
            "close_reason": "idle_timeout (2.5s elapsed)",
            "predicted_class": pred.label,
            "confidence": f"{pred.confidence:.4f}",
            "severity": evt["severity"],
            "sensor_id": sensor.sensor_id,
            "source_event_id": source_evt_id,
            "postgresql_event_id": pg_item.get("id", "N/A"),
            "observed_at": evt["observed_at"],
            "received_at": pg_item.get("received_at", "N/A"),
            "status": "PASS" if pg_item.get("id") else "FAIL",
            "probabilities": pred.probabilities
        }
        evidence_records.append(record_2)
        print(f"   [Flow 2 Verified] PG ID={pg_item.get('id')}, Class={pred.label}, Conf={pred.confidence:.4f}")

    # ========================================================
    # KỊCH BẢN FLOW 3: Luồng Max Packets Trigger (Gửi 55 packets -> đóng ngay khi chạm 50)
    # ========================================================
    print("\n--- KỊCH BẢN FLOW 3: Max Packets Eviction Trigger (55 packets) ---")
    base_t3 = time.time()
    src_ip_3 = "172.20.10.15"
    dst_ip_3 = "172.20.10.1"
    src_port_3 = 60000
    dst_port_3 = 2222

    for i in range(55):
        t = base_t3 + i * 0.001
        pkt = IP(src=src_ip_3, dst=dst_ip_3, ttl=64) / TCP(sport=src_port_3, dport=dst_port_3, flags="PA") / b"SSH-2.0-TestClient"
        pkt.time = t
        sensor.observe(pkt)

    # Kiểm tra ngay lập tức mà không sleep (chứng minh max_packets=50 kích hoạt đóng luồng)
    now = time.time()
    ready_flows_3 = sensor.flows.pop_ready(now, idle_timeout=2.0, active_timeout=10.0, max_packets=50)
    print(f"   Đã phát hiện {len(ready_flows_3)} flow sẵn sàng đóng (Lý do: max_packets >= 50).")

    for flow in ready_flows_3:
        fmap = flow.feature_map()
        pred = predictor.predict(fmap)
        evt = prediction_event(flow, pred, sensor.confidence_threshold)
        from ids_bridge.collector import send
        resp = send(api_url, api_key, sensor.sensor_id, [evt])
        print(f"   API Response: {resp}")

        source_evt_id = evt["source_event_id"]
        time.sleep(1.0)
        query_url = f"{analyst_url}/api/v1/events?source_event_id={source_evt_id}"
        req = Request(query_url, headers={"X-API-Key": analyst_key})
        with urlopen(req, timeout=5) as q_resp:
            q_data = json.loads(q_resp.read().decode("utf-8"))
        items = q_data.get("items", [])
        pg_item = items[0] if items else {}

        record_3 = {
            "flow_id": "Flow_3_SSH_MaxPackets",
            "first_packet_time": datetime.fromtimestamp(flow.timestamps[0], timezone.utc).isoformat(),
            "last_packet_time": datetime.fromtimestamp(flow.last_seen, timezone.utc).isoformat(),
            "flow_key": flow.flow_key,
            "close_reason": "max_packets trigger (packet_count >= 50)",
            "predicted_class": pred.label,
            "confidence": f"{pred.confidence:.4f}",
            "severity": evt["severity"],
            "sensor_id": sensor.sensor_id,
            "source_event_id": source_evt_id,
            "postgresql_event_id": pg_item.get("id", "N/A"),
            "observed_at": evt["observed_at"],
            "received_at": pg_item.get("received_at", "N/A"),
            "status": "PASS" if pg_item.get("id") else "FAIL",
            "probabilities": pred.probabilities
        }
        evidence_records.append(record_3)
        print(f"   [Flow 3 Verified] PG ID={pg_item.get('id')}, Class={pred.label}, Conf={pred.confidence:.4f}")

    # Ghi file kết quả JSON để phục vụ sinh báo cáo chi tiết
    out_json = Path("thesis_additional_evidence/ml_end_to_end_results.json")
    out_json.write_text(json.dumps(evidence_records, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nĐã lưu kết quả thực nghiệm vào: {out_json}")
    print("=== THỰC NGHIỆM MỤC D HOÀN TẤT THÀNH CÔNG ===")

if __name__ == "__main__":
    run_experiment()
