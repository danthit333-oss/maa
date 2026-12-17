# HỒ SƠ PHẢN BIỆN ĐỘC LẬP ĐỒ ÁN TỐT NGHIỆP AN NINH MẠNG — DỰ ÁN MAA

**Dự án:** Hệ thống Web/SSH Honeypot tích hợp IDS, Học máy XGBoost và Tương quan Sự kiện SIEM (MAA)  
**Git Commit SHA kiểm toán:** `1000533e24907079afeb8ac2463ea31f70231264` (nhánh `main`)  
**Nguyên tắc rà soát:** Chỉ đọc (Read-only), đối chiếu trực tiếp mã nguồn, tệp cấu hình, lịch sử Git, thư mục bằng chứng và toàn bộ 16 gói nén `.zip` trong kho lưu trữ; không chỉnh sửa mã nguồn, không tự tạo số liệu; phân tách tường minh kiểm thử logic với vận hành thực tế (`runtime`).

---

## 1. ĐÓNG GÓP RIÊNG VÀ ĐỐI CHIẾU VỚI T-POT

### 1.1. Phân loại thành phần theo mức độ tự phát triển và trạng thái triển khai

1. **Thành phần tự xây dựng mã nguồn (Custom-built)**:
   - **Pipeline huấn luyện và đánh giá luồng học máy (`part_01_AI_ML/src/`)**:
     - Các tệp: `src/data/labels.py` (dòng 10–83), `src/data/cleaner.py`, `src/data/loader.py`, `src/data/sampler.py` (dòng 13–67), `src/models/train.py` (dòng 51–150), `src/models/evaluate.py`.
     - Chức năng: Làm sạch luồng dữ liệu lớn, ánh xạ 34 nhãn gốc về 7 lớp (loại 6 nhãn Web), lấy mẫu hồ chứa ưu tiên ngẫu nhiên (`ClassReservoirSampler`) giới hạn bộ nhớ và đánh giá luồng không lấy mẫu.
     - Trạng thái: **`VERIFIED`** (huấn luyện và đánh giá ngoại tuyến, sinh tạo tác `part_01_AI_ML/artifacts/xgboost_original.ubj` và `manifest.json`).
   - **Ứng dụng Flask Web Honeypot và cơ chế cô lập (`part_02_WEB_HONEYPOT/honeypot/`)**:
     - Các tệp: `honeypot/__init__.py` (dòng 14–43), `honeypot/routes.py` (dòng 82–526), `honeypot/detectors.py` (dòng 9–85), `honeypot/db.py` (dòng 14–100).
     - Chức năng: Mô phỏng cổng dịch vụ công gồm 10 bề mặt mồi (`SURFACES`), phát hiện bằng biểu thức chính quy xác định, băm mật khẩu SHA-256, hiển thị XSS trong khung `iframe sandbox` cô lập, lưu tệp tải lên dưới dạng `<uuid>.bin` không thực thi trong `runtime/quarantine/` và ghi nhật ký cục bộ vào SQLite `honeypot.sqlite3`.
     - Trạng thái: **`VERIFIED`** (đang vận hành thực tế trong container `honeypot-research-part2-web-1`).
   - **Hệ thống tiếp nhận trung tâm FastAPI và trình chuyển tiếp sự kiện (`part_03_API_LOGGING/`)**:
     - Các tệp: `app/models.py` (dòng 18–46), `app/services.py` (dòng 16–102), `app/security.py` (dòng 22–93), `app/cache.py` (dòng 15–46), `app/routers/events.py` (dòng 26–150), `scripts/forward_part2.py` (dòng 26–138), `scripts/forward_cowrie.py` (dòng 25–136).
     - Chức năng: Chuẩn hóa sự kiện từ các cảm biến về bảng `public.events` trên PostgreSQL 17, chống trùng bản ghi qua ràng buộc duy nhất `(sensor_id, source_event_id)`, lưu đệm thống kê Dashboard trên Redis, phân quyền đọc/xuất báo cáo qua OIDC RS256 + API Key, khử tiêm công thức khi xuất CSV (`csv_safe`).
     - Trạng thái: **`VERIFIED`** ở chức năng tiếp nhận/lưu trữ runtime; **`PARTIAL`** ở trình chuyển tiếp do con trỏ đọc (`cursor_time`/`position`) chỉ lưu trên RAM.
   - **Giao diện giám sát SOC Dashboard (`part_04_DASHBOARD_ANALYTICS/src/`)**:
     - Các tệp: `src/App.jsx` (dòng 152–205), `src/auth.js`, `src/api.js`, `src/labels.js`, `src/components/EventTable.jsx`, `src/components/EventDrawer.jsx`.
     - Chức năng: Ứng dụng đơn trang React tích hợp đăng nhập OIDC PKCE với Keycloak, truy vấn định kỳ mỗi 3 giây, lọc sự kiện đa chiều và xuất CSV.
     - Trạng thái: **`VERIFIED`** (đang vận hành thực tế trong container `honeypot-research-part4-dashboard-1`).
   - **Cầu nối IDS/ML Bridge và bộ gom luồng 46 đặc trưng (`part_05_IDS_ML_DETECTION/ids_bridge/`)**:
     - Các tệp: `ids_bridge/features.py`, `ids_bridge/flow_features.py` (dòng 72–223), `ids_bridge/predictor.py` (dòng 28–55), `ids_bridge/normalizers.py`, `ids_bridge/collector.py` (dòng 33–140), `ids_bridge/live_sensor.py` (dòng 181–340).
     - Chức năng: Tích lũy gói tin theo luồng hai chiều 5-tuple (`FlowAccumulator`), tính đủ vector 46 đặc trưng theo đúng thứ tự hợp đồng mô hình, gọi suy luận `XGBoostPredictor` và gửi lô sự kiện về Ingest API.
     - Trạng thái: **`PARTIAL`** (đã xác minh tính toán đặc trưng qua tệp PCAP ngoại tuyến và đẩy 3 luồng từ bộ nhớ vào PostgreSQL tại `thesis_additional_evidence/ML_END_TO_END_EVIDENCE.md`; **bắt gói trực tiếp trên card mạng vật lý qua Npcap là `NOT VERIFIED`** theo `thesis_additional_evidence/ML_LIVE_NIC_E2E_EVIDENCE.md` dòng 23–26).
   - **Bộ máy tương quan sự kiện và ánh xạ ECS (`part_06_SIEM_ALERTING/siem/`)**:
     - Các tệp: `siem/correlation.py` (dòng 18–101), `siem/ecs.py`, `siem/io.py` (dòng 9–48), `siem/run.py` (dòng 16–45).
     - Chức năng: Đối sánh 3 kiểu luật tương quan (`threshold`, `distinct`, `sequence`), gắn danh sách `evidence_ids`, đồng bộ tài liệu chuẩn ECS sang Elasticsearch và ghi ngược cảnh báo về bảng `events` của Part 03.
     - Trạng thái: **`PARTIAL`** (xác minh hàm logic và từng bật chạy trong bản chụp tháng 10/2026, nhưng không bật trong cấu hình mặc định tháng 11–12/2026, giới hạn cứng `limit=200` và không lưu trạng thái bền vững).

2. **Thành phần tùy biến cấu hình và luật trên nền mã nguồn mở (Customized)**:
   - 10 luật chữ ký Suricata `SID 9900001`–`9900010` tại `part_05_IDS_ML_DETECTION/config/suricata/honeypot.rules` (dòng 3–12) — **`PARTIAL`** (mới kiểm thử logic biểu thức PCRE bằng Python trong `chapter4_evaluation/eval_suricata.py`, chưa kiểm chứng toàn trình qua tiến trình Suricata).
   - 4 luật tương quan YAML tại `part_06_SIEM_ALERTING/rules/honeypot_correlation.yml` (dòng 1–40) — **`VERIFIED`** ở mức hàm logic.
   - Cấu hình Nginx + ModSecurity (`part_07_SECURITY_HARDENING/nginx/conf.d/honeypot.conf`, `lan-honeypot.conf`), kịch bản đồng bộ vai trò Keycloak (`part_08_DOCKER_DEPLOYMENT/keycloak/setup-observability.sh`), cấu hình Filebeat xóa trường `password` (`part_06_SIEM_ALERTING/filebeat/filebeat.yml` dòng 150–153), và kiến trúc 7 mạng Docker với 5 mạng `internal: true` (`part_08_DOCKER_DEPLOYMENT/compose.yaml` dòng 656–669) — **`VERIFIED`**.

3. **Thành phần tích hợp nguyên bản mã nguồn mở (Off-the-shelf OSS)**:
   - `Cowrie` (`cowrie/cowrie:latest`), `HAProxy` (`3.2-alpine`), `Nginx + OWASP ModSecurity CRS v4.30.0` (`owasp/modsecurity-crs:nginx-alpine`), `PostgreSQL` (`17-alpine`), `Redis` (`7.4-alpine`), `Keycloak` (`26.4.7`), `OAuth2 Proxy` (`v7.15.3`), `Prometheus` (`v3.5.0`), `Grafana` (`12.1.1`), và cụm `Elasticsearch / Kibana / Filebeat` (`9.1.4`).

### 1.2. Điểm khác biệt thực chất so với T-Pot (`VERIFIED` ở mức thiết kế & cấu hình)
- T-Pot (`telekom-security/tpotce`, được dẫn chiếu tại `part_05_IDS_ML_DETECTION/README.md` dòng 97 và `part_08_DOCKER_DEPLOYMENT/README.md` dòng 106) là nền tảng thu thập đa bẫy diện rộng (>20 dịch vụ mồi đóng gói sẵn) đẩy nhật ký trực tiếp về ngăn xếp ELK.
- MAA thu hẹp vào môi trường Web/SSH nhưng đi sâu vào 4 điểm riêng: (1) tự xây dựng Web Honeypot có cơ chế phản hồi đánh lừa gắn liền cô lập an toàn cho 10 nhóm lỗ hổng; (2) đặt tầng FastAPI ở giữa để chuẩn hóa 4 nguồn dị biệt về một lược đồ quan hệ duy nhất có khóa chống trùng `(sensor_id, source_event_id)`; (3) xây dựng bộ gom luồng 46 đặc trưng gắn mô hình XGBoost có kiểm tra hợp đồng nghiêm ngặt (từ chối vector thiếu đặc trưng thay vì điền 0 tại `predictor.py` dòng 43–47); (4) phân tách 5 vùng mạng Docker nội bộ `internal: true` cô lập hẳn vùng mồi `lure` khỏi vùng dữ liệu `data` và điều khiển `control` (xác minh bằng kết nối socket IP trực tiếp trả về `ENETUNREACH [101]` tại `SUMMARY_RUNTIME_MAA_FOLLOWUP.md` dòng 25–39).

---

## 2. KIỂM TOÁN THỰC NGHIỆM XGBOOST

### 2.1. Thực nghiệm loại bỏ XGBoost ở cấp hệ thống (System-level Ablation Study)
- **Trạng thái**: **`NOT VERIFIED` (Chưa thực hiện)**.
- **Bằng chứng**: Không tồn tại kịch bản hay dữ liệu thực nghiệm nào trong kho mã so sánh hiệu quả phát hiện của toàn hệ thống giữa hai chế độ có và không có XGBoost. Phép thử cô lập duy nhất trong kho mã là cô lập đặc trưng `Header_Length` trên 25 luồng ICMP (`thesis_additional_evidence/xgboost_teacher_feedback_v5_1_1b/header_length_ablation_icmp_25flows.csv`).

### 2.2. Kết quả 144 luồng Scapy và bản chất Pipeline
- **Nguồn tạo tác**: `scapy_144_flows_scenario_breakdown.csv`, `confusion_matrix_scapy_inference.csv`, `xgboost_inference_144_flows.csv`, `experiment_2_scapy_pcap_distribution.log` (dòng 1–22) và `REPORT_XGBOOST_TEACHER_FEEDBACK.md` (dòng 111–154) trong thư mục `thesis_additional_evidence/xgboost_teacher_feedback_v5_1_1b/`.
- **Trạng thái**: **`VERIFIED` (ở mức tệp PCAP ngoại tuyến)**.
- **Bản chất Pipeline**: **KIỂM THỬ NGOẠI TUYẾN (OFFLINE)** — Kịch bản sinh 1.792 gói tin Ethernet II bằng Scapy ghi ra `lab_controlled_traffic.pcap`, đọc lại bằng `rdpcap`, gom luồng bằng `FlowTable.add()` và gọi mô hình `xgboost_original.ubj` trong bộ nhớ Python; không đi qua card mạng vật lý, không gọi Ingest API và không ghi PostgreSQL.
- **Bảng phân bố mẫu, nhãn thực tế (`ground truth`), nhãn dự đoán và số dự đoán đúng**:

| Nhóm kịch bản Scapy | Số luồng | Ground Truth | Nhãn dự đoán (`argmax`) | Xác suất cực đại | Số dự đoán đúng (`argmax`) | Số luồng đúng nhãn & vượt ngưỡng `0.70` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `Benign HTTP Web Interaction` | 50 | `Benign` | 50/50 `Spoofing` | `0.4243` | **0 / 50 (0%)** | N/A *(0/50 gây báo động giả ở ngưỡng `0.70`)* |
| `ICMP Echo Probe` *(1 vector lặp lại 25 IP)* | 25 | `Recon` | 25/25 `Recon` | `0.5290` | **25 / 25 (100%)** | **0 / 25 (0%)** *(Bị lọc thành `info` ở ngưỡng `0.70`)* |
| `SYN Port Scan` *(14 cổng khác nhau)* | 14 | `Recon` | 13 `Recon`, 1 `BruteForce` *(cổng 22)* | `0.3870`–`0.6009` *(Recon)*; `0.8538` *(cổng 22)* | **13 / 14 (92,86%)** | **0 / 14 (0%)** *(13 luồng đúng đều `< 0.70`; cổng 22 $\ge 0.70$ nhưng sai nhãn)* |
| `UDP Burst` *(cổng đích 12345)* | 30 | `DoS` | 30/30 `DoS` | `0.9961` | **30 / 30 (100%)** | **30 / 30 (100%)** |
| `Simulated SSH Banner Exchange` | 25 | `SSH_Banner_Exchange` *(ngoài 7 lớp)* | 25/25 `BruteForce` | `0.8239` | **N/A** *(ngoài không gian 7 nhãn)* | N/A *(25/25 bị ép vào `BruteForce` $\ge 0.70$)* |

- **Tổng hợp trên 119 luồng nằm trong không gian 7 lớp**: Dự đoán đúng theo `argmax` đạt **68/119 luồng (57,14%)**; nhưng nếu áp ngưỡng lọc cảnh báo mặc định `--confidence-threshold 0.70` của `live_sensor.py` (dòng 38, 300), chỉ có **30/69 luồng tấn công (`UDP Burst`) vừa đúng nhãn vừa sinh cảnh báo `alert`**, còn cả 38 luồng `Recon` dự đoán đúng nhãn đều bị hạ xuống `event_type="request"`, `severity="info"`.

### 2.3. Kết quả so sánh với Random Forest (`VERIFIED`)
- **Nguồn tạo tác**: `REPORT_XGBOOST_TEACHER_FEEDBACK.md` (dòng 29–30, 197–216), `comparison_metrics.json`, `per_class_comparison.csv`.
- Cùng huấn luyện trên `610.328` dòng (135 tệp train) và đánh giá chính thức trên toàn bộ **`9.560.672` dòng** (34 tệp Holdout):
  - `xgboost_retrained_identical` (`n_estimators=300, max_depth=10, lr=0.1, seed=42`): Accuracy = **`99,6397%`**, Weighted F1 = **`99,6425%`**, Macro Precision = **`91,3203%`**, Macro Recall = **`91,9814%`**, **Macro F1 = `91,6255%`**, Benign FPR = **`6,1286%`**.
  - `random_forest_identical` (`n_estimators=100, max_depth=15, seed=42`): Accuracy = **`99,3034%`**, Weighted F1 = **`99,3370%`**, Macro Precision = **`91,9577%`**, Macro Recall = **`86,8329%`**, **Macro F1 = `87,3690%`**, Benign FPR = **`8,1159%`**.
  - XGBoost đạt Macro F1 cao hơn **`+4,2565` điểm phần trăm** (lớp `Recon`: `87,04%` so với `74,01%`; lớp `BruteForce`: `69,64%` so với `58,26%`). *Giới hạn*: chỉ đối chiếu với một cấu hình Random Forest cơ sở cố định.

### 2.4. Phạm vi phát hiện bị mất nếu bỏ XGBoost và giới hạn bằng chứng
- **Phạm vi bị mất theo thiết kế**: Web Honeypot chỉ thấy yêu cầu HTTP vào ứng dụng; Cowrie chỉ thấy kết nối TCP cổng `2222`; Suricata chỉ nạp 10 luật HTTP ứng dụng (`honeypot.rules` dòng 3–12). Bỏ XGBoost làm mất nguồn phân loại thống kê luồng 46 đặc trưng ở tầng mạng L3/L4 đối với ngập lụt băng thông (`DoS/DDoS`), rà quét mạng (`Recon`), `Mirai` và `Spoofing`.
- **Giới hạn bằng chứng thực nghiệm**: (1) Bộ lọc bắt gói mặc định của Windows sensor là `tcp and (port 8080 or port 2222)` (`part_05_IDS_ML_DETECTION/README.md` dòng 57) tự loại bỏ gói `UDP` và `ICMP`; (2) 38/39 luồng `Recon` trên Scapy có độ tự tin `< 0.70` nên không sinh `alert` ở ngưỡng mặc định; (3) chưa có bằng chứng bắt gói Live-NIC thực tế.

---

## 3. KIỂM TOÁN CICIOT2023, 46 ĐẶC TRƯNG VÀ NGƯỠNG QUYẾT ĐỊNH

1. **Lý do chọn và 6 nhãn bị loại (`VERIFIED`)**:
   - Chọn CICIoT2023 (169 tệp CSV, `13,754 GB`) để huấn luyện bộ phân loại hành vi luồng mạng 46 đặc trưng.
   - Tại `part_01_AI_ML/src/data/labels.py` (dòng 33–38, 57–59) và `manifest.json` (dòng 62–69), 6 nhãn tầng ứng dụng bị loại bỏ (`SqlInjection`, `CommandInjection`, `Backdoor_Malware`, `XSS`, `Uploading_Attack`, `BrowserHijacking`) vì hành vi khai thác tải trọng L7 do Web Honeypot và Suricata đảm nhận.

2. **Chia dữ liệu, lấy mẫu và siêu tham số (`VERIFIED`, tính độc lập cấp phiên là `PARTIAL`)**:
   - **Mô hình gốc `xgboost_original.ubj`** (`train.py` dòng 34–100, `xgboost_original_run_metadata.json` dòng 7–49): Chia cấp độ tệp (`file-level split`, `test_size=0.2, seed=42`) gồm **135 tệp Train** (`37.101.078` dòng đã duyệt) và **34 tệp Test** (`9.560.672` dòng đánh giá toàn luồng: `97,65%` Attack, `2,35%` Benign; `BruteForce` chỉ chiếm `2.736` dòng = `0,0286%`). Lấy mẫu huấn luyện bằng `ClassReservoirSampler` trần `100.000` mẫu/lớp, không trọng số (`class_weight=null`), thu được **`610.328` dòng** (6 lớp $\times$ `100.000` + `BruteForce` `10.328`). Thông số: `n_estimators=300, max_depth=10, lr=0.1, subsample=0.8, colsample_bytree=0.8, multi:softprob, hist, seed=42` (Accuracy `99,6411%`, Macro F1 `91,6139%` tại `part_01_AI_ML/report/xgboost_original/metrics.json`).
   - **Mô hình bổ sung `xgboost_subtrain_108files.ubj`** (`run_confidence_tuning_v5.py`, `confidence_tuning_summary.json`): Tách 135 tệp Train thành **108 tệp Sub-Train** (`308.144` dòng) và **27 tệp Validation** (`405.000` mẫu Reservoir nằm trong `8.052.938` dòng Full-Stream Validation — quan hệ bao hàm, không độc lập), giữ nguyên **34 tệp Holdout** (`9.560.672` dòng). Cấu hình được chọn `Candidate_2_Selected_Experimental_Config` dùng `n_estimators=300, max_depth=10, lr=0.1`. Chia cấp độ tệp chưa chứng minh độc lập tuyệt đối ở cấp phiên/thiết bị/kịch bản (**`PARTIAL`**).

3. **46 đặc trưng và khác biệt `packet-window` với `bidirectional flow` (`VERIFIED`, riêng 2 trường gốc là `NOT VERIFIED`)**:
   - Theo `feature_taxonomy_46.csv`, 46 đặc trưng chia thành 5 nhóm: **14** trường giao thức/cờ TCP trực tiếp (`Direct_Protocol_Flag`; lưu ý `live_sensor.py` dòng 165 gán cứng `is_llc=True`), **8** trường ước lượng dịch vụ theo cổng (`Service_Port_Heuristic` tại `flow_features.py` dòng 21–30, 129–132: bật `HTTP=1.0` cho cả gói UDP cổng 80 trong `udp_port80_heuristic_audit.csv`), **14** trường xấp xỉ theo cửa sổ gom (`Approximated`), **8** trường biến đổi thống kê (`Transformed`), và **2** trường chưa xác minh công thức DPKT gốc (`Unverified` — **`NOT VERIFIED`**: `Duration` là TTL trung bình, `Tot_size` là kích thước gói trung bình).
   - CICIoT2023 gom theo cửa sổ số gói cố định (`packet-window`, `Drate = 0` trên `99,99%` mẫu), còn `FlowAccumulator` gom trên toàn bộ vòng đời luồng hai chiều 5-tuple (`idle_timeout=5s, active_timeout=30s, max_packets=256`), khiến `114/144` luồng Scapy có `Drate > 0`.

4. **11 đặc trưng dịch chuyển phân phối (`VERIFIED` trên mẫu reservoir 67.500 dòng)**:
   - Theo `feature_distribution_comparison.csv`: `flow_duration` (`KS=0.5774, PSI=3.4113`), `Rate` (`KS=0.7003, PSI=11.0125`), `Srate` (`KS=0.6571, PSI=9.2584`), `Drate` (`KS=0.7917, PSI=NOT ESTIMABLE`), `Magnitue` (`KS=0.7546, PSI=7.4749`), `Radius` (`KS=0.4173, PSI=1.6248`), `Covariance` (`KS=0.3472, PSI=3.6733`), `Variance` (`KS=0.2754, PSI=1.6235`), `Weight` (`KS=0.7916, PSI=3.9413`), `Duration` (`KS=0.1958, PSI=0.1108`), `Tot_size` (`KS=0.7518, PSI=7.4617`).

5. **Ngưỡng mô hình gốc và mô hình bổ sung (`VERIFIED`)**:
   - `xgboost_original.ubj`: `live_sensor.py` (dòng 300) dùng ngưỡng mặc định `0.70` chưa qua hiệu chỉnh Validation; `collector.py` (dòng 47) dùng `Pure Argmax` (không ngưỡng).
   - `xgboost_subtrain_108files.ubj`: Ngưỡng **`0.80`** khóa trên Validation hạ `Benign FPR` trên 9.560.672 dòng Holdout từ `6,3840%` (không ngưỡng) và `1,6403%` (ngưỡng `0.70`) xuống **`0,8086%`** (`holdout_test_verification_full_9560672.csv`). Ngưỡng `0.80` chỉ dành riêng cho `xgboost_subtrain_108files.ubj`, chưa triển khai vào runtime Part 05.

---

## 4. KIỂM TOÁN CORRELATION ENGINE VÀ TRUY TÌM `WM-01`, `WM-02`, `SES-01`, `SES-02`

1. **4 luật tương quan, kiểm thử hàm logic và bản ghi PostgreSQL**:
   - **4 luật (`VERIFIED`)**: `repeated_login_activity` (`threshold`, `/auth/login` $\ge 5$ trong `60s`), `multi_vector_probe` (`distinct`, `vulnerability` $\ge 3$ trong `600s`), `upload_then_command` (`sequence`, `unrestricted_file_upload -> command_injection` trong `900s`), `high_request_rate` (`threshold`, `event_type == "request"` $\ge 50$ trong `60s`) tại `part_06_SIEM_ALERTING/rules/honeypot_correlation.yml` (dòng 1–40) và `siem/correlation.py` (dòng 55–101).
   - **Dương tính & Đối chứng âm (`VERIFIED` ở mức kiểm thử hàm logic)**: 9/9 kịch bản (4 dương tính, 5 đối chứng âm) trong `chapter4_evaluation/eval_correlation.py` (dòng 65–254) và `chapter4_evaluation/raw/correlation_raw.json` (dòng 2–157) đều PASS; thời gian hàm `0.038s`–`0.058s`.
   - **Bản ghi PostgreSQL & `evidence_ids` (`PARTIAL`)**: Hàm `to_part3_event()` (`correlation.py` dòng 27–43) lưu cảnh báo vào bảng `public.events` với `sensor_id="siem-correlation-01"`, `event_type="alert"`, và mảng UUID nguồn trong `request_metadata.evidence_ids`. Truy vấn `psql` lưu tại `correlation_raw.json` (dòng 158) có 5 dòng thật trong DB cho 2 luật `multi_vector_probe` (`id = d9d013a8-d1da-4c16-8ac5-c374b8c126db`) và `high_request_rate` (`id = 28a7d763-9e1b-4d1e-970d-ea4be503cce9`), chưa có dòng mẫu DB trực tiếp cho 2 luật còn lại trong đoạn trích 5 dòng đó.

2. **Truy tìm `WM-01`, `WM-02`, `SES-01`, `SES-02` và phân định Prototype với Đề xuất chưa hiện thực**:
   - **Kết quả truy tìm `WM-01`, `WM-02`, `SES-01`, `SES-02`**: **`NOT VERIFIED` — KHÔNG TÌM THẤY (0 kết quả)** trên toàn bộ cây thư mục mã nguồn, lịch sử Git và bên trong toàn bộ 16 gói nén `.zip`.
   - **Bản chất thực tế trong kho mã**: **Không hề có bất kỳ prototype nào cài đặt cơ chế `watermark` hay gom nhóm tương quan theo phiên (`session_id`)**. Hai kịch bản độc lập có trong kho mã là `thesis_additional_evidence/test_correlation_limits.py` (Thử nghiệm F1, F2 trong `CORRELATION_LIMIT_TEST.md`) và `thesis_additional_evidence/build_data_pipeline_evidence.py` (dòng 500–685, sinh các tệp `05_CORRELATION_TESTS/correlation_207_events.json`, `watermark_before_after_restart.json`, `06_SESSION_NAT_TESTS/shared_ip_different_session.json` trong `MAA_DATA_PIPELINE_CORRELATION_EVIDENCE.zip`). Các tệp này chạy **nguyên bản hàm `correlate()` chưa sửa đổi** để chứng minh lỗi hiện tại (`"watermark_mechanism": "NONE_CONFIGURED"`, `"session_id_checked_by_engine": false`). Việc dùng `watermark` và `(source_ip, session_id)` mới chỉ là **đề xuất chưa hiện thực** ở Mục 8 `MAA_DATA_PIPELINE_AUDIT.md` (dòng 148–152).

3. **Giải thích mâu thuẫn Snapshot Tháng 10/2026 và Tháng 11/2026 (`VERIFIED`)**:
   - Trong `part_08_DOCKER_DEPLOYMENT/compose.yaml` (dòng 630–631), dịch vụ `correlation` gắn `profiles: [siem]`.
   - **Snapshot 05/10/2026** (`chapter3_runtime_facts.json` dòng 204–211, `chapter4_verified_facts.json` dòng 5–7): Khởi chạy kèm `--profile siem --profile monitoring` (22–23 container), nên `honeypot-research-correlation-1` ở trạng thái `Up`.
   - **Snapshot 02/11 và 05/11/2026** (`SUMMARY_RUNTIME_MAA.md` dòng 41, 50–55; `MAA_DATA_PIPELINE_AUDIT.md` dòng 21; `02_RUNTIME/docker_ps.txt`): Khởi chạy qua `local-up.ps1` / `run.bat -NoSiem -NoSensor` không bật profile `siem` (16–17 container), nên `correlation` ở trạng thái `NOT RUNNING` / `NOT DEPLOYED`.

---

## 5. TRIỂN KHAI NGHIỆP VỤ: ĐÃ KIỂM CHỨNG, CHƯA KIỂM CHỨNG VÀ ĐIỀU KIỆN HOÀN THIỆN

- **Đã kiểm chứng (`VERIFIED`)**:
  1. Cô lập 10 bề mặt Web Honeypot không sinh tiến trình thật, không đọc tệp thật, cách ly tệp tải lên `.bin` (`routes.py` dòng 307–503; 10 bài test F1–F8 trong `chapter4_corrected_report.md` dòng 260–272).
  2. Cách ly định tuyến mạng `internal: true` mức nhân Linux từ `part2-web` tới PostgreSQL/Redis/API trả về `ENETUNREACH [101]` (`SUMMARY_RUNTIME_MAA_FOLLOWUP.md` dòng 25–39).
  3. Băm mật khẩu SHA-256 (`detectors.py` dòng 75–77, `forward_cowrie.py` dòng 34–38), xóa trường `password` trong Filebeat (`filebeat.yml` dòng 150–153), khử công thức độc hại CSV (`events.py` dòng 26–30) và chống trùng gửi lặp nguyên bản qua `UniqueConstraint(sensor_id, source_event_id)` (`models.py` dòng 21).
- **Kiểm chứng một phần (`PARTIAL`) hoặc chưa kiểm chứng (`NOT VERIFIED`)**:
  1. **Bắt gói Live-NIC & Suricata toàn trình**: **`NOT VERIFIED`** (`ML_LIVE_NIC_E2E_EVIDENCE.md` dòng 23–26; `chapter4_verified_facts.json` dòng 108–110).
  2. **Chịu tải cao & `Soak Test` dài hạn**: Đo 500 request điều nhịp đạt Mean `24,67 ms`, P95 `38,16 ms`, thông lượng lô `156,31 sự kiện/giây` (**`PARTIAL`**); kiểm thử tải ngâm dài hạn đa ngày là **`NOT VERIFIED`** (`07_PERFORMANCE/load_test_results.json`).
  3. **Phục hồi Pipeline (`PARTIAL`)**: Cả 3 forwarder (`forward_part2.py` dòng 105–106, `forward_cowrie.py` dòng 98, `collector.py` dòng 105) lưu con trỏ trên RAM và không có cơ chế thử lại nội tại; khởi động lại sẽ quét đọc lại từ đầu toàn bộ tệp nguồn.
  4. **RBAC & Quản lý định danh (`PARTIAL`)**: Đã có Keycloak OIDC RS256 4 vai trò (`security.py` dòng 56–93), nhưng: (a) `setup-observability.sh` dòng 133 gắn cứng tài khoản `analyst` với mật khẩu yếu `12345678`; (b) cổng Keycloak mở `0.0.0.0:8180`; (c) mọi cảm biến dùng chung 1 `part3_ingest_api_key` và khóa tĩnh `part3_analyst_api_key` bỏ qua OIDC (`security.py` dòng 63–64); (d) chưa bật TLS/mTLS và chưa bật bảo mật nội bộ Elasticsearch (`KEYCLOAK_RBAC.md` dòng 28).
  5. **Nhật ký kiểm toán quản trị (`Audit Log`) & Toàn vẹn chứng cứ (`PARTIAL` / `NOT VERIFIED`)**: Chưa có nhật ký ghi lại quản trị viên nào xem hay xuất CSV (`events.py` dòng 63–150 — **`NOT VERIFIED`**); `ingest_event()` (`services.py` dòng 27–35) không đối chiếu `event_sha256` khi trùng ID nên không phát hiện sửa đổi tải trọng (`duplicate_changed_payload.json`); chưa có ký số nhật ký/lưu trữ bất biến WORM.
  6. **Lưu trữ (`Retention`) & Sao lưu (`PARTIAL`)**: Mới có `ilm-policy.json` (xóa sau 90 ngày cho Elasticsearch); chưa có cơ chế dọn dẹp/lưu trữ cho PostgreSQL, SQLite, thư mục `quarantine/*.bin` và `cowrie.json`; `backup.ps1` xuất tệp `.sql` chưa mã hóa.
  7. **Kiểm soát chiều ra (`Egress` — `PARTIAL`)**: Đã khóa ở mạng Docker `lure` (`internal: true`), nhưng chưa có chính sách tường lửa chiều ra trên máy chủ vật lý; `default-deny.yaml` mới là tệp mẫu Kubernetes tĩnh.

---

## 6. TỔNG HỢP ĐIỂM MÂU THUẪN GIỮA MÃ NGUỒN VÀ BÁO CÁO

1. **Chế độ WAF trên Control API làm hỏng chính `security_check.py`**: `part_07_SECURITY_HARDENING/README.md` (dòng 8–9), `THREAT_MODEL.md` (dòng 23) và `security_check.py` (dòng 23–24) quy định `/api/` và `/dashboard/` dùng `SecRuleEngine On`, nhưng `nginx/conf.d/honeypot.conf` (dòng 34, 46) đặt `SecRuleEngine DetectionOnly` khiến `security_check.validate()` báo lỗi `['Control API must use blocking ModSecurity mode']`.
2. **`BAO_CAO_CHI_TIET_HONEYPOT_AI.md` và `TONG_QUAN_DU_AN.md` sai lệch hàng loạt so với mã nguồn thật**:
   - Mô tả khử trùng lặp bằng Redis `dedup:<hash>` TTL 60s chặn 9.950/10.000 request (`BAO_CAO_CHI_TIET_HONEYPOT_AI.md` dòng 486–491, 640–655, 771–775; `TONG_QUAN_DU_AN.md` dòng 36, 111), trong khi `cache.py` chỉ dùng Redis lưu đệm thống kê `summary:*`, còn chống trùng nằm ở PostgreSQL `UniqueConstraint`.
   - Mô tả 4 luật tương quan khác hẳn (`Port Scan Storm`, `Brute Force Campaign`...), tuyên bố ánh xạ tự động 100% `MITRE ATT&CK` (`BAO_CAO_CHI_TIET_HONEYPOT_AI.md` dòng 504–516, 782), trích 46 đặc trưng từ `eve.json` (dòng 671), sai đường dẫn API/bảng DB (`/services/search`, `/api/v1/events/ingest`, bảng `security_events`), sai độ trễ Ingest (`6,5 ms` so với số đo thật `24,67 ms`) và sai F1 lớp `Recon/Spoofing = 98,5%`, `Mirai = 97,2%` (số thật trong `metrics.json`: `Recon = 87,07%`, `Spoofing = 89,94%`, `Mirai = 99,98%`). `TONG_QUAN_DU_AN.md` dòng 97 còn ghi sai danh sách 7 lớp ML.
3. **Tài khoản mẫu và cổng Keycloak `8180`**: `HUONG_DAN_SU_DUNG.md` (dòng 106, 118) tuyên bố không commit mật khẩu mẫu và cổng `8180` chỉ mở loopback, nhưng `setup-observability.sh` dòng 133 đặt cứng mật khẩu `12345678` cho `analyst` và `compose.yaml` mở `0.0.0.0:8180->8080/tcp`.
4. **Bất nhất ngưỡng ML trong Part 05**: `live_sensor.py` (dòng 38, 300) lọc cảnh báo theo ngưỡng `0.70`, còn `collector.py` (dòng 47) dùng `Pure Argmax` không ngưỡng; bộ lọc bắt gói mặc định `tcp and (port 8080 or port 2222)` tự chặn mất lưu lượng `UDP` và `ICMP`.
5. **Sai lệch phân vùng mạng trong `chapter3_runtime_facts.json` cũ**: Ghi nhầm `postgres` ở mạng `control` và `part3-api` ở `[control, siem]`, trong khi `compose.yaml` và `docker inspect` thực tế đặt `postgres` ở mạng `data` và `part3-api` ở `[control, data]`.
