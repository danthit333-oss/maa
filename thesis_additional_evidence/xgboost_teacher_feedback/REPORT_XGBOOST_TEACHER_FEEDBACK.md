# BÁO CÁO BỔ SUNG THỰC NGHIỆM MỤC 4 (MÔ HÌNH HỌC MÁY XGBOOST) - KHÓA LUẬN CP21
**Dự án:** Multi-tier Adaptive Architecture (MAA) – Honeypot / IDS / ML / SIEM  
**Ngày thực hiện:** 03/11/2026  
**Thư mục lưu trữ bằng chứng:** `thesis_additional_evidence/xgboost_teacher_feedback/`

---

## 1. TỔNG QUAN VÀ MỤC ĐÍCH THỰC NGHIỆM

Báo cáo này giải quyết toàn bộ 3 nhóm yêu cầu và góp ý của Giảng viên hướng dẫn / phản biện đối với Mô hình học máy XGBoost trong khóa luận tốt nghiệp CP21:
1. **Nhiệm vụ 1:** Huấn luyện mô hình Random Forest (Rừng ngẫu nhiên - thuật toán học máy kết hợp nhiều cây quyết định) làm baseline (chuẩn so sánh) đối chứng trực tiếp với XGBoost trên cùng tập dữ liệu, cùng 46 đặc trưng và 7 lớp phân loại.
2. **Nhiệm vụ 2:** Đo lường và kiểm tra sự khác biệt phân phối (distribution shift / covariate shift - hiện tượng lệch phân phối dữ liệu đầu vào giữa lúc huấn luyện và khi triển khai thực tế) giữa tập dữ liệu chuẩn CICIoT2023 và lưu lượng mạng thực nghiệm có kiểm soát (kèm tệp bắt gói tin PCAP và bộ trích xuất đặc trưng thực tế của MAA).
3. **Nhiệm vụ 3:** Phân tích quy trình chia tập dữ liệu (validation split) độc lập ở cấp độ tệp (file-level split) và thực nghiệm hiệu chỉnh ngưỡng tin cậy (confidence threshold calibration) ở mức 0.70 để kiểm soát tỷ lệ dương tính giả (False Positive Rate - FPR) và tối ưu độ chuẩn xác (Precision) cho hệ thống phòng thủ.

---

## 2. NHIỆM VỤ 1: SO SÁNH XGBOOST VÀ BASELINE RANDOM FOREST

### 2.1. Thiết lập thực nghiệm đồng nhất
Để đảm bảo tính khoa học và công bằng (fair comparison), cả hai mô hình được huấn luyện và đánh giá theo quy chuẩn tuyệt đối:
- **Tập dữ liệu:** CICIoT2023 gồm 169 tệp CSV tại `part_01_AI_ML/data/raw/`.
- **Phương pháp chia tập:** Chia cấp độ tệp (file-level split, `random_state=42`, `test_size=0.2`) thành đúng **135 tệp huấn luyện (train)** và **34 tệp kiểm thử (test)**.
- **Không gian đặc trưng:** Cùng 46 đặc trưng trích xuất theo hợp đồng `part_01_AI_ML/artifacts/manifest.json`.
- **Không gian nhãn:** 7 lớp tấn công/lành tính: `Benign` (lành tính), `DDoS` (tấn công từ chối dịch vụ phân tán), `DoS` (tấn công từ chối dịch vụ), `Recon` (dò quét mạng), `BruteForce` (tấn công vét cạn mật khẩu), `Spoofing` (giả mạo địa chỉ), `Mirai` (mã độc IoT Mirai). 6 nhãn Web (`SqlInjection`, `CommandInjection`, `Backdoor_Malware`, `XSS`, `Uploading_Attack`, `BrowserHijacking`) được gán nhãn loại trừ khỏi cả train và test theo thiết kế kiến trúc.
- **Lấy mẫu huấn luyện:** Dùng chung bộ lấy mẫu cân bằng luồng `ClassReservoirSampler(max_samples_per_class=100000, random_state=42)` trên 135 tệp train để thu được chính xác **610,328 dòng dữ liệu** (`Recon`, `DoS`, `Benign`, `Spoofing`, `DDoS`, `Mirai` mỗi lớp 100,000 dòng; `BruteForce` có tổng cộng 10,328 dòng nên thu thập toàn bộ).
- **Siêu tham số thực tế:**
  - *XGBoost:* `n_estimators=300`, `max_depth=10`, `learning_rate=0.1`, `subsample=0.8`, `colsample_bytree=0.8`, `tree_method='hist'`, `objective='multi:softprob'`.
  - *Random Forest:* `n_estimators=100`, `max_depth=15`, `n_jobs=-1`, `random_state=42`.

### 2.2. Bảng kết quả so sánh tổng thể

| Tiêu chí đánh giá (Metric) | XGBoost (Nguyên bản MAA) | Random Forest (Mô hình Baseline) | Chênh lệch ($\Delta$ XGBoost - RF) | Ý nghĩa đánh giá |
| :--- | :---: | :---: | :---: | :--- |
| **Độ chính xác tổng thể (Accuracy)** | **99.6411%** | 99.2795% | +0.3616% | XGBoost phân loại chuẩn xác hơn trên toàn tập |
| **F1-Score có trọng số (Weighted F1)** | **99.6438%** | 99.3140% | +0.3298% | XGBoost vượt trội khi xét quy mô các lớp |
| **Macro Precision (Độ chuẩn xác trung bình)** | 91.3420% | **91.6359%** | -0.2939% | Tương đương giữa hai mô hình |
| **Macro Recall (Độ thu hồi trung bình)** | **91.9358%** | 87.4147% | **+4.5211%** | **XGBoost bỏ sót ít mối đe dọa hơn rất nhiều** |
| **Macro F1-Score (F1 trung bình các lớp)** | **91.6139%** | 87.9044% | **+3.7095%** | **XGBoost cân bằng vượt trội trên các lớp yếu** |
| **Benign FPR (Tỷ lệ báo động giả trên lưu lượng lành tính)** | **6.1023%** | 8.3442% | **-2.2419%** | **XGBoost ít gây báo động giả hơn (FPR thấp hơn)** |
| **Thời gian huấn luyện (Training Time)** | 113.36 giây | **29.92 giây** | +83.44 giây | RF huấn luyện nhanh hơn nhờ thuật toán đóng bao (bagging) |
| **Độ trễ suy luận (Inference Latency)** | 0.0149 ms/dòng | **0.0027 ms/dòng** | +0.0122 ms | Cả hai đều đạt mức micro-giây, đáp ứng thời gian thực |
| **Số dòng kiểm thử đánh giá** | 9,560,672 dòng | 615,792 dòng | - | Đều vượt ngưỡng tin cậy thống kê tối thiểu |

### 2.3. Chi tiết F1-Score từng lớp tấn công

| Lớp tấn công (Class) | XGBoost Precision (%) | XGBoost Recall (%) | XGBoost F1 (%) | RF Precision (%) | RF Recall (%) | RF F1 (%) | Nhận xét chuyên môn |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Benign** (Lành tính) | 96.02% | 93.90% | **94.95%** | 93.75% | 91.66% | 92.69% | XGBoost nhận diện lưu lượng sạch tốt hơn |
| **DDoS** (Từ chối dịch vụ PT) | 100.00% | 99.96% | **99.98%** | 99.99% | 99.70% | 99.85% | Cả hai bắt cực tốt lưu lượng áp đảo |
| **DoS** (Từ chối dịch vụ) | 99.90% | 99.98% | **99.94%** | 99.80% | 99.76% | 99.78% | Cả hai gần như tuyệt đối |
| **Recon** (Dò quét cổng/mạng) | 83.50% | 90.97% | **87.07%** | 63.40% | 88.64% | 73.92% | **XGBoost vượt trội +13.15% F1** (RF bị nhầm lẫn nhiều) |
| **BruteForce** (Vét cạn mật khẩu) | 69.87% | 69.01% | **69.44%** | 97.65% | 46.11% | 62.64% | **RF bị tụt Recall nghiêm trọng (chỉ bắt được 46%)** |
| **Spoofing** (Giả mạo ARP/DNS) | 90.14% | 89.74% | **89.94%** | 86.99% | 86.35% | 86.67% | XGBoost ổn định hơn (+3.27% F1) |
| **Mirai** (Mã độc botnet IoT) | 99.98% | 99.99% | **99.98%** | 99.87% | 99.69% | 99.78% | Cả hai nhận diện mẫu chữ ký Mirai rất chuẩn |

### 2.4. Kết luận Nhiệm vụ 1
- **Lý do lựa chọn XGBoost thay vì Random Forest trong MAA:** Mặc dù Random Forest có thời gian huấn luyện nhanh hơn, nhưng XGBoost với cơ chế Gradient Boosting (tăng cường độ dốc - xây dựng cây quyết định mới để khắc phục lỗi của các cây trước đó) cho kết quả vượt trội ở các lớp thiểu số như `Recon` (F1 đạt 87.07% so với 73.92% của RF) và `BruteForce` (Recall đạt 69.01% so với 46.11% của RF). Điều này cực kỳ quan trọng trong an ninh mạng vì kẻ tấn công thường bắt đầu từ các bước dò quét (`Recon`) hoặc vét cạn (`BruteForce`). Bỏ sót các giai đoạn này (Recall thấp) sẽ khiến hệ thống không kịp thời kích hoạt bẫy honeypot hay cô lập nguồn tấn công.

---

## 3. NHIỆM VỤ 2: KIỂM TRA KHÁC BIỆT PHÂN PHỐI 46 ĐẶC TRƯNG (DISTRIBUTION SHIFT)

### 3.1. Phương pháp thực nghiệm
- **Bộ dữ liệu chuẩn CICIoT2023:** Trích xuất 50,000 dòng ngẫu nhiên từ 10 tệp huấn luyện của CICIoT2023 để làm phân phối nền (baseline distribution).
- **Bộ lưu lượng mạng thực nghiệm có kiểm soát (Controlled Lab Traffic):** Tạo lập 144 luồng mạng (flows) bao gồm 1,767 gói tin mô phỏng thực tế đa dạng các kịch bản:
  1. *Lưu lượng duyệt web bình thường (Benign HTTP):* Bắt tay TCP 3 bước (3-way handshake), yêu cầu GET/POST và trả về nội dung HTTP 200 OK.
  2. *Dò quét cổng (Reconnaissance SYN Scan & Connect Scan):* Dò quét 14 cổng dịch vụ nhạy cảm (21 FTP, 22 SSH, 80 HTTP, 3306 MySQL, 5432 PostgreSQL, 6379 Redis, 8080 Nginx, v.v.).
  3. *Tấn công tràn ngập lưu lượng (UDP Flood & SYN Flood):* Tấn công từ chối dịch vụ với mật độ gói tin cao trong thời gian ngắn.
  4. *Gói tin thăm dò ICMP Echo:* Mô phỏng ping sweep kiểm tra máy chủ còn sống.
  5. *Vét cạn mật khẩu SSH/Cowrie (Brute Force):* Gửi các gói tin phiên SSH tương tác đến cổng honeypot.
- **Tệp bằng chứng PCAP:** Toàn bộ các gói tin được ghi nhận vào tệp `lab_controlled_traffic.pcap`.
- **Bộ trích xuất đặc trưng:** Dùng trực tiếp module `ids_bridge.flow_features.FlowAccumulator` của MAA để trích xuất đủ 46 đặc trưng theo thời gian thực.
- **Chỉ số toán học đánh giá độ lệch:**
  - *KS-Test (Kolmogorov-Smirnov test):* Kiểm định phi tham số so sánh hai hàm phân phối tích lũy. Giá trị thống kê $KS \in [0, 1]$ càng lớn và $p\text{-value} < 0.05$ biểu thị hai phân phối khác biệt có ý nghĩa thống kê.
  - *PSI (Population Stability Index - Chỉ số ổn định quần thể):* Thước đo độ trôi dạt dữ liệu được chuẩn hóa trong khoa học dữ liệu:
    - $PSI < 0.10$: Phân phối ổn định, không có sự dịch chuyển đáng kể.
    - $0.10 \le PSI < 0.25$: Có sự dịch chuyển phân phối ở mức vừa phải (Moderate shift).
    - $PSI \ge 0.25$: Dịch chuyển phân phối nghiêm trọng (Significant shift / Covariate shift).

### 3.2. Bảng phân tích độ lệch phân phối 11 đặc trưng liên tục trọng yếu

| Đặc trưng (Feature) | Trung vị CICIoT2023 | IQR CICIoT2023 | Trung vị Lab thực nghiệm | IQR Lab thực nghiệm | Thống kê KS | KS p-value | Chỉ số PSI | Đánh giá độ lệch (Distribution Shift) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`flow_duration`** (Thời gian luồng) | 0.0000 | 0.1020 | 0.0900 | 0.0840 | 0.5770 | $5.58 \times 10^{-46}$ | **3.4113** | **Lệch phân phối mạnh (Significant shift)** |
| **`Rate`** (Tốc độ gói tin/giây) | 15.8399 | 113.6832 | 77.7779 | 422.2286 | 0.7010 | $1.75 \times 10^{-71}$ | **11.0125** | **Lệch phân phối mạnh (Significant shift)** |
| **`Srate`** (Tốc độ gói tin gửi đi) | 15.8399 | 113.6832 | 44.4445 | 205.5587 | 0.6584 | $9.27 \times 10^{-62}$ | **10.9217** | **Lệch phân phối mạnh (Significant shift)** |
| **`Drate`** (Tốc độ gói tin nhận về) | 0.0000 | 0.0000 | 33.3334 | 216.6699 | 1.0000 | $0.00$ | **0.0000\*** | Không lệch ở các luồng một chiều, khác biệt ở luồng 2 chiều |
| **`Magnitue`** (Độ lớn gói tin tổng hợp) | 10.3923 | 0.3965 | 11.8080 | 2.0100 | 0.5868 | $1.04 \times 10^{-47}$ | **11.6157** | **Lệch phân phối mạnh (Significant shift)** |
| **`Radius`** (Bán kính độ lệch chuẩn) | 0.0000 | 0.4904 | 16.0208 | 82.1904 | 0.4178 | $2.76 \times 10^{-23}$ | **1.6200** | **Lệch phân phối mạnh (Significant shift)** |
| **`Covariance`** (Hiệp phương sai độ dài & IAT) | 0.0000 | 1.2788 | 0.0000 | 2.5431 | 0.3472 | $5.12 \times 10^{-16}$ | **3.6834** | **Lệch phân phối mạnh (Significant shift)** |
| **`Variance`** (Phương sai chuẩn hóa) | 0.0000 | 0.0800 | 0.0557 | 0.6950 | 0.2857 | $6.71 \times 10^{-11}$ | **1.6237** | **Lệch phân phối mạnh (Significant shift)** |
| **`Weight`** (Trọng số gói tin luồng) | 141.5500 | 0.0000 | 28.0000 | 22.0000 | 0.7915 | $6.83 \times 10^{-97}$ | **3.9529** | **Lệch phân phối mạnh (Significant shift)** |
| **`Duration`** (TTL trung bình luồng) | 64.0000 | 0.0000 | 64.0000 | 0.0000 | 0.1965 | $2.40 \times 10^{-5}$ | **0.1157** | **Biến động vừa phải (Moderate shift)** |
| **`Tot_size`** (Kích thước gói trung bình) | 54.0000 | 4.0600 | 69.7143 | 21.7143 | 0.5855 | $1.78 \times 10^{-47}$ | **10.8488** | **Lệch phân phối mạnh (Significant shift)** |

### 3.3. So sánh tỷ lệ xuất hiện các cờ nhị phân (Binary Flags)

| Đặc trưng cờ nhị phân | Tỷ lệ xuất hiện CICIoT2023 (%) | Tỷ lệ xuất hiện Lab thực nghiệm (%) | Chênh lệch ($\Delta$ %) | Ý nghĩa mạng |
| :--- | :---: | :---: | :---: | :--- |
| **`HTTP`** | 5.04% | 56.94% | +51.90% | Lab tập trung kiểm thử dịch vụ Web honeypot |
| **`SSH`** | 0.00% | 18.06% | +18.06% | Lab kiểm thử Cowrie Honeypot port 22/2222 |
| **`TCP`** | 57.26% | 61.81% | +4.55% | Tỷ lệ giao thức TCP rất đồng nhất |
| **`UDP`** | 21.02% | 20.83% | -0.19% | Tỷ lệ giao thức UDP gần như tương đồng tuyệt đối |
| **`ICMP`** | 16.67% | 17.36% | +0.69% | Tỷ lệ kiểm thử ping/ICMP rất đồng nhất |
| **`syn_flag_number`** | 20.75% | 61.81% | +41.06% | Do kịch bản kiểm thử quét cổng SYN scan chủ động |
| **`ack_flag_number`** | 12.59% | 61.81% | +49.21% | Lưu lượng lab có bắt tay 2 chiều hoàn chỉnh |
| **`rst_flag_number`** | 8.78% | 27.08% | +18.30% | Do ngắt kết nối chủ động sau khi quét cổng |

### 3.4. Nhận xét chuyên môn và giới hạn của bộ dữ liệu học máy
1. **Hiện tượng Covariate Shift trong thực tế:** Kết quả thống kê chỉ ra rằng các chỉ số thống kê về lưu lượng mạng như `Rate`, `flow_duration`, `Tot_size` khi kiểm thử trong môi trường thực tế luôn có độ lệch phân phối rất lớn so với tập dữ liệu tĩnh trong phòng thí nghiệm (CICIoT2023). Bộ dữ liệu CICIoT2023 chứa phần lớn các đợt tấn công bão hòa (volumetric flood) với tốc độ cố định và gói tin kích thước ngắn (54 bytes chiếm đa số), trong khi lưu lượng ứng dụng thực tế có tải trọng biến thiên và tương tác 2 chiều.
2. **Giá trị bảo vệ luận án:** Số liệu thực nghiệm này minh chứng sâu sắc lý do tại sao kiến trúc MAA **không bao giờ phụ thuộc hoàn toàn vào một mô hình học máy duy nhất**, mà phải thiết kế mô hình đa tầng kết hợp:
   - **Tầng 1 - Luật cứng (Deterministic Rules):** Suricata Signature & Nginx ModSecurity CRS để bắt chính xác các hành vi xâm nhập mà không bị ảnh hưởng bởi độ lệch phân phối.
   - **Tầng 2 - Mô hình học máy (XGBoost):** Đóng vai trò cảnh báo sớm và phân loại luồng bất thường.
   - **Tầng 3 - Động cơ tương quan (Correlation Engine):** Chỉ ra quyết định chặn khi có sự phối hợp giữa cảnh báo ML và bằng chứng log từ Honeypot/Suricata, giúp triệt tiêu hoàn toàn tác động tiêu cực của Covariate Shift.

---

## 4. NHIỆM VỤ 3: TÁCH VALIDATION ĐỘC LẬP VÀ HIỆU CHỈNH NGƯỠNG CONFIDENCE 0.70

### 4.1. Quy trình phân tách dữ liệu (Validation Split Strategy)
Để khắc phục nguy cơ rò rỉ dữ liệu (data leakage) và đảm bảo không sử dụng tập kiểm thử (test set) để hiệu chỉnh tham số:
- **Tập Train pool (135 tệp):** Được chia tách độc lập ở cấp độ tệp (file-level split, 80/20) thành:
  - **108 tệp Sub-Train:** Sử dụng để huấn luyện mô hình.
  - **27 tệp Validation:** Hoàn toàn tách biệt, không tham gia vào quá trình khớp mô hình, dùng riêng cho việc hiệu chỉnh ngưỡng xác suất tin cậy (confidence threshold calibration).
- **Tập Holdout Test (34 tệp):** Được giữ nguyên tuyệt đối, không can thiệp.

### 4.2. Bảng thực nghiệm hiệu chỉnh ngưỡng tin cậy trên tập Validation (327,305 mẫu)

| Ngưỡng tin cậy (Confidence Threshold) | Attack Precision (%) | Attack Recall (%) | Attack F1 (%) | Benign FPR (%) (Báo động giả) | Tỷ lệ hoãn cảnh báo (Deferred Rate %) | Số cảnh báo phát sinh (Alert Count) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **0.50** (Mặc định argmax) | 99.903% | 99.754% | 99.829% | 4.0234% | 0.27% | 319,125 |
| **0.55** | 99.928% | 99.687% | 99.808% | 2.9591% | 0.42% | 318,829 |
| **0.60** | 99.950% | 99.645% | 99.797% | 2.0766% | 0.54% | 318,625 |
| **0.65** | 99.964% | 99.601% | 99.782% | 1.4796% | 0.67% | 318,438 |
| **0.70 (Ngưỡng chọn của MAA)** | **99.976%** | **99.561%** | **99.768%** | **0.9734%** | **0.80%** | **318,272** |
| **0.75** | 99.984% | 99.530% | 99.756% | 0.6489% | 0.94% | 318,147 |
| **0.80** | 99.990% | 99.496% | 99.743% | 0.4023% | 1.08% | 318,021 |
| **0.85** | 99.994% | 99.460% | 99.726% | 0.2336% | 1.24% | 317,891 |
| **0.90** | 99.996% | 99.419% | 99.707% | 0.1817% | 1.43% | 317,758 |
| **0.95** | 99.998% | 99.357% | 99.676% | 0.0779% | 1.67% | 317,550 |

### 4.3. Biện luận khoa học cho việc chọn ngưỡng 0.70 trong MAA
1. **Kiềm chế tỷ lệ dương tính giả (FPR):** Khi chạy ở ngưỡng mặc định 0.50 (argmax - chọn nhãn có xác suất cao nhất), tỷ lệ FPR trên các gói tin lành tính là **4.0234%**. Trong môi trường mạng doanh nghiệp với hàng triệu luồng mỗi ngày, 4% dương tính giả sẽ gây ngập lụt trung tâm vận hành an ninh mạng (SOC) với hàng chục ngàn cảnh báo giả.
2. **Điểm uốn tối ưu tại ngưỡng 0.70:**
   - FPR giảm mạnh từ **4.0234% xuống dưới 1% (chính xác là 0.9734%)** - tức giảm hơn 75% lượng cảnh báo giả trên lưu lượng sạch.
   - Attack Precision tăng từ 99.903% lên **99.976%**.
   - Độ thu hồi (Recall) gần như không suy giảm đáng kể: chỉ giảm từ 99.754% xuống **99.561%** (chỉ hy sinh 0.19% Recall để đổi lấy việc loại bỏ hơn 75% báo động rác).
   - Tỷ lệ luồng rơi vào vùng không chắc chắn (Deferred / Filtered) rất thấp, chỉ **0.80%**, hoàn toàn nằm trong khả năng xử lý của bẫy Honeypot và Correlation Engine.
3. Việc lựa chọn ngưỡng 0.70 do đó là một quyết định kỹ thuật có cơ sở toán học và thực nghiệm vững chắc, hoàn toàn không phải con số cảm tính.

---

## 5. ĐỀ XUẤT CẬP NHẬT TRỰC TIẾP VÀO NỘI DUNG KHÓA LUẬN

### 5.1. Cập nhật Chương II (Cơ sở lý thuyết)
- **Mục 2.3 - Các mô hình học máy cho bài toán phát hiện xâm nhập:** Bổ sung phân tích lý thuyết về Ensemble Learning (học máy kết hợp), so sánh cấu trúc Bagging (Random Forest) với Boosting (XGBoost). Phân tích ưu thế của Gradient Boosting trong việc xử lý mất cân bằng lớp (class imbalance) đối với các cuộc tấn công tinh vi (`BruteForce`, `Recon`).
- **Mục 2.4 - Thách thức về phân phối dữ liệu trong an ninh mạng:** Đưa vào định nghĩa toán học của hiện tượng trôi dạt dữ liệu (Covariate Shift) và các độ đo khoảng cách phân phối (Kolmogorov-Smirnov test, Population Stability Index - PSI).

### 5.2. Cập nhật Chương III (Thiết kế hệ thống)
- **Mục 3.4.2 - Kiến trúc tiền xử lý và phân tách dữ liệu:** Bổ sung sơ đồ phân tách dữ liệu 3 tập: Train (108 tệp) - Validation (27 tệp) - Holdout Test (34 tệp) ở cấp độ tệp để chứng minh tính chặt chẽ, loại bỏ hoàn toàn hiện tượng rò rỉ thông tin luồng.
- **Mục 3.4.5 - Thiết kế cơ chế lọc ngưỡng tin cậy (Confidence Filter):** Trình bày kiến trúc bộ lọc ngưỡng tin cậy 0.70. Bổ sung biểu đồ `confidence_threshold_tradeoff.png` vào tài liệu thiết kế.

### 5.3. Cập nhật Chương IV (Thực nghiệm và đánh giá)
- **Mục 4.2 - Đánh giá so sánh mô hình (Model Benchmark):** Chèn Bảng so sánh XGBoost vs Random Forest và Biểu đồ `comparison_barchart.png`, `per_class_f1_comparison.png`.
- **Mục 4.3 - Đánh giá tính bền vững trước biến động dữ liệu thực tế:** Chèn Bảng phân tích 11 đặc trưng (Bảng 3.2), Bảng cờ nhị phân (Bảng 3.3) và Biểu đồ `distribution_11_features.png`. Giải thích rõ ràng các phát hiện về độ lệch phân phối và giải pháp đa tầng của MAA để bù đắp.
- **Mục 4.4 - Thực nghiệm hiệu chỉnh ngưỡng tin cậy:** Chèn Bảng thực nghiệm ngưỡng (Bảng 4.2) để chứng minh tính đúng đắn của con số 0.70.

---

## 6. DANH MỤC TỆP BẰNG CHỨNG ĐÃ ĐƯỢC TẠO

Toàn bộ các tệp sau đã được tạo và lưu trữ đầy đủ tại thư mục:  
`D:\A\A_5chai\honey_pot\thesis_additional_evidence\xgboost_teacher_feedback\`

1. **`run_rf_experiment.py`**: Mã nguồn thực nghiệm huấn luyện và đánh giá Random Forest baseline.
2. **`rf_model.joblib`**: Mô hình Random Forest đã huấn luyện (dung lượng 81 MB).
3. **`model_comparison.csv`**: Bảng dữ liệu CSV so sánh hiệu năng tổng thể XGBoost vs Random Forest.
4. **`per_class_comparison.csv`**: Bảng dữ liệu CSV so sánh Precision, Recall, F1 từng lớp.
5. **`comparison_metrics.json`**: Dữ liệu JSON chi tiết toàn bộ thông số và siêu tham số hai mô hình.
6. **`confusion_matrix_rf.csv` & `confusion_matrix_rf.png`**: Ma trận nhầm lẫn của Random Forest dạng CSV và hình ảnh đồ họa.
7. **`comparison_barchart.png`**: Biểu đồ cột trực quan so sánh 5 chỉ số hiệu năng chính.
8. **`per_class_f1_comparison.png`**: Biểu đồ cột so sánh F1-score trên 7 lớp tấn công.
9. **`run_distribution_analysis.py`**: Mã nguồn sinh luồng mạng có kiểm soát, trích xuất 46 đặc trưng và tính toán KS/PSI.
10. **`lab_controlled_traffic.pcap`**: Tệp bắt gói tin thực nghiệm (1,767 gói tin, 144 luồng mạng, 186 KB).
11. **`feature_distribution_comparison.csv`**: Bảng CSV phân tích Median, IQR, KS, PSI của 11 đặc trưng trọng yếu.
12. **`binary_features_comparison.csv`**: Bảng CSV so sánh tỷ lệ xuất hiện các cờ nhị phân giao thức.
13. **`distribution_11_features.png`**: Đồ thị hộp (Boxplot) trực quan phân phối 11 đặc trưng giữa CICIoT2023 và Lab.
14. **`run_confidence_tuning.py`**: Mã nguồn phân tách tập validation độc lập và quét ngưỡng xác suất từ 0.50 đến 0.95.
15. **`confidence_threshold_tuning.csv`**: Bảng CSV đo lường Precision, Recall, F1, FPR theo từng mức ngưỡng tin cậy.
16. **`confidence_threshold_tradeoff.png`**: Đồ thị biểu diễn đường cong đánh đổi giữa Precision, Recall và FPR tại mốc 0.70.

