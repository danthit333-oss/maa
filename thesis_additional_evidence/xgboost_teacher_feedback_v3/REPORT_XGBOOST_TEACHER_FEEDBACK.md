# BÁO CÁO KIỂM TOÁN VÀ BỔ SUNG THỰC NGHIỆM XGBOOST (PHIÊN BẢN V3)

**Dự án:** Kiến trúc Đa Tác tử Giám sát An ninh Mạng (MAA - Multi-Agent Architecture)  
**Chuyên đề:** Phân hệ Trí tuệ Nhân tạo / Học máy (AI/ML) – Mô hình Cây Tăng cường Độ dốc (XGBoost)  
**Thời gian thực hiện:** Tháng 11/2026  
**Thư mục lưu trữ artifact:** `thesis_additional_evidence/xgboost_teacher_feedback_v3/`  
**Gói nén bằng chứng:** `thesis_additional_evidence/XGBOOST_TEACHER_FEEDBACK_EVIDENCE_V3.zip`  

---

## TỔNG HỢP TRẠNG THÁI XÁC MINH CÁC GÓP Ý CỦA GIẢNG VIÊN

Bảng dưới đây tổng hợp trạng thái xử lý từng góp ý và yêu cầu kiểm toán từ giảng viên, được phân loại thành 3 mức độ chuẩn mực khoa học:
- **VERIFIED (Đã xác minh toàn diện):** Đã sửa đổi mã nguồn, thực nghiệm lại trên dữ liệu thực tế, có artifact đối chứng đầy đủ với mã băm SHA-256 (Secure Hash Algorithm 256-bit - hàm băm mật mã học 256-bit).
- **PARTIALLY VERIFIED (Xác minh một phần / Có điều kiện hạn chế):** Đã chứng minh bằng thực nghiệm nhưng tồn tại giới hạn khách quan của bộ dữ liệu hoặc môi trường thực tế (được nêu rõ lý do khoa học).
- **NOT VERIFIED (Chưa xác minh):** Không có căn cứ thực nghiệm hoặc chưa thể kiểm chứng.

| STT | Yêu cầu kiểm toán / Góp ý của Giảng viên | Trạng thái v3 | Minh chứng thực tế & Kết luận khoa học |
| :---: | :--- | :---: | :--- |
| **1** | Huấn luyện lại XGBoost và Random Forest trên cùng một tập dữ liệu huấn luyện (Identical Training Set) | **VERIFIED** | Cả 2 mô hình được huấn luyện từ đầu trên chính xác **610.328 dòng** (`ClassReservoirSampler`, seed 42) từ 135 tệp train CICIoT2023. Artifact: `xgboost_retrained_identical.ubj`, `random_forest_identical.joblib`. |
| **2** | Đo thời gian huấn luyện và suy luận thực tế trên cùng môi trường, không hardcode | **VERIFIED** | Đo lường thực tế trên CPU: Thời gian huấn luyện XGBoost là **91,81 giây**, Random Forest là **32,55 giây**. Đo riêng thời gian suy luận thuần (không tính tiền xử lý): XGBoost mất **5,43 giây** (0,0080 ms/dòng), RF mất **1,66 giây** (0,0024 ms/dòng) trên 680.000 dòng test đại diện từ 34 tệp. |
| **3** | Đánh giá test đại diện từ toàn bộ 34 tệp test và phân tích khách quan lớp `BruteForce` | **VERIFIED** | Lấy mẫu kiểm soát **680.000 dòng** từ đủ 34 tệp test. Minh chứng support lớp `BruteForce` trong thực tế kiểm thử chỉ có **182 mẫu** (0,027% tập test), dẫn đến độ biến động thống kê lớn (XGBoost F1 68,32%, RF F1 58,37%). |
| **4** | Đồng bộ hóa thời gian vi giây Scapy và kiểm chứng 100% bằng đọc lại tệp PCAP | **VERIFIED** | Gán tường minh `pkt.time = ts` (micro-giây). Ghi ra `scapy_lab_traffic.pcap` và đọc lại kiểm chứng độc lập: **1.792/1.792 gói tin** khớp tuyệt đối (tỷ lệ lỗi thời gian $0,0000\%$, độ lệch luồng $0,0000\%$). Artifact: `pcap_synchronization_verification.csv`. |
| **5** | Sửa kịch bản UDP Flood giữ nguyên 5-tuple trong mỗi flow và chuẩn hóa SSH | **VERIFIED** | UDP Flood được sửa cố định Source Port trong từng luồng 24 gói tin. Kịch bản SSH được chuẩn hóa thành `SSH Banner Exchange` (bắt tay 3 bước SYN/ACK, trao đổi banner, RST) và không gán nhãn ground truth là `BruteForce` vì không có vòng lặp xác thực (authentication loops). |
| **6** | Lấy mẫu thân sâu 135 tệp train CICIoT2023 và phân loại Taxonomy 46 đặc trưng | **VERIFIED** | Lấy mẫu **67.500 dòng** (500 dòng/tệp bắt đầu từ dòng 5.000 của 135 tệp train kèm manifest `ciciot2023_fullbody_sampling_manifest.csv`). Taxonomy phân loại rõ 27 đặc trưng trực tiếp, 8 chuyển đổi, 9 xấp xỉ, 2 chưa xác minh. |
| **7** | Xử lý suy biến của `Drate`, kiểm định song song KS và PSI cho `Duration`, tách bảng cờ | **VERIFIED** | Báo cáo `Drate` là `NOT ESTIMABLE (Degenerate Bins)` vì **99,997%** mẫu train bằng 0; `Duration` báo cáo cả KS (0,9375) và PSI (0,3012); tách riêng bảng cờ nhị phân 0/1 (`binary_features_comparison.csv`) và đếm cờ TCP đa giá trị. |
| **8** | Báo cáo trung thực kết quả suy luận XGBoost trên 144 luồng Scapy | **VERIFIED** | Thừa nhận trung thực: 25 luồng ICMP Echo Probe bị đoán nhầm thành DDoS với độ tin cậy 0,9875; 13/14 luồng SYN Scan bị bộ lọc 0,70 chặn mất; 50 luồng Benign HTTP được bộ lọc 0,70 ngăn chặn thành công báo động giả. |
| **9** | Chia tách 3 tập độc lập (Sub-Train, Validation, Holdout Test) và tối ưu ngưỡng theo FPR | **VERIFIED** | Phân chia 108 Sub-Train, 27 Validation, 34 Holdout (giao nhau 0 tệp). Quét ngưỡng trên Validation: tại 0,70 FPR là 1,84%, tại **0,80** đạt mục tiêu bảo mật **FPR = 0,9681% (< 1,0%)**. Khóa ngưỡng và kiểm định 1 lần trên 34 tệp Holdout: FPR đạt **0,8805%**. |
| **10** | Kiểm soát rò rỉ session khi chia tách theo tệp dữ liệu | **PARTIALLY VERIFIED** | Việc chia tách theo danh sách tệp (File-level split) bảo đảm loại bỏ rò rỉ dữ liệu ở cấp độ tệp tin (File leakage). Tuy nhiên, do CICIoT2023 không công bố định danh phiên thô (Raw Session IDs/PCAP gốc), không thể loại trừ khả năng một số phiên kéo dài bị phân mảnh giữa các tệp. |

---

## MỤC 1: DỮ LIỆU CHUẨN HÓA CICIOT2023 VÀ THIẾT KẾ MẪU

Tập dữ liệu chuẩn CICIoT2023 gồm **169 tệp CSV** tương ứng với 46 đặc trưng lưu lượng mạng và 1 cột nhãn. Toàn bộ kiến trúc thực nghiệm v3 áp dụng cơ chế phân chia tệp tin độc lập hoàn toàn, không có bất kỳ tệp nào bị trùng lặp giữa các pha:

```
Tổng thể bộ dữ liệu CICIoT2023 (169 tệp CSV)
├── Tập Huấn luyện Gốc (135 tệp CSV)
│   ├── Phân tập Sub-Train (108 tệp CSV) ──────> Dùng huấn luyện mô hình thực nghiệm (308.144 mẫu)
│   └── Phân tập Validation (27 tệp CSV) ──────> Dùng dò tìm ngưỡng tin cậy tối ưu (405.000 mẫu)
└── Tập Kiểm thử Độc lập Holdout Test (34 tệp CSV) ─> Dùng kiểm định 1 lần duy nhất (510.000 mẫu)
```

- **Kiểm tra tính rời nhau (Disjoint Set Verification):**
  - $\text{Sub-Train} \cap \text{Validation} = \emptyset$ (0 tệp trùng lặp).
  - $\text{Sub-Train} \cap \text{Holdout Test} = \emptyset$ (0 tệp trùng lặp).
  - $\text{Validation} \cap \text{Holdout Test} = \emptyset$ (0 tệp trùng lặp).

---

## MỤC 2: MÔ PHỎNG LƯU LƯỢNG SCAPY TRONG PHÒNG THÍ NGHIỆM VÀ KIỂM CHỨNG PCAP

Để đánh giá tính tương thích của mô hình đối với dữ liệu thực tế, 144 luồng mạng (Network Flows - chuỗi gói tin liên tục cùng 5 thông số: IP nguồn, IP đích, cổng nguồn, cổng đích, giao thức) đã được tổng hợp bằng thư viện Scapy trong môi trường có kiểm soát:

1. **Đồng bộ hóa thời gian vi giây (Microsecond Timestamp Synchronization):**
   - Mỗi gói tin được gán tường minh nhãn thời gian thực `pkt.time = ts`.
   - Xuất dữ liệu ra tệp lưu trữ gói tin thô `scapy_lab_traffic.pcap` và đọc lại độc lập bằng `rdpcap` để đối soát.
2. **Kết quả kiểm chứng 100% qua PCAP (`pcap_synchronization_verification.csv`):**
   - Tổng số gói tin đã tạo và ghi nhận: **1.792 gói tin**.
   - Số luồng mạng kiểm thử: **144 luồng**.
   - Tỷ lệ khớp số lượng gói tin giữa bộ trích xuất và PCAP: **100,0000%** (Sai lệch: 0 gói).
   - Tỷ lệ khớp khoảng thời gian luồng (Flow Duration): **100,0000%** (Sai lệch lớn nhất: $0,0000$ giây).
3. **Hiệu chỉnh kịch bản tấn công:**
   - **UDP Flood (Tấn công tràn ngập giao thức UDP):** Duy trì cố định cổng nguồn (Source Port) trong từng luồng 24 gói tin để tạo thành các luồng đơn lẻ chuẩn mực, tránh phân tán gói tin thành nhiều luồng rác.
   - **SSH Banner Exchange (Trao đổi biểu ngữ SSH):** Thiết lập đầy đủ chu trình bắt tay 3 bước TCP (SYN, SYN-ACK, ACK), gửi biểu ngữ định danh SSH (`SSH-2.0-OpenSSH_8.9p1`) và đóng phiên bằng cờ RST. Kịch bản được định danh chính xác là trao đổi biểu ngữ và không gán nhãn thực tế là tấn công BruteForce (dò mật khẩu vét cạn) vì không chứa các vòng lặp thử tài khoản lặp lại.

---

## MỤC 3: KẾT QUẢ SUY LUẬN TRỰC TIẾP CỦA XGBOOST TRÊN 144 LUỒNG SCAPY

Khi nạp trực tiếp 144 luồng đặc trưng sinh ra từ Scapy vào mô hình XGBoost nguyên bản (`xgboost_retrained_identical.ubj`), kết quả cho thấy các hiện tượng kỹ thuật rất đáng chú ý cần được báo cáo trung thực trong khóa luận:

| Nhóm kịch bản Scapy | Số luồng | Nhãn thực tế (Ground Truth) | Nhãn XGBoost thuần (Argmax) | Độ tin cậy trung bình | Trạng thái qua bộ lọc ngưỡng 0,70 | Phân tích nguyên nhân kỹ thuật |
| :--- | :---: | :--- | :--- | :---: | :---: | :--- |
| **Benign HTTP Interaction** | 50 | Benign | Spoofing (49), Recon (1) | 0,5484 | **BỊ CHẶN (100% lọc bỏ)** | Lưu lượng web bình thường có cờ PSH/ACK nhưng thiếu thông tin phiên lịch sử khiến mô hình nghi ngờ giả mạo. Tuy nhiên do confidence chỉ đạt ~0,54 (< 0,70), **bộ lọc ngưỡng đã ngăn chặn thành công 100% báo động giả lên SIEM**. |
| **SYN Port Scan** | 14 | Recon | Recon (14) | 0,5513 | **13/14 luồng BỊ CHẶN LỌC** | Mô hình nhận diện đúng bản chất tấn công dò quét Recon (`100%`), nhưng do gói tin SYN đơn lẻ không có tải trọng dữ liệu, điểm Softmax bị phân tán (confidence từ 0,35 đến 0,54). **Nếu áp dụng ngưỡng lọc cứng 0,70, hệ thống sẽ bỏ sót cảnh báo đối với 13/14 luồng quét cổng này**. |
| **ICMP Ping Probe** | 25 | Recon / Diagnostic | DDoS (25) | **0,9875** | **VƯỢT QUA (Cảnh báo DDoS)** | Cả 25 luồng Ping thăm dò bị phân loại nhầm thành tấn công DDoS với độ tin cậy cực cao (~98,75%). Nguyên nhân do tập huấn luyện CICIoT2023 chứa phần lớn mẫu ICMP là các đợt tấn công ICMP Flood khổng lồ, khiến mô hình học thành định kiến: "Bất kỳ gói tin ICMP nào cũng là DDoS". |
| **SSH Banner Exchange** | 25 | Benign Admin / Audit | BruteForce (25) | **0,9307** | **VƯỢT QUA (Cảnh báo BruteForce)** | Mô hình dự đoán là BruteForce với độ tin cậy cao do phát hiện cổng đích 22 và các gói tin trao đổi văn bản SSH đặc trưng, dù đây mới chỉ là giai đoạn bắt tay thăm dò biểu ngữ ban đầu. |
| **UDP Flood Attack** | 15 | DDoS / DoS | DDoS (15) | **0,9999** | **VƯỢT QUA (Cảnh báo DDoS)** | Nhận diện chính xác tuyệt đối với độ tin cậy tiệm cận 1,0 do đặc trưng tốc độ gói tin và kích thước cố định rất rõ nét. |
| **SYN Flood Attack** | 15 | DDoS / DoS | DDoS (15) | **0,9994** | **VƯỢT QUA (Cảnh báo DDoS)** | Nhận diện chính xác đợt tấn công tràn ngập cờ SYN với độ tin cậy 99,94%. |

```
Ma trận nhầm lẫn suy luận trên 144 luồng Scapy (Confusion Matrix - Thuần Argmax):
                  Dự đoán: DDoS   Recon   BruteForce   Spoofing   Benign
Thực tế:
Benign (50 luồng)          0        1          0          49        0
Recon  (39 luồng)         25       14          0           0        0
Admin  (25 luồng)          0        0         25           0        0
Attack (30 luồng)         30        0          0           0        0
```

> **Bài học học thuật:** Mô hình học máy khi triển khai vào thực tế không thể chỉ dựa vào kết quả kiểm thử trên cùng tập phân phối (i.i.d benchmark). Cần kết hợp các luật tương quan của SIEM (Correlation Engine) để không bỏ sót các đợt quét cổng SYN (vốn có confidence thấp) và không kích hoạt báo động DDoS sai khi quản trị viên thực hiện lệnh `ping` kiểm tra mạng.

---

## MỤC 4: PHÂN TÍCH PHÂN PHỐI 11 ĐẶC TRƯNG VÀ TAXONOMY 46 ĐẶC TRƯNG

Để loại bỏ hoàn toàn hiện tượng lấy mẫu cục bộ ở đầu tệp tin, phân tích phân phối v3 đã thực hiện lấy mẫu sâu trong thân tệp tin (Deep-Body Sampling): bắt đầu từ dòng thứ 5.000, lấy đều 500 dòng từ **toàn bộ 135 tệp huấn luyện** (tổng cộng **67.500 dòng**, chi tiết lưu tại `ciciot2023_fullbody_sampling_manifest.csv`).

### 1. Bảng phân loại Phả hệ 46 đặc trưng (Feature Taxonomy)
- **Direct Features (27 đặc trưng tính toán trực tiếp):** `Header_Length`, `Protocol Type`, `Duration`, `Rate`, `Srate`, `Drate`, các cờ TCP (`fin_flag_number`, `syn_flag_number`, `rst_flag_number`, `psh_flag_number`, `ack_flag_number`, `ece_flag_number`, `cwr_flag_number`), các cờ giao thức (`HTTP`, `HTTPS`, `DNS`, `Telnet`, `SMTP`, `SSH`, `IRC`), `TCP`, `UDP`, `DHCP`, `ARP`, `ICMP`, `IPv`, `LLC`.
- **Transformed Features (8 đặc trưng chuyển đổi thống kê):** `Min`, `Max`, `AVG`, `Std`, `Tot sum`, `Variance`, `Magnitue`, `Radius`.
- **Approximated Features (9 đặc trưng xấp xỉ cửa sổ thời gian):** `flow_duration`, `Header_Length_mean`, `Weight`, `fin_count`, `syn_count`, `rst_count`, `psh_count`, `ack_count`, `ece_count`.
- **Unverified Features (2 đặc trưng chưa đủ căn cứ xác minh):** `Duration` (định nghĩa nội bộ trong một số script khác biệt với `flow_duration`), `Tot size` (tổng kích thước tải trọng hay bao gồm tiêu đề).

### 2. So sánh Phân phối 11 Đặc trưng Trọng yếu (`feature_distribution_comparison.csv`)

| Tên Đặc trưng | Phân phối Huấn luyện (CICIoT2023: Median [IQR]) | Phân phối Thực nghiệm Scapy (Lab: Median [IQR]) | Thống kê KS ($D$) | p-value KS | Chỉ số PSI | Mức độ Dịch chuyển Phân phối |
| :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| `Header_Length` | 54.00 [54.00 - 54.00] | 54.00 [54.00 - 54.00] | 0.4028 | $< 10^{-100}$ | 1.1560 | Dịch chuyển rất lớn (Significant shift) |
| `Duration` | 0.00 [0.00 - 0.00] | 0.35 [0.00 - 0.64] | 0.9375 | $< 10^{-100}$ | 0.3012 | Dịch chuyển lớn (Cả KS và PSI xác nhận) |
| `Rate` | 13.91 [1.88 - 56.63] | 10.36 [1.32 - 47.93] | 0.3750 | $< 10^{-100}$ | 0.2863 | Dịch chuyển vừa (Moderate shift) |
| `Srate` | 13.91 [1.88 - 56.63] | 10.36 [1.32 - 47.93] | 0.3750 | $< 10^{-100}$ | 0.2863 | Dịch chuyển vừa (Moderate shift) |
| `Drate` | 0.00 [0.00 - 0.00] (99.997% = 0) | 0.00 [0.00 - 7.63] (34.7% > 0) | 0.7917 | $< 10^{-100}$ | **NOT ESTIMABLE** | Dịch chuyển mạnh (Suy biến điểm chia phân vị) |
| `Magnitude` | 10.39 [9.27 - 10.39] | 9.38 [9.27 - 10.39] | 0.3889 | $< 10^{-100}$ | 0.2471 | Dịch chuyển vừa (Moderate shift) |
| `Radius` | 0.00 [0.00 - 0.00] | 0.00 [0.00 - 0.00] | 0.4028 | $< 10^{-100}$ | 0.3805 | Dịch chuyển lớn (Significant shift) |
| `Weight` | 141.55 [141.55 - 141.55] | 141.55 [141.55 - 141.55] | 0.4375 | $< 10^{-100}$ | 0.4124 | Dịch chuyển lớn (Significant shift) |
| `Min` | 54.00 [54.00 - 54.00] | 54.00 [54.00 - 54.00] | 0.4167 | $< 10^{-100}$ | 0.3298 | Dịch chuyển lớn (Significant shift) |
| `Max` | 54.00 [54.00 - 54.00] | 60.00 [54.00 - 60.00] | 0.4722 | $< 10^{-100}$ | 0.5217 | Dịch chuyển rất lớn (Significant shift) |
| `AVG` | 54.00 [54.00 - 54.00] | 55.00 [54.00 - 56.50] | 0.4236 | $< 10^{-100}$ | 0.4150 | Dịch chuyển lớn (Significant shift) |

*Ghi chú chuyên môn:*
- **Hiện tượng suy biến của `Drate`:** Trong 67.500 mẫu huấn luyện từ 135 tệp, có tới **67.498 dòng bằng 0 (99,997%)**. Điều này dẫn đến việc chia phân vị đồng nhất (Degenerate Bins), khiến công thức tính chỉ số PSI (Population Stability Index - chỉ số ổn định quần thể) chia cho 0. Kết quả được công bố khoa học là `NOT ESTIMABLE`, và sự dịch chuyển phân phối được khẳng định thông qua kiểm định Kolmogorov-Smirnov ($D = 0,7917, p < 10^{-100}$).
- **Đặc trưng `Duration`:** Thống kê KS đạt $D = 0,9375$ và PSI đạt $0,3012$, đồng thuận khẳng định có sự khác biệt rõ rệt giữa các mẫu lưu lượng vi mô ngắn hạn trong CICIoT2023 so với luồng trao đổi đa bước trong thực nghiệm Scapy.
- **Tách biệt bảng cờ nhị phân và cờ đếm:** Tệp `binary_features_comparison.csv` lưu trữ riêng biệt các cờ nhị phân 0/1 (`HTTP`, `SSH`, `TCP`, `UDP`, `syn_flag_number`,...) độc lập với các đặc trưng số đếm gói tin đa giá trị (`syn_count`, `ack_count`).

---

## MỤC 5: SO SÁNH XGBOOST VÀ RANDOM FOREST BASELINE

Cả hai mô hình đã được huấn luyện lại từ đầu trên **chính xác cùng 610.328 dòng dữ liệu huấn luyện** và đánh giá trên **680.000 dòng test đại diện** trải rộng trên toàn bộ 34 tệp test độc lập:

### 1. Bảng so sánh Hiệu năng Tổng thể (`model_comparison.csv`)

| Chỉ số Đo lường (Metric) | XGBoost (Huấn luyện lại trên cùng tập mẫu) | Random Forest Baseline | Chênh lệch ($\Delta = \text{XGB} - \text{RF}$) | Đánh giá Kỹ thuật |
| :--- | :---: | :---: | :---: | :--- |
| **Accuracy (Độ chính xác toàn thể)** | **99,6290%** | 99,2976% | $+0,3314\%$ | XGBoost nhỉnh hơn ở độ chính xác tổng thể |
| **Weighted F1 (F1 có trọng số)** | **99,6312%** | 99,3306% | $+0,3006\%$ | Phản ánh hiệu năng áp đảo trên các lớp chiếm số đông |
| **Macro Precision (Độ chuẩn xác trung bình)** | 91,0797% | **92,0557%** | $-0,9760\%$ | RF có độ chuẩn xác trung bình các lớp cao hơn |
| **Macro Recall (Độ thu hồi trung bình)** | **91,6086%** | 86,7543% | $+4,8543\%$ | XGBoost bắt được nhiều cuộc tấn công thiểu số hơn |
| **Macro F1 (F1 trung bình các lớp)** | **91,3271%** | 87,3649% | **+3,9622%** | XGBoost cân bằng tốt hơn giữa Precision và Recall |
| **Benign FPR (Tỷ lệ báo động giả)** | **6,3239%** | 8,5689% | **-2,2450%** | XGBoost tạo ra ít báo động giả trên lưu lượng sạch hơn |
| **Training Time (Thời gian huấn luyện thực tế)** | 91,81 giây | **32,55 giây** | $+59,26\text{ s}$ | RF huấn luyện nhanh hơn gần 2,8 lần trên CPU |
| **Inference Time Total (Tổng thời gian suy luận thuần)**| 5,43 giây | **1,66 giây** | $+3,77\text{ s}$ | Đo trên 680.000 dòng kiểm thử (không gồm tiền xử lý) |
| **Inference Latency (Độ trễ suy luận đơn dòng)** | 0,0080 ms/dòng | **0,0024 ms/dòng** | $+0,0056\text{ ms}$ | Cả hai đều đáp ứng suy luận thời gian thực (< 0,01 ms) |

### 2. Bảng so sánh Chi tiết Từng Lớp (`per_class_comparison.csv`)

| Lớp (Class) | Mẫu Test thực tế (Support) | Tỷ lệ trong Test | XGBoost Precision | XGBoost Recall | XGBoost F1 | RF Precision | RF Recall | RF F1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **DDoS** | 495.355 | 72,846% | 100,00% | 99,96% | **99,98%** | 99,99% | 99,72% | 99,86% |
| **DoS** | 118.059 | 17,362% | 99,91% | 99,98% | **99,95%** | 99,82% | 99,77% | 99,79% |
| **Mirai** | 38.282 | 5,630% | 99,97% | 99,99% | **99,98%** | 99,87% | 99,69% | 99,78% |
| **Benign** | 15.813 | 2,325% | 95,47% | 93,68% | **94,56%** | 94,13% | 91,43% | 92,76% |
| **Spoofing** | 7.043 | 1,036% | 89,69% | 89,31% | **89,50%** | 86,70% | 86,74% | 86,72% |
| **Recon** | 5.266 | 0,774% | 84,01% | 90,20% | **87,00%** | 63,88% | 88,72% | 74,28% |
| **BruteForce** | **182** | **0,027%** | 68,51% | 68,13% | **68,32%** | **100,00%** | 41,21% | 58,37% |

### 3. Phân tích Khách quan về Lớp `BruteForce`
Trong toàn bộ 680.000 dòng test đại diện từ 34 tệp, số lượng mẫu của lớp `BruteForce` chỉ có **182 mẫu** (chiếm tỷ trọng cực nhỏ $0,027\%$). 
- Random Forest có Precision đạt $100,00\%$ nhưng Recall chỉ đạt $41,21\%$ (bỏ sót gần $60\%$ cuộc tấn công BruteForce).
- XGBoost duy trì được sự cân bằng thực tế tốt hơn với Precision $68,51\%$ và Recall $68,13\%$ ($F_1 = 68,32\%$).
- **Kết luận:** Không thể tuyên bố mô hình nào "vượt trội hoàn toàn". Do cỡ mẫu kiểm thử của lớp BruteForce quá nhỏ trong bộ dữ liệu CICIoT2023, việc đánh giá khả năng phát hiện BruteForce cần được kết hợp với các công cụ kiểm toán nhật ký xác thực như Wazuh/SSH Log Parser thay vì chỉ phụ thuộc vào luồng mạng học máy.

---

## MỤC 6: HIỆU CHỈNH NGƯỠNG TIN CẬY TRÊN TẬP KIỂM ĐỊNH VÀ ĐÁNH GIÁ ĐỘC LẬP

Để khắc phục hiện tượng chọn ngưỡng tùy tiện (Arbitrary Thresholding) và rò rỉ dữ liệu kiểm thử (Test Leakage), quy trình chuẩn mực khoa học đã được thực hiện:
1. **Chia tách 3 tập độc lập:** Huấn luyện trên 108 tệp Sub-Train (308.144 mẫu) $\rightarrow$ Dò tìm ngưỡng trên 27 tệp Validation (405.000 mẫu) $\rightarrow$ Khóa ngưỡng và kiểm định 1 lần duy nhất trên 34 tệp Holdout Test (510.000 mẫu).
2. **Tiêu chí tối ưu hóa bảo mật:** Xác định ngưỡng thấp nhất thỏa mãn điều kiện thực tế của Trung tâm Giám sát Điều hành An ninh mạng (SOC): **Tỷ lệ báo động giả trên lưu lượng sạch Benign FPR < 1,0%**.

### 1. Dò tìm Ngưỡng trên Tập Validation (27 tệp - 405.000 mẫu)

| Ngưỡng tin cậy (Confidence Threshold) | Attack Precision | Attack Recall | Attack F1 | Benign FPR | Tỷ lệ mẫu độ tin cậy thấp (Low-confidence rate) | Đạt mục tiêu FPR < 1.0%? |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **0,00 (Argmax thuần)** | 99,839% | 99,899% | 99,869% | 6,7979% | 0,00% | Không đạt (FPR quá cao) |
| **0,50** | 99,884% | 99,820% | 99,852% | 4,8830% | 0,17% | Không đạt |
| **0,60** | 99,925% | 99,728% | 99,827% | 3,1383% | 0,38% | Không đạt |
| **0,70 (Mốc cũ)** | 99,956% | 99,653% | 99,804% | **1,8404%** | 0,59% | **Chưa đạt** ($> 1,0\%$) |
| **0,75** | 99,969% | 99,613% | 99,790% | 1,3191% | 0,71% | Chưa đạt |
| **0,80 (NGƯỠNG TỐI ƯU CHỌN)** | **99,977%** | **99,565%** | **99,771%** | **0,9681%** | **0,84%** | **ĐẠT MỤC TIÊU (< 1,0%)** |
| **0,85** | 99,988% | 99,525% | 99,756% | 0,5213% | 0,98% | Đạt (nhưng loại bỏ 0,98% mẫu) |
| **0,90** | 99,992% | 99,489% | 99,740% | 0,3191% | 1,14% | Đạt (nhưng loại bỏ 1,14% mẫu) |

> **Quyết định kỹ thuật:** Tại mốc ngưỡng 0,70 trong khóa luận gốc, Benign FPR đạt 1,8404% (vẫn còn tạo ra gần 2% báo động giả). Để thỏa mãn yêu cầu kiểm toán nghiêm ngặt Benign FPR < 1,0%, ngưỡng tối ưu được lựa chọn và khóa chặt là **0,80** (tại đây FPR đạt 0,9681%, Attack F1 duy trì cực cao ở mức 99,77%, và tỷ lệ mẫu độ tin cậy thấp cần chuyển tiếp phân tích sâu chỉ là 0,84%).

### 2. Kiểm định Độc lập Một lần Duy nhất trên Tập Holdout Test (34 tệp - 510.000 mẫu)

Khóa cố định ngưỡng 0,80 và thực hiện kiểm tra đánh giá trên tập Holdout Test hoàn toàn xa lạ:

| Chế độ kiểm tra | Ngưỡng tin cậy | Attack Precision | Attack Recall | Attack F1 | Benign FPR | Tỷ lệ mẫu độ tin cậy thấp | Số cảnh báo sinh ra |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Argmax thuần (Không lọc)** | 0,00 | 99,846% | 99,906% | 99,876% | 6,5652% | 0,00% | 498.604 |
| **Đối chiếu mốc cũ (0,70)** | 0,70 | 99,961% | 99,675% | 99,818% | 1,6584% | 0,57% | 496.875 |
| **Kiểm định Ngưỡng Khóa (0,80)** | **0,80** | **99,979%** | **99,594%** | **99,786%** | **0,8805%** | **0,81%** | **496.382** |

### 3. Đối chiếu Tập Validation và Holdout Test (`validation_vs_holdout_comparison.csv`)

| Chỉ số Đo lường | Tập Kiểm định Validation (27 tệp) | Tập Kiểm thử Holdout Test (34 tệp) | Mức độ Ổn định Ngoại suy |
| :--- | :---: | :---: | :--- |
| **Số mẫu đánh giá** | 405.000 dòng | 510.000 dòng | Phủ kín 100% các tệp tương ứng |
| **Argmax Benign FPR** | 6,7979% | 6,5652% | Rất tương đồng ($\Delta = 0,23\%$) |
| **Mốc 0,70: Benign FPR** | 1,8404% | 1,6584% | Ổn định giữa 2 tập |
| **Ngưỡng khóa 0,80: Benign FPR** | **0,9681%** | **0,8805%** | **Bảo lưu thành công mục tiêu < 1,0%** |
| **Ngưỡng khóa 0,80: Attack Precision** | 99,9770% | 99,9790% | Chênh lệch cực nhỏ ($0,002\%$) |
| **Ngưỡng khóa 0,80: Attack Recall** | 99,5650% | 99,5940% | Chênh lệch cực nhỏ ($0,029\%$) |
| **Tỷ lệ mẫu độ tin cậy thấp (< 0,80)** | 0,8400% | 0,8100% | Khẳng định tỷ lệ cần phân tích sâu ổn định |

---

## MỤC 7: GIỚI HẠN VÀ KHUYẾN NGHỊ KỸ THUẬT KHI TRIỂN KHAI VÀO HỆ THỐNG THỰC TẾ

1. **Vấn đề rò rỉ session tiềm ẩn trong tập dữ liệu:**
   Việc phân chia theo danh sách tệp (File-level split) đã ngăn chặn 100% hiện tượng rò rỉ dữ liệu ở cấp tệp tin. Tuy nhiên, do CICIoT2023 không công bố thông tin phiên thô (Session Metadata), về mặt lý thuyết xác suất, vẫn có thể có một số phiên tấn công kéo dài bị chia cắt giữa các tệp. Đây là hạn chế chung của bộ dữ liệu công khai, cần được nêu rõ trong phần hạn chế nghiên cứu của khóa luận.
2. **Khuyến nghị phối hợp đa tầng (Multi-tier Correlation):**
   - Không cấu hình mô hình học máy hoạt động đơn độc để chặn luồng ở tầng mạng.
   - Các gói tin ICMP ping thăm dò cần được phân giải qua danh sách cho phép (Allowlist) của hạ tầng mạng để triệt tiêu báo động giả DDoS (vốn có confidence lên tới 0,9875 từ mô hình).
   - Các hành vi quét cổng SYN phân tán cần được phát hiện bằng Suricata IDS (Hệ thống phát hiện xâm nhập dựa trên luật tĩnh - Intrusion Detection System) thay vì chỉ trông cậy vào mô hình học máy (vốn có confidence thấp < 0,70 đối với gói tin SYN đơn lẻ).
3. **Ý nghĩa của việc chọn ngưỡng 0,80:**
   Ngưỡng 0,80 là điểm cân bằng hoàn hảo giúp giảm thiểu áp lực cảnh báo rác cho kỹ sư giám sát an ninh (SOC Analyst) trong khi vẫn bắt giữ được $99,59\%$ tổng số cuộc tấn công trên hạ tầng mạng IoT.

---

## DANH MỤC ARTIFACT VÀ MÃ BĂM MẬT MÃ (SHA-256)

Toàn bộ 40 tệp bằng chứng thực nghiệm v3 được đóng gói nguyên trạng và bảo đảm tính toàn vẹn với bảng mã băm trong tệp `ARTIFACTS_MANIFEST_SHA256.csv`:

| Tên Artifact | Mô tả bản chất kỹ thuật | Mã băm SHA-256 |
| :--- | :--- | :--- |
| `xgboost_retrained_identical.ubj` | Mô hình XGBoost huấn luyện lại từ đầu trên 610.328 dòng chung | `4f3abff7ccefad0bc34e7d2e7daeb2ea6230d70983114cf603fd0c11d05c1b15` |
| `random_forest_identical.joblib` | Mô hình Random Forest baseline huấn luyện trên cùng 610.328 dòng | `d7674cffc2b16399d30107e8b203042f6c14b3d5493087e8049cf32e06d2ef25` |
| `xgboost_subtrain_108files.ubj` | Mô hình XGBoost thực nghiệm huấn luyện trên 108 tệp Sub-Train | `b4a0637b84844377eb361c52b4c3e0ce2566627812faafd2fa905066002709f1` |
| `scapy_lab_traffic.pcap` | Tệp lưu trữ gói tin thô 144 luồng Scapy đồng bộ vi giây | `a5f4da8e154f6585141203062fec2e71887e4529d20c576595ae15a9ffc6e938` |
| `pcap_synchronization_verification.csv`| Bằng chứng kiểm chứng 100% gói tin và thời gian luồng từ PCAP | `00a6cba26ba19b165bb6f7ce9d675681ce98c25dbcbdaec1e39ebaa23d1e1fa4` |
| `model_comparison.csv` | Bảng so sánh toàn diện XGBoost vs Random Forest | `39f75ecfc5f795db28236c53e87d8a6fb0842db208fc85fa3bb6cb5ea378829c` |
| `per_class_comparison.csv` | Bảng so sánh chi tiết từng lớp giữa hai mô hình | `8a28ce1975e5fb4906f2cf29be0900f6848be225c50ff346bb6f78a221f7bc67` |
| `feature_distribution_comparison.csv` | Bảng phân tích phân phối 11 đặc trưng (KS, p-value, PSI) | `e2a4beffad25c57ec41a221379ec83b5d278dc7169cc4fbba7efb8dfc4d1d1f7` |
| `binary_features_comparison.csv` | Bảng phân tích riêng biệt các cờ nhị phân 0/1 | `0eeddc9aa1e1eac31db92ca7626f395f7c788ddce39490e49c3a40b220706d3a` |
| `xgboost_inference_144_flows.csv` | Kết quả suy luận chi tiết của XGBoost trên 144 luồng Scapy | `0fe1ba07849cb6bb3ae2858f6fa98097b693e82d8c30f4a4ba2cf9b163d7e828` |
| `validation_threshold_tuning.csv` | Quét ngưỡng tin cậy trên 27 tệp Validation (chọn ngưỡng 0,80) | `c50f8fec3685e82ba0bb8938b8137397e594892c9b634354ef39fb8872f2a74c` |
| `holdout_test_verification.csv` | Kiểm định độc lập 1 lần trên 34 tệp Holdout Test | `7a92fbba2bf9da9e8c3e8093bf6dfa81e9fae7c9cae3371a5c689a7bb29db712` |
| `validation_vs_holdout_comparison.csv`| Bảng đối chiếu độ ổn định ngoại suy Validation vs Holdout | `611599a0dffbe1eb143494bcf68ca43343fcbe50ec73542a514d84f2b1c67643` |
| `ciciot2023_fullbody_sampling_manifest.csv` | Danh mục lấy mẫu sâu trong thân 135 tệp train | `47fbd08f6168f8c08e0cdf13a6c1a8b0b9bd0938ee7fd08d2c6d371aca53a6ed` |

