# BÁO CÁO KIỂM TOÁN PHÂN CHIA DỮ LIỆU HUẤN LUYỆN / KIỂM THỬ
*(ML_SPLIT_AUDIT.md)*

---

## 1. NGUỒN GỐC DỮ LIỆU VÀ QUY MÔ TỔNG THỂ

Tập dữ liệu sử dụng là **CICIoT2023** (tập dữ liệu tấn công mạng IoT quy mô lớn công bố năm 2023 bởi Viện Nghiên cứu An ninh mạng Canada - Canadian Institute for Cybersecurity).

- **Tổng số tệp dữ liệu**: **169 tệp CSV** định dạng phân vùng Spark (`part-00000-...-c000.csv` đến `part-00168-...-c000.csv`).
- **Tổng dung lượng trên đĩa**: Xấp xỉ **50 GB** dữ liệu bảng.
- **Tổng số mẫu quan sát thực tế**: **46.661.750 dòng** (gồm 37.101.078 dòng thuộc 135 tệp huấn luyện và 9.560.672 dòng thuộc 34 tệp kiểm thử nguyên bản).
- **Số lớp phân loại mục tiêu**: **7 lớp** (Benign, DDoS, DoS, Recon, BruteForce, Spoofing, Mirai).
- **Các nhãn nguồn bị loại trừ (Excluded Source Labels)**: Nhóm tấn công Web gồm 6 nhãn (`SqlInjection`, `CommandInjection`, `Backdoor_Malware`, `XSS`, `Uploading_Attack`, `BrowserHijacking`) được cố tình loại bỏ khỏi cả tập huấn luyện và kiểm thử của mô hình ML mạng. Các tấn công này được bàn giao cho Web Honeypot và bộ luật WAF/Regex xử lý chuyên biệt tại tầng ứng dụng (Lớp 7 OSI).

---

## 2. PHƯƠNG PHÁP CHIA TẬP VÀ DANH SÁCH TỆP

### 2.1. Cấu hình phân chia (Split Configuration)
- **Phương pháp phân chia**: Phân chia ở mức tệp (File-level split) thông qua hàm `sklearn.model_selection.train_test_split`.
- **Tỷ lệ chia**: **80% huấn luyện (Train)** và **20% kiểm thử (Test)**.
- **Hạt giống ngẫu nhiên (Random Seed / State)**: `random_state = 42`, `shuffle = True`.
- **Số lượng tệp huấn luyện (Train Files)**: **135 tệp**.
- **Số lượng tệp kiểm thử (Test Files)**: **34 tệp**.

### 2.2. Danh sách 34 tệp thuộc tập Kiểm thử (Test Set)
Các tệp kiểm thử được cố định ngẫu nhiên gồm:
1. `data/raw/part-00009-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
2. `data/raw/part-00012-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
3. `data/raw/part-00015-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
4. `data/raw/part-00016-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
5. `data/raw/part-00018-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
6. `data/raw/part-00019-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
7. `data/raw/part-00024-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
8. `data/raw/part-00029-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
9. `data/raw/part-00030-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
10. `data/raw/part-00031-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
11. `data/raw/part-00042-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
12. `data/raw/part-00045-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
13. `data/raw/part-00051-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
14. `data/raw/part-00055-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
15. `data/raw/part-00056-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
16. `data/raw/part-00060-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
17. `data/raw/part-00068-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
18. `data/raw/part-00075-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
19. `data/raw/part-00076-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
20. `data/raw/part-00082-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
21. `data/raw/part-00085-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
22. `data/raw/part-00098-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
23. `data/raw/part-00105-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
24. `data/raw/part-00108-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
25. `data/raw/part-00109-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
26. `data/raw/part-00111-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
27. `data/raw/part-00119-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
28. `data/raw/part-00133-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
29. `data/raw/part-00138-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
30. `data/raw/part-00143-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
31. `data/raw/part-00153-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
32. `data/raw/part-00157-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
33. `data/raw/part-00162-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`
34. `data/raw/part-00165-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`

*(135 tệp còn lại nằm trong tập huấn luyện Train Set theo đúng [run_metadata.json](file:///d:/A/A_5chai/honey_pot/part_01_AI_ML/report/run_metadata.json))*.

---

## 3. PHÂN BỐ CÁC LỚP DỮ LIỆU

### Bảng đối chiếu phân bố số lượng mẫu qua các giai đoạn

| Lớp (Class) | Tập huấn luyện: Quan sát trước sampling (`training_rows_seen`) | Tập huấn luyện: Sau Reservoir Sampling (`training_rows`) | Tập kiểm thử nguyên bản: Đánh giá chính thức (`test_rows`) | Tỷ lệ trong tập Test nguyên bản (%) |
| :--- | :---: | :---: | :---: | :---: |
| **DDoS** | 27.021.183 | 100.000 | 6.963.377 | 72,83% |
| **DoS** | 6.432.139 | 100.000 | 1.658.599 | 17,35% |
| **Mirai** | 2.094.321 | 100.000 | 539.803 | 5,65% |
| **Benign** (Lành tính) | 873.477 | 100.000 | 224.718 | 2,35% |
| **Spoofing** | 387.256 | 100.000 | 99.248 | 1,04% |
| **Recon** (Dò quét) | 282.374 | 100.000 | 72.191 | 0,75% |
| **BruteForce** | 10.328 | 10.328 | 2.736 | 0,03% |
| **TỔNG CỘNG** | **37.101.078** | **610.328** | **9.560.672** | **100,00%** |

### Nhận xét phân bố:
1. **Trước khi lấy mẫu (Before Sampling)**: Dữ liệu huấn luyện có mức độ mất cân bằng cực kỳ nghiêm trọng (Class Imbalance). Riêng lớp DDoS và DoS chiếm tới $33.453.322 / 37.101.078 = 90,17\%$ toàn bộ dữ liệu. Lớp BruteForce chỉ chiếm vỏn vẹn $10.328$ mẫu ($0,028\%$).
2. **Cơ chế Reservoir Sampling (Lấy mẫu ngẫu nhiên có chặn)**:
   - Thuật toán `ClassReservoirSampler` gán độ ưu tiên ngẫu nhiên đồng nhất (`np.random.default_rng(42).random()`) cho từng dòng trong luồng stream và giữ lại tối đa `max_samples_per_class = 100_000` mẫu cho mỗi lớp.
   - Nhờ đó, 6 lớp có số lượng lớn đều được cân bằng về chính xác 100.000 mẫu.
   - Riêng lớp **BruteForce** do tổng số mẫu quan sát được trong 135 tệp huấn luyện chỉ có 10.328 mẫu ($< 100.000$) nên thuật toán giữ lại toàn bộ 100% số mẫu này.
   - Tập huấn luyện đưa vào khớp mô hình XGBoost có tổng số dòng là **610.328 mẫu**.
3. **Tập kiểm thử (Test Set)**:
   - Được đánh giá ở dạng **nguyên bản, không lấy mẫu (Unsampled Stream)** trên toàn bộ 34 tệp CSV kiểm thử để phản ánh chính xác phân bố lưu lượng mạng thực tế (In-the-wild Traffic Distribution).

---

## 4. KIỂM ĐỊNH RỦI RO TRÙNG LẶP VÀ RÒ RỈ PHIÊN (LEAKAGE AUDIT)

### 4.1. Trùng lặp chính xác (Exact Duplicate Rows)
Trong các cuộc tấn công DDoS/DoS ngập lụt gói tin (Volumetric Floods như TCP SYN Flood, UDP Flood, ICMP Fragmentation), các công cụ tấn công liên tục phát đi các gói tin có cùng kích thước, cờ giao thức và thời gian đến gần như cố định. Khi trích xuất đặc trưng thống kê luồng, việc xuất hiện các dòng có giá trị 46 đặc trưng trùng nhau hoàn toàn là đặc tính tự nhiên của dữ liệu mạng. Vì vậy:
- Mã nguồn [cleaner.py](file:///d:/A/A_5chai/honey_pot/part_01_AI_ML/src/data/cleaner.py) đã thực hiện loại bỏ trùng lặp nội bộ trong từng chunk (`result.drop_duplicates(ignore_index=True)`).
- Tuy nhiên, giữa các tệp Train và Test, chắc chắn vẫn tồn tại các dòng có vector 46 đặc trưng giống hệt nhau do tính lặp lại của các đợt bão gói DoS/DDoS.

### 4.2. Rò rỉ phiên và bối cảnh thiết bị (Session / Device Leakage)
- Tên các tệp trong CICIoT2023 (`part-00000-...` đến `part-00168-...`) là kết quả băm phân mảnh ngẫu nhiên (Partition Shards) do Apache Spark xuất ra từ cụm lưu trữ phân tán, không chứa thông tin về mốc thời gian (Timestamp) hay tên thiết bị cụ thể trong tên tệp.
- Theo bài báo công bố CICIoT2023 gốc (Neto et al., 2023), 105 thiết bị IoT được đưa vào các kịch bản thực nghiệm đồng thời. Dữ liệu từ các kịch bản khác nhau bị trộn lẫn trong quá trình ghi lưu lượng mạng và xử lý song song.
- **KẾT LUẬN QUAN TRỌNG:** Việc chia ngẫu nhiên 135 tệp / 34 tệp chỉ đảm bảo tính độc lập ở mức độ phân tách tệp CSV (File-level split), **KHÔNG THỂ CHỨNG MINH ĐÃ NGĂN CHẶN HOÀN TOÀN RÒ RỈ PHIÊN (SESSION LEAKAGE) HOẶC RÒ RỈ THIẾT BỊ (DEVICE LEAKAGE)**. Đồ án tuyệt đối không được đưa ra tuyên bố "ngăn chặn hoàn toàn rò rỉ phiên".

---

## 5. ĐÁNH GIÁ THỰC TRẠNG PHƯƠNG PHÁP HỌC MÁY (METHODOLOGICAL LIMITATIONS)

1. **Không có tập Validation (Kiểm định) riêng biệt**:
   - Quy trình thực nghiệm trong Part 01 chỉ chia dữ liệu thành 2 phần: Train (80%) và Test (20%). Hoàn toàn không thiết lập tập Validation Set độc lập hay thực hiện K-Fold Cross Validation.
   - **Tác động**: Không có tập dữ liệu trung gian để theo dõi hiện tượng quá khớp (Overfitting) trong từng vòng lặp tăng cường cây của XGBoost.
2. **Siêu tham số (Hyperparameters) được cấu hình cố định**:
   - Các siêu tham số của XGBoost được gán cứng trực tiếp trong [train.py](file:///d:/A/A_5chai/honey_pot/part_01_AI_ML/src/models/train.py):
     + `n_estimators = 300` (Số cây quyết định)
     + `max_depth = 10` (Độ sâu tối đa của cây)
     + `learning_rate = 0.1` (Tốc độ học)
     + `subsample = 0.8` (Tỷ lệ lấy mẫu dòng)
     + `colsample_bytree = 0.8` (Tỷ lệ lấy mẫu đặc trưng)
     + `tree_method = "hist"` (Xây dựng cây theo biểu đồ tần suất)
   - Hoàn toàn **không qua Grid Search, Random Search hay Bayesian Optimization**.
3. **Mối quan hệ giữa Test Set và việc chọn mô hình**:
   - Tập kiểm thử (Test Set) không tham gia vào quá trình khớp trọng số mô hình. Tuy nhiên, do thiếu tập Validation, việc đánh giá chỉ diễn ra một lần duy nhất trên tập Test này.
4. **Ngưỡng tin cậy (Confidence Threshold) của Live Sensor**:
   - Ngưỡng kích hoạt cảnh báo `confidence_threshold = 0.80` (hoặc `0.70` trong script PowerShell) được lựa chọn theo kinh nghiệm trực giác (Heuristic / Rule of Thumb), không được tối ưu hóa dựa trên đường cong ROC (Receiver Operating Characteristic) hay PR-Curve trên tập Validation.

> [!IMPORTANT]
> **ĐỀ NGHỊ ĐƯA VÀO KHÓA LUẬN:** Đây là những hạn chế kỹ thuật khách quan của đề tài cần được nêu rõ trong phần "Hạn chế của phương pháp luận" (Methodological Limitations) của báo cáo luận văn, thể hiện tính trung thực khoa học và mở ra định hướng nghiên cứu tiếp theo.
