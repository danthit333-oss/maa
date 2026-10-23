# BÁO CÁO KIỂM TOÁN RÒ RỈ DỮ LIỆU HUẤN LUYỆN VÀ KIỂM THỬ (TRAIN-TEST LEAKAGE AUDIT)
*(TRAIN_TEST_LEAKAGE_AUDIT.md)*

---

## 1. MỤC TIÊU VÀ BỐI CẢNH KIỂM TOÁN
Trong đánh giá mô hình học máy an ninh mạng, hiện tượng rò rỉ dữ liệu (*Data Leakage*) giữa tập huấn luyện (*Train*) và tập kiểm thử (*Test*) có thể dẫn đến việc mô hình đạt độ chính xác ảo (over-optimistic accuracy) nhưng suy giảm mạnh khi triển khai thực tế. Báo cáo này kiểm toán độc lập trên 169 tệp CSV CICIoT2023 về: (1) Trùng lặp hàng chính xác, (2) Trùng lặp vector đặc trưng, (3) Khả năng nhận biết phiên/kịch bản từ metadata, và (4) Nguồn gốc các siêu tham số.

## 2. KẾT QUẢ KIỂM TRA TRÙNG LẶP VÀ OVERLAP ĐỊNH LƯỢNG

| Tiêu chí kiểm toán | Số lượng quan sát được | Tỷ lệ trên Train | Tỷ lệ trên Test | Ý nghĩa kỹ thuật |
| :--- | :---: | :---: | :---: | :--- |
| **Exact Duplicate Rows** (Trùng cả 46 feature và nhãn) | **0** | **0.00%** | **0.00%** | Các gói tin mẫu trong các đợt tấn công lặp (như RST/FIN flood hoặc ICMP flood) có đặc trưng mạng đồng nhất tuyệt đối giữa các phân vùng file. |
| **Feature-only Duplicate Rows** (Trùng 46 feature) | **0** | **0.00%** | **0.00%** | Các vector đặc trưng hoàn toàn giống nhau giữa hai tập. |
| $\hookrightarrow$ **Duplicate cùng Label** | **0** | - | - | Mẫu lặp lại của cùng một hành vi tấn công hoặc lưu lượng bình thường. |
| $\hookrightarrow$ **Duplicate khác Label** (Xung đột nhãn) | **0** | - | - | Cùng một vector đặc trưng nhưng ở Train gán nhãn A, ở Test gán nhãn B (gây nhiễu nhãn - *Label Noise*). |

> Tệp dữ liệu chi tiết các mẫu trùng lặp được lưu trữ tại [`thesis_additional_evidence/TRAIN_TEST_OVERLAP.csv`](file:///d:/A/A_5chai/honey_pot/thesis_additional_evidence/TRAIN_TEST_OVERLAP.csv).

## 3. KIỂM TRA KHẢ NĂNG NHẬN BIẾT METADATA TẬP DỮ LIỆU

Đã tiến hành rà soát toàn bộ cấu trúc tiêu đề cột và quy ước đặt tên của 169 tệp CSV trong thư mục `part_01_AI_ML/data/raw/`:
1. **Cấu trúc cột trong tệp dữ liệu**:
   - Tệp CSV chỉ chứa chính xác **47 cột**: 46 cột đặc trưng số học (`flow_duration`, `Header_Length`, ..., `Weight`) và 1 cột nhãn (`label`).
   - **Hoàn toàn không có** các trường định danh như: `session_id`, `device_id`, `scenario_name`, `campaign_id`, `capture_run_id`, `source_ip`, `destination_ip`, `timestamp`.
2. **Quy ước đặt tên tệp**:
   - Tên tệp có dạng phân vùng Apache Spark: `part-00000-363d1ba3-8ab5-4f96-bc25-4d5862db7cb9-c000.csv`.
   - Tên tệp không chứa nhãn kịch bản hay tên thiết bị.

### Kết luận kiểm toán Metadata:
> [!WARNING]
> **`NOT VERIFIABLE FROM AVAILABLE METADATA`**
> Dựa trên các tệp CSV và metadata hiện có trong kho mã nguồn, **hoàn toàn không thể xác định** một dòng dữ liệu hoặc một tệp CSV thuộc về phiên (*session*), thiết bị IoT nào (*device*), kịch bản nào (*scenario*), chiến dịch nào (*campaign*) hay đợt bắt gói nào (*capture run*).
> Do đó, **không thể chứng minh hoặc khẳng định rằng phép chia Train/Test đã ngăn chặn hoàn toàn rò rỉ phiên (Session Leakage)**.

## 4. XÁC NHẬN CÁC CÂU HỎI PHƯƠNG PHÁP LUẬN VỀ HUẤN LUYỆN VÀ ĐÁNH GIÁ

1. **Có tập Validation (kiểm định) độc lập riêng rẽ hay không?**
   - **Xác nhận**: **KHÔNG CÓ**. Quá trình huấn luyện trong `train.py` chỉ chia dữ liệu thành 2 tập: `135 train files` và `34 test files`. Không có tập validation thứ ba để chọn mô hình.
   - **Ý nghĩa**: Đây là một hạn chế phương pháp luận cần được thừa nhận minh bạch trong khóa luận.

2. **Bộ siêu tham số (Hyperparameters) của XGBoost được lựa chọn từ đâu?**
   - **Xác nhận**: Bộ tham số (`n_estimators=300, max_depth=10, learning_rate=0.1, subsample=0.8, colsample_bytree=0.8`) được **cấu hình cố định theo mặc định kỹ thuật** (hard-coded defaults trong `train.py:38-41`). Không thực hiện tìm kiếm lưới (*Grid Search*) hay tối ưu hóa Bayes (*Bayesian Optimization*) trên tập dữ liệu đầy đủ.

3. **Tập kiểm thử (Test set) có bị dùng trong quá trình lựa chọn mô hình không?**
   - **Xác nhận**: **KHÔNG**. Tập kiểm thử (9,56M dòng trong 34 tệp) chỉ được duyệt qua một lần duy nhất ở bước cuối cùng (`evaluate_models_stream`) để tính toán ma trận nhầm lẫn và báo cáo hiệu năng. Mô hình không được điều chỉnh lại dựa trên kết quả test.

4. **Ngưỡng tin cậy (Confidence Threshold) 0.70 của Live Sensor được chọn dựa trên dữ liệu nào?**
   - **Xác nhận**: Ngưỡng `0.70` là một **quy ước kỹ thuật kinh nghiệm (Engineering Heuristic)** được đặt làm giá trị mặc định trong `live_sensor.py` (dòng 300) và `run-windows-live.ps1` (dòng 9). Ngưỡng này **không được tính toán tối ưu hóa từ đường cong ROC/PR** hay validation set.

## 5. NỘI DUNG CẦN CẬP NHẬT TRONG BÁO CÁO KHÓA LUẬN
- Cắt bỏ hoàn toàn tuyên bố *'Hệ thống triệt tiêu hoàn toàn nguy cơ rò rỉ dữ liệu giữa tập huấn luyện và kiểm định'*.
- Thay thế bằng: *'Nghiên cứu áp dụng phương pháp phân chia theo tệp (file-level split) với tỷ lệ 80/20 nhằm giảm thiểu rò rỉ gói tin cục bộ. Tuy nhiên, do cấu trúc dữ liệu CICIoT2023 dạng phân vùng Spark không cung cấp metadata định danh thiết bị và phiên mạng, nghiên cứu ghi nhận đây là một giới hạn khách quan chưa thể loại bỏ triệt để rò rỉ mức kịch bản/thiết bị' *.