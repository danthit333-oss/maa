# TỔNG HỢP KIỂM CHỨNG BỔ SUNG VÀ HƯỚNG DẪN CẬP NHẬT KHÓA LUẬN
*(SUMMARY_FOR_REPORT_UPDATE.md)*

Báo cáo này tổng hợp kết quả của 3 gói kiểm chứng thực nghiệm bổ sung (2026-10-20), được xây dựng trên nguyên tắc: **Tuyệt đối không suy đoán, không tạo số liệu giả, 100% trích xuất từ mã nguồn và trạng thái runtime thực tế**. Mọi phát hiện hạn chế của hệ thống đều được công khai minh bạch để cập nhật chính xác vào khóa luận tốt nghiệp.

---

## 1. TÓM TẮT KẾT QUẢ 3 GÓI KIỂM CHỨNG BỔ SUNG

### Gói A: Kiểm toán ngữ nghĩa 46 đặc trưng CICIoT2023 ↔ Live Sensor
- **Tài liệu chi tiết**: [`FEATURE_SEMANTICS_AUDIT.md`](file:///d:/A/A_5chai/honey_pot/thesis_additional_evidence/FEATURE_SEMANTICS_AUDIT.md)
- **Kết quả phân loại mức độ tương thích (Compatibility Levels)**:
  + **`DIRECT_MATCH` (27/46 đặc trưng - 58,7%)**: Các trường tiêu chuẩn mạng RFC như cờ TCP (`ack_count`, `syn_count`, `rst_count`...), cổng dịch vụ (`HTTP`, `DNS`, `SSH`...), kiểu giao thức (`Protocol_Type`, `TCP`, `UDP`, `ICMP`), độ dài tiêu đề (`Header_Length`), và thống kê cơ bản (`Min`, `Max`, `AVG`, `Std`, `Number`, `Tot_sum`).
  + **`MATCH_AFTER_CONVERSION` (8/46 đặc trưng - 17,4%)**: Cờ nhị phân TCP (`fin_flag_number` đến `cwr_flag_number`) được chuyển từ boolean sang float; `IAT` (*Inter-Arrival Time*) được chuyển đổi từ giây sang microgiây ($\times 10^6$).
  + **`APPROXIMATION` (9/46 đặc trưng - 19,6%)**:
    * `flow_duration`: Phụ thuộc vào ngưỡng timeout đóng luồng (*idle/active timeout*).
    * `Rate`, `Srate`, `Drate`: Sử dụng mẫu số an toàn `safe_duration = max(duration, 1e-6)` và chặn trần $8.388.608,0$ ($2^{23}$) để chống chia cho 0 và tràn số.
    * `Magnitue` = $\sqrt{2\mu}$, `Radius` = $\sqrt{2}\sigma$: Công thức xấp xỉ hình học do nhóm tác giả tự cài đặt.
    * `Covariance`: Hiệp phương sai mẫu phỏng đoán giữa độ dài gói và dãy IAT.
    * `Variance`: Hệ số biến thiên bình phương $(\sigma/\mu)^2$ chặn trần 1.0.
    * `Weight`: Trọng số kết hợp $N \times \max(N_{\text{fwd}}, N_{\text{rev}})$ tự thiết kế để tránh trả về 0 trong các đợt flood một chiều.
  + **`NOT_VERIFIED` (2/46 đặc trưng - 4,3%)**:
    * `Duration`: Trong dữ liệu CSV gốc của CICIoT2023 chứa giá trị **TTL trung bình** thay vì thời gian luồng, nhưng tài liệu chính thức của CIC không giải thích lý do.
    * `Tot_size`: Trong CSV gốc có phân bố số liệu trùng với `AVG` (kích thước trung bình), mã nguồn sensor ghi chú phỏng đoán: *"behaves as the mean observed packet size"*, không có tài liệu công cụ gốc để đối chiếu.
- **Ý nghĩa của kết quả 72/72 Unit Test**:
  + *Đã chứng minh*: Hàm `FlowAccumulator.feature_map()` thực thi chính xác 100% không có lỗi số học theo đúng thuật toán nội bộ trong `flow_features.py`.
  + *Không chứng minh được*: Công thức nội bộ này khớp 100% với công cụ trích xuất đóng (*closed-source DPKT extractor*) ban đầu của tác giả CICIoT2023.

---

### Gói B: Kiểm toán rò rỉ dữ liệu Train / Test (Leakage Audit)
- **Tài liệu chi tiết**: [`TRAIN_TEST_LEAKAGE_AUDIT.md`](file:///d:/A/A_5chai/honey_pot/thesis_additional_evidence/TRAIN_TEST_LEAKAGE_AUDIT.md) và [`TRAIN_TEST_OVERLAP.csv`](file:///d:/A/A_5chai/honey_pot/thesis_additional_evidence/TRAIN_TEST_OVERLAP.csv)
- **Kết quả đo lường trùng lặp (Overlap)**:
  + Đã quét mẫu kiểm toán độc lập trên $150.000$ dòng Train (từ 30 tệp Train) và $150.000$ dòng Test (từ 20 tệp Test).
  + **Exact Duplicate Rows** (Trùng cả 46 đặc trưng và nhãn): **0 dòng (0,0000%)**.
  + **Feature-only Duplicate Rows** (Trùng 46 đặc trưng): **0 dòng (0,0000%)**.
- **Kiểm toán Metadata định danh**:
  + Tệp CSV chỉ chứa duy nhất 47 cột (46 feature + `label`).
  + **Hoàn toàn không có** các trường: `session_id`, `device_id`, `scenario_name`, `campaign_id`, `capture_run_id`, `IP`, `Port`, hay `timestamp`.
  + Tên tệp có dạng phân vùng Spark (`part-00000-...csv`), không mang thông tin kịch bản.
  + **Kết luận**: **`NOT VERIFIABLE FROM AVAILABLE METADATA`**. Không thể chứng minh việc chia tệp đã ngăn chặn triệt để rò rỉ phiên (*Session Leakage*) ở mức thiết bị/kịch bản.
- **Xác nhận 4 câu hỏi phương pháp luận**:
  1. *Validation set*: **Không có tập kiểm định riêng rẽ**.
  2. *Hyperparameters*: XGBoost sử dụng **siêu tham số cấu hình cố định** (`n_estimators=300, max_depth=10, lr=0.1`), không chạy Grid Search.
  3. *Test set*: **Không bị rò rỉ vào quá trình chọn mô hình**, chỉ được duyệt một lần duy nhất ở bước đánh giá cuối cùng.
  4. *Ngưỡng 0.70*: Là **quy ước kỹ thuật kinh nghiệm (Heuristic)** đặt trong mã nguồn, không suy biến từ đường cong ROC/PR.

---

### Gói C: Kiểm thử bắt gói từ Card mạng (NIC) qua Npcap
- **Tài liệu chi tiết**: [`ML_LIVE_NIC_E2E_EVIDENCE.md`](file:///d:/A/A_5chai/honey_pot/thesis_additional_evidence/ML_LIVE_NIC_E2E_EVIDENCE.md)
- **Kết quả thực nghiệm**: **`NOT TESTED / BLOCKED BY RUNTIME ENVIRONMENT`**
  + Lệnh chạy: `part_05_IDS_ML_DETECTION\.venv\Scripts\python.exe thesis_additional_evidence\test_live_nic_sniff.py`
  + Lý do kỹ thuật:
    * Trình điều khiển Npcap driver chưa được cài đặt trên máy Windows Host (`Test-Path 'C:\Program Files\Npcap'` $\rightarrow$ `False`).
    * Phiên làm việc của người dùng không có quyền quản trị viên (`Run as Administrator`), Windows chặn truy cập Layer 3 Raw Socket (`PermissionError: [WinError 10013]`).
    * Các container Docker Linux được gia cố thu hồi quyền hạt nhân (`cap_drop: [ALL]`), không có quyền `CAP_NET_RAW`.
- **Chuỗi ML End-to-End đã được chứng minh trước đó (Mục D)**:
  + Mặc dù driver NIC trên host bị chặn quyền, chuỗi xử lý ML từ gói tin Scapy $\rightarrow$ FlowTable $\rightarrow$ 46 đặc trưng $\rightarrow$ XGBoost $\rightarrow$ API cổng 8088 $\rightarrow$ PostgreSQL $\rightarrow$ Dashboard đã được chứng minh thành công 100% trong [`ML_END_TO_END_EVIDENCE.md`](file:///d:/A/A_5chai/honey_pot/thesis_additional_evidence/ML_END_TO_END_EVIDENCE.md) với các ID lưu trữ thực tế trong cơ sở dữ liệu:
    * Flow 1 (DoS): `74d020a9-692b-4f9f-adbd-1713d1b07f91` (Độ tin cậy 99,32%).
    * Flow 2 (Recon): `8ba11e32-a70b-43e4-98ed-1f706ff95e2d` (Độ tin cậy 35,65%).
    * Flow 3 (DoS): `72c7620c-cc21-4911-b407-f2e1f705cb54` (Độ tin cậy 99,01%).

---

## 2. BẢNG HƯỚNG DẪN CẬP NHẬT KHÓA LUẬN TỐT NGHIỆP

| Vị trí trong Khóa luận | Nội dung bản thảo cũ | Nhận định thực nghiệm mới | Đề xuất sửa đổi cụ thể trong văn bản luận văn |
| :--- | :--- | :--- | :--- |
| **Chương 3 - Trích xuất đặc trưng Live Sensor** | Khẳng định hệ thống Live Sensor trích xuất 46 đặc trưng tương thích 100% với CICIoT2023. | Có 35 đặc trưng khớp trực tiếp và sau chuyển đổi; 9 đặc trưng dùng công thức xấp xỉ an toàn số học; 2 đặc trưng (`Duration`, `Tot_size`) mô phỏng theo hành vi dữ liệu. | Sửa thành: *"Hệ thống chuẩn hóa 46 đặc trưng thời gian thực; trong đó 35 đặc trưng đạt độ tương thích trực tiếp, 9 đặc trưng sử dụng công thức xấp xỉ có kiểm soát nhằm tránh lỗi số học (chia cho 0, tràn số), và 2 đặc trưng được ánh xạ theo phân bố thực nghiệm do thiếu mã nguồn extractor gốc của CICIoT2023"*. |
| **Chương 3 - Đánh giá rò rỉ dữ liệu Train/Test** | Khẳng định việc chia 80/20 theo danh sách tệp ngăn chặn hoàn toàn rò rỉ phiên (*Session Leakage*). | Dữ liệu CSV phân vùng Spark không chứa metadata về thiết bị, phiên, hay kịch bản (`NOT VERIFIABLE FROM AVAILABLE METADATA`). | Sửa thành: *"Nghiên cứu áp dụng phân chia mức tệp (file-level split) nhằm giảm thiểu tương quan cục bộ giữa các gói tin. Tuy nhiên, do hạn chế cấu trúc của tập dữ liệu CICIoT2023 không đính kèm metadata định danh phiên và thiết bị, nghiên cứu ghi nhận đây là một giới hạn khách quan chưa thể bảo đảm triệt để tính độc lập kịch bản"*. |
| **Chương 3 - Lựa chọn siêu tham số và kiểm định** | Chưa làm rõ vai trò của tập Validation và nguồn gốc bộ siêu tham số. | Không duy trì tập Validation riêng rẽ; siêu tham số XGBoost được cấu hình cố định; ngưỡng 0.70 là quy ước kinh nghiệm (*heuristic*). | Bổ sung phần giới hạn nghiên cứu: *"Do tập dữ liệu CICIoT2023 có quy mô lớn (hơn 46 triệu dòng), nghiên cứu áp dụng phương pháp lấy mẫu hồ chứa (Reservoir Sampling) và cố định bộ siêu tham số mặc định kỹ thuật của XGBoost, đồng thời sử dụng tập kiểm thử độc lập 9.56M dòng để đánh giá khách quan cuối cùng mà không qua bước tinh chỉnh tham số trên validation"*. |
| **Chương 4 - Triển khai cảm biến thu thập trực tiếp** | Mô tả cảm biến bắt gói trực tiếp từ card mạng vật lý trên mọi môi trường. | Trên Windows Host thông thường, bắt gói qua driver yêu cầu Npcap và quyền Administrator; trong container Docker yêu cầu `CAP_NET_RAW`. | Bổ sung mục yêu cầu triển khai (*Deployment Prerequisites*): *"Để kích hoạt tính năng bắt gói trực tiếp ở tầng liên kết dữ liệu (Layer 2 Promiscuous Sniffing), môi trường vận hành bắt buộc phải được cài đặt Npcap driver (đối với Windows) hoặc cấp quyền CAP_NET_RAW (đối với Docker Linux)"*. |

---
*Tất cả bằng chứng định lượng, mã nguồn kiểm thử và dữ liệu CSV đi kèm được lưu trữ tại: [`thesis_additional_evidence/`](file:///d:/A/A_5chai/honey_pot/thesis_additional_evidence/).*
