# PHÂN TÍCH MA TRẬN NHẦM LẪN VÀ TỶ LỆ DƯƠNG TÍNH GIẢ LÀNH TÍNH (BENIGN FPR)
*(ML_ERROR_ANALYSIS.md)*

---

## 1. DỮ LIỆU ĐÁNH GIÁ VÀ THÔNG SỐ CHÍNH THỨC

Dữ liệu được trích xuất trực tiếp từ các tệp tạo tác đánh giá chính thức của Part 01:
- Tệp ma trận nhầm lẫn: [confusion_matrix.csv](file:///d:/A/A_5chai/honey_pot/part_01_AI_ML/report/xgboost_original/confusion_matrix.csv)
- Tệp chỉ số đo lường: [metrics.json](file:///d:/A/A_5chai/honey_pot/part_01_AI_ML/report/xgboost_original/metrics.json)
- Báo cáo phân loại: [classification_report.txt](file:///d:/A/A_5chai/honey_pot/part_01_AI_ML/report/xgboost_original/classification_report.txt)
- Quy mô kiểm thử: **9.560.672 dòng dữ liệu kiểm thử nguyên bản** (Unsampled Test Stream) từ 34 tệp CSV của CICIoT2023.

---

## 2. MA TRẬN NHẦM LẪN (CONFUSION MATRIX)

### 2.1. Ma trận số lượng mẫu tuyệt đối (Absolute Sample Counts)
*Hàng (Rows) = Lớp thực tế (Actual / Ground Truth) — Cột (Columns) = Lớp do mô hình dự đoán (Predicted)*

| Lớp thực tế \ Dự đoán | Benign | DDoS | DoS | Recon | BruteForce | Spoofing | Mirai | Tổng thực tế (Support) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Benign** (Lành tính) | **211.005** | 0 | 0 | 6.816 | 399 | 6.498 | 0 | **224.718** |
| **DDoS** | 12 | **6.960.688** | 1.665 | 782 | 0 | 122 | 108 | **6.963.377** |
| **DoS** | 2 | 215 | **1.658.263** | 37 | 1 | 57 | 24 | **1.658.599** |
| **Recon** (Dò quét) | 3.546 | 0 | 1 | **65.673** | 185 | 2.786 | 0 | **72.191** |
| **BruteForce** | 121 | 0 | 0 | 451 | **1.888** | 276 | 0 | **2.736** |
| **Spoofing** (Giả mạo) | 5.073 | 0 | 0 | 4.880 | 229 | **89.066** | 0 | **99.248** |
| **Mirai** | 0 | 5 | 2 | 15 | 0 | 9 | **539.772** | **539.803** |
| **Tổng dự đoán** | **219.759** | **6.960.908** | **1.659.931** | **78.654** | **2.702** | **98.814** | **539.904** | **9.560.672** |

---

### 2.2. Ma trận chuẩn hóa theo hàng (% Actual Class Recall)
*Tỷ lệ phần trăm tính theo từng lớp thực tế (Tổng mỗi hàng = 100,0000%). Không làm tròn gộp để đảm bảo tính minh bạch số học.*

| Lớp thực tế \ Dự đoán | Benign (%) | DDoS (%) | DoS (%) | Recon (%) | BruteForce (%) | Spoofing (%) | Mirai (%) | Tổng cộng (%) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Benign** | **93,8977%** | 0,0000% | 0,0000% | 3,0331% | 0,1776% | 2,8916% | 0,0000% | **100,0000%** |
| **DDoS** | 0,0002% | **99,9614%** | 0,0239% | 0,0112% | 0,0000% | 0,0018% | 0,0016% | **100,0000%** |
| **DoS** | 0,0001% | 0,0130% | **99,9797%** | 0,0022% | 0,0001% | 0,0034% | 0,0014% | **100,0000%** |
| **Recon** | 4,9120% | 0,0000% | 0,0014% | **90,9712%** | 0,2563% | 3,8592% | 0,0000% | **100,0000%** |
| **BruteForce** | 4,4225% | 0,0000% | 0,0000% | **16,4839%** | **69,0058%** | **10,0877%** | 0,0000% | **100,0000%** |
| **Spoofing** | 5,1114% | 0,0000% | 0,0000% | 4,9170% | 0,2307% | **89,7409%** | 0,0000% | **100,0000%** |
| **Mirai** | 0,0000% | 0,0009% | 0,0004% | 0,0028% | 0,0000% | 0,0017% | **99,9943%** | **100,0000%** |

---

## 3. PHÂN TÍCH BẢN CHẤT CÁC LỖI PHÂN LOẠI (ERROR ANALYSIS)

### 3.1. Lớp BruteForce bị nhầm lẫn nghiêm trọng sang Recon và Spoofing
- **Số liệu thực tế**:
  + Tổng số mẫu BruteForce trong tập kiểm thử: **2.736 mẫu** (chỉ chiếm $0,028\%$ tập dữ liệu).
  + Số mẫu phân loại đúng: **1.888 mẫu** (Độ bao phủ Recall chỉ đạt **69,01%**).
  + Số mẫu bị nhầm nhiều nhất:
    * Nhầm sang **Recon**: **451 mẫu (16,48%)**.
    * Nhầm sang **Spoofing**: **276 mẫu (10,09%)**.
    * Nhầm sang **Benign**: **121 mẫu (4,42%)**.
- **Nguyên nhân kỹ thuật**:
  + Tấn công BruteForce (Dictionary Attack - vét cạn từ điển qua SSH/Telnet/Web) có hành vi gửi từng gói tin TCP chứa chuỗi xác thực với tần suất thấp để tránh bị khóa tài khoản hoặc vượt qua ngưỡng cảnh báo rate limit.
  + Ở mức luồng mạng L3/L4 (Network Flow), các gói tin thử mật khẩu đơn lẻ có kích thước nhỏ, cờ PSH/ACK tương tự như các gói tin thăm dò cổng (Port Scan / Recon) hoặc truy cập đăng nhập thông thường của người dùng lành tính.
  + Do mô hình ML chỉ nhìn vào 46 đặc trưng thống kê luồng (tổng byte, thời gian IAT, kích thước header) mà không giải mã nội dung payload bên trong, mô hình rất khó phân biệt giữa một nỗ lực kết nối SSH hợp lệ, một thao tác quét cổng (Recon) và một nỗ lực vét mật khẩu (BruteForce).

### 3.2. Lớp Benign (Lưu lượng lành tính) bị phân loại nhầm thành tấn công
- **Số liệu thực tế**:
  + Tổng số mẫu Benign trong tập kiểm thử: **224.718 mẫu**.
  + Số mẫu phân loại đúng là Benign: **211.005 mẫu** (Recall đạt **93,90%**).
  + Số mẫu Benign bị nhận diện nhầm thành các lớp tấn công khác: **13.713 mẫu**.
  + Cụ thể các lớp bị nhầm sang:
    * Nhầm sang **Recon**: **6.816 mẫu (3,03%)**.
    * Nhầm sang **Spoofing**: **6.498 mẫu (2,89%)**.
    * Nhầm sang **BruteForce**: **399 mẫu (0,18%)**.
    * Nhầm sang **DDoS / DoS / Mirai**: **0 mẫu (0,00%)** (Mô hình hoàn toàn không nhầm Benign với các cuộc tấn công ngập lụt băng thông lớn).
- **Nguyên nhân kỹ thuật**:
  + Trong môi trường mạng thực tế, các thiết bị IoT lành tính thường phát sinh các gói tin kiểm tra kết nối (Heartbeat / Keep-Alive) hoặc các gói ARP phân giải địa chỉ định kỳ. Các luồng này có số lượng gói tin ít và thời gian ngắt quãng, rất giống với hành vi của quét mạng nhẹ (Recon) hoặc gói tin ARP Spoofing.

### 3.3. Lớp Recon (Dò quét) bị nhầm với Benign và Spoofing
- **Số liệu thực tế**:
  + Trong 72.191 mẫu Recon, có **3.546 mẫu bị nhầm là Benign (4,91%)** và **2.786 mẫu bị nhầm là Spoofing (3,86%)**.
- **Nguyên nhân kỹ thuật**:
  + Các kỹ thuật quét cổng bán mở (SYN Stealth Scan) hoặc quét ping ngẫu nhiên nếu chỉ gửi 1 gói tin đơn lẻ thì đặc trưng thống kê kích thước và cờ của nó giống hệt như một gói khởi tạo kết nối TCP thông thường của luồng lành tính.

### 3.4. Tác động của mất cân bằng lớp (Class Imbalance)
- Dữ liệu mạng CICIoT2023 có độ chênh lệch cực đoan:
  + Hai lớp DDoS và DoS chiếm **90,18%** toàn bộ tập kiểm thử.
  + Lớp BruteForce chỉ chiếm vỏn vẹn **2.736 / 9.560.672 = 0,028%** tập kiểm thử.
- Mặc dù tập huấn luyện đã áp dụng Reservoir Sampling để đưa các lớp lớn về trần 100.000 mẫu, nhưng lớp BruteForce chỉ có 10.328 mẫu nguồn trong 135 tệp huấn luyện. Do không áp dụng kỹ thuật tạo mẫu nhân tạo (như SMOTE) hay gán trọng số lớp (`class_weight = None`), ranh giới quyết định (Decision Boundary) của XGBoost đối với lớp BruteForce bị co hẹp, dẫn đến điểm F1-Score của lớp BruteForce chỉ đạt **69,44%** trong khi F1-Score của DDoS đạt **99,98%**.

---

## 4. ĐỊNH NGHĨA CHÍNH XÁC VÀ CÔNG THỨC TÍNH BENIGN FPR (6,10%)

### 4.1. Định nghĩa toán học
Trong bài toán an ninh mạng và phát hiện xâm nhập:
- **Lớp Âm tính (Negative)**: Lưu lượng mạng bình thường / Lành tính (**Benign**).
- **Lớp Dương tính (Positive)**: Mọi loại lưu lượng tấn công mạng (**Malicious / Attack** gồm DDoS, DoS, Recon, BruteForce, Spoofing, Mirai).

Khi đó:
- **True Negative (TN - Âm tính thật)**: Mẫu thực tế là Benign và mô hình dự đoán chính xác là Benign.
- **False Positive (FP - Dương tính giả)**: Mẫu thực tế là Benign nhưng mô hình lại phát cảnh báo nhầm thành một loại tấn công nào đó.
- **Benign False Positive Rate (FPR - Tỷ lệ dương tính giả lành tính)**: Tỷ lệ phần trăm giữa số mẫu lành tính bị cảnh báo oan so với tổng số mẫu lành tính thực tế được đưa vào kiểm định.

### 4.2. Công thức tính cụ thể

$$FPR_{Benign} = \frac{\text{Số mẫu Benign thực tế bị dự đoán nhầm thành Attack}}{\text{Tổng số mẫu Benign thực tế}}$$

Dựa trên các phần tử của ma trận nhầm lẫn $CM[i, j]$ (với hàng $i = 0$ là hàng Benign thực tế):

$$FPR_{Benign} = \frac{\sum_{j \neq Benign} CM[Benign, j]}{\sum_{j} CM[Benign, j]} = \frac{FP_{Benign}}{Support_{Benign}} = 1 - Recall_{Benign}$$

### 4.3. Các giá trị số học chi tiết tạo nên con số 6,1023%
- **Tử số (Số mẫu lành tính bị dự đoán nhầm thành các lớp tấn công)**:
  $$Tử\ số = CM[Benign, Recon] + CM[Benign, BruteForce] + CM[Benign, Spoofing] + CM[Benign, DDoS] + CM[Benign, DoS] + CM[Benign, Mirai]$$
  $$Tử\ số = 6.816 + 399 + 6.498 + 0 + 0 + 0 = 13.713\ \text{mẫu}$$

- **Mẫu số (Tổng số mẫu thực tế thuộc lớp Benign - Benign Support)**:
  $$Mẫu\ số = 211.005 + 6.816 + 399 + 6.498 = 224.718\ \text{mẫu}$$

- **Kết quả tính toán chuẩn xác**:
  $$FPR_{Benign} = \frac{13.713}{224.718} = 0,061023149013430165 \approx 6,1023\%$$

> [!NOTE]
> Con số **6,10%** được nêu trong báo cáo và khóa luận hoàn toàn không phải là số liệu ước lượng, mà là kết quả tính toán số học chính xác tuyệt đối từ tỷ lệ $\frac{13.713}{224.718}$ trong ma trận nhầm lẫn của 9,56 triệu dòng kiểm thử nguyên bản.
