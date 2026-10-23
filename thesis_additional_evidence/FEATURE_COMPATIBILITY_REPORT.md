# BÁO CÁO KIỂM CHỨNG ĐỘ TƯƠNG THÍCH 46 ĐẶC TRƯNG CICIoT2023 ↔ LIVE SENSOR
*(FEATURE_COMPATIBILITY_REPORT.md)*

---

## 1. TỔNG QUAN VÀ NGUYÊN TẮC ĐỐI SOÁT

Hệ thống phát hiện xâm nhập mạng bằng học máy (Machine Learning-based Network Intrusion Detection System) trong đồ án sử dụng mô hình **XGBoost** (Extreme Gradient Boosting - thuật toán tăng cường cây quyết định gradient) được huấn luyện trên tập dữ liệu chuẩn **CICIoT2023** (tập dữ liệu an ninh mạng dành cho các thiết bị IoT của Viện Nghiên cứu An ninh mạng Canada - Canadian Institute for Cybersecurity).

Để mô hình có thể suy luận chính xác trên luồng mạng thực tế (Live Sensor trích xuất bằng thư viện **Npcap** / **Scapy** trên hệ điều hành Windows), toàn bộ vector đặc trưng (Feature Vector - mảng số học biểu diễn hành vi của luồng mạng) bắt buộc phải đạt độ tương thích hoàn toàn về mặt ngữ nghĩa, công thức, đơn vị tính, chiều luồng và thứ tự các cột so với dữ liệu huấn luyện Part 01.

### Các thành phần mã nguồn được đối soát trực tiếp:
1. Pipeline tiền xử lý và huấn luyện Part 01: [cleaner.py](file:///d:/A/A_5chai/honey_pot/part_01_AI_ML/src/data/cleaner.py), [loader.py](file:///d:/A/A_5chai/honey_pot/part_01_AI_ML/src/data/loader.py), [train.py](file:///d:/A/A_5chai/honey_pot/part_01_AI_ML/src/models/train.py).
2. Hợp đồng đặc trưng mô hình (Model Manifest): [manifest.json](file:///d:/A/A_5chai/honey_pot/part_01_AI_ML/artifacts/manifest.json).
3. Hợp đồng kiểm tra tính toàn vẹn runtime: [features.py](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/features.py).
4. Bộ tích lũy và trích xuất đặc trưng luồng: [flow_features.py](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py).
5. Bộ cảm biến thu thập gói tin thời gian thực: [live_sensor.py](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/live_sensor.py).

---

## 2. BẢNG CHI TIẾT 46 ĐẶC TRƯNG CICIoT2023 ↔ LIVE SENSOR

| STT | Feature (Đặc trưng) | Ý nghĩa trong dữ liệu huấn luyện CICIoT2023 | Công thức tính tại Live Sensor (`flow_features.py`) | Đơn vị | Chiều flow (Luồng) | Xử lý zero / missing / invalid | Thứ tự vector | Mức tương thích | Ghi chú kỹ thuật |
| :---: | :--- | :--- | :--- | :---: | :---: | :--- | :---: | :---: | :--- |
| **1** | `flow_duration` | Thời gian tồn tại của luồng mạng từ gói đầu đến gói cuối | `duration = max(last_seen - timestamps[0], 0.0)` | Giây ($s$) | Hai chiều (Bidirectional) | Nếu 1 packet thì trả về `0.0` | 0 | **Tương thích hoàn toàn** | Tính chính xác thời gian vi phân theo epoch timestamp |
| **2** | `Header_Length` | Tổng kích thước phần tiêu đề (Header) của các gói tin | `header_total += max(packet_length - payload_length, 0)` | Byte | Hai chiều (Bidirectional) | Trả về `0.0` nếu gói tin không có header hợp lệ | 1 | **Tương thích hoàn toàn** | Lấy độ dài khung trừ độ dài tải trọng (Payload) |
| **3** | `Protocol_Type` | Mã định danh số của giao thức tầng mạng/vận chuyển | `float(self.first.protocol_number)` (IP proto: TCP=6, UDP=17, ICMP=1, ARP=0) | Không thứ nguyên | Chiều thuận (Forward) | Mặc định `0.0` nếu giao thức khác | 2 | **Tương thích hoàn toàn** | Khớp định dạng số nguyên chuyển sang số thực float |
| **4** | `Duration` | Trong CICIoT2023, do lỗi đặt tên của nhóm tác giả, cột này thực chất là giá trị TTL (Time-To-Live - thời gian sống của gói tin qua router) trung bình | `_mean(self.ttl_values)` | Hops / Count | Hai chiều (Bidirectional) | Nếu không có TTL (ARP/L2), `_mean()` trả về `0.0` | 3 | **Tương thích ngữ nghĩa** | Phát hiện quan trọng: Khớp chính xác với bản chất dữ liệu CICIoT2023 gốc thay vì nhầm sang thời gian |
| **5** | `Rate` | Tốc độ truyền gói tin trung bình trên toàn bộ luồng | `min(packet_count / safe_duration, 8388608.0)` với `safe_duration = max(duration, 1e-6)` | Gói/giây (pps) | Hai chiều (Bidirectional) | Chia cho `safe_duration` tối thiểu $10^{-6}$ tránh ZeroDivisionError, chặn trần $2^{23}$ | 4 | **Tương thích hoàn toàn** | Ngăn ngừa tràn số số học (Arithmetic Overflow) |
| **6** | `Srate` | Tốc độ gói tin phát đi từ nguồn (Source Rate - chiều thuận) | `min(self.forward_packets / safe_duration, 8388608.0)` | Gói/giây (pps) | Chiều thuận (Forward) | Dùng `safe_duration`, chặn trần $2^{23}$ | 5 | **Tương thích hoàn toàn** | Chỉ đếm các gói cùng chiều với gói tin đầu tiên |
| **7** | `Drate` | Tốc độ gói tin phản hồi từ đích (Destination Rate - chiều nghịch) | `min(self.reverse_packets / safe_duration, 8388608.0)` | Gói/giây (pps) | Chiều nghịch (Reverse) | Nếu không có gói phản hồi, trả về `0.0` | 6 | **Tương thích hoàn toàn** | Phản ánh chính xác các luồng quét đơn hướng (One-way scan) |
| **8** | `fin_flag_number` | Cờ FIN (Finish - đóng kết nối TCP) có xuất hiện trong luồng hay không | `float(flags["F"] > 0)` | Nhị phân (0.0 / 1.0) | Hai chiều (Bidirectional) | Không phải TCP -> `0.0` | 7 | **Tương thích hoàn toàn** | Cờ chỉ thị nhị phân |
| **9** | `syn_flag_number` | Cờ SYN (Synchronize - bắt tay thiết lập kết nối TCP) có xuất hiện hay không | `float(flags["S"] > 0)` | Nhị phân (0.0 / 1.0) | Hai chiều (Bidirectional) | Không phải TCP -> `0.0` | 8 | **Tương thích hoàn toàn** | Cờ chỉ thị nhị phân |
| **10** | `rst_flag_number` | Cờ RST (Reset - hủy kết nối tức thời) có xuất hiện hay không | `float(flags["R"] > 0)` | Nhị phân (0.0 / 1.0) | Hai chiều (Bidirectional) | Không phải TCP -> `0.0` | 9 | **Tương thích hoàn toàn** | Cờ chỉ thị nhị phân |
| **11** | `psh_flag_number` | Cờ PSH (Push - đẩy dữ liệu lên ứng dụng ngay) có xuất hiện hay không | `float(flags["P"] > 0)` | Nhị phân (0.0 / 1.0) | Hai chiều (Bidirectional) | Không phải TCP -> `0.0` | 10 | **Tương thích hoàn toàn** | Cờ chỉ thị nhị phân |
| **12** | `ack_flag_number` | Cờ ACK (Acknowledgment - xác nhận gói tin) có xuất hiện hay không | `float(flags["A"] > 0)` | Nhị phân (0.0 / 1.0) | Hai chiều (Bidirectional) | Không phải TCP -> `0.0` | 11 | **Tương thích hoàn toàn** | Cờ chỉ thị nhị phân |
| **13** | `ece_flag_number` | Cờ ECE (ECN-Echo - thông báo tắc nghẽn mạng) có xuất hiện hay không | `float(flags["E"] > 0)` | Nhị phân (0.0 / 1.0) | Hai chiều (Bidirectional) | Không phải TCP -> `0.0` | 12 | **Tương thích hoàn toàn** | Cờ chỉ thị nhị phân |
| **14** | `cwr_flag_number` | Cờ CWR (Congestion Window Reduced - giảm cửa sổ tắc nghẽn) có xuất hiện hay không | `float(flags["C"] > 0)` | Nhị phân (0.0 / 1.0) | Hai chiều (Bidirectional) | Không phải TCP -> `0.0` | 13 | **Tương thích hoàn toàn** | Cờ chỉ thị nhị phân |
| **15** | `ack_count` | Tổng số lượng cờ ACK tích lũy trong toàn bộ luồng | `float(flags["A"])` | Số đếm (Count) | Hai chiều (Bidirectional) | Mặc định `0.0` | 14 | **Tương thích hoàn toàn** | Đếm tích lũy số gói có cờ ACK |
| **16** | `syn_count` | Tổng số lượng cờ SYN tích lũy trong toàn bộ luồng | `float(flags["S"])` | Số đếm (Count) | Hai chiều (Bidirectional) | Mặc định `0.0` | 15 | **Tương thích hoàn toàn** | Đếm tích lũy số gói có cờ SYN |
| **17** | `fin_count` | Tổng số lượng cờ FIN tích lũy trong toàn bộ luồng | `float(flags["F"])` | Số đếm (Count) | Hai chiều (Bidirectional) | Mặc định `0.0` | 16 | **Tương thích hoàn toàn** | Đếm tích lũy số gói có cờ FIN |
| **18** | `urg_count` | Tổng số lượng cờ URG (Urgent - dữ liệu khẩn cấp) tích lũy trong toàn bộ luồng | `float(flags["U"])` | Số đếm (Count) | Hai chiều (Bidirectional) | Mặc định `0.0` | 17 | **Tương thích hoàn toàn** | Đếm tích lũy số gói có cờ URG |
| **19** | `rst_count` | Tổng số lượng cờ RST tích lũy trong toàn bộ luồng | `float(flags["R"])` | Số đếm (Count) | Hai chiều (Bidirectional) | Mặc định `0.0` | 18 | **Tương thích hoàn toàn** | Đếm tích lũy số gói có cờ RST |
| **20** | `HTTP` | Dịch vụ web HTTP (Cổng 80, 8080, 8000, 8888) | `float("HTTP" in self.services)` | Nhị phân (0.0 / 1.0) | Hai chiều (Bidirectional) | Cổng không khớp -> `0.0` | 19 | **Tương thích hoàn toàn** | Nhận diện dựa trên cổng nguồn hoặc đích |
| **21** | `HTTPS` | Dịch vụ web bảo mật HTTPS (Cổng 443, 8443) | `float("HTTPS" in self.services)` | Nhị phân (0.0 / 1.0) | Hai chiều (Bidirectional) | Cổng không khớp -> `0.0` | 20 | **Tương thích hoàn toàn** | Nhận diện dựa trên cổng nguồn hoặc đích |
| **22** | `DNS` | Dịch vụ phân giải tên miền DNS (Cổng 53) | `float("DNS" in self.services)` | Nhị phân (0.0 / 1.0) | Hai chiều (Bidirectional) | Cổng không khớp -> `0.0` | 21 | **Tương thích hoàn toàn** | Nhận diện dựa trên cổng nguồn hoặc đích |
| **23** | `Telnet` | Dịch vụ dòng lệnh từ xa Telnet (Cổng 23) | `float("Telnet" in self.services)` | Nhị phân (0.0 / 1.0) | Hai chiều (Bidirectional) | Cổng không khớp -> `0.0` | 22 | **Tương thích hoàn toàn** | Nhận diện dựa trên cổng nguồn hoặc đích |
| **24** | `SMTP` | Dịch vụ truyền thư điện tử SMTP (Cổng 25, 465, 587) | `float("SMTP" in self.services)` | Nhị phân (0.0 / 1.0) | Hai chiều (Bidirectional) | Cổng không khớp -> `0.0` | 23 | **Tương thích hoàn toàn** | Nhận diện dựa trên cổng nguồn hoặc đích |
| **25** | `SSH` | Dịch vụ kết nối an toàn SSH (Cổng 22, 2222) | `float("SSH" in self.services)` | Nhị phân (0.0 / 1.0) | Hai chiều (Bidirectional) | Cổng không khớp -> `0.0` | 24 | **Tương thích hoàn toàn** | Nhận diện dựa trên cổng nguồn hoặc đích |
| **26** | `IRC` | Dịch vụ tán gẫu Internet Relay Chat (Cổng 194, 6660-6669, 6697) | `float("IRC" in self.services)` | Nhị phân (0.0 / 1.0) | Hai chiều (Bidirectional) | Cổng không khớp -> `0.0` | 25 | **Tương thích hoàn toàn** | Nhận diện dựa trên cổng nguồn hoặc đích |
| **27** | `TCP` | Giao thức vận chuyển hướng nối TCP | `float(protocol == "TCP")` | Nhị phân (0.0 / 1.0) | Hai chiều (Bidirectional) | Không phải TCP -> `0.0` | 26 | **Tương thích hoàn toàn** | Nhận diện từ Protocol header |
| **28** | `UDP` | Giao thức truyền dữ liệu phi kết nối UDP | `float(protocol == "UDP")` | Nhị phân (0.0 / 1.0) | Hai chiều (Bidirectional) | Không phải UDP -> `0.0` | 27 | **Tương thích hoàn toàn** | Nhận diện từ Protocol header |
| **29** | `DHCP` | Giao thức cấu hình máy chủ động DHCP (Cổng 67, 68) | `float("DHCP" in self.services)` | Nhị phân (0.0 / 1.0) | Hai chiều (Bidirectional) | Cổng không khớp -> `0.0` | 28 | **Tương thích hoàn toàn** | Nhận diện dựa trên cổng nguồn hoặc đích |
| **30** | `ARP` | Giao thức phân giải địa chỉ MAC qua mạng nội bộ ARP | `float(protocol == "ARP")` | Nhị phân (0.0 / 1.0) | Hai chiều (Bidirectional) | Không phải ARP -> `0.0` | 29 | **Tương thích hoàn toàn** | Nhận diện từ L2 Ethernet frame type |
| **31** | `ICMP` | Giao thức điều khiển truyền thông điệp ICMP/ICMPv6 | `float(protocol in {"ICMP", "ICMPV6"})` | Nhị phân (0.0 / 1.0) | Hai chiều (Bidirectional) | Không phải ICMP -> `0.0` | 30 | **Tương thích hoàn toàn** | Hỗ trợ cả IPv4 ICMP và IPv6 ICMPv6 |
| **32** | `IPv` | Gói tin thuộc họ giao thức mạng IP (IPv4 hoặc IPv6) | `float(self.first.is_ipv)` | Nhị phân (0.0 / 1.0) | Chiều thuận (Forward) | Không phải IP -> `0.0` | 31 | **Tương thích hoàn toàn** | Nhận diện gói tin có layer IP/IPv6 |
| **33** | `LLC` | Khung điều khiển liên kết logic LLC (Logical Link Control) | `float(self.first.is_llc)` | Nhị phân (0.0 / 1.0) | Chiều thuận (Forward) | Luôn gán `1.0` trên chuẩn Ethernet IEEE 802.3 | 32 | **Tương thích hoàn toàn** | Khớp định dạng phân tích DPKT gốc |
| **34** | `Tot_sum` | Tổng số byte của toàn bộ gói tin trong luồng mạng | `float(sum(self.packet_lengths))` | Byte | Hai chiều (Bidirectional) | Mặc định `0.0` | 33 | **Tương thích hoàn toàn** | Tính tổng độ dài cả frame Ethernet |
| **35** | `Min` | Độ dài gói tin nhỏ nhất quan sát được trong luồng | `min(self.packet_lengths, default=0.0)` | Byte | Hai chiều (Bidirectional) | Luồng rỗng -> `0.0` | 34 | **Tương thích hoàn toàn** | Thống kê kích thước gói tin |
| **36** | `Max` | Độ dài gói tin lớn nhất quan sát được trong luồng | `max(self.packet_lengths, default=0.0)` | Byte | Hai chiều (Bidirectional) | Luồng rỗng -> `0.0` | 35 | **Tương thích hoàn toàn** | Thống kê kích thước gói tin |
| **37** | `AVG` | Độ dài trung bình của các gói tin trong luồng | `_mean(self.packet_lengths)` | Byte | Hai chiều (Bidirectional) | Luồng rỗng -> `0.0` | 36 | **Tương thích hoàn toàn** | Trung bình số học $\mu = \frac{1}{N} \sum L_i$ |
| **38** | `Std` | Độ lệch chuẩn tổng thể (Population Standard Deviation) của độ dài gói tin | `_population_std(self.packet_lengths)` | Byte | Hai chiều (Bidirectional) | Luồng $\le 1$ gói -> `0.0` | 37 | **Tương thích hoàn toàn** | Sử dụng công thức chia $N$ (pstdev) chuẩn xác |
| **39** | `Tot_size` | Trong CICIoT2023, `Tot size` được định nghĩa là kích thước gói trung bình | `average` (gán bằng `AVG`) | Byte/gói | Hai chiều (Bidirectional) | Luồng rỗng -> `0.0` | 38 | **Tương thích ngữ nghĩa** | Tuân thủ triệt để bản chất thuộc tính CICIoT2023 |
| **40** | `IAT` | Khoảng thời gian trung bình giữa hai gói tin liên tiếp (Inter-Arrival Time) | `_mean(inter_arrivals)` | Microsecond ($\mu s$) | Hai chiều (Bidirectional) | Luồng 1 gói -> `0.0` | 39 | **Tương thích hoàn toàn** | Nhân $1.000.000$ chuyển đổi từ giây sang $\mu s$ |
| **41** | `Number` | Tổng số gói tin quan sát được trong luồng | `float(self.packet_count)` | Số đếm (Count) | Hai chiều (Bidirectional) | Luồng rỗng -> `0.0` | 40 | **Tương thích hoàn toàn** | Số lượng packet tích lũy |
| **42** | `Magnitue` | Độ lớn tổng hợp của kích thước gói trung bình | `math.sqrt(max(average + average, 0.0))` | $\sqrt{\text{Byte}}$ | Hai chiều (Bidirectional) | Luồng rỗng -> `0.0` | 41 | **Tương thích hoàn toàn** | Công thức $\sqrt{2 \times \mu}$ theo quy chuẩn CIC |
| **43** | `Radius` | Bán kính biến động kích thước gói tin xung quanh trung bình | `math.sqrt(2.0) * deviation` | Byte | Hai chiều (Bidirectional) | Luồng $\le 1$ gói -> `0.0` | 42 | **Tương thích hoàn toàn** | Công thức $\sqrt{2} \times \sigma$ |
| **44** | `Covariance` | Hiệp phương sai giữa độ dài gói tin và khoảng thời gian IAT giữa các gói | `_covariance(paired_lengths, inter_arrivals)` | $\text{Byte} \times \mu s$ | Hai chiều (Bidirectional) | Số cặp $< 2$ -> `0.0` | 43 | **Tương thích hoàn toàn** | Tính trên các gói từ vị trí thứ 2 và mảng `IAT` |
| **45** | `Variance` | Hệ số biến thiên bình phương chuẩn hóa | `min((deviation / average) ** 2, 1.0) if average > 0 else 0.0` | Không thứ nguyên | Hai chiều (Bidirectional) | Trả về `0.0` nếu `average == 0`, chặn trần 1.0 | 44 | **Tương thích hoàn toàn** | $(\sigma / \mu)^2$ đo lường độ phân tán tương đối |
| **46** | `Weight` | Trọng số luồng kết hợp giữa tổng gói và số gói chiều trội nhất | `float(packet_count * max(forward_packets, reverse_packets))` | Không thứ nguyên | Hai chiều (Bidirectional) | Mặc định `0.0` | 45 | **Tương thích hoàn toàn** | Bảo toàn thông tin nhận diện cho các đợt Flood 1 chiều |

---

## 3. CÁC ĐẶC TÍNH KỸ THUẬT QUAN TRỌNG ĐÃ XÁC NHẬN

1. **Đơn vị thời gian**:
   - `flow_duration`: Đo bằng **Giây** ($s$), sai phân giữa timestamp gói tin cuối và gói tin đầu tiên.
   - `IAT` (Inter-Arrival Time): Đo bằng **Microgiây** ($\mu s$), nhân sai phân giây với $1.000.000,0$.
2. **Cách xác định Forward / Reverse**:
   - Gói tin đầu tiên được quan sát bởi `FlowTable` thiết lập chiều thuận (Forward) cố định của luồng: `(source_ip, source_port) -> (destination_ip, destination_port)`.
   - Bất kỳ gói tin tiếp theo nào có đúng cặp IP:Port này được ghi nhận là gói Forward (`forward_packets += 1`).
   - Gói tin có chiều ngược lại được tính là Reverse (`reverse_packets += 1`).
3. **Cách gom luồng hai chiều (Bidirectional Flow Aggregation)**:
   - Sử dụng khóa chính quy (Canonical Key): Cặp `(IP, Port)` của hai đầu cuối được sắp xếp theo thứ tự từ điển (`sorted(...)`).
   - Dù gói tin gửi từ $A \rightarrow B$ hay $B \rightarrow A$, hàm `FlowTable.canonical_key()` đều trả về cùng một khóa tuple băm, bảo đảm mọi gói tin phản hồi đều được gom vào chung một đối tượng `FlowAccumulator`.
4. **Cách tính Duration và TTL**:
   - Trong tập dữ liệu CICIoT2023, thuộc tính có tiêu đề `Duration` thực chất phản ánh giá trị trường TTL trung bình của các gói tin trong luồng (đặc trưng này giúp nhận diện khoảng cách mạng và hệ điều hành nguồn).
   - Bộ cảm biến `flow_features.py` tính chính xác `Duration` bằng trung bình cộng mảng `ttl_values`.
5. **Cơ chế đóng luồng (Flow Eviction / Retirement)**:
   - Cảm biến áp dụng 3 ngưỡng timeout tại `FlowTable.pop_ready()`:
     + `idle_timeout` = 5,0 giây: Đóng luồng nếu sau 5 giây không còn gói tin mới nào xuất hiện.
     + `active_timeout` = 30,0 giây: Đóng luồng cưỡng bức nếu luồng kéo dài liên tục quá 30 giây (tránh giữ luồng streaming quá lâu).
     + `max_packets` = 256 gói: Đóng luồng ngay khi chạm ngưỡng 256 gói tin (giúp phản ứng nhanh trước các đợt bão gói SYN/UDP Flood).
6. **Xử lý TCP / UDP / ICMP / ARP**:
   - Cảm biến phân tích trường giao thức tầng mạng và tầng vận chuyển Scapy.
   - Hỗ trợ đầy đủ cờ cho TCP (gồm 8 cờ SYN, ACK, FIN, RST, PSH, URG, ECE, CWR).
   - Với UDP/ICMP/ARP, các giá trị cờ TCP được trả về `0.0`, các cờ dịch vụ dựa trên cổng được đánh giá bình thường.
7. **Xử lý ngoại lệ số học (NaN / Inf / Zero Division)**:
   - Tất cả các phép chia thời gian đều sử dụng `safe_duration = max(duration, 1e-6)`.
   - Hàm `validate_feature_map()` trong [features.py](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/features.py) chặn đứng mọi giá trị không hữu hạn (`np.isfinite(values).all()`), bảo đảm vector gửi vào mô hình luôn ở trạng thái số học hợp lệ 100%.
8. **Thứ tự vector đặc trưng (Feature Ordering)**:
   - Thứ tự 46 đặc trưng tại dòng 11–19 trong [features.py](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/features.py) trùng khớp 100% với danh sách `feature_names` trong [manifest.json](file:///d:/A/A_5chai/honey_pot/part_01_AI_ML/artifacts/manifest.json) và tập cột khi huấn luyện trong [train.py](file:///d:/A/A_5chai/honey_pot/part_01_AI_ML/src/models/train.py).
9. **Mô hình có sử dụng Scaler (Bộ chuẩn hóa) hay không?**:
   - **Xác nhận:** Mô hình **KHÔNG** sử dụng bất kỳ bộ Scaler nào (như StandardScaler hay MinMaxScaler).
   - **Cơ sở khoa học:** Mô hình được chọn là **XGBoost** với cấu hình thuật toán xây dựng cây dựa trên biểu đồ tần suất (`tree_method="hist"`). Cây quyết định phân chia nhánh dựa trên thứ tự ngưỡng giá trị (Value Thresholds) chứ không dựa trên khoảng cách Euclide, do đó không bị ảnh hưởng bởi tỷ lệ độ lớn của các đặc trưng. Việc không dùng Scaler giúp loại bỏ nguy cơ lệch phân phối (Data Leakage / Scaler Mismatch) giữa môi trường huấn luyện và cảm biến trực tiếp.

---

## 4. KẾT QUẢ KIỂM THỬ ĐƠN VỊ ĐỘC LẬP (UNIT TEST RESULTS)

Đã tiến hành chạy kịch bản kiểm thử độc lập [test_flow_features_unit.py](file:///d:/A/A_5chai/honey_pot/thesis_additional_evidence/test_flow_features_unit.py) trên 3 luồng mạng có cấu trúc toán học xác định trước:
1. **Flow 1 (TCP Simple)**: Luồng TCP 3 gói tin trao đổi HTTP giữa client và server (100 byte, 200 byte, 300 byte).
2. **Flow 2 (UDP DNS)**: Luồng UDP 2 gói tin truy vấn và phản hồi DNS cổng 53 (65 byte, 145 byte).
3. **Flow 3 (TCP Handshake & Teardown)**: Luồng TCP 5 gói tin mô phỏng bắt tay 3 bước SYN/SYN-ACK/ACK và đóng kết nối FIN/FIN-ACK cổng SSH 22.

Toàn bộ 72 phép đo đối chiếu giữa giá trị tính toán lý thuyết độc lập và giá trị sinh ra từ `FlowAccumulator.feature_map()` đều đạt kết quả **PASS** với sai số tuyệt đối $|Actual - Expected| < 10^{-5}$.

Dữ liệu kết quả chi tiết từng đặc trưng được lưu trữ tại tệp:  
[FEATURE_UNIT_TEST_RESULTS.csv](file:///d:/A/A_5chai/honey_pot/thesis_additional_evidence/FEATURE_UNIT_TEST_RESULTS.csv).
