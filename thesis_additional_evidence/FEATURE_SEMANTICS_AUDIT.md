# BÁO CÁO KIỂM TOÁN NGỮ NGHĨA 46 ĐẶC TRƯNG CICIoT2023 ↔ LIVE SENSOR
*(FEATURE_SEMANTICS_AUDIT.md)*

---

## 1. MỤC TIÊU VÀ NGUYÊN TẮC ĐỐI SOÁT NGỮ NGHĨA

Trong các hệ thống phát hiện xâm nhập mạng dựa trên Học máy (*Machine Learning-based NIDS*), một sai lầm phổ biến là ngộ nhận rằng việc các cột có **cùng tên gọi** đồng nghĩa với việc chúng có **cùng ngữ nghĩa toán học**. 

Báo cáo này tiến hành kiểm toán ngữ nghĩa (*Semantics Audit*) độc lập và chuyên sâu giữa:
1. **Pipeline huấn luyện CICIoT2023 (Part 01)**: Tiếp nhận các tệp CSV thô được trích xuất sẵn từ trước bởi nhóm tác giả Viện Nghiên cứu An ninh mạng Canada (*Canadian Institute for Cybersecurity - CIC*).
2. **Bộ trích xuất luồng thời gian thực (Part 05 - `ids_bridge/flow_features.py`)**: Tự động tích lũy và tính toán vector đặc trưng từ các gói tin thô bắt qua thư viện Npcap/Scapy trên Windows.

### Quy định nghiêm ngặt về phân loại mức độ tương thích (*Compatibility Level*):
Chỉ được sử dụng duy nhất một trong 4 nhãn chuẩn mực học thuật:
- **`DIRECT_MATCH`**: Công thức và ngữ nghĩa toán học trùng khớp trực tiếp 100% dựa trên quy chuẩn kỹ thuật mạng (RFC) và định nghĩa thuộc tính không thể nhầm lẫn.
- **`MATCH_AFTER_CONVERSION`**: Trùng khớp hoàn toàn sau khi đã thực hiện chuyển đổi đơn vị đo lường hoặc ép kiểu dữ liệu rõ ràng (ví dụ: chuyển từ giây sang microgiây, ép kiểu nhị phân sang số thực).
- **`APPROXIMATION`**: Công thức trong Live Sensor là công thức xấp xỉ hoặc thiết kế phỏng đoán kỹ thuật của nhóm phát triển đồ án (nhằm giải quyết các tình huống biên như chia cho 0, luồng một chiều, hoặc chặn tràn số).
- **`NOT_VERIFIED`**: Không thể xác minh chắc chắn công thức trích xuất gốc của CICIoT2023 do mã nguồn công cụ trích xuất ban đầu (*closed-source DPKT extractor*) của tác giả bài báo không được đính kèm trong kho mã nguồn hiện có.

---

## 2. BẢNG KIỂM TOÁN CHI TIẾT 46 ĐẶC TRƯNG (FEATURE-BY-FEATURE AUDIT)

| STT | Feature | Nguồn semantics / Công thức trong training (Part 01) | Công thức Live Sensor (`flow_features.py`) | Đơn vị | Chiều flow | Xử lý Zero / NaN / Inf | Thứ tự vector | Mức tương thích | Bằng chứng file & dòng |
| :---: | :--- | :--- | :--- | :---: | :---: | :--- | :---: | :---: | :--- |
| **1** | `flow_duration` | Thời gian tồn tại của flow trong tệp CSV | `max(last_seen - timestamps[0], 0.0)` | Giây ($s$) | Hai chiều | 1 gói $\rightarrow$ `0.0` | 0 | **APPROXIMATION** | [`flow_features.py:149`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L149) *(Phụ thuộc timeout đóng flow)* |
| **2** | `Header_Length` | Tổng độ dài tiêu đề gói tin | `header_total += max(len - payload, 0)` | Byte | Hai chiều | Không header $\rightarrow$ `0.0` | 1 | **DIRECT_MATCH** | [`flow_features.py:119`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L119) |
| **3** | `Protocol_Type` | Số hiệu giao thức mạng (IP protocol number) | `float(first.protocol_number)` (TCP=6, UDP=17, ICMP=1) | Không thứ nguyên | Chiều thuận | Khác $\rightarrow$ `0.0` | 2 | **DIRECT_MATCH** | [`flow_features.py:174`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L174) |
| **4** | `Duration` | Trong CSV gốc chứa giá trị trung bình TTL của các gói tin | `_mean(self.ttl_values)` | Hops / Count | Hai chiều | Không có TTL $\rightarrow$ `0.0` | 3 | **NOT_VERIFIED** | [`flow_features.py:175`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L175) *(Tài liệu CIC không giải thích lý do Duration chứa TTL)* |
| **5** | `Rate` | Tốc độ gói tin trung bình trên luồng | `min(N / max(duration, 1e-6), 8388608.0)` | Gói/s (pps) | Hai chiều | Chặn mẫu số $10^{-6}$, trần $2^{23}$ | 4 | **APPROXIMATION** | [`flow_features.py:152`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L152) *(Thêm epsilon và chặn trần)* |
| **6** | `Srate` | Tốc độ gói tin chiều đi (Source rate) | `min(N_fwd / max(duration, 1e-6), 8388608.0)` | Gói/s (pps) | Chiều thuận | Chặn mẫu số $10^{-6}$, trần $2^{23}$ | 5 | **APPROXIMATION** | [`flow_features.py:153`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L153) |
| **7** | `Drate` | Tốc độ gói tin chiều về (Destination rate) | `min(N_rev / max(duration, 1e-6), 8388608.0)` | Gói/s (pps) | Chiều nghịch | Không có gói về $\rightarrow$ `0.0` | 6 | **APPROXIMATION** | [`flow_features.py:154`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L154) |
| **8** | `fin_flag_number` | Cờ FIN có xuất hiện trong luồng | `float(flags["F"] > 0)` | Nhị phân | Hai chiều | Không có $\rightarrow$ `0.0` | 7 | **MATCH_AFTER_CONVERSION** | [`flow_features.py:179`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L179) *(bool sang float)* |
| **9** | `syn_flag_number` | Cờ SYN có xuất hiện trong luồng | `float(flags["S"] > 0)` | Nhị phân | Hai chiều | Không có $\rightarrow$ `0.0` | 8 | **MATCH_AFTER_CONVERSION** | [`flow_features.py:180`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L180) |
| **10** | `rst_flag_number` | Cờ RST có xuất hiện trong luồng | `float(flags["R"] > 0)` | Nhị phân | Hai chiều | Không có $\rightarrow$ `0.0` | 9 | **MATCH_AFTER_CONVERSION** | [`flow_features.py:181`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L181) |
| **11** | `psh_flag_number` | Cờ PSH có xuất hiện trong luồng | `float(flags["P"] > 0)` | Nhị phân | Hai chiều | Không có $\rightarrow$ `0.0` | 10 | **MATCH_AFTER_CONVERSION** | [`flow_features.py:182`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L182) |
| **12** | `ack_flag_number` | Cờ ACK có xuất hiện trong luồng | `float(flags["A"] > 0)` | Nhị phân | Hai chiều | Không có $\rightarrow$ `0.0` | 11 | **MATCH_AFTER_CONVERSION** | [`flow_features.py:183`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L183) |
| **13** | `ece_flag_number` | Cờ ECE có xuất hiện trong luồng | `float(flags["E"] > 0)` | Nhị phân | Hai chiều | Không có $\rightarrow$ `0.0` | 12 | **MATCH_AFTER_CONVERSION** | [`flow_features.py:184`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L184) |
| **14** | `cwr_flag_number` | Cờ CWR có xuất hiện trong luồng | `float(flags["C"] > 0)` | Nhị phân | Hai chiều | Không có $\rightarrow$ `0.0` | 13 | **MATCH_AFTER_CONVERSION** | [`flow_features.py:185`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L185) |
| **15** | `ack_count` | Số lượng cờ ACK tích lũy | `float(flags["A"])` | Đếm | Hai chiều | Mặc định `0.0` | 14 | **DIRECT_MATCH** | [`flow_features.py:186`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L186) |
| **16** | `syn_count` | Số lượng cờ SYN tích lũy | `float(flags["S"])` | Đếm | Hai chiều | Mặc định `0.0` | 15 | **DIRECT_MATCH** | [`flow_features.py:187`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L187) |
| **17** | `fin_count` | Số lượng cờ FIN tích lũy | `float(flags["F"])` | Đếm | Hai chiều | Mặc định `0.0` | 16 | **DIRECT_MATCH** | [`flow_features.py:188`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L188) |
| **18** | `urg_count` | Số lượng cờ URG tích lũy | `float(flags["U"])` | Đếm | Hai chiều | Mặc định `0.0` | 17 | **DIRECT_MATCH** | [`flow_features.py:189`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L189) |
| **19** | `rst_count` | Số lượng cờ RST tích lũy | `float(flags["R"])` | Đếm | Hai chiều | Mặc định `0.0` | 18 | **DIRECT_MATCH** | [`flow_features.py:190`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L190) |
| **20** | `HTTP` | Cờ dịch vụ HTTP (cổng 80, 8080, 8000, 8888) | `float("HTTP" in self.services)` | Nhị phân | Hai chiều | Không khớp $\rightarrow$ `0.0` | 19 | **DIRECT_MATCH** | [`flow_features.py:191`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L191) |
| **21** | `HTTPS` | Cờ dịch vụ HTTPS (cổng 443, 8443) | `float("HTTPS" in self.services)` | Nhị phân | Hai chiều | Không khớp $\rightarrow$ `0.0` | 20 | **DIRECT_MATCH** | [`flow_features.py:192`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L192) |
| **22** | `DNS` | Cờ dịch vụ DNS (cổng 53) | `float("DNS" in self.services)` | Nhị phân | Hai chiều | Không khớp $\rightarrow$ `0.0` | 21 | **DIRECT_MATCH** | [`flow_features.py:193`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L193) |
| **23** | `Telnet` | Cờ dịch vụ Telnet (cổng 23) | `float("Telnet" in self.services)` | Nhị phân | Hai chiều | Không khớp $\rightarrow$ `0.0` | 22 | **DIRECT_MATCH** | [`flow_features.py:194`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L194) |
| **24** | `SMTP` | Cờ dịch vụ SMTP (cổng 25, 465, 587) | `float("SMTP" in self.services)` | Nhị phân | Hai chiều | Không khớp $\rightarrow$ `0.0` | 23 | **DIRECT_MATCH** | [`flow_features.py:195`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L195) |
| **25** | `SSH` | Cờ dịch vụ SSH (cổng 22, 2222) | `float("SSH" in self.services)` | Nhị phân | Hai chiều | Không khớp $\rightarrow$ `0.0` | 24 | **DIRECT_MATCH** | [`flow_features.py:196`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L196) |
| **26** | `IRC` | Cờ dịch vụ IRC (cổng 194, 6660-6669) | `float("IRC" in self.services)` | Nhị phân | Hai chiều | Không khớp $\rightarrow$ `0.0` | 25 | **DIRECT_MATCH** | [`flow_features.py:197`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L197) |
| **27** | `TCP` | Giao thức truyền vận TCP | `float(protocol == "TCP")` | Nhị phân | Hai chiều | Không khớp $\rightarrow$ `0.0` | 26 | **DIRECT_MATCH** | [`flow_features.py:198`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L198) |
| **28** | `UDP` | Giao thức truyền vận UDP | `float(protocol == "UDP")` | Nhị phân | Hai chiều | Không khớp $\rightarrow$ `0.0` | 27 | **DIRECT_MATCH** | [`flow_features.py:199`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L199) |
| **29** | `DHCP` | Cờ dịch vụ DHCP (cổng 67, 68) | `float("DHCP" in self.services)` | Nhị phân | Hai chiều | Không khớp $\rightarrow$ `0.0` | 28 | **DIRECT_MATCH** | [`flow_features.py:200`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L200) |
| **30** | `ARP` | Giao thức phân giải địa chỉ ARP | `float(protocol == "ARP")` | Nhị phân | Hai chiều | Không khớp $\rightarrow$ `0.0` | 29 | **DIRECT_MATCH** | [`flow_features.py:201`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L201) |
| **31** | `ICMP` | Giao thức thông điệp ICMP/ICMPv6 | `float(proto in {"ICMP","ICMPV6"})` | Nhị phân | Hai chiều | Không khớp $\rightarrow$ `0.0` | 30 | **DIRECT_MATCH** | [`flow_features.py:202`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L202) |
| **32** | `IPv` | Gói tin thuộc họ giao thức IP | `float(first.is_ipv)` | Nhị phân | Chiều thuận | Không phải IP $\rightarrow$ `0.0` | 31 | **DIRECT_MATCH** | [`flow_features.py:203`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L203) |
| **33** | `LLC` | Khung Logical Link Control | `float(first.is_llc)` | Nhị phân | Chiều thuận | Luôn gán `1.0` trên Ethernet | 32 | **DIRECT_MATCH** | [`flow_features.py:204`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L204) |
| **34** | `Tot_sum` | Tổng độ dài toàn bộ gói tin | `float(sum(packet_lengths))` | Byte | Hai chiều | Mặc định `0.0` | 33 | **DIRECT_MATCH** | [`flow_features.py:205`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L205) |
| **35** | `Min` | Độ dài gói tin nhỏ nhất | `min(packet_lengths, default=0.0)` | Byte | Hai chiều | Luồng rỗng $\rightarrow$ `0.0` | 34 | **DIRECT_MATCH** | [`flow_features.py:206`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L206) |
| **36** | `Max` | Độ dài gói tin lớn nhất | `max(packet_lengths, default=0.0)` | Byte | Hai chiều | Luồng rỗng $\rightarrow$ `0.0` | 35 | **DIRECT_MATCH** | [`flow_features.py:207`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L207) |
| **37** | `AVG` | Độ dài gói tin trung bình | `_mean(packet_lengths)` | Byte | Hai chiều | Luồng rỗng $\rightarrow$ `0.0` | 36 | **DIRECT_MATCH** | [`flow_features.py:208`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L208) |
| **38** | `Std` | Độ lệch chuẩn kích thước gói tin | `_population_std(packet_lengths)` | Byte | Hai chiều | $\le 1$ gói $\rightarrow$ `0.0` | 37 | **DIRECT_MATCH** | [`flow_features.py:209`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L209) |
| **39** | `Tot_size` | Trong CSV gốc có phân bố số liệu trùng khớp với giá trị trung bình | `average` (gán bằng `AVG`) | Byte/gói | Hai chiều | Luồng rỗng $\rightarrow$ `0.0` | 38 | **NOT_VERIFIED** | [`flow_features.py:211`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L211) *(Comment: "behaves as mean observed packet size")* |
| **40** | `IAT` | Khoảng cách thời gian trung bình giữa 2 gói | `_mean(inter_arrivals)` | Microgiây ($\mu s$) | Hai chiều | 1 gói $\rightarrow$ `0.0` | 39 | **MATCH_AFTER_CONVERSION** | [`flow_features.py:212`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L212) *(Nhân $10^6$ từ giây)* |
| **41** | `Number` | Tổng số gói tin quan sát | `float(packet_count)` | Đếm | Hai chiều | Mặc định `0.0` | 40 | **DIRECT_MATCH** | [`flow_features.py:213`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L213) |
| **42** | `Magnitue` | Cột phái sinh trong CICIoT2023 | `math.sqrt(max(average + average, 0.0))` | $\sqrt{\text{Byte}}$ | Hai chiều | Luồng rỗng $\rightarrow$ `0.0` | 41 | **APPROXIMATION** | [`flow_features.py:214`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L214) *(Công thức $\sqrt{2\mu}$ do đồ án tự tính)* |
| **43** | `Radius` | Cột phái sinh trong CICIoT2023 | `math.sqrt(2.0) * deviation` | Byte | Hai chiều | $\le 1$ gói $\rightarrow$ `0.0` | 42 | **APPROXIMATION** | [`flow_features.py:215`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L215) *(Công thức $\sqrt{2}\sigma$ do đồ án tự tính)* |
| **44** | `Covariance` | Hiệp phương sai trong CICIoT2023 | `_covariance(lengths[1:], iat)` | Byte $\cdot \mu s$ | Hai chiều | Cặp $< 2$ $\rightarrow$ `0.0` | 43 | **APPROXIMATION** | [`flow_features.py:216`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L216) *(Phỏng đoán cặp độ dài & IAT)* |
| **45** | `Variance` | Hệ số biến thiên bình phương | `min((Std / AVG)**2, 1.0) if AVG>0 else 0` | Không thứ nguyên | Hai chiều | `AVG==0` $\rightarrow$ `0.0` | 44 | **APPROXIMATION** | [`flow_features.py:217`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L217) *(Chặn trần 1.0)* |
| **46** | `Weight` | Trọng số luồng kết hợp | `float(N * max(N_fwd, N_rev))` | Không thứ nguyên | Hai chiều | Mặc định `0.0` | 45 | **APPROXIMATION** | [`flow_features.py:219`](file:///d:/A/A_5chai/honey_pot/part_05_IDS_ML_DETECTION/ids_bridge/flow_features.py#L219) *(Tự thiết kế để tránh 0 trong Flood)* |

---

## 3. PHÂN TÍCH SÂU VỀ CÁC ĐẶC TRƯNG THEN CHỐT

### 3.1. Nhóm đặc trưng Tốc độ và Thời gian (`flow_duration`, `Rate`, `Srate`, `Drate`, `IAT`)
- **Đơn vị thời gian**: `flow_duration` được tính bằng **giây** ($s$), trong khi `IAT` (*Inter-Arrival Time*) được tính bằng **microgiây** ($\mu s$). Live Sensor thực hiện nhân $1.000.000,0$ để đồng bộ thang đo.
- **Xử lý Zero Division**: Khi luồng chỉ có 1 gói tin hoặc các gói tin đến cùng một vi giây, `duration` có thể bằng `0.0`. Live Sensor áp dụng cơ chế phòng thủ: `safe_duration = max(duration, 1e-6)` và chặn trần ở giá trị $8.388.608,0$ ($2^{23}$ gói/giây). Đây là một thiết kế xấp xỉ (*APPROXIMATION*) có chủ ý nhằm tránh phát sinh ngoại lệ `ZeroDivisionError` và tránh sinh ra số vô hạn `Inf` làm gãy mô hình XGBoost.

### 3.2. Cặp đặc trưng gây tranh cãi: `Duration` và `Tot_size`
- **`Duration`**: Trong tập dữ liệu CICIoT2023 gốc, cột mang tên `Duration` không chứa thời gian luồng mà thực chất chứa giá trị **TTL trung bình** của các gói tin (phần lớn dao động quanh 64.0 hoặc 128.0). Trong `flow_features.py` (dòng 175), Live Sensor gán `Duration = _mean(self.ttl_values)`. Vì tác giả bài báo CICIoT2023 không công bố tài liệu chính thức giải thích sự nhầm lẫn này, cột này bắt buộc phải đánh dấu là **`NOT_VERIFIED`**.
- **`Tot_size`**: Trong khi `Tot_sum` là tổng kích thước gói tin, cột `Tot_size` trong tập CSV gốc có phân bố số học hoàn toàn trùng với `AVG` (kích thước gói trung bình). Chú thích tại dòng 210 của `flow_features.py` ghi nhận: *"CICIoT2023's Tot size behaves as the mean observed packet size"*. Do đó, cảm biến gán `Tot_size = average`. Mức tương thích chuẩn mực là **`NOT_VERIFIED`** do phụ thuộc vào hành vi quan sát số liệu thay vì đặc tả công thức chính thức.

### 3.3. Nhóm chỉ số hình học và thống kê: `Magnitue`, `Radius`, `Covariance`, `Variance`, `Weight`
- Tác giả CICIoT2023 đưa vào các chỉ số phân tích hình học nhưng không công bố công thức triển khai mã nguồn cụ thể.
- Nhóm phát triển đồ án đã tái hiện lại bằng các công thức phỏng đoán:
  + `Magnitue` = $\sqrt{2 \times \mu}$ (dòng 214).
  + `Radius` = $\sqrt{2} \times \sigma$ (dòng 215).
  + `Covariance` = Hiệp phương sai mẫu giữa dãy độ dài gói tin và dãy IAT (dòng 216).
  + `Variance` = $(\sigma / \mu)^2$, chặn trần 1.0 (dòng 217).
  + `Weight` = $N \times \max(N_{\text{fwd}}, N_{\text{rev}})$ (dòng 219, chú thích rõ: *"Preserve information for one-way floods instead of returning zero"*).
- Tất cả 5 đặc trưng này bắt buộc phải được gắn nhãn **`APPROXIMATION`**.

---

## 4. Ý NGHĨA KHOA HỌC CỦA KẾT QUẢ 72/72 KIỂM THỬ ĐƠN VỊ (UNIT TEST)

Trong đợt thử nghiệm độc lập với mã nguồn [`test_flow_features_unit.py`](file:///d:/A/A_5chai/honey_pot/thesis_additional_evidence/test_flow_features_unit.py), toàn bộ 72 phép kiểm tra trên 3 luồng mạng (TCP Simple, UDP DNS, TCP Handshake/Teardown) đều đạt kết quả **PASS** tuyệt đối (sai số $< 10^{-5}$).

> [!IMPORTANT]
> **Hạn chế và Giới hạn chứng minh của kết quả Unit Test:**
> 1. **Những gì bộ kiểm thử 72/72 ĐÃ CHỨNG MINH ĐƯỢC**:
>    - Chứng minh đối tượng `FlowAccumulator` và hàm `feature_map()` trong `flow_features.py` đã thực thi **hoàn toàn chính xác, nhất quán và không có lỗi số học** theo đúng các công thức nội bộ mà mã nguồn đồ án đã định nghĩa.
>    - Chứng minh vector xuất ra có đúng 46 phần tử, đúng thứ tự quy định trong `manifest.json`, không bị chứa `NaN`, `Inf` hoặc giá trị âm bất hợp lệ.
> 2. **Những gì bộ kiểm thử 72/72 KHÔNG THỂ CHỨNG MINH ĐƯỢC**:
>    - **Không chứng minh được** rằng công thức nội bộ trong `flow_features.py` trùng khớp 100% với công thức trích xuất ban đầu của các tác giả bài báo CICIoT2023.
>    - Lý do: Bộ trích xuất dữ liệu gốc của CICIoT2023 không được công bố công khai mã nguồn (*closed-source*). Bất kỳ khẳng định nào cho rằng Live Sensor khớp 100% về mặt toán học với công cụ gốc của CICIoT2023 là **thiếu căn cứ khoa học**.

---

## 5. KẾT LUẬN VÀ KIẾN NGHỊ CHO LUẬN VĂN
1. **Tổng hợp 46 đặc trưng**:
   - `DIRECT_MATCH`: 27 đặc trưng (chiếm 58,7%).
   - `MATCH_AFTER_CONVERSION`: 8 đặc trưng (chiếm 17,4%).
   - `APPROXIMATION`: 9 đặc trưng (chiếm 19,6%).
   - `NOT_VERIFIED`: 2 đặc trưng (`Duration`, `Tot_size` - chiếm 4,3%).
2. **Kiến nghị cập nhật luận văn**:
   - Thay thế các khẳng định mang tính tuyệt đối hóa (*"Hệ thống trích xuất hoàn toàn tương thích 100% với CICIoT2023"*) bằng nhận định chuẩn mực: *"Hệ thống đã chuẩn hóa và tái lập 46 đặc trưng của CICIoT2023 thời gian thực; trong đó 35 đặc trưng đạt độ khớp trực tiếp và chuyển đổi chuẩn, 9 đặc trưng sử dụng công thức xấp xỉ an toàn số học, và 2 đặc trưng được mô phỏng theo hành vi số liệu thực nghiệm"*.
