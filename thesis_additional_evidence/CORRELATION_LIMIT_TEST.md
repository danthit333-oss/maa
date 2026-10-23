# BÁO CÁO KIỂM CHỨNG THỰC NGHIỆM: GIỚI HẠN 200 EVENT VÀ CHIA SẺ IP TRONG CORRELATION ENGINE

## 1. TỔNG QUAN VÀ MỤC ĐÍCH
Báo cáo này ghi lại kết quả kiểm chứng thực nghiệm độc lập về hai giới hạn cốt lõi của Correlation Engine trong `part_06_SIEM_ALERTING`:
1. **Thử nghiệm F1**: Hành vi khi số lượng sự kiện vượt quá giới hạn phân trang 200 event (`limit=200`) của API Part 3.
2. **Thử nghiệm F2**: Hành vi khi nhiều kẻ tấn công hoặc người dùng độc lập (khác actor) dùng chung một địa chỉ IP nguồn (`source_ip`) đứng sau proxy/NAT.

---

## 2. THỬ NGHIỆM F1: GIỚI HẠN 200 EVENT TRONG MỘT CHU KỲ CORRELATION

### 2.1. Thiết kế kịch bản
- **Quy tắc kiểm thử**: Rule `upload_then_command` (ID: `upload_then_command`, loại `sequence`, yêu cầu chuỗi: `unrestricted_file_upload` -> `command_injection` trong cửa sổ thời gian 900 giây).
- **Địa chỉ IP nguồn kiểm thử**: `192.168.100.50`.
- **Dữ liệu thực nghiệm**:
  + **Event 1** (ID: `evt-f1-001-upload`): Lỗ hổng `unrestricted_file_upload` lúc $T_0$.
  + **205 filler events**: Các sự kiện duyệt web thông thường (`event_type=request`) từ các địa chỉ IP khác nhau phát sinh liên tục trong khoảng $T_0$ đến $T_0 + 102$ giây.
  + **Event 2** (ID: `evt-f1-207-cmd`): Lỗ hổng `command_injection` lúc $T_0 + 120$ giây (hoàn toàn nằm trong cửa sổ cho phép 900 giây).
  + **Tổng số sự kiện thực tế trong hệ thống**: **207 events**.

### 2.2. Kết quả quan sát thực nghiệm
| Trường hợp | Số event nạp vào Engine | Event 1 có mặt? | Event 2 có mặt? | Số cảnh báo sinh ra | Cảnh báo `upload_then_command` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Không giới hạn (Toàn bộ DB)** | 207 | Có | Có | 1 | **PHÁT HIỆN THÀNH CÔNG** |
| **Thực tế qua API (`limit=200`)** | 200 | **KHÔNG (Bị đẩy ra ngoài)** | Có | 0 | **BỊ BỎ SÓT (FALSE NEGATIVE)** |

### 2.3. Nguyên nhân kỹ thuật trong Source Code
1. Trong `part_06_SIEM_ALERTING/siem/io.py` (dòng 9–16):
   ```python
   def get_part3_events(api_url: str, api_key: str, since: str | None = None) -> list[dict]:
       suffix = '?limit=200'
       ...
   ```
2. Hàm `get_part3_events` truy vấn endpoint `/api/v1/events` cố định với tham số `limit=200`. Do backend trả về các sự kiện mới nhất xếp theo `observed_at DESC`, nên khi có trên 200 sự kiện mới đổ về giữa chu kỳ hoặc đan xen, sự kiện mở đầu (Event 1) bị đẩy ra khỏi trang 1.
3. Correlation Engine là hàm `correlate(events, rules)` không có bộ nhớ đệm trạng thái giữa các lần chạy (stateless in-memory). Do không nạp được Event 1, con trỏ chuỗi (`cursor == 0`) không thể tiến lên bước 2 (`cursor == len(sequence)`), dẫn đến việc bỏ sót cảnh báo chuỗi nguy hiểm.

---

## 3. THỬ NGHIỆM F2: NHIỀU ACTOR DÙNG CHUNG SOURCE_IP (SHARED IP / NAT)

### 3.1. Thiết kế kịch bản
- **Địa chỉ IP dùng chung**: `192.168.200.77` (Mô phỏng 2 thực thể độc lập cùng truy cập qua mạng công ty / quán cafe / Tor exit node).
- **Actor 1** (Script Kiddie / Scanner): Chạy công cụ tự động, upload webshell `backdoor.php` (`User-Agent: Actor-1-SqlmapScanner/1.0`). Sau đó ngắt kết nối.
- **Actor 2** (Pentester / Regular user): Hoàn toàn không liên quan đến Actor 1, 20 giây sau truy cập trang chẩn đoán và thử lệnh `cat /etc/issue` (`User-Agent: Actor-2-FirefoxBrowser/120.0`).

### 3.2. Kết quả quan sát thực nghiệm
- **Số lượng cảnh báo sinh ra**: 1 cảnh báo.
- **Cảnh báo kích hoạt**: `rule_id`: **`upload_then_command`** (Tiêu đề: *Tải tệp lên rồi thử nhập lệnh*).
- **Hiện tượng gộp nhầm (Attribution Merging / Session Conflation)**: **True** (Đã gộp hai hành vi riêng biệt của 2 actor thành một chuỗi tấn công có chủ đích).

### 3.3. Nguyên nhân kỹ thuật trong Source Code
Trong `part_06_SIEM_ALERTING/siem/correlation.py` (dòng 46–52):
```python
def _group_by_source(events: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        groups[str(event.get('source_ip', 'unknown'))].append(event)
    for values in groups.values():
        values.sort(key=lambda item: parsed_time(item['observed_at']))
    return groups
```
- Khóa gom nhóm duy nhất của engine là `source_ip` (`defaultdict(list)` theo `event.get('source_ip')`).
- Engine không kết hợp thêm các trường ngữ cảnh khác như `user_agent`, session token, JA3 fingerprint hay TLS metadata để tách biệt phiên (session tracking).
- Do đó, mọi hành vi từ cùng một IP công cộng đều bị xếp chung vào một dòng thời gian, dẫn đến việc ngộ nhận tương quan giữa các tác nhân độc lập.

---

## 4. TỔNG KẾT VÀ BÀI HỌC CHO KHÓA LUẬN
1. **Hạn chế của giới hạn fetch 200 event (F1)**: Cần bổ sung cơ chế con trỏ thời gian đệ quy (`since=<last_timestamp>` hoặc cursor-based pagination) để quét cạn tất cả sự kiện trong cửa sổ phân tích thay vì chỉ đọc 1 trang 200 sự kiện cố định.
2. **Hạn chế của gom nhóm đơn biến theo IP (F2)**: Cần nâng cấp khóa định danh thực thể (`entity_key = hash(source_ip + user_agent + session_id)`) nhằm giảm thiểu dương tính giả khi phân tích tương quan trong môi trường mạng NAT hiện đại.