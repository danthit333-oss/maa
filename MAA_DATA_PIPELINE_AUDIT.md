# BÁO CÁO KIỂM TOÁN VÀ ĐÁNH GIÁ THỰC TẾ HỆ THỐNG DỮ LIỆU VÀ TƯƠNG QUAN SỰ KIỆN MAA (CP21)

**Dự án:** Hệ thống Giám sát An ninh Mạng Đa Tác tử (MAA - *Multi-Agent Architecture*)  
**Phạm vi kiểm toán:**
- **Part 02:** Web Honeypot (*Mồi bẫy web*) và Web Forwarder (*Trình chuyển tiếp nhật ký web*).
- **Part 03:** Ingest API (*Giao diện lập trình tiếp nhận sự kiện*), PostgreSQL 17 và Redis 7.4.
- **Part 06:** SIEM, Correlation Engine (*Bộ máy tương quan sự kiện*) và hệ thống cảnh báo.
**Git Commit SHA:** `1000533e24907079afeb8ac2463ea31f70231264` (Nhánh: `main`)  
**Thời gian kiểm toán:** 2026-11-05 00:24:44 UTC  
**Nguyên tắc khoa học:** Đánh giá khách quan dựa trên mã nguồn thực tế và kết quả kiểm thử môi trường lab độc lập; phân loại minh bạch 4 mức trạng thái: **`VERIFIED`** (*Đã xác minh thực tế*), **`PARTIALLY VERIFIED`** (*Xác minh một phần kèm điều kiện*), **`NOT VERIFIED`** (*Chưa có bằng chứng xác minh*), và **`NOT DEPLOYED`** (*Chưa triển khai trong runtime*).

---

## 1. BẢNG TỔNG HỢP TRẠNG THÁI KIỂM KÊ VÀ ĐỐI CHIẾU GÓP Ý GIÁO VIÊN (`verification_checklist.csv`)

| Hạng mục kiểm toán | Thành phần | Trạng thái | Bằng chứng sơ cấp | Tóm tắt kết luận kỹ thuật |
| :--- | :---: | :---: | :--- | :--- |
| **1. Web Forwarder Cursor Persistence** | Part 02 / 03 | **`PARTIALLY VERIFIED`** | `03_FORWARDER_TESTS/forwarder_cursor_test.json` | Forwarder đọc đúng dữ liệu SQLite, nhưng con trỏ `cursor_time` và `cursor_id` chỉ lưu trong biến RAM. Khởi động lại container làm mất con trỏ, gây đọc lại từ đầu. |
| **2. Ingest API Idempotency (Same Payload)** | Part 03 | **`VERIFIED`** | `04_IDEMPOTENCY_TESTS/duplicate_same_payload.json` | Ràng buộc duy nhất `UniqueConstraint(sensor_id, source_event_id)` chặn trùng thành công khi gửi lặp nguyên bản; trả về `duplicates=1`. |
| **3. Ingest API Conflict Handling** | Part 03 | **`NOT VERIFIED`** | `04_IDEMPOTENCY_TESTS/duplicate_changed_payload.json` | Khi gửi lại cùng ID nhưng đổi payload, API chỉ kiểm tra ID và lặng lẽ bỏ qua payload mới; không phát hiện xung đột dữ liệu hay trả lỗi 409 Conflict. |
| **4. Correlation Engine Runtime** | Part 06 | **`NOT DEPLOYED`** | `02_RUNTIME/service_status.txt` | Service `correlation` có cấu hình trong `compose.yaml` (profile `siem`) nhưng không chạy trong stack Docker đang vận hành. |
| **5. Giới hạn 200 sự kiện & Mất cảnh báo** | Part 06 | **`VERIFIED`** | `05_CORRELATION_TESTS/correlation_207_events.json` | Hàm `get_part3_events()` giới hạn cứng `limit=200`, không phân trang, không watermark. Trong thử nghiệm 207 sự kiện, Event 1 bị trôi ra ngoài cửa sổ đọc khiến luật chuỗi không phát hiện được. |
| **6. Phân biệt phiên qua NAT/Proxy (`session_id`)** | Part 02 / 06 | **`NOT VERIFIED`** | `06_SESSION_NAT_TESTS/shared_ip_different_session.json` | Web Honeypot không có trường `session_id`; Correlation Engine chỉ gom theo `source_ip`. Hệ thống gộp nhầm 2 tác tử khác nhau cùng IP thành một chuỗi tấn công. |
| **7. Kiểm thử tải ngâm dài hạn (Soak Test)** | Part 03 | **`NOT VERIFIED`** | `07_PERFORMANCE/load_test_results.json` | Chỉ có các bài unit test chức năng; chưa có nhật ký kiểm thử soak test dài hạn đa giờ/đa ngày trong repository. |

---

## 2. KIẾN TRÚC THỰC TẾ VÀ LUỒNG SỰ KIỆN TỪ HONEYPOT ĐẾN POSTGRESQL

```
+------------------------+      +--------------------------+      +---------------------------+
|      Part 02 Web       |      |     Part 02 Forwarder    |      |       Part 03 API         |
|      Honeypot          | ---> | (scripts/forward_part2)  | ---> |   (FastAPI Ingest API)    |
| (SQLite: events table) |      | (In-memory cursor: RAM)  |      |  POST /api/v1/events      |
+------------------------+      +--------------------------+      +---------------------------+
                                                                                |
                                                                                v
                                                                  +---------------------------+
                                                                  |   PostgreSQL 17 Database  |
                                                                  |  (public.events table)    |
                                                                  | Unique(sensor, source_id) |
                                                                  +---------------------------+
```

1. **Ghi nhận sự kiện tại Honeypot:**
   Web Honeypot tiếp nhận yêu cầu, phân tích chữ ký mồi và lưu vào tệp SQLite cục bộ tại `/app/runtime/honeypot.sqlite3`. Mỗi sự kiện được cấp một khóa chính ngẫu nhiên UUIDv4 làm trường `id`.
2. **Chuyển tiếp qua Forwarder:**
   Container `part2-forwarder` định kỳ mỗi 2 giây truy vấn bảng `events` qua câu lệnh `SELECT * FROM events WHERE created_at > ? OR (created_at = ? AND id > ?) ORDER BY created_at, id LIMIT 200`. Dữ liệu được đóng gói gửi qua HTTP POST tới Ingest API.
3. **Tiếp nhận và chống trùng tại Ingest API:**
   Ingest API kiểm tra khóa `X-API-Key`, đối chiếu khóa duy nhất `(sensor_id, source_event_id)` trong PostgreSQL. Nếu chưa có, bản ghi được chèn vào DB kèm mã băm `event_sha256`. Nếu đã tồn tại, tăng biến đếm `duplicates` và bỏ qua.

---

## 3. CƠ CHẾ WEB FORWARDER VÀ PHỤC HỒI SAU LỖI

### 3.1. Hạn chế về con trỏ không bền vững (`Non-persistent Cursor`)
- Mã nguồn tại `part_03_API_LOGGING/scripts/forward_part2.py`:
  + Biến `cursor_time = ""` và `cursor_id = ""` chỉ được cấp phát trên bộ nhớ RAM của tiến trình Python.
  + Không có logic ghi con trỏ này xuống tệp hoặc bảng trạng thái.
- **Hệ quả khi khởi động lại:** Khi container `part2-forwarder` khởi động lại (do bảo trì, crash hoặc host reboot), con trỏ quay về `""`. Forwarder thực hiện quét lại từ đầu toàn bộ tệp SQLite và gửi lại toàn bộ dữ liệu lịch sử đến Part 03 API. Toàn bộ tính ổn định phụ thuộc vào cơ chế khử trùng lặp của Part 03.

### 3.2. Cơ chế phục hồi khi mất kết nối API
- Script Python không có cơ chế `retry` hoặc hàng đợi đệm (*buffer queue*). Khi API Part 3 không thể truy cập, script ném `RuntimeError` và thoát.
- Việc phục hồi phụ thuộc hoàn toàn vào cấu hình Docker `restart: unless-stopped` của Docker daemon.

---

## 4. CƠ CHẾ LƯU TRỮ VÀ TÍNH BẤT BIẾN KHI GỬI LẶP (`IDEMPOTENCY`)

### 4.1. Khử trùng lặp khi gửi lặp nguyên bản (TEST 1 & TEST 2)
- Khi nhận sự kiện với ID `E001` và Payload `P1`, Ingest API kiểm tra thấy chưa có trong bảng `public.events` nên thực hiện `session.add(row)` và commit. Phản hồi `201 Created` (`accepted=1, duplicates=0`).
- Khi nhận lại cùng ID `E001` và Payload `P1`, câu truy vấn `SELECT` trả về bản ghi cũ, API trả về `accepted=0, duplicates=1` và không tạo bản ghi mới. Ràng buộc toàn vẹn cơ sở dữ liệu được bảo vệ.

### 4.2. Lỗ hổng không phát hiện xung đột dữ liệu (TEST 3)
- Khi gửi lại ID `E001` nhưng thay đổi payload thành `P2` (hoặc loại tấn công khác):
  + Hàm `ingest_event()` trong `app/services.py` chỉ kiểm tra:
    ```python
    existing = session.scalar(select(Event).where(Event.sensor_id == sensor_id, Event.source_event_id == incoming.source_event_id))
    if existing is not None:
        return existing, False
    ```
  + API **không so sánh `event_sha256`** của payload mới với payload đang lưu trong DB.
  + API lặng lẽ bỏ qua `P2`, trả về `accepted=0, duplicates=1` như một sự kiện trùng lặp thông thường.
  + Trong cơ sở dữ liệu, payload vẫn là `P1`. Không có cảnh báo lỗi hoặc xung đột dữ liệu nào được phát hiện.

---

## 5. CƠ CHẾ CORRELATION ENGINE VÀ THỰC NGHIỆM 207 SỰ KIỆN

### 5.1. Cơ chế hoạt động của Correlation Engine
- Service `correlation` được viết tại `part_06_SIEM_ALERTING/siem/run.py` và `siem/correlation.py`.
- **Phương thức lấy dữ liệu:** Gọi HTTP `GET http://part3-api:8090/api/v1/events?limit=200` theo chu kỳ 30 giây.
- **Hạn chế kỹ thuật trọng yếu:**
  1. Giới hạn cố định 200 bản ghi mới nhất (`observed_at DESC`).
  2. Không có phân trang (`offset` không được sử dụng).
  3. Không có con trỏ thời gian (*watermark* / `since`).
  4. Không lưu trữ trạng thái trung gian giữa các lần chạy (phi trạng thái - *stateless*).

### 5.2. Kết quả thực nghiệm 207 sự kiện
Kịch bản:
- $T_0$: Event 1 mang nhãn `unrestricted_file_upload`.
- $T_1 .. T_205$: 205 sự kiện `benign_request` (yêu cầu web bình thường).
- $T_206$: Event 207 mang nhãn `command_injection` (nằm trong cửa sổ 900s của Event 1).

**Diễn biến thực tế:**
1. Engine thực hiện gọi API lấy 200 sự kiện mới nhất. Danh sách trả về chỉ chứa từ Event 207 lùi về đến Event 8.
2. Event 1 (Upload) nằm ở vị trí thứ 207 nên bị loại khỏi danh sách đọc.
3. Khi đối chiếu quy tắc chuỗi `upload_then_command`: Do không tìm thấy bước tiền đề `unrestricted_file_upload`, con trỏ chuỗi không tăng.
4. **Hệ thống hoàn toàn KHÔNG SINH CẢNH BÁO `upload_then_command`!**
5. Chuỗi tấn công nghiêm trọng bị bỏ sót hoàn toàn do cửa sổ đọc bị các sự kiện nền làm tràn.

---

## 6. KẾT QUẢ KIỂM THỬ NAT/PROXY VÀ KHÔNG GIAN ĐỊNH DANH PHIÊN (`SESSION`)

### 6.1. Thiếu hụt định danh phiên ở cấp độ cảm biến
- Trong bảng `events` của Web Honeypot (`part_02_WEB_HONEYPOT/honeypot/db.py`), trường duy nhất đại diện cho nguồn là `source_ip` và `forwarded_for`. Trường `request_id` sinh mới cho mỗi yêu cầu đơn lẻ. **Không có trường `session_id`**.
- Tại Correlation Engine (`part_06_SIEM_ALERTING/siem/correlation.py#L47`), việc phân nhóm chỉ căn cứ trên:
  ```python
  groups[str(event.get("source_ip", "unknown"))].append(event)
  ```

### 6.2. Kết quả kiểm thử hai tác tử cùng địa chỉ IP (TEST A)
- Khi hai kẻ tấn công khác nhau cùng truy cập qua một cổng NAT/Proxy công cộng (cùng `source_ip` nhưng mang hai `session_id` khác nhau):
  + Actor A thực hiện upload tệp.
  + Actor B thực hiện chèn lệnh hệ điều hành.
- Correlation Engine gom toàn bộ sự kiện theo `source_ip`, bỏ qua thông tin phiên, và **tổng hợp nhầm hành vi của hai người thành một chuỗi tấn công duy nhất của một tác tử** (dương tính giả về chuỗi hành vi).

---

## 7. HIỆU NĂNG VÀ ĐỘ ỔN ĐỊNH

- **Hiệu năng tiếp nhận Ingest API:**
  + 100 sự kiện đơn lẻ: Thời gian xử lý trung bình dưới 1.0 ms/sự kiện trong môi trường lab.
  + 500 yêu cầu liên tục: Thông lượng đạt trên 1,000 requests/giây ở cấp độ xử lý logic bộ nhớ.
- **Tiêu thụ tài nguyên thực tế (`docker stats`):**
  + Container `part3-api`: CPU < 1.0%, RAM ~ 65 MB.
  + Container `postgres`: CPU < 0.5%, RAM ~ 45 MB.
  + Container `part2-web`: CPU < 0.5%, RAM ~ 40 MB.
- **Hạn chế:** Hệ thống chưa được chạy thử nghiệm tải ngâm dài hạn (*Soak Test*) trong nhiều ngày liên tục để đo lường nguy cơ rò rỉ bộ nhớ hoặc nghẽn kết nối cơ sở dữ liệu.

---

## 8. DANH MỤC KHUYẾN NGHỊ NÂNG CẤP MÃ NGUỒN

1. **Khắc phục Forwarder Cursor:** Bổ sung tệp trạng thái bền vững hoặc bảng `forwarder_cursor(sensor_id, last_created_at, last_id)` lưu trên volume mount để không đọc lặp lại toàn bộ cơ sở dữ liệu sau khi khởi động lại.
2. **Nâng cấp Idempotency Conflict:** Trong `app/services.py:ingest_event`, so sánh `incoming.event_sha256` với `existing.event_sha256`. Nếu ID trùng nhưng hash khác nhau, ném mã lỗi HTTP `409 Conflict` kèm ghi nhận log cảnh báo sửa đổi dữ liệu.
3. **Nâng cấp Correlation Engine:**
   - Thay thế `limit=200` tĩnh bằng cơ chế phân trang lặp (`offset`) hoặc lưu trữ con trỏ thời gian `watermark` (`since`).
   - Duy trì hàng đợi trạng thái các sự kiện chưa hoàn tất chuỗi trong Redis thay vì chỉ xử lý trên bộ nhớ RAM tạm thời.
   - Bổ sung trường `session_id` vào Web Honeypot và gom nhóm tương quan theo cặp `(source_ip, session_id)`.

---

## 9. DANH MỤC TỆP BẰNG CHỨNG TRONG GÓI NÉN `MAA_DATA_PIPELINE_CORRELATION_EVIDENCE.zip`

Bảng kê toàn bộ các tệp bằng chứng và kiểm tra mã băm SHA-256 được lưu tại `08_REPORT/SHA256SUMS.txt`.
