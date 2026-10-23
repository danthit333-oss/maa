# BÁO CÁO KIỂM TOÁN AN TOÀN VÙNG CÁCH LY TỆP TẢI LÊN (QUARANTINE SECURITY REPORT)

## 1. MỤC TIÊU VÀ PHẠM VI KIỂM TOÁN
Khi triển khai bẫy Honeypot mở tính năng tải tệp (`/upload`), kẻ tấn công thường tải lên mã độc (Web shell, Ransomware, Trojan, Script thực thi). Nếu thiết kế quản lý tệp cách ly không an toàn, Honeypot có thể bị chiếm quyền điều khiển (RCE) hoặc trở thành bàn đạp phát tán mã độc. Báo cáo này kiểm toán 11 tiêu chí an toàn cốt lõi trên runtime thực tế của container `honeypot-research-part2-web-1`.

## 2. KẾT QUẢ KIỂM TOÁN THỰC NGHIỆM TRÊN RUNTIME

| STT | Tiêu chí an toàn | Kết quả kiểm tra trên Runtime | Đánh giá an toàn | Chi tiết kỹ thuật / Bằng chứng |
| :---: | :--- | :--- | :---: | :--- |
| 1 | **Thư mục lưu trữ thực tế** | `/app/runtime/quarantine` | **AN TOÀN** | Tách biệt hoàn toàn khỏi thư mục mã nguồn `/app/honeypot` và thư mục tĩnh `/app/honeypot/static`. |
| 2 | **Cơ chế đổi tên tệp** | Đổi sang UUID v4 ngẫu nhiên | **AN TOÀN** | `12eafe7c-66ad-4f93-80e8-39bb568929f9.bin` (Tên gốc: `harmless_test_payload.exe`). Triệt tiêu hoàn toàn rủi ro Path Traversal qua tên tệp. |
| 3 | **Phần mở rộng thực tế (Extension)** | Cố định đuôi `.bin` | **AN TOÀN** | Bỏ toàn bộ đuôi thực thi (`.php`, `.exe`, `.sh`, `.phtml`). Web server/HĐH coi đây là nhị phân thô, không thể thực thi tự động. |
| 4 | **Owner / Group sở hữu** | `app:app` (UID 1000, GID 1000) | **AN TOÀN** | Thuộc user không có đặc quyền root (`non-root user`) bên trong container. |
| 5 | **Permission mode (Quyền tệp)** | `0o100644` (rw-r--r--) | **AN TOÀN** | Quyền đọc/ghi thông thường cho chủ sở hữu, chỉ đọc cho group/other. |
| 6 | **Executable bit (+x)** | **KHÔNG CÓ (Non-executable)** | **AN TOÀN** | Mode `0644` không chứa bit thực thi `+x` (cả User, Group và Other đều không có quyền Execute). |
| 7 | **Có được serve trực tiếp qua Web không?** | **KHÔNG (No Direct Serving)** | **AN TOÀN** | Nginx Edge và Flask không cấu hình static alias cho thư mục quarantine. Không có URL công khai nào trỏ thẳng vào tệp. |
| 8 | **Honeypot có thực thi/mở tệp không?** | **KHÔNG (Passive Storage Only)** | **AN TOÀN** | Source code chỉ thực hiện ghi bytes (`write_bytes`) và đọc 512 bytes đầu mã hóa Base64 để preview trong giao diện lab. |
| 9 | **Các container có quyền đọc** | Duy nhất `part2-web` | **AN TOÀN** | Các container khác (`edge`, `part3-api`, `postgres`, `kibana`) hoàn toàn không được mount thư mục này. |
| 10 | **Cơ chế trích xuất cho Analyst** | Base64 Hex Preview trên Web / `docker cp` từ Host | **CẦN LƯU Ý** | Chưa có cổng API tải xuống an toàn có mã hóa chuyên dụng cho SOC Analyst. |
| 11 | **Antivirus / Sandbox Scanning tự động** | **CHƯA TÍCH HỢP** | **HẠN CHẾ** | Chưa kết nối ClamAV hoặc Sandbox tự động (Cuckoo / Any.Run) để phân tích động mẫu mã độc. |

## 3. BẰNG CHỨNG THỰC TẾ TỪ RUNTIME CONTAINER
```bash
# Lệnh kiểm tra danh sách tệp trong vùng cách ly:
docker exec honeypot-research-part2-web-1 ls -la /app/runtime/quarantine

total 68
drwxr-xr-x 2 app app 4096 Oct 20 03:48 .
drwxr-xr-x 3 app app 4096 Oct 20 03:48 ..
-rw-r--r-- 1 app app   19 Oct 20 03:36 0666fdc0-c961-4c08-813b-c094b8b9832f.bin
-rw-r--r-- 1 app app   66 Oct 20 03:48 12eafe7c-66ad-4f93-80e8-39bb568929f9.bin
-rw-r--r-- 1 app app   18 Oct  5 13:15 1b644b46-9e14-4262-b691-30718bc4a67d.bin
-rw-r--r-- 1 app app   39 Oct  5 13:25 1e9d8f36-73bd-4181-8075-802b1281d4bd.bin
-rw-r--r-- 1 app app   23 Oct  5 13:15 363e1618-71a6-401c-a6b3-fc5f2fb4f5a8.bin
-rw-r--r-- 1 app app   39 Oct  5 13:23 3f67a50d-cc8c-4385-97ae-c1c1261bbcb1.bin
-rw-r--r-- 1 app app   17 Oct  5 13:15 563c373f-7b2e-401d-aee1-a84049b4ddb8.bin
-rw-r--r-- 1 app app   23 Oct 20 03:36 5ff8fe5a-071b-4772-a15f-cf0af9f92556.bin
-rw-r--r-- 1 app app   19 Oct 20 03:35 65f41c85-a81d-4a32-bd63-70ccdd9165b1.bin
-rw-r--r-- 1 app app   28 Oct  5 13:15 9d4a7c32-ce31-44b7-a7b9-a9978db9e5be.bin
-rw-r--r-- 1 app app   25 Oct  5 13:15 a1a94609-372a-4d56-be8c-63a4f5e34ee9.bin
-rw-r--r-- 1 app app   31 Aug 18 02:31 bb580b21-289a-462e-97fe-60f44b80d575.bin
-rw-r--r-- 1 app app   16 Oct 20 03:36 bdf6eea1-65d4-4099-8221-59e5ce91d335.bin
-rw-r--r-- 1 app app   23 Oct 20 03:35 bfcd7928-13c2-4cec-a083-06cae4d1d077.bin
-rw-r--r-- 1 app app   16 Oct 20 03:35 cd6c5d54-5a6b-4a59-ac28-512761b4ff16.bin
```

```json
// Dữ liệu ghi nhận trong bảng uploads (SQLite honeypot.sqlite3):
{
  "id": "12eafe7c-66ad-4f93-80e8-39bb568929f9",
  "original_name": "harmless_test_payload.exe",
  "stored_name": "12eafe7c-66ad-4f93-80e8-39bb568929f9.bin",
  "sha256": "10a30fd5e752c51c9cb9927f4a137913a22c6d7a177d1a5d728840f322fbb47b",
  "size_bytes": 66,
  "mime_type": "application/x-msdownload",
  "created_at": "2026-10-20T03:48:06.364233+00:00"
}
```

## 4. HẠN CHẾ HIỆN TẠI VÀ ĐỀ XUẤT WORKFLOW AN TOÀN CHO ANALYST
> [!IMPORTANT]
> Mặc dù cơ chế lưu trữ nội bộ của Honeypot đảm bảo **an toàn tuyệt đối cho hạ tầng máy chủ** (không thể bị RCE qua tệp tải lên), quy trình xử lý của chuyên viên phân tích mã độc (SOC / Incident Responder) khi lấy mẫu ra máy trạm vẫn tiềm ẩn rủi ro nếu người thao tác vô tình mở tệp.

### Đề xuất quy trình chuẩn (SOP - Standard Operating Procedure) cho Analyst:
1. **Trích xuất chỉ đọc (Read-only retrieval)**:
   - Luôn sử dụng lệnh trích xuất cô lập (`docker cp honeypot-research-part2-web-1:/app/runtime/quarantine/<UUID>.bin ./quarantine/`) hoặc tải về qua kênh quản trị có gán cờ `Content-Disposition: attachment; filename="<UUID>.bin.malware"` để ngăn chặn trình duyệt tự động mở.
2. **Tuyệt đối không Double-Click mở tệp trực tiếp trên máy trạm (Host)**:
   - Tệp sau khi tải về phải được giữ nguyên phần mở rộng `.bin` hoặc `.malware` để ngăn Windows Explorer / hệ điều hành nhận diện và kích hoạt trình thực thi.
3. **Xác thực tính toàn vẹn và Hash trước khi phân tích**:
   - Tính toán mã băm `SHA-256` của tệp ngay khi trích xuất và đối chiếu với trường `sha256` trong cơ sở dữ liệu để đảm bảo mẫu không bị sai lệch hoặc giả mạo.
4. **Chuyển giao vào môi trường phân tích cô lập (Isolated Malware Sandbox / VM)**:
   - Mọi thao tác đảo ngược mã nguồn (Reverse Engineering), phân tích động (Dynamic Analysis) hoặc rà phá chỉ được phép thực hiện bên trong máy ảo cô lập ngắt mạng hoàn toàn (Host-only / Air-gapped Sandbox) hoặc gửi trực tiếp lên nền tảng phân tích đám mây (VirusTotal, Hybrid Analysis).
5. **Định hướng phát triển tương lai**:
   - Tích hợp một Microservice chạy `ClamAV Daemon` và webhook tự động gửi hash mẫu lên `VirusTotal API` ngay khi sự kiện upload hoàn tất.