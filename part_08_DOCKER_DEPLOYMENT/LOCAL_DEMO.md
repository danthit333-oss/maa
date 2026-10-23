# Kịch bản triển khai và demo local

Tài liệu này dành cho một máy Windows có Docker Desktop. Toàn bộ cổng được bind vào loopback; không cung cấp dịch vụ ra LAN hoặc Internet.

## 1. Khởi động hạ tầng

```powershell
cd part_08_DOCKER_DEPLOYMENT
.\local-up.ps1
```

Lần chạy đầu, script tạo các secret ngẫu nhiên cho database, API, Keycloak, Grafana và hai OAuth2 Proxy trong `secrets/`. Thư mục này bị Git bỏ qua. Chạy lại script không thay đổi secret hiện có nên các service tiếp tục sử dụng cùng thông tin xác thực.

Kiểm tra trạng thái mà không gửi traffic vào honeypot:

```powershell
.\local-status.ps1
```

Chỉ bắt đầu demo khi PostgreSQL, Redis, Keycloak, Part 2, Part 3, Part 4, forwarder và Edge đều ở trạng thái `healthy`.

## 2. Demo thủ công do người vận hành thực hiện

Không có traffic tấn công nào được script tự động tạo. Khi sẵn sàng, người vận hành tự thực hiện theo thứ tự:

1. Mở `http://127.0.0.1:8088/` và xác nhận nhãn lab honeypot.
2. Mở trang đăng nhập của website mồi.
3. Nhập một chuỗi SQL injection thử nghiệm trong ô tên đăng nhập, ví dụ `admin' OR '1'='1`, rồi gửi biểu mẫu đúng một lần.
4. Chờ forwarder chuyển event từ Part 2 sang Part 3.
5. Đọc analyst key cục bộ bằng `Get-Content .\secrets\part3_analyst_api_key.txt`.
6. Tạo user Keycloak có email đã xác nhận và gán role `honeypot-analyst` theo `KEYCLOAK_RBAC.md`, sau đó đăng nhập `http://127.0.0.1:8088/dashboard/` và tìm event `sql_injection`.
7. Mở chi tiết event để trình bày thời gian, IP nguồn, endpoint, severity, tín hiệu detector và outcome mô phỏng.

Payload chỉ được xử lý bởi detector containment của Part 2. Ứng dụng không ghép payload vào câu SQL thật và không truy cập dữ liệu nghiệp vụ.

Trong stack tích hợp, `/lab/*` chuyển sang Dashboard để mọi trang theo dõi dùng Keycloak. Basic Auth `observer` chỉ còn phục vụ khi chạy riêng Part 2 trong môi trường phát triển.

## 3. Kết thúc demo

Để trình diễn đủ cả 10 bề mặt và toàn bộ pipeline tự động có kiểm soát, dùng `FULL_SYSTEM_DEMO.md` và `demo-all.ps1`. Runner chỉ hoạt động khi truyền `-Execute` và target bị khóa cứng vào loopback.

```powershell
.\local-down.ps1
```

Lệnh này dừng và xóa container/network nhưng giữ named volume. Không dùng `docker compose down -v` nếu muốn giữ dữ liệu đã thu thập.

## Giới hạn của kịch bản local

- Chỉ bind `127.0.0.1`, máy khác trong LAN không truy cập được.
- Không bật profile Elasticsearch/Kibana để giảm yêu cầu RAM.
- Không dùng dữ liệu hoặc tài khoản thật.
- Không đổi binding sang `0.0.0.0` nếu chưa thiết kế DMZ, firewall và management network riêng.
