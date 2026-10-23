# Quản lý tập trung các trang giám sát bằng Keycloak

## 1. Phạm vi SSO

Realm `honeypot` là nơi quản lý tập trung tài khoản con người truy cập bốn trang giám sát:

- Dashboard phân tích tại `http://127.0.0.1:8088/dashboard/`;
- Grafana tại `http://127.0.0.1:3000/`;
- Kibana tại `http://127.0.0.1:5601/`;
- Prometheus tại `http://127.0.0.1:9090/`.

Dashboard và Grafana tích hợp OIDC trực tiếp. Kibana và Prometheus nằm sau hai OAuth2 Proxy riêng; cổng thật của hai dịch vụ không được publish ra host. Vì vậy người dùng luôn phải qua Keycloak nhưng luồng nội bộ Filebeat–Kibana và Grafana–Prometheus không bị ảnh hưởng.

Tài khoản mồi của Web Honeypot và Cowrie SSH không thuộc Keycloak. Đây là danh tính giả dùng để thu hút và ghi nhận hành vi, không phải tài khoản quản trị. API key của sensor cũng là service credential, không phải tài khoản người dùng.

## 2. Ma trận quyền

| Realm role | Dashboard | Xuất CSV | Grafana | Kibana | Prometheus | Dùng cho |
|---|---:|---:|---|---:|---:|---|
| `honeypot-viewer` | Xem | Không | Viewer | Không | Không | Người chỉ theo dõi tổng quan |
| `honeypot-analyst` | Xem | Có | Viewer | Có | Không | Chuyên viên phân tích và điều tra log |
| `honeypot-operator` | Xem | Có | Editor | Có | Có | Người vận hành hệ thống giám sát |
| `honeypot-admin` | Xem | Có | GrafanaAdmin | Có | Có | Quản trị toàn bộ control plane |
| `report-export` | Không tự cấp quyền xem | Có | Không đổi | Không | Không | Quyền bổ sung cho một tài khoản đã có quyền xem |

Mỗi người chỉ nên nhận một trong bốn role chính. `report-export` là quyền bổ sung theo nhu cầu; ví dụ `honeypot-viewer` cộng `report-export` được xem Dashboard và tải CSV nhưng vẫn không vào Kibana hoặc Prometheus.

Kibana local đang được bảo vệ ở mức cổng vào bằng OAuth2 Proxy; Elastic security bên trong chưa bật. Vì vậy analyst, operator và admin đã vào được Kibana có cùng quyền trên Kibana. Khi triển khai production, cần bật Elastic security và map Keycloak group sang Kibana Spaces nếu cần phân quyền theo index/dashboard.

## 3. Client OIDC

| Client | Kiểu | Redirect URI |
|---|---|---|
| `honeypot-dashboard` | Public, Authorization Code + PKCE | `http://127.0.0.1:8088/dashboard/*` |
| `honeypot-grafana` | Confidential, Authorization Code + PKCE | `http://127.0.0.1:3000/login/generic_oauth` |
| `honeypot-kibana` | Confidential, Authorization Code + PKCE | `http://127.0.0.1:5601/oauth2/callback` |
| `honeypot-prometheus` | Confidential, Authorization Code + PKCE | `http://127.0.0.1:9090/oauth2/callback` |

Client secret và cookie secret được sinh ngẫu nhiên trong thư mục `secrets/`, được Docker mount ở chế độ secret file và bị Git bỏ qua. Không sao chép các giá trị này vào Markdown hoặc source code.

## 4. Tạo tài khoản

1. Chạy `run.bat`, đợi Keycloak healthy rồi mở `http://127.0.0.1:8180/admin/`.
2. Đăng nhập bằng username `admin`; password đọc từ `secrets/keycloak_admin_password.txt`.
3. Chọn realm `honeypot`, vào `Users`, chọn `Create new user`.
4. Điền `Username`, `Email`, `First name`, `Last name`; bật `Email verified`, rồi lưu.
5. Trong `Credentials`, đặt password và tắt `Temporary` nếu không muốn bắt đổi mật khẩu ở lần đầu.
6. Trong `Role mapping`, chọn `Assign role`, lọc `Filter by realm roles`, rồi gán đúng một role chính.
7. Đăng xuất tài khoản cũ và đăng nhập lại để token nhận role mới.

OAuth2 Proxy dùng email từ token. User thiếu email hoặc email chưa được xác nhận sẽ không được vào Kibana và Prometheus.

## 5. Thay đổi và thu hồi quyền

- Đổi nhiệm vụ: xóa role cũ rồi gán role mới trong `Role mapping`.
- Thu hồi ngay: vào `Users`, chọn user, mở `Sessions`, chọn `Logout all sessions`.
- Khóa tài khoản: tắt `User enabled`.
- Không gán `realm-admin`, `manage-users` hoặc role của `realm-management` cho analyst/operator.
- Không dùng tài khoản Keycloak admin để xem dashboard hằng ngày.

## 6. Đồng bộ cấu hình cho realm đã tồn tại

Keycloak không ghi đè realm đã import. Service một lần `keycloak-setup` vì vậy sẽ tạo/cập nhật các role và confidential client mỗi khi cấu hình Compose được dựng mới. Có thể chủ động chạy lại an toàn bằng:

```powershell
cd part_08_DOCKER_DEPLOYMENT
docker compose run --rm keycloak-setup
```

Lệnh này không tạo user, không đổi role đang gán cho user và không tạo traffic vào Honeypot.

## 7. Kiểm tra phân quyền

Mở một cửa sổ InPrivate/Incognito cho mỗi tài khoản kiểm thử:

1. `honeypot-viewer`: vào Dashboard và Grafana được; không thấy nút tải CSV; Kibana và Prometheus trả trang từ chối quyền.
2. `honeypot-analyst`: vào Dashboard, tải CSV, Grafana và Kibana được; Prometheus bị từ chối.
3. `honeypot-operator`: vào cả bốn trang; Grafana cho chỉnh dashboard.
4. `honeypot-admin`: vào cả bốn trang; Grafana nhận quyền `GrafanaAdmin`.

Các URL trình duyệt giữ nguyên. Grafana tự chuyển sang Keycloak; Kibana và Prometheus tự chuyển qua OAuth2 Proxy rồi đến Keycloak.

## 8. Xử lý lỗi

- Không thấy role mới: chạy lại `docker compose run --rm keycloak-setup`, sau đó tải lại trang quản trị realm.
- Dashboard trả 403: tài khoản không có một trong bốn role chính.
- Nút tải CSV không hiện: tài khoản thiếu `honeypot-analyst`, `honeypot-operator`, `honeypot-admin` hoặc `report-export`.
- Grafana báo không ánh xạ được role: kiểm tra realm role và đăng xuất/đăng nhập lại.
- Kibana hoặc Prometheus quay lại login: kiểm tra user có email đã xác nhận, role đúng và URL đang dùng là `127.0.0.1`.
- Sau khi đổi role vẫn còn quyền cũ: dùng `Logout all sessions` trong Keycloak và xóa cookie của URL tương ứng.

