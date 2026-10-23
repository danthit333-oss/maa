# Demo SSH Honeypot Cowrie

SSH tại cổng `2222` là dịch vụ mồi Cowrie, không phải SSH của Windows/Linux host. Cowrie cung cấp shell giả và ghi lại phiên tương tác. Chỉ thực hiện trên máy hoặc mạng lab được phép.

## 1. Kiểm tra dịch vụ

```powershell
cd part_08_DOCKER_DEPLOYMENT
docker compose ps cowrie ssh-edge cowrie-forwarder part3-api
```

Bốn service phải ở trạng thái `healthy`. Cổng hiển thị phải là `127.0.0.1:2222->2222/tcp`, không phải `0.0.0.0`.

## 2. Đăng nhập vào shell mồi

```powershell
ssh -p 2222 admin@127.0.0.1
```

Khi được hỏi xác nhận host key, nhập `yes`. Mật khẩu mồi là:

```text
admin123
```

Đây chỉ là credential demo khai báo trong `ssh/userdb.txt`; nó không có quyền vào host hay container. Tuyệt đối không gõ mật khẩu thật vào honeypot.

## 3. Tương tác an toàn để thuyết trình

Trong shell giả, có thể lần lượt nhập:

```text
whoami
uname -a
pwd
ls -la
exit
```

Không tải malware, không dùng địa chỉ ngoài lab và không dùng lệnh phá hoại. Dữ liệu demo này do bạn chủ động tạo; script khởi động hệ thống không tự sinh phiên SSH.

## 4. Xem kết quả

- Dashboard: mở `http://127.0.0.1:8088/dashboard/`, nhấn Làm mới và lọc sensor `ssh-honeypot-01` hoặc vulnerability `ssh_command`.
- Log Cowrie: `docker compose logs --tail=100 cowrie cowrie-forwarder`.
- Kibana: mở dashboard `Tổng quan Honeypot`; bảng `Theo dõi SSH Cowrie` đã lọc sẵn `event.dataset: "cowrie.ssh"`.

Các event chính gồm kết nối, đăng nhập thành công/thất bại, câu lệnh và đóng phiên. Forwarder chỉ gửi `password_sha256` cùng độ dài mật khẩu sang Part 3; Filebeat xóa trường `password` trước Elasticsearch. Raw Cowrie volume vẫn là dữ liệu nhạy cảm và chỉ dành cho người quản trị lab.
