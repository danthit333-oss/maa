# TLS material

Không commit private key hoặc certificate vào repository. Trong môi trường Internet, dùng certificate do ACME/Let's Encrypt cấp tại reverse proxy. Với lab offline, tạo certificate riêng và đặt quyền đọc chỉ cho tài khoản chạy Nginx.
