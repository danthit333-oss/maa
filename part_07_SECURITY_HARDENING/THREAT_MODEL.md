# Threat model

## Tài sản cần bảo vệ

- API key ingest và analyst.
- Database sự kiện và bằng chứng.
- Dashboard/control plane.
- Máy chủ và mạng chứa Honeypot.

## Giả định

Mọi request đến Part 2 là dữ liệu không tin cậy. File upload, payload, header, IP forward và metadata đều có thể do đối phương kiểm soát. Part 2 có thể bị chiếm quyền ở mức container và không được phép trở thành điểm xoay sang control plane hoặc Internet.

## Trust zones

1. `edge`: reverse proxy nhận traffic công khai.
2. `lure`: chỉ chứa Part 2; egress bị giới hạn.
3. `control`: Part 3, Part 4 và correlation service.
4. `data`: PostgreSQL và Elasticsearch; không publish port ra Internet.

## Kiểm soát chính

- WAF DetectionOnly ở lure, blocking ở control plane.
- API key tách ingest/analyst.
- Database không nằm trong edge network.
- Container non-root, read-only filesystem và drop capabilities.
- Upload quarantine không được phục vụ dưới dạng executable.
- Giới hạn request body và rate limit control plane.
- JSON audit log và đồng bộ ra kho tập trung.
- TLS tại reverse proxy khi triển khai ngoài máy cục bộ.

## Rủi ro còn lại

- Signature-based detection có thể bị bypass.
- API key vẫn là shared secret, cần xoay định kỳ và thay bằng OIDC khi có nhiều analyst.
- Docker Compose internal network không thay thế hoàn toàn host firewall.
- Honeypot public cần giám sát tài nguyên để tránh bị dùng làm DoS amplifier.
