# Part 07 — Security Hardening

Part 7 định nghĩa ranh giới bảo vệ cho hệ thống Honeypot. Mục tiêu không phải làm trang mồi mất khả năng quan sát mà là ngăn tương tác ở lure lan sang API, database hoặc Internet.

## Chính sách WAF theo vùng

- `/`: Part 2 public lure, ModSecurity `DetectionOnly` để payload vẫn đến ứng dụng và được ghi log.
- `/dashboard/`: analyst UI, ModSecurity `On`, rate limit và connection limit.
- `/api/`: Part 3 control API, ModSecurity `On`, rate limit và API key.

OWASP CRS là ruleset generic; cần chạy detection-only, xem false positive rồi tinh chỉnh trước khi bật blocking cho một ứng dụng bình thường. Trong dự án này, chỉ control plane bật blocking ngay từ đầu.

## Thành phần

- `nginx/`: reverse proxy, JSON access log, security headers và routing theo trust zone.
- `modsecurity/`: CRS include, body limits và JSON audit log.
- `kubernetes/default-deny.yaml`: default deny ingress/egress và allow-list tối thiểu.
- `THREAT_MODEL.md`: tài sản, trust zone, kiểm soát và residual risk.
- `security_check.py`: kiểm tra fail-fast các invariant quan trọng.

## Kiểm tra bằng UV

```powershell
cd part_07_SECURITY_HARDENING
uv sync
uv run python security_check.py
uv run pytest
```

## Nguồn tham khảo

- OWASP Core Rule Set: <https://owasp.org/www-project-modsecurity-core-rule-set/>
- ModSecurity FAQ: <https://github.com/owasp-modsecurity/ModSecurity/wiki/ModSecurity-Frequently-Asked-Questions-%28FAQ%29>
- Kubernetes NetworkPolicy: <https://kubernetes.io/docs/concepts/services-networking/network-policies/>
- T-Pot architecture: <https://github.com/telekom-security/tpotce>
