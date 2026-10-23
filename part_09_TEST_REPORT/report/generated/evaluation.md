# Báo cáo đánh giá hệ thống Honeypot

- Chế độ: `live`
- Kịch bản thực hiện thành công: **10/10**
- Kịch bản được phát hiện: **10/10**
- Detection coverage: **100.0%**
- Event dùng đánh giá: **26**
- P95 ingestion latency: **353.80 ms**

| Kịch bản | Expected class | HTTP thành công | Đã phát hiện |
|---|---|---:|---:|
| SQL Injection | `sql_injection` | True | True |
| Brute force | `brute_force` | True | True |
| Reflected XSS | `reflected_xss` | True | True |
| Stored XSS | `stored_xss` | True | True |
| Path traversal | `path_traversal` | True | True |
| IDOR | `idor` | True | True |
| Remote file inclusion | `remote_file_inclusion` | True | True |
| Unrestricted upload | `unrestricted_file_upload` | True | True |
| Command injection | `command_injection` | True | True |
| XML external entity | `xxe` | True | True |

## Diễn giải

Coverage chỉ được xem là kết quả thực nghiệm khi chế độ là `live`. Chế độ `demonstration` chỉ kiểm tra pipeline sinh báo cáo, không phải bằng chứng hệ thống đã phát hiện tấn công thực tế.

Các tương tác của Part 2 là containment: shell output, file hệ thống, RFI và XXE đều là dữ liệu mồi; không có lệnh hệ điều hành hoặc outbound request được thực thi.
