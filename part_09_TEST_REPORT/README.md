# Part 09 — Test, Evaluation và Report

Part 9 thực hiện đúng 10 tương tác có containment của Part 2, đối chiếu class trong Part 3, đo ingestion latency và sinh báo cáo Markdown, JSON, CSV, PNG.

## Quy trình đánh giá live

1. Khởi chạy Part 2 và Part 3.
2. Chạy 10 kịch bản:

```powershell
cd part_09_TEST_REPORT
uv sync
uv run python -m evaluation.run --mode exercise
```

3. Chuyển event Part 2 sang Part 3:

```powershell
cd ..\part_03_API_LOGGING
$env:PART3_INGEST_API_KEY = "ingest-key"
uv run python -m scripts.forward_part2
```

4. Đánh giá và sinh báo cáo:

```powershell
cd ..\part_09_TEST_REPORT
$env:PART9_ANALYST_API_KEY = "analyst-key"
uv run python -m evaluation.run --mode assess
```

Kết quả nằm trong `report/generated/`.

Runner mặc định từ chối target không phải loopback. `--allow-remote` chỉ được dùng với lab do bạn sở hữu hoặc được cấp phép rõ ràng.

## Kiểm tra pipeline báo cáo không cần service

```powershell
uv run python -m evaluation.run --mode demonstration
```

Report `demonstration` được ghi nhãn rõ ràng và không được dùng làm bằng chứng detection thực tế.

## ZAP passive scan

`zap/zap-honeypot.yaml` chỉ spider và passive scan public lure, loại `/lab` và `/api` khỏi context:

```powershell
docker run --rm --network honeypot-research_public `
  -v "${PWD}:/zap/wrk:rw" `
  zaproxy/zap-stable zap.sh -cmd -autorun /zap/wrk/zap/zap-honeypot.yaml
```

## Tiêu chí báo cáo

- Tỷ lệ tương tác HTTP thành công.
- Detection coverage trên 10 class.
- Mean và P95 ingestion latency.
- Số event dùng làm evidence.
- Phân biệt kết quả `live` và `demonstration`.
- Xác nhận containment từ unit/integration test của Part 2.

## Nguồn tham khảo

- OWASP Web Security Testing Guide: <https://owasp.org/www-project-web-security-testing-guide/latest/>
- OWASP ZAP Automation Framework: <https://www.zaproxy.org/docs/automate/automation-framework/>
- OWASP ZAP Docker: <https://www.zaproxy.org/docs/docker/>
- MITRE Caldera: <https://caldera.readthedocs.io/en/stable/>
- MITRE ATT&CK emulation plans: <https://attack.mitre.org/resources/adversary-emulation-plans/>
