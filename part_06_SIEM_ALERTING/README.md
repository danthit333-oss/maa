# Part 06 — SIEM và Alerting

Part 6 chuyển event Part 3 sang Elastic Common Schema, đồng bộ sang Elasticsearch và tạo cảnh báo tương quan xác định được bằng rule.

## Correlation rules

- Năm request đăng nhập từ một IP trong 60 giây.
- Một IP chạm ít nhất ba loại lỗ hổng trong 10 phút.
- Upload executable rồi thử command injection trong 15 phút.
- Năm mươi request từ một IP trong 60 giây.

Alert tạo ra được gửi ngược về Part 3 bằng sensor `siem-correlation-01`; source ID được tạo ổn định từ rule và evidence nên chạy lại không tạo bản ghi trùng.

## Chạy

```powershell
cd part_06_SIEM_ALERTING
uv sync

$env:PART6_ANALYST_API_KEY = "analyst-key-part-3"
$env:PART6_INGEST_API_KEY = "sensor-key-part-3"
uv run python -m siem.run --dry-run
```

Khi Elasticsearch đã chạy:

```powershell
$env:PART6_ELASTIC_URL = "http://127.0.0.1:9200"
uv run python -m siem.run
```

## Elastic assets

- `elastic/index-template.json`: mapping ECS và honeypot fields.
- `elastic/ilm-policy.json`: rollover và lưu tối đa 90 ngày.
- `logstash/pipeline.conf`: HTTP input và Elasticsearch output.
- `rules/honeypot_correlation.yml`: correlation-as-code.

## Nguồn tham khảo

- Elastic Common Schema: <https://www.elastic.co/docs/reference/ecs/ecs-event>
- Elastic detection rules: <https://www.elastic.co/guide/en/security/current/rules-ui-create.html>
- Sigma correlation: <https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html>
- Prometheus Alertmanager: <https://prometheus.io/docs/alerting/latest/configuration/>
- Cowrie ELK integration: <https://docs.cowrie.org/en/stable/elk/README.html>
