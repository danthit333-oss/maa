# CICIoT2023 - XGBoost nguyên bản

Project huấn luyện một mô hình XGBoost không class weight, không oversampling và
không dữ liệu ngoài trên CICIoT2023. Các nhãn Web bị loại khỏi cả train và test;
mô hình phân loại 7 lớp: `Benign`, `DDoS`, `DoS`, `Recon`, `BruteForce`,
`Spoofing`, `Mirai`.

Pipeline chia train/test theo file trước khi đọc, xử lý CSV theo chunk, lấy tối đa
100.000 mẫu thật cho mỗi lớp train bằng reservoir sampling và đánh giá toàn bộ tập
test tự nhiên, không sampling.

## Dữ liệu

```text
data/raw/    169 CSV CICIoT2023 (~12,81 GB)
```

- Kaggle: <https://www.kaggle.com/datasets/madhavmalhotra/unb-cic-iot-dataset>
- Nguồn chính thức: <https://www.unb.ca/cic/datasets/iotdataset-2023.html>

File ZIP đã được xóa sau khi giải nén. Các bộ dữ liệu ngoài và dữ liệu sinh tổng
hợp không được sử dụng.

## Môi trường UV

```powershell
uv sync
```

Project dùng Python 3.11 và khóa dependency trong `uv.lock`.

## Huấn luyện đầy đủ

```powershell
uv run python -m src.models.train
```

Cấu hình mặc định:

- split theo file: 80% train, 20% test, `random_state=42`;
- đọc 100.000 dòng mỗi chunk;
- sampling tối đa 100.000 mẫu thật/lớp ở train;
- XGBoost 300 cây, `max_depth=10`, `learning_rate=0.1`;
- `subsample=0.8`, `colsample_bytree=0.8`, `tree_method=hist`;
- không class weight, không SMOTE/SMOTENC;
- loại SQL Injection, Command Injection, Backdoor, XSS, Uploading và Browser Hijacking;
- đánh giá toàn bộ các dòng test hợp lệ còn lại, không sampling.

Smoke test:

```powershell
uv run python -m src.models.train `
  --max-files 10 `
  --max-samples-per-class 1000 `
  --xgb-n-estimators 20 `
  --report-dir report-smoke
```

## Kết quả XGBoost 7 lớp

| Chỉ số | Giá trị |
|---|---:|
| Accuracy | 0,996411 |
| Macro precision | 0,913437 |
| Macro recall | 0,919360 |
| Macro F1 | 0,916139 |
| Weighted F1 | 0,996438 |
| BruteForce F1 | 0,694373 |
| Benign FPR | 0,061023 |
| Test rows | 9.560.672 |

Kết quả từng lớp, confusion matrix, feature importance và biểu đồ nằm trong
`report/`. Các file này được tạo lại sau mỗi lần train.

Model triển khai được lưu tại `artifacts/xgboost_original.ubj`; schema feature và
thứ tự lớp nằm trong `artifacts/manifest.json`. Part 5 chỉ suy luận khi nhận đủ
đúng 46 feature theo manifest này.

## Test

```powershell
uv run pytest
```

## Cấu trúc

```text
src/
├── data/
│   ├── cleaner.py
│   ├── labels.py
│   ├── loader.py
│   └── sampler.py
├── models/
│   ├── evaluate.py
│   └── train.py
└── reporting.py
```
