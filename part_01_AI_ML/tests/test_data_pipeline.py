from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from src.data.cleaner import SchemaError, clean_chunk, prepare_labeled_chunk
from src.data.labels import (
    CLASS_NAMES,
    EXCLUDED_SOURCE_LABELS,
    LABEL_MAPPING,
    UnknownLabelError,
    map_labels,
)
from src.data.loader import split_files
from src.data.sampler import ClassReservoirSampler


def test_mapping_contains_34_source_labels_and_all_target_classes() -> None:
    assert len(LABEL_MAPPING) == 34
    assert {value for value in LABEL_MAPPING.values() if value is not None} == set(
        CLASS_NAMES
    )
    assert len(EXCLUDED_SOURCE_LABELS) == 6
    assert "Web" not in CLASS_NAMES


def test_map_labels_rejects_unknown_values() -> None:
    with pytest.raises(UnknownLabelError, match="NotARealAttack"):
        map_labels(pd.Series(["BenignTraffic", "NotARealAttack"]))


def test_clean_and_prepare_keeps_zero_and_removes_invalid_rows() -> None:
    frame = pd.DataFrame(
        {
            " Protocol Type ": [0.0, np.inf, 0.0, 0.0],
            "Rate": [1.0, 2.0, 1.0, "bad"],
            "label": ["BenignTraffic"] * 4,
        }
    )
    features, labels = prepare_labeled_chunk(frame)
    assert list(features.columns) == ["Protocol_Type", "Rate"]
    assert len(features) == 1
    assert features.iloc[0, 0] == 0.0
    assert labels.tolist() == ["Benign"]


def test_prepare_labeled_chunk_excludes_web_rows() -> None:
    frame = pd.DataFrame(
        {
            "Rate": [1.0, 2.0, 3.0],
            "label": ["BenignTraffic", "SqlInjection", "DictionaryBruteForce"],
        }
    )
    features, labels = prepare_labeled_chunk(frame)
    assert features["Rate"].tolist() == [1.0, 3.0]
    assert labels.tolist() == ["Benign", "BruteForce"]


def test_normalized_duplicate_columns_are_rejected() -> None:
    with pytest.raises(SchemaError, match="duplicate"):
        clean_chunk(pd.DataFrame([[1, 2]], columns=["A B", "A_B"]))


def test_file_split_is_reproducible_and_disjoint() -> None:
    files = [Path(f"part-{index:03}.csv") for index in range(20)]
    first_train, first_test = split_files(files, random_state=42)
    second_train, second_test = split_files(files, random_state=42)
    assert first_train == second_train
    assert first_test == second_test
    assert set(first_train).isdisjoint(first_test)
    assert len(first_train) == 16
    assert len(first_test) == 4


def test_class_reservoir_caps_each_class() -> None:
    sampler = ClassReservoirSampler(max_samples_per_class=5, random_state=42)
    for start in (0, 10, 20):
        features = pd.DataFrame({"feature": range(start, start + 10)})
        labels = pd.Series(["Benign"] * 7 + ["DDoS"] * 3)
        sampler.update(features, labels)
    sampled_features, sampled_labels = sampler.to_frame()
    assert len(sampled_features) == 10
    assert sampled_labels.value_counts().to_dict() == {"Benign": 5, "DDoS": 5}
    assert sampler.seen_counts == {"Benign": 21, "DDoS": 9}
