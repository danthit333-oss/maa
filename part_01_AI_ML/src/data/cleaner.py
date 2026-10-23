"""Cleaning and schema preparation for CICIoT2023 chunks."""

from __future__ import annotations

from collections.abc import Sequence
import re

import numpy as np
import pandas as pd

from src.data.labels import map_labels


class SchemaError(ValueError):
    """Raised when a CSV chunk does not match the expected schema."""


def normalize_column_name(name: object) -> str:
    """Strip a column name and replace runs of whitespace with underscores."""
    return re.sub(r"\s+", "_", str(name).strip())


def normalize_columns(frame: pd.DataFrame) -> pd.DataFrame:
    """Return a copy with normalized, unique column names."""
    result = frame.copy()
    columns = [normalize_column_name(column) for column in result.columns]
    if len(columns) != len(set(columns)):
        raise SchemaError("Column normalization produced duplicate column names")
    result.columns = columns
    return result


def find_label_column(columns: Sequence[str]) -> str:
    """Find the label column case-insensitively."""
    matches = [column for column in columns if column.casefold() == "label"]
    if len(matches) != 1:
        raise SchemaError(
            f"Expected exactly one label column (Label/label), found {len(matches)}"
        )
    return matches[0]


def clean_chunk(frame: pd.DataFrame) -> pd.DataFrame:
    """Normalize columns, remove infinities/nulls and exact duplicate rows."""
    result = normalize_columns(frame)
    result = result.replace([np.inf, -np.inf], np.nan)
    result = result.dropna(axis=0, how="any")
    result = result.drop_duplicates(ignore_index=True)
    return result


def prepare_labeled_chunk(
    frame: pd.DataFrame,
    *,
    expected_features: Sequence[str] | None = None,
) -> tuple[pd.DataFrame, pd.Series]:
    """Clean a chunk, map labels, coerce features to finite numeric values."""
    cleaned = clean_chunk(frame)
    if cleaned.empty:
        return pd.DataFrame(columns=list(expected_features or ())), pd.Series(dtype="string")

    label_column = find_label_column(list(cleaned.columns))
    labels = map_labels(cleaned[label_column])
    features = cleaned.drop(columns=[label_column])

    if expected_features is not None:
        expected = list(expected_features)
        missing = sorted(set(expected).difference(features.columns))
        extra = sorted(set(features.columns).difference(expected))
        if missing or extra:
            raise SchemaError(f"Feature schema mismatch; missing={missing}, extra={extra}")
        features = features.loc[:, expected]

    numeric = features.apply(pd.to_numeric, errors="coerce")
    numeric = numeric.replace([np.inf, -np.inf], np.nan)
    valid = ~numeric.isna().any(axis=1) & labels.notna()
    numeric = numeric.loc[valid].reset_index(drop=True)
    labels = labels.loc[valid].reset_index(drop=True)
    return numeric, labels
