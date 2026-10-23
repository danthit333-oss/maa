"""File discovery, file-level splitting, and bounded-memory CSV loading."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from pathlib import Path

import pandas as pd
from sklearn.model_selection import train_test_split


class DatasetError(ValueError):
    """Raised when the raw dataset layout is invalid."""


def discover_csv_files(data_dir: str | Path) -> list[Path]:
    """Return all CSV files in deterministic order."""
    root = Path(data_dir)
    if not root.exists():
        raise DatasetError(f"Data directory does not exist: {root}")
    files = sorted(path for path in root.rglob("*.csv") if path.is_file())
    if len(files) < 2:
        raise DatasetError(
            f"At least two CSV files are required for a file-level split; found {len(files)}"
        )
    return files


def split_files(
    files: Sequence[Path],
    *,
    test_size: float = 0.2,
    random_state: int = 42,
) -> tuple[list[Path], list[Path]]:
    """Split paths before reading rows to reduce session leakage."""
    if len(files) < 2:
        raise DatasetError("At least two files are required")
    if not 0 < test_size < 1:
        raise DatasetError("test_size must be between 0 and 1")
    train, test = train_test_split(
        list(files), test_size=test_size, random_state=random_state, shuffle=True
    )
    return sorted(train), sorted(test)


def read_csv_chunks(
    files: Sequence[Path],
    *,
    chunk_size: int = 100_000,
) -> Iterator[tuple[Path, pd.DataFrame]]:
    """Yield ``(source_path, frame)`` pairs without loading the full dataset."""
    if chunk_size <= 0:
        raise DatasetError("chunk_size must be positive")
    for file_path in files:
        try:
            for chunk in pd.read_csv(file_path, chunksize=chunk_size, low_memory=False):
                yield file_path, chunk
        except (OSError, pd.errors.ParserError, UnicodeDecodeError) as exc:
            raise DatasetError(f"Cannot read CSV file {file_path}: {exc}") from exc

