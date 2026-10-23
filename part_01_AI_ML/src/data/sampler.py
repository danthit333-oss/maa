"""Bounded, class-aware sampling for streamed training data."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

import numpy as np
import pandas as pd


@dataclass
class ClassReservoirSampler:
    """Keep a uniform random sample per class using random priorities.

    Only ``max_samples_per_class`` rows per class remain resident between chunks.
    Assigning independent random priorities and retaining the smallest priorities
    makes the final sample uniform over every row seen in the stream.
    """

    max_samples_per_class: int = 100_000
    random_state: int = 42
    _samples: dict[str, pd.DataFrame] = field(default_factory=dict, init=False)
    _seen: dict[str, int] = field(default_factory=lambda: defaultdict(int), init=False)
    _rng: np.random.Generator = field(init=False)

    def __post_init__(self) -> None:
        if self.max_samples_per_class <= 0:
            raise ValueError("max_samples_per_class must be positive")
        self._rng = np.random.default_rng(self.random_state)

    @property
    def seen_counts(self) -> dict[str, int]:
        """Return source row counts observed for each mapped class."""
        return dict(self._seen)

    def update(self, features: pd.DataFrame, labels: pd.Series) -> None:
        """Consider one cleaned chunk for the class reservoirs."""
        if len(features) != len(labels):
            raise ValueError("features and labels must have equal row counts")
        if features.empty:
            return

        joined = features.reset_index(drop=True).copy()
        joined["__target__"] = labels.astype(str).reset_index(drop=True)
        joined["__priority__"] = self._rng.random(len(joined))

        for class_name, group in joined.groupby("__target__", sort=False):
            class_name = str(class_name)
            self._seen[class_name] += len(group)
            current = self._samples.get(class_name)
            candidates = group if current is None else pd.concat([current, group], ignore_index=True)
            if len(candidates) > self.max_samples_per_class:
                candidates = candidates.nsmallest(
                    self.max_samples_per_class, "__priority__", keep="first"
                )
            self._samples[class_name] = candidates.reset_index(drop=True)

    def to_frame(self) -> tuple[pd.DataFrame, pd.Series]:
        """Return the sampled feature matrix and target vector in shuffled order."""
        if not self._samples:
            raise ValueError("No valid training rows were sampled")
        combined = pd.concat(self._samples.values(), ignore_index=True)
        combined = combined.sample(frac=1, random_state=self.random_state).reset_index(drop=True)
        labels = combined.pop("__target__").astype("string")
        combined = combined.drop(columns=["__priority__"])
        return combined, labels

