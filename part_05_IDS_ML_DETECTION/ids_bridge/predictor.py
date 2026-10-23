"""Load the Part 1 model only when its manifest and feature vector agree."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Mapping

import numpy as np
from xgboost import XGBClassifier

from ids_bridge.features import FEATURE_NAMES, validate_feature_map


@dataclass(frozen=True)
class Prediction:
    label: str
    confidence: float
    probabilities: dict[str, float]
    model: str


class ModelContractError(RuntimeError):
    pass


class XGBoostPredictor:
    def __init__(self, manifest_path: Path):
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.feature_names = tuple(manifest["feature_names"])
        self.class_names = tuple(manifest["class_names"])
        self.model_name = str(manifest.get("model", "xgboost_original"))
        if self.feature_names != FEATURE_NAMES:
            raise ModelContractError("Part 1 manifest does not match the Part 5 feature contract")
        model_path = manifest_path.parent / manifest["model_file"]
        if not model_path.is_file():
            raise ModelContractError(f"Model file not found: {model_path}")
        self.model = XGBClassifier()
        self.model.load_model(model_path)

    def predict(self, features: Mapping[str, object]) -> Prediction:
        validation = validate_feature_map(features, self.feature_names)
        if not validation.ready or validation.values is None:
            raise ModelContractError(
                f"Feature vector incomplete; missing={validation.missing}, extra={validation.extra}"
            )
        probabilities = np.asarray(self.model.predict_proba(validation.values)[0], dtype=float)
        index = int(np.argmax(probabilities))
        return Prediction(
            label=self.class_names[index],
            confidence=float(probabilities[index]),
            probabilities={name: float(probabilities[i]) for i, name in enumerate(self.class_names)},
            model=self.model_name,
        )
