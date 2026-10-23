"""CICIoT2023 feature contract and strict completeness checks."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

import numpy as np


FEATURE_NAMES = (
    "flow_duration", "Header_Length", "Protocol_Type", "Duration", "Rate", "Srate",
    "Drate", "fin_flag_number", "syn_flag_number", "rst_flag_number", "psh_flag_number",
    "ack_flag_number", "ece_flag_number", "cwr_flag_number", "ack_count", "syn_count",
    "fin_count", "urg_count", "rst_count", "HTTP", "HTTPS", "DNS", "Telnet", "SMTP",
    "SSH", "IRC", "TCP", "UDP", "DHCP", "ARP", "ICMP", "IPv", "LLC", "Tot_sum",
    "Min", "Max", "AVG", "Std", "Tot_size", "IAT", "Number", "Magnitue", "Radius",
    "Covariance", "Variance", "Weight",
)


@dataclass(frozen=True)
class FeatureValidation:
    ready: bool
    missing: tuple[str, ...]
    extra: tuple[str, ...]
    values: np.ndarray | None


def validate_feature_map(
    raw: Mapping[str, object],
    expected: tuple[str, ...] = FEATURE_NAMES,
) -> FeatureValidation:
    missing = tuple(name for name in expected if name not in raw)
    extra = tuple(sorted(set(raw).difference(expected)))
    if missing or extra:
        return FeatureValidation(False, missing, extra, None)
    try:
        values = np.asarray([[float(raw[name]) for name in expected]], dtype=np.float64)
    except (TypeError, ValueError):
        return FeatureValidation(False, ("non_numeric_value",), (), None)
    if not np.isfinite(values).all():
        return FeatureValidation(False, ("non_finite_value",), (), None)
    return FeatureValidation(True, (), (), values)
