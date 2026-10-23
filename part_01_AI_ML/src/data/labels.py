"""Canonical CICIoT2023 label definitions."""

from __future__ import annotations

from collections.abc import Iterable

import pandas as pd


LABEL_MAPPING: dict[str, str | None] = {
    "BenignTraffic": "Benign",
    "DDoS-RSTFINFlood": "DDoS",
    "DDoS-PSHACK_Flood": "DDoS",
    "DDoS-SYN_Flood": "DDoS",
    "DDoS-UDP_Flood": "DDoS",
    "DDoS-TCP_Flood": "DDoS",
    "DDoS-ICMP_Flood": "DDoS",
    "DDoS-SynonymousIP_Flood": "DDoS",
    "DDoS-ACK_Fragmentation": "DDoS",
    "DDoS-UDP_Fragmentation": "DDoS",
    "DDoS-ICMP_Fragmentation": "DDoS",
    "DDoS-SlowLoris": "DDoS",
    "DDoS-HTTP_Flood": "DDoS",
    "DoS-UDP_Flood": "DoS",
    "DoS-SYN_Flood": "DoS",
    "DoS-TCP_Flood": "DoS",
    "DoS-HTTP_Flood": "DoS",
    "Recon-HostDiscovery": "Recon",
    "Recon-OSScan": "Recon",
    "Recon-PortScan": "Recon",
    "VulnerabilityScan": "Recon",
    "Recon-PingSweep": "Recon",
    "SqlInjection": None,
    "CommandInjection": None,
    "Backdoor_Malware": None,
    "XSS": None,
    "Uploading_Attack": None,
    "BrowserHijacking": None,
    "DictionaryBruteForce": "BruteForce",
    "DNS_Spoofing": "Spoofing",
    "MITM-ArpSpoofing": "Spoofing",
    "Mirai-greeth_flood": "Mirai",
    "Mirai-greip_flood": "Mirai",
    "Mirai-udpplain": "Mirai",
}

CLASS_NAMES: tuple[str, ...] = (
    "Benign",
    "DDoS",
    "DoS",
    "Recon",
    "BruteForce",
    "Spoofing",
    "Mirai",
)

EXCLUDED_SOURCE_LABELS: tuple[str, ...] = tuple(
    name for name, target in LABEL_MAPPING.items() if target is None
)


class UnknownLabelError(ValueError):
    """Raised when source labels are absent from ``LABEL_MAPPING``."""


def validate_source_labels(labels: Iterable[object]) -> None:
    """Raise a descriptive error if any source label is not mapped."""
    normalized = {str(label).strip() for label in labels}
    unknown = sorted(normalized.difference(LABEL_MAPPING))
    if unknown:
        raise UnknownLabelError(
            "Unmapped CICIoT2023 label(s): " + ", ".join(repr(item) for item in unknown)
        )


def map_labels(labels: pd.Series) -> pd.Series:
    """Map source labels to seven classes; excluded Web labels become null."""
    normalized = labels.astype("string").str.strip()
    if normalized.isna().any():
        raise UnknownLabelError("The label column contains null values")
    validate_source_labels(normalized.dropna().unique())
    mapped = normalized.map(LABEL_MAPPING)
    return mapped.astype("string")
