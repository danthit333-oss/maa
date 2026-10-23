"""Fail-fast static checks for the security boundary configuration."""

from __future__ import annotations

from pathlib import Path
import re

import yaml


def validate(root: Path | None = None) -> list[str]:
    root = root or Path(__file__).resolve().parent
    errors: list[str] = []
    nginx = (root / "nginx/conf.d/honeypot.conf").read_text(encoding="utf-8")
    main = (root / "nginx/nginx.conf").read_text(encoding="utf-8")
    modsec = (root / "modsecurity/setup.conf").read_text(encoding="utf-8")
    policies = list(yaml.safe_load_all((root / "kubernetes/default-deny.yaml").read_text(encoding="utf-8")))

    public = re.search(r"location / \{(?P<body>.*?)\n    \}", nginx, re.DOTALL)
    api = re.search(r"location /api/ \{(?P<body>.*?)\n    \}", nginx, re.DOTALL)
    if not public or "SecRuleEngine DetectionOnly" not in public.group("body"):
        errors.append("Public lure must use ModSecurity DetectionOnly")
    if not api or "SecRuleEngine On" not in api.group("body"):
        errors.append("Control API must use blocking ModSecurity mode")
    if "server_tokens off" not in nginx:
        errors.append("Nginx version disclosure must be disabled")
    if "client_max_body_size 1m" not in main:
        errors.append("Upload body limit must be explicit")
    if "SecResponseBodyAccess Off" not in modsec:
        errors.append("Response body inspection should stay off for the lure")
    if not any(
        item and item.get("kind") == "NetworkPolicy" and item.get("metadata", {}).get("name") == "honeypot-default-deny"
        for item in policies
    ):
        errors.append("Default-deny NetworkPolicy is missing")
    return errors


if __name__ == "__main__":
    problems = validate()
    if problems:
        raise SystemExit("\n".join(problems))
    print("Security boundary checks passed")
