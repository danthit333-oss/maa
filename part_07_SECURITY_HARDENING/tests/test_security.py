from pathlib import Path

import yaml

from security_check import validate


def test_security_boundary_configuration_passes():
    assert validate(Path(".")) == []


def test_all_network_policy_documents_are_namespaced():
    documents = list(yaml.safe_load_all(Path("kubernetes/default-deny.yaml").read_text(encoding="utf-8")))
    assert documents
    assert all(item["metadata"]["namespace"] == "honeypot" for item in documents)


def test_private_certificates_are_ignored():
    ignore = Path(".gitignore").read_text(encoding="utf-8")
    assert "certs/*.key" in ignore
    assert "certs/*.pem" in ignore
