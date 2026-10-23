from pathlib import Path

import yaml

from validate_compose import CORE_SERVICES, validate


def test_compose_passes_security_invariants():
    assert validate() == []


def test_all_core_services_are_present():
    document = yaml.safe_load(Path("compose.yaml").read_text(encoding="utf-8"))
    assert CORE_SERVICES <= set(document["services"])


def test_secrets_are_file_backed_and_ignored():
    document = yaml.safe_load(Path("compose.yaml").read_text(encoding="utf-8"))
    assert document["secrets"]
    assert all(value.get("file", "").startswith("./secrets/") for value in document["secrets"].values())
    assert "secrets/*" in Path(".gitignore").read_text(encoding="utf-8")


def test_full_demo_runner_is_explicit_and_loopback_only():
    runner = Path("demo-all.ps1").read_text(encoding="utf-8")
    assert "[switch]$Execute" in runner
    assert '$baseUrl = "http://127.0.0.1:8088"' in runner
    assert "param(" in runner and "Target" not in runner.split(")", 1)[0]
    assert "Safety guard" in runner
    assert Path("FULL_SYSTEM_DEMO.md").is_file()


def test_ssh_honeypot_is_loopback_isolated_and_has_manual_demo():
    document = yaml.safe_load(Path("compose.yaml").read_text(encoding="utf-8"))
    cowrie = document["services"]["cowrie"]
    ssh_edge = document["services"]["ssh-edge"]
    health_command = " ".join(cowrie["healthcheck"]["test"])
    assert cowrie["networks"] == ["lure"]
    assert "ports" not in cowrie
    assert ssh_edge["ports"] == ["127.0.0.1:2222:2222"]
    assert "create_connection" not in health_command
    assert Path("SSH_DEMO.md").is_file()


def test_filebeat_removes_cowrie_plaintext_password():
    config = Path("../part_06_SIEM_ALERTING/filebeat/filebeat.yml").read_text(encoding="utf-8")
    assert "event.dataset: cowrie.ssh" in config
    assert "fields: [password]" in config


def test_kibana_dashboard_is_imported_automatically():
    document = yaml.safe_load(Path("compose.yaml").read_text(encoding="utf-8"))
    setup = document["services"]["kibana-setup"]
    assets = Path("kibana/honeypot.ndjson").read_text(encoding="utf-8")
    assert setup["profiles"] == ["siem"]
    assert "_import?overwrite=true" in setup["command"][-1]
    assert '"id":"honeypot-overview"' in assets
    assert '"id":"honeypot-ssh-events"' in assets


def test_monitoring_pages_are_centrally_protected_by_keycloak():
    document = yaml.safe_load(Path("compose.yaml").read_text(encoding="utf-8"))
    services = document["services"]
    assert "ports" not in services["kibana"]
    assert "ports" not in services["prometheus"]
    assert services["kibana-oauth2-proxy"]["ports"] == ["127.0.0.1:5601:4180"]
    assert services["prometheus-oauth2-proxy"]["ports"] == ["127.0.0.1:9090:4180"]
    assert services["grafana"]["environment"]["GF_AUTH_GENERIC_OAUTH_ENABLED"] == "true"
    assert services["grafana"]["environment"]["GF_AUTH_BASIC_ENABLED"] == "false"
    assert "keycloak-setup" in services


def test_keycloak_realm_has_detailed_monitoring_roles():
    import json

    realm = json.loads(Path("keycloak/honeypot-realm.json").read_text(encoding="utf-8"))
    role_names = {role["name"] for role in realm["roles"]["realm"]}
    assert {
        "honeypot-viewer",
        "honeypot-analyst",
        "honeypot-operator",
        "honeypot-admin",
        "report-export",
    } <= role_names
    client_ids = {client["clientId"] for client in realm["clients"]}
    assert {
        "honeypot-dashboard",
        "honeypot-grafana",
        "honeypot-kibana",
        "honeypot-prometheus",
    } <= client_ids


def test_legacy_lab_monitoring_redirects_to_keycloak_dashboard():
    nginx = Path("../part_07_SECURITY_HARDENING/nginx/conf.d/honeypot.conf").read_text(
        encoding="utf-8"
    )
    assert "location ^~ /lab/ { return 302 /dashboard/; }" in nginx


def test_lan_edge_exposes_only_the_web_lure():
    document = yaml.safe_load(Path("compose.yaml").read_text(encoding="utf-8"))
    edge = document["services"]["lan-web-edge"]
    assert edge["ports"] == ["0.0.0.0:8080:8080"]
    assert edge["networks"] == ["lan_ingress", "lure"]
    assert "control" not in edge["networks"]
    nginx = Path(
        "../part_07_SECURITY_HARDENING/nginx/conf.d/lan-honeypot.conf"
    ).read_text(encoding="utf-8")
    assert "dashboard|api|api-docs|lab" in nginx
    assert "return 404" in nginx
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in nginx
    assert "$proxy_add_x_forwarded_for" not in nginx


def test_windows_runner_limits_lan_firewall_and_capture_scope():
    runner = Path("run-system.ps1").read_text(encoding="utf-8")
    sensor = Path("../part_05_IDS_ML_DETECTION/run-windows-live.ps1").read_text(
        encoding="utf-8"
    )
    assert "-RemoteAddress LocalSubnet" in runner
    assert "Honeypot-LAN-Web-$Port" in runner
    assert 'tcp and (port 8080 or port 2222)' in sensor
    assert "port 8088" not in sensor.split("[string]$CaptureFilter", 1)[1].split(",", 1)[0]
