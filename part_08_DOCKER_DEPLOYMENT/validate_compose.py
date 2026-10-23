"""Static security checks for compose.yaml without starting containers."""

from __future__ import annotations

from pathlib import Path

import yaml


CORE_SERVICES = {
    "postgres", "redis", "keycloak-db", "keycloak", "part3-api",
    "part2-web", "lan-web-edge", "part2-forwarder", "cowrie", "ssh-edge", "cowrie-forwarder",
    "part4-dashboard", "keycloak-setup", "edge",
}

ONE_SHOT_SERVICES = {"keycloak-setup", "kibana-setup"}


def validate(path: Path = Path("compose.yaml")) -> list[str]:
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    services = document.get("services", {})
    errors: list[str] = []
    missing = CORE_SERVICES.difference(services)
    if missing:
        errors.append(f"Missing core services: {sorted(missing)}")
    for name, service in services.items():
        if service.get("privileged") is True:
            errors.append(f"{name} must not be privileged")
        if name in CORE_SERVICES and name not in ONE_SHOT_SERVICES and "healthcheck" not in service:
            errors.append(f"{name} needs a healthcheck")
    if services.get("postgres", {}).get("ports"):
        errors.append("PostgreSQL must not publish a host port")
    if services.get("elasticsearch", {}).get("ports"):
        errors.append("Elasticsearch must not publish a host port")
    if services.get("kibana", {}).get("ports"):
        errors.append("Kibana must only be exposed through its OIDC proxy")
    if services.get("prometheus", {}).get("ports"):
        errors.append("Prometheus must only be exposed through its OIDC proxy")
    for network in ("lure", "control", "data", "siem", "auth"):
        if not document.get("networks", {}).get(network, {}).get("internal"):
            errors.append(f"Network {network} must be internal")
    if "data" in services.get("part2-web", {}).get("networks", []):
        errors.append("Public honeypot must not join the data network")
    lan_edge = services.get("lan-web-edge", {})
    if lan_edge.get("networks") != ["lan_ingress", "lure"]:
        errors.append("LAN Web edge must only join lan_ingress and lure")
    if "0.0.0.0:8080:8080" not in [str(port) for port in lan_edge.get("ports", [])]:
        errors.append("LAN Web edge must publish TCP 8080 for authorized LAN testing")
    edge_ports = services.get("edge", {}).get("ports", [])
    if not any(str(port).startswith("127.0.0.1:") for port in edge_ports):
        errors.append("Development edge port must bind to loopback")
    cowrie = services.get("cowrie", {})
    if cowrie.get("ports"):
        errors.append("Cowrie must only be reachable through the SSH edge")
    if set(cowrie.get("networks", [])) != {"lure"}:
        errors.append("Cowrie must be isolated in the lure network")
    ssh_ports = services.get("ssh-edge", {}).get("ports", [])
    if "127.0.0.1:2222:2222" not in [str(port) for port in ssh_ports]:
        errors.append("Development SSH edge must bind port 2222 to loopback")
    expected_oidc_ports = {
        "kibana-oauth2-proxy": "127.0.0.1:5601:4180",
        "prometheus-oauth2-proxy": "127.0.0.1:9090:4180",
    }
    for service_name, expected_port in expected_oidc_ports.items():
        proxy = services.get(service_name, {})
        if expected_port not in [str(port) for port in proxy.get("ports", [])]:
            errors.append(f"{service_name} must publish {expected_port}")
        if "keycloak-setup" not in proxy.get("depends_on", {}):
            errors.append(f"{service_name} must wait for Keycloak RBAC setup")
    grafana_environment = services.get("grafana", {}).get("environment", {})
    if str(grafana_environment.get("GF_AUTH_GENERIC_OAUTH_ENABLED", "")).lower() != "true":
        errors.append("Grafana must use Keycloak Generic OAuth")
    if str(grafana_environment.get("GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_STRICT", "")).lower() != "true":
        errors.append("Grafana must reject accounts without a mapped monitoring role")
    return errors


if __name__ == "__main__":
    problems = validate()
    if problems:
        raise SystemExit("\n".join(problems))
    print("Compose security checks passed")
