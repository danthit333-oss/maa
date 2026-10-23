from __future__ import annotations

from base64 import b64encode
from io import BytesIO
import sqlite3

import pytest

from honeypot import create_app


@pytest.fixture()
def app(tmp_path):
    return create_app(
        {
            "TESTING": True,
            "DATABASE": tmp_path / "test.sqlite3",
            "QUARANTINE_DIR": tmp_path / "quarantine",
            "LAB_ADMIN_USER": "observer",
            "LAB_ADMIN_PASSWORD": "test-secret",
            "MAX_CONTENT_LENGTH": 1024 * 1024,
        }
    )


@pytest.fixture()
def client(app):
    return app.test_client()


def attack_events(app, vulnerability: str):
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        connection.row_factory = sqlite3.Row
        return connection.execute(
            "SELECT * FROM events WHERE event_type='attack' AND vulnerability=?",
            (vulnerability,),
        ).fetchall()


def basic_auth() -> dict[str, str]:
    token = b64encode(b"observer:test-secret").decode("ascii")
    return {"Authorization": f"Basic {token}"}


def test_home_is_clearly_marked_as_fictional_lab(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "LAB HONEYPOT" in response.text
    assert "KHÔNG PHẢI WEBSITE CHÍNH PHỦ" in response.text


def test_sqli_produces_decoy_access_and_event(client, app):
    response = client.post(
        "/auth/login", data={"username": "admin' OR '1'='1' --", "password": "x"}
    )
    assert response.status_code == 200
    assert "Phiên truy cập mô phỏng" in response.text
    events = attack_events(app, "sql_injection")
    assert len(events) == 1
    assert "password_sha256=" in events[0]["payload"]


def test_weak_password_and_repeated_attempts_are_labeled(client, app):
    success = client.post("/auth/login", data={"username": "congdan", "password": "123456"})
    assert success.status_code == 200
    for index in range(4):
        client.post("/auth/login", data={"username": "guest", "password": f"bad-{index}"})
    assert attack_events(app, "weak_credentials")
    assert attack_events(app, "brute_force")


def test_reflected_xss_is_escaped_on_main_page_and_raw_only_in_sandbox(client, app):
    payload = "<svg onload=document.body.dataset.xss=1>"
    page = client.get("/tra-cuu", query_string={"q": payload})
    assert "&lt;svg" in page.text
    sandbox = client.get("/sandbox/reflected", query_string={"q": payload})
    assert payload in sandbox.text
    assert "sandbox allow-scripts allow-modals" in sandbox.headers["Content-Security-Policy"]
    assert attack_events(app, "reflected_xss")


def test_stored_xss_is_persisted_but_normal_page_escapes_it(client, app):
    payload = "<script>document.body.textContent='stored-xss'</script>"
    response = client.post("/gop-y", data={"author": "tester", "body": payload})
    assert response.status_code == 302
    page = client.get("/gop-y")
    assert "&lt;script&gt;" in page.text
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        comment_id = connection.execute("SELECT id FROM comments").fetchone()[0]
    sandbox = client.get(f"/sandbox/comment/{comment_id}")
    assert payload in sandbox.text
    assert attack_events(app, "stored_xss")


def test_path_traversal_returns_only_virtual_decoy(client, app):
    response = client.get("/download", query_string={"file": "../../../../etc/passwd"})
    assert response.status_code == 200
    assert "portal:x:1001" in response.text
    assert attack_events(app, "path_traversal")[0]["outcome"].startswith("returned_decoy")


def test_idor_reveals_decoy_restricted_record(client, app):
    response = client.get("/ho-so/1003")
    assert response.status_code == 200
    assert "DECOY-SECRET-7F3A" in response.text
    assert attack_events(app, "idor")


def test_remote_include_uses_fixture_without_network(client, app):
    response = client.get(
        "/tich-hop", query_string={"url": "https://attacker.invalid/module.txt"}
    )
    assert "DECOY-RFI-4A21" in response.text
    assert attack_events(app, "remote_file_inclusion")[0]["outcome"].endswith(
        "without_outbound_network_request"
    )


def test_executable_upload_is_quarantined_as_bin(client, app):
    response = client.post(
        "/upload",
        data={"file": (BytesIO(b"<?php echo 'demo'; ?>"), "shell.php")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    stored = list(app.config["QUARANTINE_DIR"].iterdir())
    assert len(stored) == 1
    assert stored[0].suffix == ".bin"
    assert attack_events(app, "unrestricted_file_upload")


def test_command_injection_returns_decoy_without_execution(client, app):
    response = client.get("/diagnostics", query_string={"host": "127.0.0.1; id"})
    assert "uid=33(www-data)" in response.text
    assert attack_events(app, "command_injection")[0]["outcome"].endswith(
        "without_process_execution"
    )


def test_xxe_returns_virtual_passwd_without_external_entity_resolution(client, app):
    payload = "<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]><x>&e;</x>"
    response = client.post("/xml/import", data={"xml": payload})
    assert "portal:x:1001" in response.text
    assert attack_events(app, "xxe")[0]["outcome"].endswith(
        "without_parsing_external_resource"
    )


def test_admin_views_require_basic_auth_and_show_ten_scenarios(client):
    assert client.get("/lab/events").status_code == 401
    assert client.get("/lab/guide").status_code == 401
    guide = client.get("/lab/guide", headers=basic_auth())
    assert guide.status_code == 200
    assert guide.text.count('class="scenario-number"') == 10
    events = client.get("/lab/events", headers=basic_auth())
    assert events.status_code == 200


def test_security_headers_are_present(client):
    response = client.get("/")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "SAMEORIGIN"
    assert "object-src 'none'" in response.headers["Content-Security-Policy"]


def test_trusted_proxy_preserves_lan_source_ip(app):
    app.config["TRUST_PROXY_HEADERS"] = True
    client = app.test_client()
    response = client.get(
        "/",
        headers={"X-Forwarded-For": "192.168.52.25, 172.20.0.1"},
    )
    assert response.status_code == 200
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        source_ip = connection.execute(
            "SELECT source_ip FROM events ORDER BY created_at DESC LIMIT 1"
        ).fetchone()[0]
    assert source_ip == "192.168.52.25"


def test_untrusted_or_invalid_forwarded_ip_is_not_accepted(app):
    client = app.test_client()
    client.get("/", headers={"X-Forwarded-For": "203.0.113.8"})
    app.config["TRUST_PROXY_HEADERS"] = True
    client.get("/", headers={"X-Forwarded-For": "not-an-ip"})
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        source_ips = [
            row[0]
            for row in connection.execute(
                "SELECT source_ip FROM events ORDER BY created_at ASC"
            ).fetchall()
        ]
    assert source_ips == ["127.0.0.1", "127.0.0.1"]
