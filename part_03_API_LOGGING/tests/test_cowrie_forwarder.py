from scripts.forward_cowrie import normalize_cowrie


def test_login_password_is_hashed_and_not_forwarded_in_plaintext():
    event = normalize_cowrie(
        {
            "eventid": "cowrie.login.failed",
            "timestamp": "2026-08-08T01:00:00Z",
            "session": "session-1",
            "src_ip": "192.0.2.10",
            "username": "root",
            "password": "demo-password",
        }
    )
    assert event["event_type"] == "attack"
    assert event["vulnerability"] == "ssh_login_attempt"
    assert event["severity"] == "medium"
    assert "demo-password" not in event["payload"]
    assert "password_sha256" in event["payload"]


def test_command_is_classified_as_emulated_ssh_activity():
    event = normalize_cowrie(
        {
            "eventid": "cowrie.command.input",
            "timestamp": "2026-08-08T01:00:01Z",
            "session": "session-1",
            "src_ip": "192.0.2.10",
            "input": "uname -a",
        }
    )
    assert event["vulnerability"] == "ssh_command"
    assert event["method"] == "SSH"
    assert event["outcome"] == "command_executed_in_emulated_shell"
