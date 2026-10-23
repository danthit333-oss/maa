"""Application factory for the contained web honeypot."""

from __future__ import annotations

import os
from pathlib import Path

from flask import Flask

from honeypot.db import init_database
from honeypot.routes import web


def create_app(test_config: dict[str, object] | None = None) -> Flask:
    """Create and configure the Flask application."""
    project_root = Path(__file__).resolve().parents[1]
    runtime_dir = project_root / "runtime"
    app = Flask(__name__, template_folder="templates", static_folder="static")
    admin_password_file = os.getenv("HONEYPOT_ADMIN_PASSWORD_FILE")
    admin_password = (
        Path(admin_password_file).read_text(encoding="utf-8").strip()
        if admin_password_file
        else os.getenv("HONEYPOT_ADMIN_PASSWORD", "")
    )
    app.config.from_mapping(
        SECRET_KEY=os.getenv("HONEYPOT_SECRET_KEY", "lab-only-change-me"),
        DATABASE=runtime_dir / "honeypot.sqlite3",
        QUARANTINE_DIR=runtime_dir / "quarantine",
        MAX_CONTENT_LENGTH=int(os.getenv("HONEYPOT_MAX_UPLOAD_BYTES", "1048576")),
        LAB_ADMIN_USER=os.getenv("HONEYPOT_ADMIN_USER", ""),
        LAB_ADMIN_PASSWORD=admin_password,
        TRUST_PROXY_HEADERS=os.getenv("HONEYPOT_TRUST_PROXY_HEADERS", "false").lower()
        in {"1", "true", "yes"},
        JSON_SORT_KEYS=False,
    )
    if test_config:
        app.config.update(test_config)

    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    Path(app.config["QUARANTINE_DIR"]).mkdir(parents=True, exist_ok=True)
    init_database(app)
    app.register_blueprint(web)
    return app
