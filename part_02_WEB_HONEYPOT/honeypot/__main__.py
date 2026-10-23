"""Run the honeypot with Waitress."""

from __future__ import annotations

import os

from waitress import serve

from honeypot import create_app


def main() -> None:
    app = create_app()
    host = os.getenv("HONEYPOT_HOST", "127.0.0.1")
    port = int(os.getenv("HONEYPOT_PORT", "8080"))
    serve(app, host=host, port=port, threads=8)


if __name__ == "__main__":
    main()
