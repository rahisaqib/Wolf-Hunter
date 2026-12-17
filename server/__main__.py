#!/usr/bin/env python3
"""Wolf Hunter platform server entry point.

Usage:
    python -m server [--host 127.0.0.1] [--port 8787] [--db PATH]
"""

import argparse

import uvicorn

from server.api import create_app
from server.settings import Settings


def main():
    parser = argparse.ArgumentParser(
        description="Wolf Hunter platform — ARTEX-style autonomous pentest server")
    parser.add_argument("--host", help="bind address (default: WH_HOST or 127.0.0.1)")
    parser.add_argument("--port", type=int, help="port (default: WH_PORT or 8787)")
    parser.add_argument("--db", help="SQLite database path (default: WH_DB_PATH)")
    parser.add_argument("--reload", action="store_true", help="development auto-reload")
    args = parser.parse_args()

    settings = Settings()
    if args.host:
        settings.host = args.host
    if args.port:
        settings.port = args.port
    if args.db:
        settings.db_path = args.db

    app = create_app(settings)
    uvicorn.run(app, host=settings.host, port=settings.port, log_level="info")


if __name__ == "__main__":
    main()
