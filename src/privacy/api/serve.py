"""`privacy-api`: run the API on 127.0.0.1 (what the hub starts).

The session token comes from HUB_TOKEN. Run by hand without one, a random token is generated and
printed with a link that hands it to the UI. HUB_ORIGIN lists the origins allowed to call and frame it.
"""

from __future__ import annotations

import argparse
import os
import secrets
from pathlib import Path

import uvicorn

from .. import settings
from ..hubcontract import ORIGIN_ENV, TOKEN_ENV, parse_origins
from ..store import Store
from .app import create_app

DEV_PORT = 8772


def main() -> None:
    ap = argparse.ArgumentParser(description="Privacy local API (hub backend contract).")
    ap.add_argument("--port", type=int, default=DEV_PORT)
    ap.add_argument("--db", type=Path, help="SQLite file (default: .privacy_data/privacy.sqlite3)")
    ap.add_argument("--static", type=Path, help="UI folder to serve (default: ui)")
    ap.add_argument("--no-background", action="store_true", help="don't run the periodic file search and permissions check")
    args = ap.parse_args()

    token = os.environ.get(TOKEN_ENV) or secrets.token_urlsafe(24)
    store = Store(args.db or settings.default_db_path())
    app = create_app(store, token=token, origins=parse_origins(os.environ.get(ORIGIN_ENV)),
                     static_dir=args.static or settings.default_static_dir(), background=not args.no_background)
    if not os.environ.get(TOKEN_ENV):
        print(f"Session token generated. Open the UI with:\n  http://127.0.0.1:{args.port}/#token={token}\n", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
