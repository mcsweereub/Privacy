"""Where things are. Everything can be overridden with environment variables."""

from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def data_dir() -> Path:
    d = Path(os.environ.get("PRIVACY_DATA_DIR") or REPO_ROOT / ".privacy_data")
    d.mkdir(parents=True, exist_ok=True)
    return d


def default_db_path() -> Path:
    return data_dir() / "privacy.sqlite3"


def default_static_dir() -> Path:
    return Path(os.environ.get("PRIVACY_STATIC") or REPO_ROOT / "ui")


def home() -> Path:
    return Path(os.environ.get("USERPROFILE") or Path.home())


DEFAULTS: dict = {
    # Folders searched for files holding personal details.
    "scan_folders": [str(home() / "Documents"), str(home() / "Downloads"), str(home() / "Desktop")],
    # Where "Move to private folder" puts files (encrypted with Windows EFS where available).
    "private_folder": str(home() / "Private"),
    # How often the file search and the permissions check run by themselves, in days (0 = only when asked).
    "scan_every_days": 7,
    "permissions_every_days": 1,
    # Optional Have I Been Pwned key for checking an email address (the password check needs none).
    "hibp_key": "",
}
