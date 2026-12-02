"""Test settings (credentials) loaded from tests/appsettings.test.json, never hard-coded in the code.

tests/appsettings.test.json is git-ignored. Copy tests/appsettings.test.example.json to it and fill in your own
values, or leave it absent: on the first test run any missing or empty value is filled with a random one and saved
to the file, so every clone has its own local values and none of them is ever committed.

    from tests.appsettings import setting
    password = setting("admin_password")
"""
from __future__ import annotations

import json
import secrets
from pathlib import Path

SETTINGS_FILE = Path(__file__).with_name("appsettings.test.json")
EXAMPLE_FILE = Path(__file__).with_name("appsettings.test.example.json")

# name -> random length used when the value is missing (all values must satisfy the app's 12-character password policy)
KEYS: dict[str, int] = {
    "admin_password": 24,     # password of the shared test user (tests/conftest.py)
    "secret_key": 32,         # FAILSAFE_SECRET_KEY used by HTTP tests
    "imap_password": 16,      # password of the fake quarantine mailbox in automation tests
    "sandbox_token": 24,      # API token of the fake CAPE sandbox in sandbox tests
}

_cache: dict[str, str] | None = None


def _read() -> dict:
    try:
        data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def load() -> dict[str, str]:
    """All test settings; fills and saves missing ones. Never raises because of the file."""
    global _cache
    if _cache is not None:
        return _cache
    data = _read()
    changed = False
    for name, length in KEYS.items():
        if not isinstance(data.get(name), str) or len(data[name]) < 12:
            data[name] = secrets.token_urlsafe(length)
            changed = True
    if changed:
        try:
            SETTINGS_FILE.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        except OSError:
            pass                                  # read-only checkout: the values still hold for this run
    _cache = {k: str(v) for k, v in data.items()}
    return _cache


def setting(name: str) -> str:
    if name not in KEYS:
        raise KeyError(f"unknown test setting {name!r}; add it to KEYS in tests/appsettings.py and to the example file")
    return load()[name]


def password(label: str) -> str:
    """A named extra password for one test (e.g. "rotated", "invited_user"), kept under "passwords" in the same
    git-ignored file. Created on first use; distinct labels get distinct values."""
    data = _read()
    data.update({k: v for k, v in load().items() if k in KEYS})
    pw = data.get("passwords") if isinstance(data.get("passwords"), dict) else {}
    value = pw.get(label)
    if not isinstance(value, str) or len(value) < 12:
        value = secrets.token_urlsafe(18)
        pw[label] = value
        data["passwords"] = pw
        try:
            SETTINGS_FILE.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        except OSError:
            pass
    return value
