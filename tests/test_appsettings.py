"""Test credentials come from tests/appsettings.test.json (git-ignored), never from the code."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tests import appsettings

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def temp_settings(tmp_path, monkeypatch):
    monkeypatch.setattr(appsettings, "SETTINGS_FILE", tmp_path / "appsettings.test.json")
    monkeypatch.setattr(appsettings, "_cache", None)
    return tmp_path / "appsettings.test.json"


def test_missing_file_is_created_with_random_values(temp_settings):
    values = appsettings.load()
    assert set(values) >= set(appsettings.KEYS) and all(len(v) >= 12 for v in values.values())
    assert json.loads(temp_settings.read_text(encoding="utf-8")) == values


def test_existing_values_are_kept_and_empty_ones_filled(temp_settings):
    kept = "my-own-local-value-123"
    temp_settings.write_text(json.dumps({"admin_password": kept, "secret_key": ""}), encoding="utf-8")
    values = appsettings.load()
    assert values["admin_password"] == kept and len(values["secret_key"]) >= 12 and values["imap_password"]


def test_broken_file_is_replaced_and_unknown_names_are_refused(temp_settings):
    temp_settings.write_text("{not json", encoding="utf-8")
    assert len(appsettings.setting("secret_key")) >= 12
    with pytest.raises(KeyError):
        appsettings.setting("not_a_setting")


def test_example_file_lists_every_key_with_empty_values():
    example = json.loads(appsettings.EXAMPLE_FILE.read_text(encoding="utf-8"))
    assert set(example) == set(appsettings.KEYS) and all(v == "" for v in example.values())


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_real_settings_file_is_git_ignored_and_example_is_not():
    def ignored(rel):
        return subprocess.run(["git", "check-ignore", "-q", rel], cwd=ROOT).returncode == 0
    assert ignored("tests/appsettings.test.json") and not ignored("tests/appsettings.test.example.json")


def test_no_password_like_literals_in_test_code():
    """Any quoted string that looks like a strong password (upper, lower, digit, symbol, 10+ chars) must come from
    tests/appsettings.test.json instead of the code."""
    quoted = re.compile(r"""["']([^"'\s]{10,64})["']""")
    hits = []
    for f in (ROOT / "tests").glob("*.py"):
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            for m in quoted.finditer(line):
                v = m.group(1)
                if (re.search(r"[A-Z]", v) and re.search(r"[a-z]", v) and re.search(r"\d", v) and re.search(r"[!@#$%^&*]", v)
                        and not re.search(r"[/<>(){}\=\[]", v)):
                    hits.append(f"{f.name}:{n}")
    assert not hits, hits


def test_no_password_values_in_key_value_or_call_form():
    """Secret scanners flag `"password": "..."`, `password="..."` and `verify_password("...")` whatever the value is
    (wrong, short or dummy passwords included). Tests take such values from password("<label>") instead."""
    kv = re.compile(r"""["'](?:password|passwd|pwd|pass|new_password|current_password|confirm_password|secret|api_key)["']\s*:\s*["']""", re.I)
    kw = re.compile(r"""(?:password|passwd|pwd|new_password|current_password|confirm_password)\s*=\s*["']""", re.I)
    call = re.compile(r"""(?:verify_password|hash_password|authenticate_user\([^,]+,)\s*\(?\s*["']""")
    hits = []
    for f in (ROOT / "tests").glob("*.py"):
        if f.name == "test_appsettings.py":
            continue
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            if kv.search(line) or kw.search(line) or call.search(line):
                hits.append(f"{f.name}:{n}: {line.strip()[:90]}")
    assert not hits, hits
