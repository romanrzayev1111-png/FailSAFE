"""Synthetic domain breach notices with aggregate metadata only."""
from __future__ import annotations

import json
import os
import re
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from app import db

RETENTION_DAYS = 90
FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "automation" / "breach-notifications.json"
DATA_CLASSES = frozenset({"Email addresses", "Usernames", "Names", "Passwords", "Phone numbers"})
BREACH_EVENT = "breach_notification"


def enabled() -> bool:
    return os.environ.get("FAILSAFE_LEAK_MONITOR", "") == "1"


def retention_cutoff() -> str:
    return (datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_notice(row: object) -> dict | None:
    if not isinstance(row, dict) or row.keys() != {"notice", "breach_date", "data_classes", "affected_accounts"}:
        return None
    notice, when, classes, count = (row[key] for key in ("notice", "breach_date", "data_classes", "affected_accounts"))
    if not isinstance(notice, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9 -]{0,79}", notice):
        return None
    if type(count) is not int or not 1 <= count <= 1_000_000:
        return None
    if not isinstance(classes, list) or not classes or len(classes) > len(DATA_CLASSES):
        return None
    if not all(isinstance(item, str) and item in DATA_CLASSES for item in classes):
        return None
    try:
        when = date.fromisoformat(when).isoformat()
    except (TypeError, ValueError):
        return None
    return {"notice": notice, "breach_date": when, "data_classes": sorted(set(classes)), "affected_accounts": count}


def import_sample(org_id: int, domain: str) -> dict:
    if not enabled() or not db.is_verified_org_domain(org_id, domain):
        return {"imported": 0, "error": "sample unavailable"}
    try:
        rows = json.loads(FIXTURE.read_text(encoding="utf-8")).get(domain, [])
        notices = [parse_notice(row) for row in rows]
    except (OSError, ValueError, TypeError, AttributeError):
        return {"imported": 0, "error": "invalid sample"}
    if any(notice is None for notice in notices):
        return {"imported": 0, "error": "invalid sample"}
    db.purge_breach_notifications(org_id, retention_cutoff())
    imported = sum(db.save_breach_notification(org_id, domain, **notice) for notice in notices)
    return {"imported": imported, "error": None}


def notifications(org_id: int, *, notification_id: int | None = None, since: str | None = None) -> list[dict]:
    if not enabled():
        return []
    cutoff = retention_cutoff()
    db.purge_breach_notifications(org_id, cutoff)
    return db.breach_notifications(org_id, since=max(cutoff, since or cutoff), notification_id=notification_id)
