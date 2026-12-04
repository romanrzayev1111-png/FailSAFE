"""Organisation-scoped alert dispatch and calendar posture PDF generation."""
from __future__ import annotations

import base64
import http.client
import json
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from fpdf import FPDF

from app import db, leak_monitor
from app.collector import offline_mode
from app.lookalike import apply_marks, panel_counts
from app.monitor import VERDICT_RANK
from app.pdf_report import _portable

CHANNELS = ("telegram", "webhook")
CADENCES = ("weekly", "monthly")
LOOKALIKE_EVENTS = frozenset({"LOOKALIKE_NEW", "LOOKALIKE_MAIL_READY"})


def telegram_document(chat: str, attachment: bytes) -> tuple[bytes, str]:
    boundary = f"failsafe-{secrets.token_hex(16)}"
    start = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n{chat}\r\n"
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"failsafe-posture.pdf\"\r\n"
        "Content-Type: application/pdf\r\n\r\n"
    ).encode("ascii")
    return start + attachment + f"\r\n--{boundary}--\r\n".encode("ascii"), f"multipart/form-data; boundary={boundary}"


def configured_transport(org_id: int, channel: str, message: dict) -> None:
    """Send only to an operator-configured endpoint, with no redirect handling."""
    if offline_mode() or os.environ.get("FAILSAFE_INTEGRATION_LIVE") != "1":
        raise RuntimeError("live delivery is disabled")
    prefix = f"FAILSAFE_INTEGRATION_{org_id}_"
    headers = {"Content-Type": "application/json"}
    attachment = message.get("pdf")
    metadata = {key: value for key, value in message.items() if key != "pdf"}
    if channel == "telegram":
        secret = os.environ.get(prefix + "TELEGRAM_TOKEN", "")
        chat = os.environ.get(prefix + "TELEGRAM_CHAT_ID", "")
        if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", secret) or not re.fullmatch(r"-?[0-9]+", chat):
            raise ValueError("Telegram destination is unavailable")
        host, path = "api.telegram.org", f"/bot{secret}/sendMessage"
        if attachment is None:
            payload = {"chat_id": chat, "text": json.dumps(metadata, ensure_ascii=False)}
            body = json.dumps(payload).encode("utf-8")
        else:
            path = f"/bot{secret}/sendDocument"
            body, headers["Content-Type"] = telegram_document(chat, attachment)
    elif channel == "webhook":
        url = urlsplit(os.environ.get(prefix + "WEBHOOK_URL", ""))
        allowed = {name.strip().lower() for name in os.environ.get("FAILSAFE_WEBHOOK_ALLOWED_HOSTS", "").split(",") if name.strip()}
        if url.scheme != "https" or url.hostname not in allowed or url.username or url.password or url.fragment or url.port not in (None, 443):
            raise ValueError("webhook destination is unavailable")
        host, path = url.hostname, url.path or "/"
        if url.query:
            path += "?" + url.query
        secret = os.environ.get(prefix + "WEBHOOK_TOKEN")
        if secret:
            headers["Authorization"] = f"Bearer {secret}"
        if attachment is not None:
            metadata["pdf_base64"] = base64.b64encode(attachment).decode("ascii")
        body = json.dumps(metadata).encode("utf-8")
    else:
        raise ValueError("unsupported channel")
    connection = http.client.HTTPSConnection(host, timeout=5)
    try:
        connection.request("POST", path, body=body, headers=headers)
        if not 200 <= connection.getresponse().status < 300:
            raise RuntimeError("delivery rejected")
    finally:
        connection.close()


def live_transport():
    return configured_transport if not offline_mode() and os.environ.get("FAILSAFE_INTEGRATION_LIVE") == "1" else None


def timestamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def report_period(now: datetime, cadence: str) -> tuple[str, str]:
    day = now.astimezone(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    if cadence == "weekly":
        end = day - timedelta(days=day.weekday())
        start = end - timedelta(days=7)
    elif cadence == "monthly":
        end = day.replace(day=1)
        start = (end - timedelta(days=1)).replace(day=1)
    else:
        raise ValueError("unsupported report cadence")
    return timestamp(start), timestamp(end)


def send_notification(org_id: int, channel: str, event_key: str, message: dict, *, deliver=None) -> str:
    """Claim once, then call an injected transport and audit the outcome without logging payloads."""
    if channel not in CHANNELS:
        return "unavailable"
    delivery_id = db.claim_integration_delivery(org_id, channel, event_key)
    if delivery_id is None:
        return "duplicate"
    detail = {"channel": channel, "event": message["type"]}
    db.append_audit_log(org_id, None, None, "integration.attempt", target_id=str(delivery_id), detail=detail)
    outcome = "not_checked"
    if deliver is not None:
        try:
            deliver(org_id, channel, message)
            outcome = "delivered"
        except Exception:
            outcome = "failed"
    db.finish_integration_delivery(org_id, delivery_id, outcome)
    db.append_audit_log(org_id, None, None, "integration.outcome", target_id=str(delivery_id),
                        detail={**detail, "outcome": outcome})
    return outcome


def collect_alerts(org_id: int, now: datetime) -> list[tuple[str, dict]]:
    since = timestamp(now - timedelta(days=1))
    end = timestamp(now)
    alerts = []
    for event in db.list_events(since=since, until=end, limit=1000, org_id=org_id):
        if event["seeded"] or not db.is_verified_org_domain_or_subdomain(org_id, event["domain"]):
            continue
        kind = event["type"]
        if kind == "verdict_changed" and isinstance(event["old_value"], str) and isinstance(event["new_value"], str):
            if VERDICT_RANK.get(event["new_value"], 0) < VERDICT_RANK.get(event["old_value"], 0):
                alerts.append((f"drift:{event['id']}", {"type": "verdict_regression", "domain": event["domain"]}))
        elif kind in LOOKALIKE_EVENTS:
            alerts.append((f"drift:{event['id']}", {"type": "active_lookalike", "domain": event["domain"],
                                                   "candidate": (event["new_value"] or {}).get("ascii")}))
    for notice in leak_monitor.notifications(org_id, since=since):
        if notice["received_at"] <= end:
            alerts.append((f"breach:{notice['id']}", {"type": leak_monitor.BREACH_EVENT, "domain": notice["domain"]}))
    day = now.astimezone(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    start = timestamp(day - timedelta(days=1))
    today = timestamp(day)
    current = db.phishing_case_count(org_id, start, today)
    previous = db.phishing_case_count(org_id, timestamp(day - timedelta(days=2)), start)
    if current >= 5 and current >= previous * 2:
        alerts.append((f"spike:{start}", {"type": "phishing_spike", "cases": current, "previous_cases": previous}))
    return alerts


def build_posture_pdf(org_id: int, cadence: str, start: str, end: str) -> bytes:
    """Render the stored evidence for a closed UTC interval."""
    domains = [item["name"] for item in db.list_org_domains(org_id) if item["status"] == "verified"]
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.multi_cell(0, 9, f"{cadence.title()} posture report", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", size=10)

    def line(value):
        pdf.multi_cell(0, 5, _portable(value), new_x="LMARGIN", new_y="NEXT")

    line(f"Period: {start} through {end} (end exclusive)")
    line("Verdict history")
    for domain in domains:
        for row in reversed(db.scan_history_since(domain, start, limit=1000, org_id=org_id)):
            if row["scanned_at"] < end and row["verdict"] and not row["seeded"] and not row["offline"]:
                line(f"{row['scanned_at']} {domain} {row['verdict']} (score {row['score']})")
    line("Drift and lookalikes")
    for event in reversed(db.list_events(since=start, until=end, limit=1000, org_id=org_id)):
        if event["detected_at"] < end and not event["seeded"] and event["domain"] in domains:
            line(f"{event['detected_at']} {event['description']}")
    line("Sender inventory changes")
    inventories = list(reversed(db.posture_inventory_history(org_id, end)))
    for inventory in inventories:
        line(f"{inventory['uploaded_at']}: {len(inventory.get('senders', []))} sources; "
             f"{inventory.get('total_volume', 'unavailable')} messages")
    if len(inventories) == 2 and inventories[-1]["uploaded_at"] >= start:
        prior, current = (
            {sender["source_ip"] for sender in inventory.get("senders", []) if sender.get("source_ip")}
            for inventory in inventories
        )
        line(f"Latest snapshot compared with its predecessor: {len(current - prior)} added, {len(prior - current)} removed")
    line("Automation cases")
    stats = db.automation_case_stats(org_id, start, before=end)
    for key in ("total", "blocked", "released", "review", "false_positives", "false_negatives", "fp_rate", "fn_rate"):
        value = stats[key] if stats[key] is not None else "unavailable"
        line(f"{key.replace('_', ' ').capitalize()}: {value}")
    line("Lookalike exposure")
    for domain in domains:
        snapshot = db.posture_lookalike_snapshot(org_id, domain, end)
        if snapshot and not snapshot.get("offline"):
            counts = panel_counts(apply_marks(snapshot, db.lookalike_marks(domain, org_id=org_id)))
            line(f"{domain}: {counts['mail']} mail-ready and {counts['web']} web-address observations")
    line("Breach notification summaries")
    for item in leak_monitor.notifications(org_id, since=start):
        if item["received_at"] < end:
            line(f"{item['domain']}: {item['affected_accounts']} affected accounts (synthetic)")
    return bytes(pdf.output())


def run_schedule(*, clock=lambda: datetime.now(timezone.utc), deliver=None) -> None:
    now = clock()
    for org_id in db.integration_orgs():
        options = db.integration_options(org_id)
        channels = [channel for channel in CHANNELS if options[channel]]
        if channels and deliver is not None:
            for key, message in collect_alerts(org_id, now):
                for channel in channels:
                    send_notification(org_id, channel, key, message, deliver=deliver)
        periods = {(row["cadence"], row["period_start"]) for row in db.list_posture_pdfs(org_id)}
        for cadence in CADENCES:
            if not options[cadence]:
                continue
            start, end = report_period(now, cadence)
            if (cadence, start) in periods:
                continue
            pdf = build_posture_pdf(org_id, cadence, start, end)
            if db.save_posture_pdf(org_id, cadence, start, end, pdf):
                db.append_audit_log(org_id, None, None, "posture.generated", detail={"cadence": cadence, "start": start})
                if options["report_delivery"] and deliver is not None:
                    for channel in channels:
                        send_notification(org_id, channel, f"report:{cadence}:{start}",
                                          {"type": "posture_report", "cadence": cadence, "pdf": pdf}, deliver=deliver)
