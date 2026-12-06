"""Mail intake (T11): inbound mail that failed SPF, DKIM or DMARC enters Automation as a case.

Sources
  upload / demo   an analyst uploads raw .eml (stands in for the gateway feed in the demo)
  holdqueue       an existing hold-queue message is opened as a case (the hold queue stores the raw mail)
  imap            a dedicated quarantine mailbox that the mail gateway routes failing mail to, polled over IMAPS

  graph / gmail   a Microsoft 365 quarantine folder or a Gmail quarantine label (T28, app/automation/cloud_intake.py)

Credentials come only from the environment (FAILSAFE_INTAKE_IMAP_*, _GRAPH_*, _GMAIL_*); nothing is stored in the
database. One source at a time: IMAP, then Graph, then Gmail. An SMTP relay / milter is a later option behind the same
Mailbox protocol. Nothing here sends mail; release (T14) moves the original message inside the mailbox.

Read-only mode (v14 A1, the default: FAILSAFE_INTAKE_READ_ONLY=1): FailSafe only reads the folder (e.g. the Junk folder
of a domain with DMARC p=quarantine). It never flags, moves or deletes mail there; it looks at the last
FAILSAFE_INTAKE_LOOKBACK_DAYS days and remembers in its own database which messages it has already taken
(db.known_mailbox_refs), so a message becomes a case once. Set FAILSAFE_INTAKE_READ_ONLY=0 for the managed mode: mark
processed mail as read and move released mail back to the inbox.
"""
from __future__ import annotations

import imaplib
import logging
import os
import re
import ssl
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Protocol

from app.automation.contract import MAX_MESSAGE_BYTES, ParsedMessage, parse_message

log = logging.getLogger("failsafe.intake")
IMAP_TIMEOUT_SECONDS = 20
MAX_FETCH_PER_POLL = 25
_UID_RE = re.compile(r"^\d{1,12}$")
DEFAULT_LOOKBACK_DAYS = 7
READ_ONLY_RELEASE = "the quarantine mailbox is read-only, so the message was not moved"
_FALSE = ("0", "false", "no", "off")

# skip(ref) -> True when FailSafe already took this message (read-only mode keeps the mailbox untouched)
Skip = Callable[[str], bool]


def env_read_only(env) -> bool:
    """Read-only unless FAILSAFE_INTAKE_READ_ONLY is explicitly 0 / false / no / off."""
    return str(env.get("FAILSAFE_INTAKE_READ_ONLY", "1")).strip().lower() not in _FALSE


def env_lookback_days(env) -> int:
    try:
        return max(1, min(90, int(env.get("FAILSAFE_INTAKE_LOOKBACK_DAYS", DEFAULT_LOOKBACK_DAYS))))
    except (TypeError, ValueError):
        return DEFAULT_LOOKBACK_DAYS


def since(days: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(days=days)


def intake_decision(pm: ParsedMessage) -> str | None:
    """None when the message belongs in Automation, else the reason it does not."""
    if pm.error and not pm.sha256:
        return pm.error
    if not pm.auth_failed():
        a = pm.auth or {}
        return (f"SPF {a.get('spf', 'none')}, DKIM {a.get('dkim', 'none')}, DMARC {a.get('dmarc', 'none')}: only mail that "
                "failed SPF, DKIM or DMARC enters Automation; deliver it normally")
    if not pm.rcpt_domain:
        return "no recipient address found (Delivered-To, X-Original-To or To)"
    return None


def held_message_fields(pm: ParsedMessage) -> dict:
    """The dict db.add_held_message() stores, built from the contract parser (one parser for automation)."""
    return {
        "rcpt": pm.rcpt, "rcpt_domain": pm.rcpt_domain, "header_from": pm.from_header, "from_domain": pm.from_domain,
        "envelope_from": pm.return_path, "subject": pm.subject, "message_id": pm.message_id, "sent_date": pm.date,
        "spf": pm.auth.get("spf", "none"), "dkim": pm.auth.get("dkim", "none"), "dmarc": pm.auth.get("dmarc", "none"),
        "dmarc_policy": pm.auth.get("dmarc_policy", ""), "auth_results": pm.auth_results_raw, "size_bytes": pm.size,
        "sha256": pm.sha256,
        "attachments": [{"filename": a.filename, "content_type": a.declared_type, "size_bytes": a.size, "sha256": a.sha256}
                        for a in pm.attachments],
        "preview": (pm.body_text or "")[:4000],
    }


# ---------------------------------------------------------------- mailbox sources

@dataclass
class MailboxMessage:
    ref: str          # mailbox-specific id (IMAP UID)
    raw: bytes


class Mailbox(Protocol):
    name: str

    read_only: bool

    def fetch_new(self, limit: int = MAX_FETCH_PER_POLL, skip: Skip | None = None) -> list[MailboxMessage]: ...

    def mark_processed(self, ref: str) -> None: ...

    def release(self, ref: str) -> str | None: ...

    def check(self) -> dict: ...


@dataclass
class ImapConfig:
    host: str
    user: str
    password: str
    port: int = 993
    folder: str = "FailSafe-Quarantine"
    release_folder: str = "INBOX"
    org_id: int = 1
    poll_seconds: int = 60
    read_only: bool = False
    lookback_days: int = DEFAULT_LOOKBACK_DAYS

    @classmethod
    def from_env(cls, env=None) -> "ImapConfig | None":
        """None unless host, user and password are all set. Credentials never come from the database or the UI."""
        env = os.environ if env is None else env
        host, user, pw = (env.get("FAILSAFE_INTAKE_IMAP_HOST", "").strip(), env.get("FAILSAFE_INTAKE_IMAP_USER", "").strip(),
                          env.get("FAILSAFE_INTAKE_IMAP_PASSWORD", ""))
        if not (host and user and pw):
            return None

        def num(key, default, lo, hi):
            try:
                return max(lo, min(hi, int(env.get(key, default))))
            except (TypeError, ValueError):
                return default
        return cls(host=host, user=user, password=pw, port=num("FAILSAFE_INTAKE_IMAP_PORT", 993, 1, 65535),
                   folder=env.get("FAILSAFE_INTAKE_IMAP_FOLDER", "FailSafe-Quarantine") or "FailSafe-Quarantine",
                   release_folder=env.get("FAILSAFE_INTAKE_IMAP_RELEASE_FOLDER", "INBOX") or "INBOX",
                   org_id=num("FAILSAFE_INTAKE_ORG_ID", 1, 1, 10**9), poll_seconds=num("FAILSAFE_INTAKE_POLL_SECONDS", 60, 15, 86400),
                   read_only=env_read_only(env), lookback_days=env_lookback_days(env))

    def describe(self) -> dict:
        """Safe to show: never includes the password."""
        return {"source": "imap", "host": self.host, "port": self.port, "user": self.user, "folder": self.folder,
                "org_id": self.org_id, "poll_seconds": self.poll_seconds, "read_only": self.read_only,
                "lookback_days": self.lookback_days}


class ImapMailbox:
    """IMAPS (TLS, certificate verified) client for the quarantine mailbox. `factory` is injectable for tests."""
    name = "imap"

    def __init__(self, cfg: ImapConfig, factory=None):
        self.cfg = cfg
        self._factory = factory or (lambda: imaplib.IMAP4_SSL(cfg.host, cfg.port, ssl_context=ssl.create_default_context(),
                                                              timeout=IMAP_TIMEOUT_SECONDS))

    @property
    def read_only(self) -> bool:
        return self.cfg.read_only

    def _session(self, folder: str):
        conn = self._factory()
        conn.login(self.cfg.user, self.cfg.password)
        typ, _ = conn.select(_quote(folder))
        if typ != "OK":
            conn.logout()
            raise RuntimeError(f"folder {folder!r} not found")
        return conn

    def fetch_new(self, limit: int = MAX_FETCH_PER_POLL, skip: Skip | None = None) -> list[MailboxMessage]:
        """Managed mode: unseen mail. Read-only mode: mail of the last lookback_days days that `skip` does not know
        (BODY.PEEK never sets the seen flag)."""
        conn = self._session(self.cfg.folder)
        try:
            if self.read_only:
                typ, data = conn.uid("SEARCH", None, "SINCE", since(self.cfg.lookback_days).strftime("%d-%b-%Y"))
            else:
                typ, data = conn.uid("SEARCH", None, "UNSEEN")
            if typ != "OK":
                return []
            uids = [u.decode() for u in (data[0] or b"").split() if _UID_RE.match(u.decode())]
            uids = [u for u in uids if not (skip and skip(u))][:limit]
            out = []
            for uid in uids:
                typ, parts = conn.uid("FETCH", uid, "(BODY.PEEK[] RFC822.SIZE)")
                if typ != "OK":
                    continue
                raw = next((p[1] for p in parts or [] if isinstance(p, tuple) and len(p) > 1), b"")
                if raw and len(raw) <= MAX_MESSAGE_BYTES:
                    out.append(MailboxMessage(ref=uid, raw=bytes(raw)))
            return out
        finally:
            _close(conn)

    def check(self) -> dict:
        """Sign in and open the folder; nothing is read or changed. Raises on failure (see check_mailbox)."""
        conn = self._factory()
        try:
            conn.login(self.cfg.user, self.cfg.password)
            typ, data = conn.select(_quote(self.cfg.folder), readonly=True)
            if typ != "OK":
                raise RuntimeError(f"folder {self.cfg.folder!r} not found")
            count = (data or [b""])[0]
            count = count.decode() if isinstance(count, bytes) else str(count or "")
            return {"folder": self.cfg.folder, "messages": int(count) if count.isdigit() else None}
        finally:
            _close(conn)

    def mark_processed(self, ref: str) -> None:
        """Flag as seen so the next poll does not take it again. The message stays in the quarantine folder.
        Read-only mode changes nothing in the mailbox (FailSafe remembers the message itself)."""
        if self.read_only or not _UID_RE.match(ref or ""):
            return
        conn = self._session(self.cfg.folder)
        try:
            conn.uid("STORE", ref, "+FLAGS", "(\\Seen)")
        finally:
            _close(conn)

    def release(self, ref: str) -> str | None:
        """Move the ORIGINAL message to the recipient's inbox folder (COPY + delete). Never a new SMTP send.
        Returns None on success, else an error."""
        if not _UID_RE.match(ref or ""):
            return "invalid mailbox reference"
        if self.read_only:
            return READ_ONLY_RELEASE
        try:
            conn = self._session(self.cfg.folder)
        except Exception as exc:
            return f"mailbox unavailable: {type(exc).__name__}"
        try:
            typ, _ = conn.uid("COPY", ref, _quote(self.cfg.release_folder))
            if typ != "OK":
                return "copy to the inbox folder failed"
            conn.uid("STORE", ref, "+FLAGS", "(\\Deleted)")
            conn.expunge()
            return None
        except Exception as exc:
            return f"release failed: {type(exc).__name__}"
        finally:
            _close(conn)


def _quote(folder: str) -> str:
    return '"' + folder.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _close(conn) -> None:
    try:
        conn.logout()
    except Exception as exc:     # best effort: the server may already have closed the connection
        log.debug("imap logout failed: %s", type(exc).__name__)


def configured_mailbox() -> ImapMailbox | None:
    cfg = ImapConfig.from_env()
    return ImapMailbox(cfg) if cfg else None


def intake_config(env=None):
    """The configured quarantine source: IMAP first, then Microsoft 365 (Graph), then Gmail (T28). None when none is
    set. Every config has org_id, poll_seconds and describe(); the mailbox's `name` is the case source."""
    cfg = ImapConfig.from_env(env)
    if cfg:
        return cfg
    from app.automation import cloud_intake
    return cloud_intake.GraphConfig.from_env(env) or cloud_intake.GmailConfig.from_env(env)


def mailbox_for(cfg):
    """The Mailbox for a config from intake_config() (looked up at call time, so tests can replace a class)."""
    if cfg is None:
        return None
    if isinstance(cfg, ImapConfig):
        return ImapMailbox(cfg)
    from app.automation import cloud_intake
    if isinstance(cfg, cloud_intake.GraphConfig):
        return cloud_intake.GraphMailbox(cfg)
    if isinstance(cfg, cloud_intake.GmailConfig):
        return cloud_intake.GmailMailbox(cfg)
    return None


def fetch_from(mailbox, skip: Skip | None = None) -> tuple[list[MailboxMessage], str | None]:
    """Fetch new messages, never raising. Returns (messages, error)."""
    try:
        return mailbox.fetch_new(skip=skip), None
    except Exception as exc:
        return [], f"mailbox unavailable: {_reason(exc)}"


def check_mailbox(mailbox) -> tuple[dict | None, str | None]:
    """Connection test: sign in and find the folder, never raising and never reading a message. (info, error)."""
    try:
        return mailbox.check(), None
    except Exception as exc:
        return None, f"mailbox unavailable: {_reason(exc)}"


def _reason(exc: Exception) -> str:
    """A safe one-line reason: our own messages (folder not found, provider refused) are kept; anything else is only
    the exception type, so a server answer or a credential never reaches the UI or the log."""
    from app.automation.cloud_intake import CloudMailboxError
    if isinstance(exc, (CloudMailboxError, RuntimeError)) and str(exc):
        return str(exc)[:200]
    if isinstance(exc, imaplib.IMAP4.error):
        return "the IMAP server refused the sign-in or the command"
    return type(exc).__name__


__all__ = ["ImapConfig", "ImapMailbox", "Mailbox", "MailboxMessage", "READ_ONLY_RELEASE", "check_mailbox",
           "configured_mailbox", "env_lookback_days", "env_read_only", "fetch_from",
           "held_message_fields", "intake_config", "intake_decision", "mailbox_for", "parse_message"]
