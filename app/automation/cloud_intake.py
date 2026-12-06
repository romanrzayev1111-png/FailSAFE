"""Mail intake from Microsoft 365 (Microsoft Graph) and Gmail (Gmail API) (T28).

The same Mailbox protocol as the IMAP quarantine mailbox in intake.py: fetch unread mail from a dedicated quarantine
folder (Graph) or label (Gmail), mark it as read once a case exists, and release by MOVING the original message back to
the inbox. Nothing here sends mail.

Safety
- Only fixed Microsoft / Google endpoints are called; no address comes from a user or from mail.
- Every id that goes into a URL is checked against a strict pattern first; JSON answers and raw messages are size-capped.
- Every request has a timeout. Secrets come only from the environment and are never stored, logged or shown.
- Off unless every required variable is set (see .env.example):
    Microsoft 365  FAILSAFE_INTAKE_GRAPH_TENANT_ID, _CLIENT_ID, _CLIENT_SECRET, _MAILBOX
                   (+ _FOLDER, display name of the quarantine folder, default FailSafe-Quarantine)
                   App registration with the application permission Mail.ReadWrite, limited to the quarantine mailbox
                   with an application access policy.
    Gmail          FAILSAFE_INTAKE_GMAIL_CLIENT_ID, _CLIENT_SECRET, _REFRESH_TOKEN
                   (+ _LABEL, default FailSafe-Quarantine); OAuth scope https://www.googleapis.com/auth/gmail.modify
"""
from __future__ import annotations

import base64
import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import quote, urlencode

from app.automation.contract import MAX_MESSAGE_BYTES

HTTP_TIMEOUT_SECONDS = 20
MAX_JSON_BYTES = 2 * 1024 * 1024
MAX_FETCH_PER_POLL = 25
MAX_LIST = 200          # read-only mode lists up to this many recent ids, then fetches only the unknown ones
GRAPH_LOGIN = "https://login.microsoftonline.com"
GRAPH_API = "https://graph.microsoft.com/v1.0"
GOOGLE_OAUTH_URL = "https://oauth2.googleapis.com/token"
GMAIL_API = "https://gmail.googleapis.com/gmail/v1/users/me"
_TENANT_RE = re.compile(r"^[A-Za-z0-9.-]{1,100}$")
_MAILBOX_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}$")
_GRAPH_ID_RE = re.compile(r"^[A-Za-z0-9_=+/-]{1,400}$")
_GMAIL_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,100}$")

# transport(method, url, headers, body, timeout) -> (HTTP status, response bytes); injectable for tests
Transport = Callable[[str, str, dict, "bytes | None", float], "tuple[int, bytes]"]


class CloudMailboxError(Exception):
    """The provider refused or answered with something unusable. The message never contains a secret."""


def urllib_transport(method: str, url: str, headers: dict, body: bytes | None, timeout: float) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    # B310: the URL is always one of the fixed https endpoints above, with checked ids.
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
            return resp.status, resp.read(MAX_MESSAGE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        return exc.code, b""


def _mode(env) -> dict:
    from app.automation.intake import env_lookback_days, env_read_only
    return {"read_only": env_read_only(env), "lookback_days": env_lookback_days(env)}


def _num(env, key, default, lo, hi):
    try:
        return max(lo, min(hi, int(env.get(key, default))))
    except (TypeError, ValueError):
        return default


def _json(status: int, raw: bytes, what: str) -> dict:
    if status in (401, 403):
        raise CloudMailboxError(f"{what}: the provider refused the credentials (HTTP {status})")
    if status not in (200, 201):
        raise CloudMailboxError(f"{what}: HTTP {status}")
    if len(raw) > MAX_JSON_BYTES:
        raise CloudMailboxError(f"{what}: answer too large")
    try:
        doc = json.loads(raw.decode("utf-8", errors="replace") or "{}")
    except ValueError as exc:
        raise CloudMailboxError(f"{what}: answer is not JSON") from exc
    if not isinstance(doc, dict):
        raise CloudMailboxError(f"{what}: unexpected answer")
    return doc


class _TokenCache:
    def __init__(self):
        self.value, self.expires = "", 0.0

    def get(self, fetch) -> str:
        if not self.value or time.monotonic() > self.expires - 60:
            token, ttl = fetch()
            self.value, self.expires = token, time.monotonic() + max(60, ttl)
        return self.value


# ---------------------------------------------------------------- Microsoft 365 (Graph)

@dataclass
class GraphConfig:
    tenant_id: str
    client_id: str
    client_secret: str = field(repr=False)
    mailbox: str = ""
    folder: str = "FailSafe-Quarantine"
    org_id: int = 1
    poll_seconds: int = 60
    source: str = "graph"
    read_only: bool = False
    lookback_days: int = 7

    @classmethod
    def from_env(cls, env=None) -> "GraphConfig | None":
        env = os.environ if env is None else env
        tenant = env.get("FAILSAFE_INTAKE_GRAPH_TENANT_ID", "").strip()
        client = env.get("FAILSAFE_INTAKE_GRAPH_CLIENT_ID", "").strip()
        secret = env.get("FAILSAFE_INTAKE_GRAPH_CLIENT_SECRET", "")
        mailbox = env.get("FAILSAFE_INTAKE_GRAPH_MAILBOX", "").strip()
        if not (tenant and client and secret and mailbox):
            return None
        if not _TENANT_RE.match(tenant) or not _MAILBOX_RE.match(mailbox):
            return None
        return cls(tenant_id=tenant, client_id=client, client_secret=secret, mailbox=mailbox,
                   folder=env.get("FAILSAFE_INTAKE_GRAPH_FOLDER", "FailSafe-Quarantine").strip() or "FailSafe-Quarantine",
                   org_id=_num(env, "FAILSAFE_INTAKE_ORG_ID", 1, 1, 10**9),
                   poll_seconds=_num(env, "FAILSAFE_INTAKE_POLL_SECONDS", 60, 15, 86400), **_mode(env))

    def describe(self) -> dict:
        """Safe to show: never includes the client secret."""
        return {"source": "graph", "mailbox": self.mailbox, "folder": self.folder, "tenant": self.tenant_id,
                "org_id": self.org_id, "poll_seconds": self.poll_seconds, "read_only": self.read_only,
                "lookback_days": self.lookback_days}


class GraphMailbox:
    """Microsoft 365 quarantine folder through Microsoft Graph (application permission, client credentials)."""
    name = "graph"

    def __init__(self, cfg: GraphConfig, transport: Transport | None = None):
        self.cfg = cfg
        self._transport = transport or urllib_transport
        self._token = _TokenCache()
        self._folder_id = ""

    def _call(self, method, url, *, body=None, ctype=None, raw=False, auth=True):
        headers = {"Accept": "application/json"}
        if auth:
            headers["Authorization"] = "Bearer " + self._token.get(self._fetch_token)
        if ctype:
            headers["Content-Type"] = ctype
        status, data = self._transport(method, url, headers, body, HTTP_TIMEOUT_SECONDS)
        if raw:
            if status != 200:
                raise CloudMailboxError(f"message download: HTTP {status}")
            return data
        return _json(status, data, "Microsoft Graph")

    def _fetch_token(self):
        body = urlencode({"grant_type": "client_credentials", "client_id": self.cfg.client_id,
                          "client_secret": self.cfg.client_secret, "scope": "https://graph.microsoft.com/.default"}).encode()
        doc = self._call("POST", f"{GRAPH_LOGIN}/{quote(self.cfg.tenant_id)}/oauth2/v2.0/token", body=body,
                         ctype="application/x-www-form-urlencoded", auth=False)
        token = doc.get("access_token")
        if not isinstance(token, str) or not token:
            raise CloudMailboxError("Microsoft sign-in did not return a token")
        return token, int(doc.get("expires_in") or 3600)

    def _user(self) -> str:
        return f"{GRAPH_API}/users/{quote(self.cfg.mailbox)}"

    def _folder(self) -> str:
        if not self._folder_id:
            name = self.cfg.folder.replace("'", "''")
            doc = self._call("GET", f"{self._user()}/mailFolders?" + urlencode({"$filter": f"displayName eq '{name}'",
                                                                                "$select": "id"}))
            ids = [f.get("id") for f in doc.get("value") or [] if isinstance(f, dict)]
            if not ids or not isinstance(ids[0], str) or not _GRAPH_ID_RE.match(ids[0]):
                raise CloudMailboxError(f"folder {self.cfg.folder!r} not found in the quarantine mailbox")
            self._folder_id = ids[0]
        return self._folder_id

    @property
    def read_only(self) -> bool:
        return self.cfg.read_only

    def check(self) -> dict:
        """Sign in and find the folder; no message is read or changed."""
        self._folder()
        return {"folder": self.cfg.folder, "mailbox": self.cfg.mailbox}

    def fetch_new(self, limit: int = MAX_FETCH_PER_POLL, skip=None):
        """Managed mode: unread mail. Read-only mode: mail received in the last lookback_days days that `skip` does
        not know (reading $value never marks a message as read)."""
        from app.automation.intake import MailboxMessage, since
        if self.read_only:
            query = {"$filter": "receivedDateTime ge " + since(self.cfg.lookback_days).strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "$top": str(MAX_LIST), "$select": "id"}
        else:
            query = {"$filter": "isRead eq false", "$top": str(min(limit, MAX_FETCH_PER_POLL)), "$select": "id"}
        doc = self._call("GET", f"{self._user()}/mailFolders/{quote(self._folder())}/messages?" + urlencode(query))
        out = []
        for item in doc.get("value") or []:
            mid = item.get("id") if isinstance(item, dict) else None
            if not isinstance(mid, str) or not _GRAPH_ID_RE.match(mid) or (skip and skip(mid)):
                continue
            if len(out) >= limit:
                break
            raw = self._call("GET", f"{self._user()}/messages/{quote(mid, safe='')}/$value", raw=True)
            if raw and len(raw) <= MAX_MESSAGE_BYTES:
                out.append(MailboxMessage(ref=mid, raw=bytes(raw)))
        return out

    def mark_processed(self, ref: str) -> None:
        if self.read_only or not _GRAPH_ID_RE.match(ref or ""):
            return
        self._call("PATCH", f"{self._user()}/messages/{quote(ref, safe='')}", body=b'{"isRead": true}',
                   ctype="application/json")

    def release(self, ref: str) -> str | None:
        """Move the ORIGINAL message to the inbox (Graph move). Never a new send. None on success, else an error."""
        if not _GRAPH_ID_RE.match(ref or ""):
            return "invalid mailbox reference"
        if self.read_only:
            from app.automation.intake import READ_ONLY_RELEASE
            return READ_ONLY_RELEASE
        try:
            self._call("POST", f"{self._user()}/messages/{quote(ref, safe='')}/move",
                       body=b'{"destinationId": "inbox"}', ctype="application/json")
            return None
        except Exception as exc:
            return f"release failed: {type(exc).__name__}"


# ---------------------------------------------------------------- Gmail

@dataclass
class GmailConfig:
    client_id: str
    client_secret: str = field(repr=False)
    refresh_token: str = field(repr=False, default="")
    label: str = "FailSafe-Quarantine"
    org_id: int = 1
    poll_seconds: int = 60
    source: str = "gmail"
    read_only: bool = False
    lookback_days: int = 7

    @classmethod
    def from_env(cls, env=None) -> "GmailConfig | None":
        env = os.environ if env is None else env
        client = env.get("FAILSAFE_INTAKE_GMAIL_CLIENT_ID", "").strip()
        secret = env.get("FAILSAFE_INTAKE_GMAIL_CLIENT_SECRET", "")
        refresh = env.get("FAILSAFE_INTAKE_GMAIL_REFRESH_TOKEN", "")
        if not (client and secret and refresh):
            return None
        return cls(client_id=client, client_secret=secret, refresh_token=refresh,
                   label=env.get("FAILSAFE_INTAKE_GMAIL_LABEL", "FailSafe-Quarantine").strip() or "FailSafe-Quarantine",
                   org_id=_num(env, "FAILSAFE_INTAKE_ORG_ID", 1, 1, 10**9),
                   poll_seconds=_num(env, "FAILSAFE_INTAKE_POLL_SECONDS", 60, 15, 86400), **_mode(env))

    def describe(self) -> dict:
        """Safe to show: never includes the client secret or the refresh token."""
        return {"source": "gmail", "label": self.label, "org_id": self.org_id, "poll_seconds": self.poll_seconds,
                "read_only": self.read_only, "lookback_days": self.lookback_days}


class GmailMailbox:
    """Gmail quarantine label through the Gmail API (OAuth refresh token, scope gmail.modify)."""
    name = "gmail"

    def __init__(self, cfg: GmailConfig, transport: Transport | None = None):
        self.cfg = cfg
        self._transport = transport or urllib_transport
        self._token = _TokenCache()
        self._label_id = ""

    def _call(self, method, url, *, body=None, ctype=None, auth=True):
        headers = {"Accept": "application/json"}
        if auth:
            headers["Authorization"] = "Bearer " + self._token.get(self._fetch_token)
        if ctype:
            headers["Content-Type"] = ctype
        status, data = self._transport(method, url, headers, body, HTTP_TIMEOUT_SECONDS)
        return _json(status, data, "Gmail API")

    def _fetch_token(self):
        body = urlencode({"grant_type": "refresh_token", "client_id": self.cfg.client_id,
                          "client_secret": self.cfg.client_secret, "refresh_token": self.cfg.refresh_token}).encode()
        doc = self._call("POST", GOOGLE_OAUTH_URL, body=body, ctype="application/x-www-form-urlencoded", auth=False)
        token = doc.get("access_token")
        if not isinstance(token, str) or not token:
            raise CloudMailboxError("Google sign-in did not return a token")
        return token, int(doc.get("expires_in") or 3600)

    def _label(self) -> str:
        if not self._label_id:
            doc = self._call("GET", f"{GMAIL_API}/labels")
            ids = [lb.get("id") for lb in doc.get("labels") or []
                   if isinstance(lb, dict) and lb.get("name") == self.cfg.label]
            if not ids or not isinstance(ids[0], str) or not _GMAIL_ID_RE.match(ids[0]):
                raise CloudMailboxError(f"label {self.cfg.label!r} not found in the quarantine mailbox")
            self._label_id = ids[0]
        return self._label_id

    @property
    def read_only(self) -> bool:
        return self.cfg.read_only

    def check(self) -> dict:
        """Sign in and find the label; no message is read or changed."""
        self._label()
        return {"folder": self.cfg.label}

    def fetch_new(self, limit: int = MAX_FETCH_PER_POLL, skip=None):
        """Managed mode: unread mail. Read-only mode: mail of the last lookback_days days that `skip` does not know
        (format=raw never removes the UNREAD label)."""
        from app.automation.intake import MailboxMessage
        if self.read_only:
            query = {"labelIds": self._label(), "q": f"newer_than:{self.cfg.lookback_days}d", "maxResults": str(MAX_LIST)}
        else:
            query = {"labelIds": self._label(), "q": "is:unread", "maxResults": str(min(limit, MAX_FETCH_PER_POLL))}
        doc = self._call("GET", f"{GMAIL_API}/messages?" + urlencode(query))
        out = []
        for item in doc.get("messages") or []:
            mid = item.get("id") if isinstance(item, dict) else None
            if not isinstance(mid, str) or not _GMAIL_ID_RE.match(mid) or (skip and skip(mid)):
                continue
            if len(out) >= limit:
                break
            msg = self._call("GET", f"{GMAIL_API}/messages/{mid}?format=raw")
            encoded = msg.get("raw")
            if not isinstance(encoded, str):
                continue
            try:
                raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
            except ValueError:
                continue
            if raw and len(raw) <= MAX_MESSAGE_BYTES:
                out.append(MailboxMessage(ref=mid, raw=raw))
        return out

    def mark_processed(self, ref: str) -> None:
        if self.read_only or not _GMAIL_ID_RE.match(ref or ""):
            return
        self._call("POST", f"{GMAIL_API}/messages/{ref}/modify", body=b'{"removeLabelIds": ["UNREAD"]}',
                   ctype="application/json")

    def release(self, ref: str) -> str | None:
        """Put the ORIGINAL message back in the inbox (add INBOX, remove the quarantine label). Never a new send."""
        if not _GMAIL_ID_RE.match(ref or ""):
            return "invalid mailbox reference"
        if self.read_only:
            from app.automation.intake import READ_ONLY_RELEASE
            return READ_ONLY_RELEASE
        try:
            body = json.dumps({"addLabelIds": ["INBOX"], "removeLabelIds": [self._label()]}).encode()
            self._call("POST", f"{GMAIL_API}/messages/{ref}/modify", body=body, ctype="application/json")
            return None
        except Exception as exc:
            return f"release failed: {type(exc).__name__}"
