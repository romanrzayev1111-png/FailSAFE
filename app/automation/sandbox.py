"""Dynamic attachment analysis (T22): adapter to an isolated CAPEv2 sandbox (REST API).

The sandbox never runs on a developer laptop or on the FailSafe host. It is a separate, isolated virtual machine
(docs/SANDBOX_SETUP.md). FailSafe only talks to its REST API: it sends the attachment, reads the finished report
(score, signatures, processes, network contacts, dropped files) and turns it into Signals. FailSafe itself never
opens, unpacks or runs the file.

Interface for other analysers (Raul's attachment analyser, T21, can call it; the playbook does not run it yet):
    analyse_attachments(attachments, ctx) -> list[Signal]     one call for a message's attachments
    SandboxAnalyzer                                           Analyzer protocol (name "sandbox", make_analyzer())
    map_report(report, filename, sha256, task_id) -> list[Signal]   a CAPE JSON report -> Signals
    analyst_summary_input(signals) -> dict                     hook for a later AI summary (text findings only)

Off by default. Configured only through the environment, never through the web UI, so no user can point the
server at an address of their choice:
  FAILSAFE_SANDBOX_URL            base URL of the CAPE web API, e.g. http://192.0.2.10:8000   (empty = off)
  FAILSAFE_SANDBOX_TOKEN          CAPE API token, sent as "Authorization: Token <token>"
  FAILSAFE_SANDBOX_WAIT_SECONDS   how long one analysis waits for reports before it gives up (15)
  FAILSAFE_SANDBOX_HTTP_TIMEOUT   seconds per HTTP request (10)
  FAILSAFE_SANDBOX_MAX_MB         largest file sent (10)
  FAILSAFE_SANDBOX_MAX_FILES      most attachments sent per message (5)

A file the sandbox has already analysed is found by its SHA-256 and not sent again.

Result rules (docs/AUTOMATION_CONTRACT.md):
  sandbox off, misconfigured or not reachable   -> not_checked  (optional check: 0 points, informational)
  request timed out, report not ready in time, task failed, error
  answer, refused token or unreadable report    -> not_analysed (never treated as safe: the case goes to review)

Only the sandbox score adds points (critical / high / medium), so one finding is never counted twice. Processes,
network contacts and dropped files are 0-point context. Evidence is text only: file names, hashes, signature
names and defanged network indicators, never file content.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.policy import SMTP
from typing import Callable
from urllib.parse import urlsplit

from app.automation.contract import (
    MAX_TIMEOUT_SECONDS,
    AnalysisContext,
    Attachment,
    ParsedMessage,
    Signal,
    not_analysed,
    not_checked,
)

NAME = "sandbox"
MAX_RESPONSE_BYTES = 20 * 1024 * 1024
POLL_SECONDS = 3.0
DONE = "reported"
FAILED_STATUSES = ("failed_analysis", "failed_processing", "failed_reporting")
SCORE_CRITICAL = 8.0           # CAPE malscore runs from 0 to 10
SCORE_HIGH = 5.0
SCORE_MEDIUM = 2.0
MIN_SIGNATURE_SEVERITY = 2     # CAPE signature severity 1 (informational) .. 3+ (serious)
MAX_LISTED = 8                 # indicators listed per evidence line

# transport(method, url, headers, body, timeout) -> (HTTP status, response bytes).
# Raises SandboxUnavailable (or OSError) when the sandbox cannot be reached.
Transport = Callable[[str, str, dict, "bytes | None", float], "tuple[int, bytes]"]


class SandboxUnavailable(Exception):
    """The sandbox could not be reached (connection refused, DNS, TLS, network timeout). Reported as not_checked."""


class SandboxError(Exception):
    """The sandbox answered, but not with a usable result. Reported as not_analysed."""


def _env_float(name: str, default: float, low: float, high: float) -> float:
    try:
        return max(low, min(high, float(os.environ.get(name, "") or default)))
    except ValueError:
        return default


@dataclass
class SandboxConfig:
    url: str = ""
    token: str = field(default="", repr=False)
    wait_seconds: float = 15.0
    http_timeout: float = 10.0
    max_bytes: int = 10 * 1024 * 1024
    max_files: int = 5
    error: str | None = None

    @property
    def configured(self) -> bool:
        return bool(self.url)

    @property
    def enabled(self) -> bool:
        return bool(self.url) and self.error is None

    @classmethod
    def from_env(cls) -> "SandboxConfig":
        cfg = cls(url=(os.environ.get("FAILSAFE_SANDBOX_URL") or "").strip().rstrip("/"),
                  token=(os.environ.get("FAILSAFE_SANDBOX_TOKEN") or "").strip(),
                  wait_seconds=_env_float("FAILSAFE_SANDBOX_WAIT_SECONDS", 15, 1, 110),
                  http_timeout=_env_float("FAILSAFE_SANDBOX_HTTP_TIMEOUT", 10, 1, 60),
                  max_bytes=int(_env_float("FAILSAFE_SANDBOX_MAX_MB", 10, 1, 100) * 1024 * 1024),
                  max_files=int(_env_float("FAILSAFE_SANDBOX_MAX_FILES", 5, 1, 20)))
        cfg.error = validate_url(cfg.url) if cfg.url else None
        return cfg


def validate_url(url: str) -> str | None:
    """None when the sandbox URL is acceptable, else the reason: http(s) only, a host, no credentials or query."""
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return "FAILSAFE_SANDBOX_URL is not a valid URL"
    if parts.scheme not in ("http", "https") or not host:
        return "FAILSAFE_SANDBOX_URL must be an http:// or https:// address of the sandbox"
    if parts.username or parts.password or parts.query or parts.fragment:
        return "FAILSAFE_SANDBOX_URL must not contain credentials, a query or a fragment (put the token in FAILSAFE_SANDBOX_TOKEN)"
    return None


def urllib_transport(method: str, url: str, headers: dict, body: bytes | None, timeout: float) -> tuple[int, bytes]:
    """Default transport (standard library). The answer is read up to the size cap only."""
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    # B310: the URL comes only from FAILSAFE_SANDBOX_URL (admin config), and validate_url() allows http(s) only.
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
            return resp.status, resp.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        return exc.code, b""
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(exc, TimeoutError) or isinstance(reason, TimeoutError):
            # a configured sandbox that stops answering is a timeout: not analysed (never safe), not "not checked"
            raise SandboxError(f"the sandbox did not answer within {timeout:g} s") from exc
        raise SandboxUnavailable(type(reason).__name__) from exc


# ---------------------------------------------------------------- CAPE v2 API client

class CapeClient:
    """The four CAPE v2 calls FailSafe uses. Every answer is size-capped and checked before use.
    Endpoints follow the CAPEv2 apiv2 layout; check them against your CAPE version (docs/SANDBOX_SETUP.md)."""

    def __init__(self, cfg: SandboxConfig, transport: Transport | None = None):
        self.cfg = cfg
        self._transport = transport or urllib_transport

    def _call(self, method: str, path: str, body: bytes | None = None, ctype: str | None = None) -> dict:
        headers = {"Accept": "application/json"}
        if self.cfg.token:
            headers["Authorization"] = f"Token {self.cfg.token}"
        if ctype:
            headers["Content-Type"] = ctype
        try:
            status, raw = self._transport(method, self.cfg.url + path, headers, body, self.cfg.http_timeout)
        except (SandboxUnavailable, SandboxError):
            raise
        except TimeoutError as exc:
            raise SandboxError(f"the sandbox did not answer within {self.cfg.http_timeout:g} s") from exc
        except OSError as exc:
            raise SandboxUnavailable(type(exc).__name__) from exc
        if status in (401, 403):
            raise SandboxError(f"the sandbox refused the API token (HTTP {status})")
        if status != 200:
            raise SandboxError(f"the sandbox answered HTTP {status}")
        if len(raw) > MAX_RESPONSE_BYTES:
            raise SandboxError("the sandbox answer is larger than allowed")
        try:
            doc = json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError as exc:
            raise SandboxError("the sandbox answer is not JSON") from exc
        if not isinstance(doc, dict):
            raise SandboxError("the sandbox answer has an unexpected shape")
        if doc.get("error") is True:
            raise SandboxError("the sandbox reported an error: " + str(doc.get("error_value") or "unknown")[:120])
        return doc

    def find_reported(self, sha256: str) -> int | None:
        """Id of a finished earlier analysis of this exact file, if any."""
        data = self._call("GET", f"/apiv2/tasks/search/sha256/{sha256}/").get("data")
        for task in data if isinstance(data, list) else []:
            if isinstance(task, dict) and task.get("status") == DONE and isinstance(task.get("id"), int):
                return task["id"]
        return None

    def submit(self, filename: str, data: bytes) -> int:
        boundary = uuid.uuid4().hex
        safe = "".join(c for c in filename if c.isprintable() and c not in '"\\') or "attachment"
        head = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{safe[:200]}"\r\n'
                "Content-Type: application/octet-stream\r\n\r\n").encode("utf-8")
        body = head + data + f"\r\n--{boundary}--\r\n".encode("ascii")
        doc = self._call("POST", "/apiv2/tasks/create/file/", body, f"multipart/form-data; boundary={boundary}")
        data_field = doc.get("data")
        ids = data_field.get("task_ids") if isinstance(data_field, dict) else None
        if not isinstance(ids, list) or not ids or not isinstance(ids[0], int):
            raise SandboxError("the sandbox did not return a task id")
        return ids[0]

    def status(self, task_id: int) -> str:
        return str(self._call("GET", f"/apiv2/tasks/status/{int(task_id)}/").get("data") or "unknown")[:40]

    def report(self, task_id: int) -> dict:
        return self._call("GET", f"/apiv2/tasks/get/report/{int(task_id)}/json/")


# ---------------------------------------------------------------- report -> Signals

def defang(value: str) -> str:
    """Network indicators are shown, never made clickable: example[.]net, hxxp://..."""
    v = str(value or "").replace("http://", "hxxp://").replace("https://", "hxxps://")
    return v.replace(".", "[.]")


def _list(value) -> list:
    return value if isinstance(value, list) else []


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _score(report: dict) -> float | None:
    """CAPE puts the score in `malscore`; older Cuckoo-style reports in info.score."""
    for raw in (report.get("malscore"), _dict(report.get("info")).get("score")):
        if raw is None or isinstance(raw, bool):
            continue
        try:
            return max(0.0, min(10.0, float(raw)))
        except (TypeError, ValueError):
            continue
    return None


def _signatures(report: dict) -> list[dict]:
    sigs = [s for s in _list(report.get("signatures")) if isinstance(s, dict) and s.get("name")]
    for s in sigs:
        if not isinstance(s.get("severity"), int) or isinstance(s.get("severity"), bool):
            s["severity"] = 0
    sigs.sort(key=lambda s: -s["severity"])
    return sigs


def map_report(report: dict, filename: str, sha256: str, task_id: int) -> list[Signal]:
    """CAPE JSON report -> Signals. Tolerates missing sections; a report without a score is not usable."""
    if not isinstance(report, dict):
        return [not_analysed(NAME, f"the sandbox report for {filename} is not readable")]
    score = _score(report)
    if score is None:
        return [not_analysed(NAME, f"the sandbox report for {filename} has no score")]
    where = f"{filename} · sha256 {sha256[:16]}… · task {task_id} · score {score:g}/10"
    driving = [s for s in _signatures(report) if s["severity"] >= MIN_SIGNATURE_SEVERITY][:MAX_LISTED]
    names = ", ".join(str(s["name"])[:60] for s in driving)
    evidence = f"{where} · signatures: {names}" if names else where
    first = str(driving[0].get("description") or driving[0]["name"])[:160] if driving else ""
    observed = f" The most serious behaviour it observed: {first}." if first else ""

    out: list[Signal] = []
    if score >= SCORE_CRITICAL:
        out.append(Signal(NAME, "sandbox_malicious", "critical", 60, 0.9, evidence,
                          f"The isolated sandbox ran {filename} and observed behaviour typical of malware "
                          f"(score {score:g} of 10, from the signatures listed).{observed} Do not open the file."))
    elif score >= SCORE_HIGH:
        out.append(Signal(NAME, "sandbox_suspicious", "high", 35, 0.75, evidence,
                          f"The isolated sandbox ran {filename} and observed several suspicious actions "
                          f"(score {score:g} of 10).{observed}"))
    elif score >= SCORE_MEDIUM:
        out.append(Signal(NAME, "sandbox_suspicious", "medium", 15, 0.5, evidence,
                          f"The isolated sandbox ran {filename} and observed a few unusual actions "
                          f"(score {score:g} of 10).{observed}"))
    else:
        out.append(Signal(NAME, "sandbox_no_detections", "info", 0, 0.4, evidence,
                          f"The isolated sandbox ran {filename} and observed no harmful behaviour. This does not prove "
                          "the file is safe: some files stay quiet when they detect a sandbox."))

    procs = [str(p.get("process_name") or "?")[:60] for p in _list(_dict(report.get("behavior")).get("processes"))
             if isinstance(p, dict)]
    if procs:
        out.append(Signal(NAME, "sandbox_processes", "info", 0, 0.6, f"{filename}: " + ", ".join(procs[:MAX_LISTED]),
                          f"In the sandbox, opening {filename} started {len(procs)} process(es)."))

    net = _dict(report.get("network"))
    hosts: list[str] = []
    for item, key in [(d, "domain") for d in _list(net.get("domains"))] + [(h, "ip") for h in _list(net.get("hosts"))] \
            + [(r, "uri") for r in _list(net.get("http"))]:
        value = item.get(key) if isinstance(item, dict) else item
        if isinstance(value, str) and value and value not in hosts:
            hosts.append(value)
    if hosts:
        out.append(Signal(NAME, "sandbox_network", "info", 0, 0.7,
                          f"{filename}: " + ", ".join(defang(h)[:120] for h in hosts[:MAX_LISTED]),
                          f"In the sandbox, {filename} tried to contact {len(hosts)} address(es). They are shown "
                          "defanged ([.]) so they cannot be clicked; look for them in your proxy and DNS logs."))

    dropped = [d for d in _list(report.get("dropped")) if isinstance(d, dict)]
    if dropped:
        listed = ", ".join(f"{str(d.get('name') or '?')[:60]} (sha256 {str(d.get('sha256') or '?')[:16]}…)"
                           for d in dropped[:MAX_LISTED])
        out.append(Signal(NAME, "sandbox_dropped", "info", 0, 0.7, f"{filename}: {listed}",
                          f"In the sandbox, {filename} wrote {len(dropped)} new file(s). Their hashes can be searched "
                          "for on other machines."))
    return out


# ---------------------------------------------------------------- the analyser

@dataclass
class Submission:
    """One file sent to the sandbox, for the audit log. Holds no file content and no file name."""
    sha256: str
    size: int
    task_id: int


class SandboxAnalyzer:
    name = NAME

    def __init__(self, cfg: SandboxConfig | None = None, *, transport: Transport | None = None,
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic):
        self.cfg = cfg or SandboxConfig.from_env()
        self.timeout_seconds = min(MAX_TIMEOUT_SECONDS, self.cfg.wait_seconds + 3 * self.cfg.http_timeout + 5)
        self._client = CapeClient(self.cfg, transport)
        self._sleep, self._clock = sleep, clock
        self.submissions: list[Submission] = []     # read by the caller for the audit log
        self.pending: list[Submission] = []         # tasks whose report was not ready in time (T27 background check)
        self.on_submission: Callable[[Submission], None] | None = None

    def analyze(self, msg: ParsedMessage, ctx: AnalysisContext) -> list[Signal]:
        return self.analyse_attachments(msg.attachments, ctx)

    def analyse_attachments(self, attachments: list[Attachment], ctx: AnalysisContext | None = None) -> list[Signal]:
        if self.cfg.error:
            return [not_checked(NAME, self.cfg.error)]
        if not self.cfg.enabled:
            return [not_checked(NAME, "no sandbox is configured (FAILSAFE_SANDBOX_URL is empty)")]
        files = [a for a in attachments if a.size > 0]
        if not files:
            return [Signal(NAME, "sandbox_no_attachments", "info", 0, 1.0, "0 attachments",
                           "The message has no attachments, so nothing was sent to the sandbox.")]
        out: list[Signal] = []
        skipped = [f"{a.filename} (more than {self.cfg.max_files} attachments)" for a in files[self.cfg.max_files:]]
        deadline = self._clock() + self.cfg.wait_seconds
        for att in files[: self.cfg.max_files]:
            if att.size > self.cfg.max_bytes:
                skipped.append(f"{att.filename} (larger than {self.cfg.max_bytes // (1024 * 1024)} MB)")
                continue
            try:
                out.extend(self._one(att, deadline))
            except SandboxUnavailable as exc:
                return out + [not_checked(NAME, f"the sandbox could not be reached ({exc})")]
            except SandboxError as exc:
                out.append(not_analysed(NAME, f"{att.filename}: {exc}"))
        if skipped:
            out.append(not_checked(NAME, "not sent to the sandbox: " + "; ".join(skipped)))
        return out

    def _one(self, att: Attachment, deadline: float) -> list[Signal]:
        task_id = self._client.find_reported(att.sha256)
        if task_id is None:
            task_id = self._client.submit(att.filename, att.data)
            self.submissions.append(Submission(att.sha256, att.size, task_id))
            if self.on_submission:
                self.on_submission(self.submissions[-1])
            while True:
                state = self._client.status(task_id)
                if state == DONE:
                    break
                if state in FAILED_STATUSES:
                    raise SandboxError(f"the sandbox could not finish the analysis ({state}, task {task_id})")
                if self._clock() + POLL_SECONDS > deadline:
                    self.pending.append(Submission(att.sha256, att.size, task_id))   # T27: checked again in the background
                    return [not_analysed(NAME, f"the sandbox report for {att.filename} is not ready yet (task {task_id}, "
                                               f"{state}); run the analysis again later")]
                self._sleep(POLL_SECONDS)
        return map_report(self._client.report(task_id), att.filename, att.sha256, task_id)


def make_analyzer() -> SandboxAnalyzer:
    """Factory in the same shape as the other analysers. Reads the configuration from the environment on each call."""
    return SandboxAnalyzer()


def analyse_attachments(attachments: list[Attachment], ctx: AnalysisContext | None = None,
                        analyzer: SandboxAnalyzer | None = None) -> list[Signal]:
    """Entry point for other analysers (e.g. T21 attachment): sandbox Signals for these attachments.
    Never raises for sandbox problems; pass your own `analyzer` to read its `submissions` for the audit log."""
    return (analyzer or make_analyzer()).analyse_attachments(attachments, ctx)


def analyst_summary_input(signals: list[Signal]) -> dict:
    """Hook for a later AI summary of sandbox findings (the provider is not chosen yet; nothing calls a model here).
    Returns text-only findings that are safe to hand to an approved model: no file content, no raw report."""
    mine = [s for s in signals if s.analyser == NAME or s.name.startswith("sandbox_")]
    return {"analyser": NAME, "findings": [{"name": s.name, "severity": s.severity, "evidence": s.evidence,
                                            "explanation": s.explanation} for s in mine]}


def file_to_eml(filename: str, data: bytes) -> bytes:
    """An uploaded file -> a minimal raw message carrying it as the only attachment, for parse_message().
    A file named *.eml is taken as a message as it is."""
    name = "".join(c for c in (filename or "") if c.isprintable())[:200] or "upload.bin"
    if name.lower().endswith(".eml"):
        return data
    m = EmailMessage(policy=SMTP)
    m["Subject"] = f"Uploaded file: {name}"
    m.set_content("File uploaded for sandbox analysis.\n")
    m.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return m.as_bytes()
