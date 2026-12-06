"""Analyser contract (T10). Every Automation (SOAR) analyser builds against these types only.

ParsedMessage   one inbound message, produced once by `parse_message()` (the only .eml parser automation uses)
Signal          one finding: analyser, name, severity, score_delta, confidence, evidence (text), explanation
Analyzer        protocol: `name`, `timeout_seconds`, `analyze(msg, ctx) -> list[Signal]`
run_analyzer()  runs one analyser time-bounded; a crash or timeout becomes a "not analysed" signal, never a pass
TriageResult    verdict + score + signals + recommended action + plain-language explanation
lookalike_score shared helper (Pair C owns the real one; the stub here is used until it lands)

Rules (docs/AUTOMATION_CONTRACT.md): evidence is text only, never raw attachment bytes; analysers never open,
execute or fetch anything from the message; untrusted input never raises to the caller.
"""
from __future__ import annotations

import hashlib
import re
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from typing import Callable, Protocol, runtime_checkable

CONTRACT_VERSION = "1.0"

MAX_MESSAGE_BYTES = 10 * 1024 * 1024      # one raw message
MAX_HEADERS = 200
MAX_HEADER_CHARS = 998
MAX_PART_CHARS = 100_000                  # per text/html part kept for analysis
MAX_PARTS = 20
MAX_ATTACHMENTS = 50
MAX_URLS = 200
MAX_EVIDENCE_CHARS = 500
MAX_EXPLANATION_CHARS = 600
DEFAULT_TIMEOUT_SECONDS = 10.0
MAX_TIMEOUT_SECONDS = 120.0           # hard cap for any single analyser run
MAX_MIME_PARTS = 100                  # leaf + container parts walked per message (nested-archive / bomb guard)

SEVERITIES = ("info", "low", "medium", "high", "critical")
VERDICTS = ("phishing", "suspicious", "false_positive", "clean")
ACTIONS = ("block", "release", "review")
RUN_STATUSES = ("ok", "failed", "timeout", "not_installed", "skipped", "not_checked")   # not_checked: analysis tabs only
NOT_ANALYSED = "not_analysed"         # the check failed or timed out: never safe, forces review
NOT_CHECKED = "not_checked"           # an optional check is switched off or unavailable: informational only

_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_AR_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)
_AR_POLICY_RE = re.compile(r"\bpolicy\.dmarc\s*=\s*(none|quarantine|reject)\b|\bp\s*=\s*(none|quarantine|reject)\b", re.I)
_AR_HEADER_FROM_RE = re.compile(r"\bheader\.from\s*=\s*([A-Za-z0-9.-]+)", re.I)
_AR_MAILFROM_RE = re.compile(r"\bsmtp\.mailfrom\s*=\s*([^\s;]+)", re.I)
_AR_DKIM_D_RE = re.compile(r"\bheader\.(?:d|i)\s*=\s*@?([A-Za-z0-9.-]+)", re.I)
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
_URL_TEXT_RE = re.compile(r"""\b(?:https?://|www\.|mailto:)[^\s<>"'()\[\]{}]{2,2000}""", re.I)
# Split so this source file never holds the full EICAR string (antivirus would quarantine it).
_EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def clean_text(value, limit: int = MAX_HEADER_CHARS) -> str:
    """Control characters removed, line breaks folded, length-capped. Safe to show and to log."""
    text = _CTRL_RE.sub("", str(value or "")).replace("\r", " ").replace("\n", " ").strip()
    return text[:limit]


def addr_domain(addr: str) -> str:
    """Lower-case domain of an e-mail address, or '' when it is not a valid domain."""
    addr = (addr or "").strip().strip("<>").strip()
    if "@" not in addr:
        return ""
    dom = addr.rsplit("@", 1)[-1].strip().strip(">").lower().rstrip(".")
    return dom if _DOMAIN_RE.match(dom) else ""


# ---------------------------------------------------------------- data types

@dataclass
class Attachment:
    filename: str
    declared_type: str
    size: int
    sha256: str
    data: bytes = field(default=b"", repr=False)   # in-memory handle for analysers; never logged or stored as evidence
    disposition: str = ""

    def to_dict(self) -> dict:
        return {"filename": self.filename, "declared_type": self.declared_type, "size": self.size,
                "sha256": self.sha256, "disposition": self.disposition}


@dataclass
class Url:
    url: str
    text: str = ""          # visible link text (HTML) - compare with url for href/text mismatch
    source: str = "text"    # "text" | "html"

    def to_dict(self) -> dict:
        return {"url": self.url, "text": self.text, "source": self.source}


@dataclass
class ParsedMessage:
    error: str | None = None
    size: int = 0
    sha256: str = ""
    headers: list[tuple[str, str]] = field(default_factory=list)
    subject: str = ""
    date: str = ""
    message_id: str = ""
    from_header: str = ""
    from_display: str = ""
    from_addr: str = ""
    from_domain: str = ""
    return_path: str = ""
    return_path_domain: str = ""
    reply_to: list[str] = field(default_factory=list)
    sender: str = ""
    to: list[str] = field(default_factory=list)
    rcpt: str = ""
    rcpt_domain: str = ""
    auth: dict = field(default_factory=dict)          # spf, dkim, dmarc, dmarc_policy, header_from, mailfrom_domain, dkim_domain
    auth_results_raw: str = ""
    received: list[str] = field(default_factory=list)  # topmost (newest) first
    text_parts: list[str] = field(default_factory=list)
    html_parts: list[str] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    urls: list[Url] = field(default_factory=list)

    def header(self, name: str) -> str:
        n = name.lower()
        return next((v for k, v in self.headers if k.lower() == n), "")

    def header_all(self, name: str) -> list[str]:
        n = name.lower()
        return [v for k, v in self.headers if k.lower() == n]

    @property
    def body_text(self) -> str:
        """All plain-text parts, else visible text of the HTML parts."""
        if self.text_parts:
            return "\n".join(self.text_parts)
        return "\n".join(html_visible_text(h) for h in self.html_parts)

    def auth_failed(self) -> bool:
        return any(self.auth.get(k) in ("fail", "softfail", "permerror") for k in ("spf", "dkim", "dmarc"))

    def summary(self) -> dict:
        """Metadata safe to store and show (no bodies, no attachment bytes)."""
        return {
            "error": self.error, "size": self.size, "sha256": self.sha256, "subject": self.subject,
            "date": self.date, "message_id": self.message_id, "from_header": self.from_header,
            "from_addr": self.from_addr, "from_domain": self.from_domain, "return_path": self.return_path,
            "reply_to": list(self.reply_to), "rcpt": self.rcpt, "rcpt_domain": self.rcpt_domain,
            "auth": dict(self.auth), "received_hops": len(self.received),
            "attachments": [a.to_dict() for a in self.attachments], "url_count": len(self.urls),
        }


@dataclass
class Signal:
    analyser: str
    name: str
    severity: str = "info"
    score_delta: int = 0
    confidence: float = 1.0
    evidence: str = ""
    explanation: str = ""

    def __post_init__(self):
        self.analyser = clean_text(self.analyser, 40) or "unknown"
        self.name = clean_text(self.name, 80) or "unnamed"
        if self.severity not in SEVERITIES:
            self.severity = "info"
        try:
            self.score_delta = max(-100, min(100, int(self.score_delta)))
        except (TypeError, ValueError):
            self.score_delta = 0
        try:
            self.confidence = max(0.0, min(1.0, float(self.confidence)))
        except (TypeError, ValueError):
            self.confidence = 0.0
        if isinstance(self.evidence, (bytes, bytearray)):          # never carry raw content
            self.evidence = f"<{len(self.evidence)} bytes withheld>"
        self.evidence = clean_text(self.evidence, MAX_EVIDENCE_CHARS)
        if _EICAR[:20] in self.evidence or "EICAR-STANDARD-ANTIVIRUS" in self.evidence or self.evidence.startswith("MZ\x90"):
            self.evidence = "<file content withheld: evidence must be metadata such as a name or hash>"
        self.explanation = clean_text(self.explanation, MAX_EXPLANATION_CHARS)

    @property
    def not_analysed(self) -> bool:
        return self.name == NOT_ANALYSED

    @property
    def not_checked(self) -> bool:
        return self.name == NOT_CHECKED

    def to_dict(self) -> dict:
        return {"analyser": self.analyser, "name": self.name, "severity": self.severity,
                "score_delta": self.score_delta, "confidence": round(self.confidence, 3),
                "evidence": self.evidence, "explanation": self.explanation}

    @classmethod
    def from_dict(cls, d: dict) -> "Signal":
        return cls(**{k: d.get(k) for k in ("analyser", "name", "severity", "score_delta", "confidence",
                                             "evidence", "explanation") if k in d})


def not_analysed(analyser: str, reason: str) -> Signal:
    """The only way to report 'could not check'. Scoring never treats it as a pass."""
    return Signal(analyser=analyser, name=NOT_ANALYSED, severity="info", score_delta=0, confidence=0.0,
                  evidence=reason, explanation=f"The {analyser} check did not run ({reason}). "
                                               "The message was not checked here, so it is not treated as safe.")


def not_checked(analyser: str, reason: str) -> Signal:
    """An optional check (AI, external feed, sandbox) is switched off or unavailable. Informational, 0 points; it
    does not force review, but the analyst sees that this part was not checked."""
    return Signal(analyser=analyser, name=NOT_CHECKED, severity="info", score_delta=0, confidence=0.0,
                  evidence=reason, explanation=f"The optional {analyser} check was not run ({reason}).")


@dataclass
class AnalysisContext:
    """What an analyser may know about the organisation. Everything is optional; tests build it directly."""
    org_id: int = 0
    org_domains: list[str] = field(default_factory=list)       # verified domains of the org
    brand_names: list[str] = field(default_factory=list)       # e.g. ["Northwind"]
    internal_names: list[str] = field(default_factory=list)    # people whose name may be impersonated
    known_sender_domains: set[str] = field(default_factory=set)  # domains seen before for this org
    ai: object | None = None                                   # app.automation.ai.AIService, when enabled
    offline: bool = True                                       # no network unless an analyser's own config allows it


@runtime_checkable
class Analyzer(Protocol):
    name: str
    timeout_seconds: float

    def analyze(self, msg: ParsedMessage, ctx: AnalysisContext) -> list[Signal]: ...


@dataclass
class AnalyzerRun:
    analyser: str
    status: str                 # one of RUN_STATUSES
    duration_ms: int
    signals: list[Signal]
    error: str | None = None

    @property
    def findings(self) -> int:
        return sum(1 for s in self.signals if s.score_delta > 0 and not s.not_analysed)

    def to_dict(self) -> dict:
        return {"analyser": self.analyser, "status": self.status, "duration_ms": self.duration_ms,
                "findings": self.findings, "error": self.error, "signals": [s.to_dict() for s in self.signals]}


@dataclass
class TriageResult:
    verdict: str
    score: int
    signals: list[Signal]
    recommended_action: str
    explanation: str
    error: str | None = None

    def __post_init__(self):
        if self.verdict not in VERDICTS:
            raise ValueError(f"verdict must be one of {VERDICTS}")
        if self.recommended_action not in ACTIONS:
            raise ValueError(f"recommended_action must be one of {ACTIONS}")
        self.score = max(0, min(100, int(self.score)))
        if self.verdict == "phishing" and self.recommended_action == "release":
            raise ValueError("a phishing verdict cannot recommend release")
        if self.verdict in ("clean", "false_positive") and self.recommended_action == "block":
            raise ValueError(f"a {self.verdict} verdict cannot recommend block")
        if self.incomplete and (self.verdict in ("clean", "false_positive") or self.recommended_action == "release"):
            raise ValueError("an incompletely analysed message (not_analysed signal) cannot be released or called clean")

    @property
    def incomplete(self) -> bool:
        return any(s.not_analysed for s in self.signals)

    def to_dict(self) -> dict:
        return {"verdict": self.verdict, "score": self.score, "recommended_action": self.recommended_action,
                "explanation": self.explanation, "error": self.error, "incomplete": self.incomplete,
                "signals": [s.to_dict() for s in self.signals]}


# ---------------------------------------------------------------- running an analyser

def run_analyzer(analyzer, msg: ParsedMessage, ctx: AnalysisContext, timeout: float | None = None) -> AnalyzerRun:
    """Run one analyser in a daemon thread with a deadline. Never raises; never returns a silent pass."""
    name = clean_text(getattr(analyzer, "name", "") or type(analyzer).__name__, 40)
    try:
        limit = float(timeout or getattr(analyzer, "timeout_seconds", 0) or DEFAULT_TIMEOUT_SECONDS)
    except (TypeError, ValueError):
        limit = DEFAULT_TIMEOUT_SECONDS
    if not 0 < limit < float("inf"):
        limit = DEFAULT_TIMEOUT_SECONDS
    limit = min(limit, MAX_TIMEOUT_SECONDS)
    if not isinstance(msg, ParsedMessage) or (msg.error and not msg.sha256):
        why = "input is not a parsed message" if not isinstance(msg, ParsedMessage) else f"message could not be parsed: {msg.error}"
        return AnalyzerRun(name, "failed", 0, [not_analysed(name, why)], "unparseable message")
    if not callable(getattr(analyzer, "analyze", None)):
        return AnalyzerRun(name, "failed", 0, [not_analysed(name, "analyser has no analyze()")], "invalid analyser")
    box: dict = {}

    def target():
        try:
            box["signals"] = analyzer.analyze(msg, ctx)
        except Exception as exc:     # noqa: BLE001 - an analyser crash must become "not analysed"
            box["error"] = f"{type(exc).__name__}"

    started = time.monotonic()
    t = threading.Thread(target=target, name=f"analyser-{name}", daemon=True)
    t.start()
    t.join(limit)
    ms = int((time.monotonic() - started) * 1000)
    if t.is_alive():
        return AnalyzerRun(name, "timeout", ms, [not_analysed(name, f"timed out after {limit:g} s")], "timeout")
    if "error" in box:
        return AnalyzerRun(name, "failed", ms, [not_analysed(name, f"analyser error: {box['error']}")], box["error"])
    raw = box.get("signals")
    if not isinstance(raw, list) or not all(isinstance(s, Signal) for s in raw):
        return AnalyzerRun(name, "failed", ms, [not_analysed(name, "analyser returned an invalid result")], "invalid result")
    for s in raw:
        s.analyser = name
    if not raw:
        raw = [Signal(analyser=name, name="no_findings", explanation=f"The {name} check ran and found nothing to report.")]
    return AnalyzerRun(name, "ok", ms, raw)


# ---------------------------------------------------------------- the safe parser

class _LinkParser(HTMLParser):
    """Collects <a href> targets with their visible text and the visible text of the page. Never fetches."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self.text: list[str] = []
        self._href: str | None = None
        self._buf: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "head", "title"):
            self._skip += 1
        if tag == "a":
            href = dict(attrs).get("href")
            if href:
                self._href, self._buf = href, []
        if tag == "form":
            action = dict(attrs).get("action")
            if action:
                self.links.append((action, "(form action)"))
        if tag in ("br", "p", "div", "tr", "li"):
            self.text.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head", "title") and self._skip:
            self._skip -= 1
        if tag == "a" and self._href is not None:
            self.links.append((self._href, " ".join("".join(self._buf).split())))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._href is not None:
            self._buf.append(data)


def html_visible_text(html: str) -> str:
    p = _LinkParser()
    try:
        p.feed(html[:MAX_PART_CHARS])
        p.close()
    except Exception:
        return ""
    return re.sub(r"[ \t]+", " ", "".join(p.text)).strip()


def _html_links(html: str) -> list[tuple[str, str]]:
    p = _LinkParser()
    try:
        p.feed(html[:MAX_PART_CHARS])
        p.close()
    except Exception:
        return []
    return p.links


def _decode_part(part) -> str:
    payload = part.get_payload(decode=True) or b""
    charset = part.get_content_charset() or "utf-8"
    try:
        text = payload.decode(charset, errors="replace")
    except LookupError:
        text = payload.decode("utf-8", errors="replace")
    return _CTRL_RE.sub("", text)[:MAX_PART_CHARS]


def parse_auth_results(values: list[str]) -> dict:
    """spf/dkim/dmarc from the TOPMOST Authentication-Results header (the receiving gateway's own).
    Lower headers can be forged by the sender and are ignored."""
    out = {"spf": "none", "dkim": "none", "dmarc": "none", "dmarc_policy": "", "header_from": "",
           "mailfrom_domain": "", "dkim_domain": ""}
    if not values:
        return out
    top = values[0]
    seen: set[str] = set()
    for method, result in _AR_RE.findall(top):
        m = method.lower()
        if m not in seen:
            out[m] = result.lower()
            seen.add(m)
    pol = _AR_POLICY_RE.search(top)
    if pol:
        out["dmarc_policy"] = (pol.group(1) or pol.group(2)).lower()
    hf = _AR_HEADER_FROM_RE.search(top)
    if hf:
        out["header_from"] = hf.group(1).lower().rstrip(".")
    mf = _AR_MAILFROM_RE.search(top)
    if mf:
        v = mf.group(1).strip().lower().rstrip(".")
        out["mailfrom_domain"] = addr_domain(v) if "@" in v else (v if _DOMAIN_RE.match(v) else "")
    dd = _AR_DKIM_D_RE.search(top)
    if dd:
        out["dkim_domain"] = dd.group(1).lower().rstrip(".")
    return out


def _safe_header(msg, name: str) -> str:
    try:
        v = msg.get(name)
    except Exception:
        return ""
    return clean_text(v) if v is not None else ""


def _safe_all(msg, name: str) -> list[str]:
    try:
        return [clean_text(v) for v in (msg.get_all(name) or [])]
    except Exception:
        return []


def _add_url(urls: list[Url], seen: set, url: str, text: str, source: str) -> None:
    url = clean_text(url, 2000).strip(".,;:!?")
    if not url or len(urls) >= MAX_URLS:
        return
    key = (url, text)
    if key in seen:
        return
    seen.add(key)
    urls.append(Url(url=url, text=clean_text(text, 300), source=source))


def parse_message(raw: bytes) -> ParsedMessage:
    """Parse untrusted .eml bytes. Never raises; failures come back in `.error`. Attachments are read as bytes
    (decoded from base64/quoted-printable) and never opened, unpacked or executed here."""
    if not isinstance(raw, (bytes, bytearray)) or not bytes(raw).strip():
        return ParsedMessage(error="empty message")
    raw = bytes(raw)
    if len(raw) > MAX_MESSAGE_BYTES:
        return ParsedMessage(error=f"message larger than {MAX_MESSAGE_BYTES // (1024 * 1024)} MB", size=len(raw))
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw)
    except Exception as exc:
        return ParsedMessage(error=f"could not parse message: {type(exc).__name__}", size=len(raw))
    try:
        keys = list(msg.keys())
    except Exception:
        keys = []
    if not keys:
        return ParsedMessage(error="no headers found; upload a raw .eml message", size=len(raw))

    pm = ParsedMessage(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    try:
        hdrs = BytesParser(policy=policy.compat32).parsebytes(raw, headersonly=True)
        pm.headers = [(clean_text(k, 100), clean_text(v)) for k, v in list(hdrs.items())[:MAX_HEADERS]]
    except Exception:
        pm.headers = []

    pm.subject = _safe_header(msg, "Subject")
    pm.date = _safe_header(msg, "Date")
    pm.message_id = _safe_header(msg, "Message-ID")
    pm.from_header = _safe_header(msg, "From")
    disp, addr = parseaddr(pm.from_header)
    pm.from_display = clean_text(disp, 200)
    pm.from_addr = clean_text(addr, 320).lower()
    pm.from_domain = addr_domain(pm.from_addr)
    _, rp = parseaddr(_safe_header(msg, "Return-Path"))
    pm.return_path = clean_text(rp, 320).lower()
    pm.return_path_domain = addr_domain(pm.return_path)
    pm.reply_to = [a.lower() for _, a in getaddresses(_safe_all(msg, "Reply-To")) if addr_domain(a)][:10]
    _, snd = parseaddr(_safe_header(msg, "Sender"))
    pm.sender = clean_text(snd, 320).lower()
    pm.to = [a.lower() for _, a in getaddresses(_safe_all(msg, "To")) if addr_domain(a)][:50]
    for name in ("Delivered-To", "X-Original-To", "Envelope-To", "To"):
        found = [a for _, a in getaddresses(_safe_all(msg, name)) if addr_domain(a)]
        if found:
            pm.rcpt = found[0].strip().lower()
            break
    pm.rcpt_domain = addr_domain(pm.rcpt)
    ar = _safe_all(msg, "Authentication-Results")
    pm.auth = parse_auth_results(ar)
    pm.auth_results_raw = ar[0] if ar else ""
    if not pm.from_domain and pm.auth["header_from"]:
        pm.from_domain = pm.auth["header_from"]
    pm.received = _safe_all(msg, "Received")[:50]

    urls: list[Url] = []
    seen: set = set()
    walked = 0
    try:
        for part in msg.walk():
            walked += 1
            if walked > MAX_MIME_PARTS:
                pm.error = f"message has more than {MAX_MIME_PARTS} MIME parts; the rest was not read"
                break
            if part.is_multipart():
                continue
            disp_kind = (part.get_content_disposition() or "").lower()
            ctype = part.get_content_type()
            fname = part.get_filename()
            if disp_kind == "attachment" or fname or not ctype.startswith("text/"):
                if len(pm.attachments) < MAX_ATTACHMENTS:
                    data = part.get_payload(decode=True) or b""
                    pm.attachments.append(Attachment(
                        filename=clean_text(fname or "(unnamed)", 200), declared_type=clean_text(ctype, 100),
                        size=len(data), sha256=hashlib.sha256(data).hexdigest(), data=data,
                        disposition=disp_kind or "inline"))
                continue
            if len(pm.text_parts) + len(pm.html_parts) >= MAX_PARTS:
                continue
            text = _decode_part(part)
            if ctype == "text/html":
                pm.html_parts.append(text)
                for href, label in _html_links(text):
                    _add_url(urls, seen, href, label, "html")
            else:
                pm.text_parts.append(text)
                for m in _URL_TEXT_RE.finditer(text):
                    _add_url(urls, seen, m.group(0), "", "text")
    except Exception as exc:
        pm.error = f"message body could not be read completely: {type(exc).__name__}"
    pm.urls = urls
    return pm


# ---------------------------------------------------------------- lookalike_score (Pair C owns the real helper)

_CONFUSABLES = str.maketrans({
    "0": "o", "1": "l", "i": "l", "3": "e", "5": "s", "7": "t", "8": "b", "4": "a", "9": "g",
    # Cyrillic / Greek letters that look Latin
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "l", "ј": "j", "ѕ": "s",
    "ο": "o", "α": "a", "ε": "e", "ι": "l", "κ": "k", "ν": "v", "ρ": "p", "τ": "t", "υ": "u",
})


def _fold(label: str) -> str:
    s = unicodedata.normalize("NFKC", label.lower()).translate(_CONFUSABLES)
    return s.replace("rn", "m").replace("vv", "w").replace("cl", "d").replace("-", "")


def _unpuny(domain: str) -> str:
    try:
        return domain.encode("ascii").decode("idna") if "xn--" in domain else domain
    except (UnicodeError, ValueError):
        return domain


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _split(domain: str) -> tuple[str, str]:
    from app.dmarc import organizational_domain
    org = organizational_domain(domain) or domain
    label, _, suffix = org.partition(".")
    return label, suffix


def lookalike_score_stub(domain: str, org_id: int = 0, *, org_domains: list[str] | None = None) -> dict:
    """Offline stand-in for Pair C's lookalike_score(). Returns {score 0-100, closest, reasons, error}."""
    domain = (domain or "").strip().lower().rstrip(".")
    out = {"score": 0, "closest": "", "reasons": [], "error": None, "source": "stub"}
    if not domain:
        out["error"] = "no domain"
        return out
    if org_domains is None:
        try:
            from app import db
            org_domains = [d["name"] for d in db.list_org_domains(org_id) if d.get("status") == "verified"]
        except Exception:
            org_domains = []
    if not org_domains:
        out["reasons"].append("the organisation has no verified domains to compare with")
        return out
    shown = _unpuny(domain)
    cand_label, cand_suffix = _split(shown)
    best = out
    for own in org_domains:
        own = own.lower().rstrip(".")
        if domain == own or domain.endswith("." + own):
            return {"score": 0, "closest": own, "reasons": ["this is one of the organisation's own domains"],
                    "error": None, "source": "stub"}
        own_label, own_suffix = _split(own)
        score, reason = 0, ""
        if cand_label == own_label and cand_suffix != own_suffix:
            score, reason = 80, f"same name as {own} with a different ending (.{cand_suffix})"
        elif _fold(cand_label) == _fold(own_label):
            score, reason = 95, f"reads as {own} once look-alike characters are swapped"
        else:
            dist = _levenshtein(_fold(cand_label), _fold(own_label))
            if dist == 1 and len(own_label) >= 4:
                score, reason = 85, f"one character away from {own}"
            elif dist == 2 and len(own_label) >= 6:
                score, reason = 65, f"two characters away from {own}"
            elif len(own_label) >= 4 and own_label in cand_label:
                score, reason = 70, f"contains the name {own_label} with extra words"
        if score > best["score"]:
            best = {"score": score, "closest": own, "reasons": [reason], "error": None, "source": "stub"}
    return best


def lookalike_score(domain: str, org_id: int = 0, *, org_domains: list[str] | None = None) -> dict:
    """Agreed signature with Pair C. Uses app.lookalike.lookalike_score when it exists, else the stub."""
    try:
        from app import lookalike as _la
        real: Callable | None = getattr(_la, "lookalike_score", None)
    except Exception:
        real = None
    if real is not None:
        try:
            res = real(domain, org_id, org_domains=org_domains)
            if isinstance(res, dict) and "score" in res:
                return res
        except Exception as exc:
            return {"score": 0, "closest": "", "reasons": [], "error": f"lookalike_score failed: {type(exc).__name__}"}
    return lookalike_score_stub(domain, org_id, org_domains=org_domains)


class StubAnalyzer:
    """Deterministic analyser for unit and playbook tests: returns the given signals (copies) every time."""

    def __init__(self, name: str = "stub", signals=(), timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS):
        self.name, self.timeout_seconds, self._signals = name, timeout_seconds, tuple(signals)

    def analyze(self, msg: ParsedMessage, ctx: AnalysisContext) -> list[Signal]:
        return [Signal(**s.to_dict()) for s in self._signals]
