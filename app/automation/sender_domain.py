"""Sender domain analysis (T24). Looks at the domain in the From address of a ParsedMessage.

Reuses FailSafe's own building blocks instead of new lookups:
  posture      app.collector.collect + app.verdict.evaluate: does the domain protect its name with DMARC?
  reputation   app.reputation.assess_reputation: domain age (RDAP), TLD risk feed, DNS blocklists (opt-in)
  lookalike    contract.lookalike_score: does the domain resemble one of the organisation's verified domains?
  first seen   AnalysisContext.known_sender_domains: has this organisation received mail from it before?

Signals (each with a plain-language explanation):
  own_domain                 the From domain is one of the organisation's verified domains (informational)
  posture_spoofable / posture_monitoring / posture_weak   the domain does not (fully) block forged mail
  enforced_domain_failed     the domain asks receivers to block failing mail, and this message failed DMARC
  posture_protected          reassurance: the domain enforces DMARC and this message did not fail it
  young_domain / recent_domain / established_domain       domain age from RDAP
  tld_elevated               the TLD is listed in the configured TLD risk feed
  uncommon_tld               the TLD is not one of the widely used endings in COMMON_TLDS
  blocklisted                the domain is listed on an enabled DNS blocklist
  sender_lookalike           resembles an organisation domain (0 points: header analysis already scores it)
  first_seen / known_sender  first message from this domain / seen before (0 points: header analysis scores it)

Points are given only for what no other analyser scores (posture, age, reputation, TLD), so the playbook total
never counts the same finding twice.
  not_checked                one signal listing the optional parts that could not be checked (offline, not configured)

Never fetches anything named in the message body. Network use is limited to what collector and reputation already
do, and both respect FAILSAFE_OFFLINE. Untrusted input never raises: a failure becomes a not_checked part, and a
crash becomes "not analysed" through run_analyzer().
"""
from __future__ import annotations

from typing import Callable

from app import collector, reputation, verdict
from app.automation.contract import AnalysisContext, ParsedMessage, Signal, lookalike_score, not_analysed, not_checked
from app.dmarc import organizational_domain

NAME = "sender_domain"
LOOKALIKE_THRESHOLD = 60

# Widely used endings. Anything else is only a weak hint (low severity, few points), never a verdict on its own.
COMMON_TLDS = frozenset({
    "com", "net", "org", "edu", "gov", "mil", "int", "info", "biz", "io", "co", "me", "app", "dev", "eu",
    "uk", "de", "fr", "it", "es", "nl", "be", "ch", "at", "se", "no", "dk", "fi", "pl", "cz", "pt", "ie", "gr",
    "us", "ca", "au", "nz", "jp", "kr", "cn", "in", "br", "mx", "ar", "za", "tr", "ru", "ua", "kz", "ge", "az",
})
# RFC 2606 / RFC 6761 reserved names, used by the shared fixtures. Never real senders, so no TLD hint.
RESERVED_TLDS = frozenset({"example", "test", "invalid", "localhost"})

# The DNS collection used when none is injected. tests/conftest.py replaces it so no test touches the network.
_default_collect: Callable = collector.collect


def _is_own(domain: str, ctx: AnalysisContext) -> bool:
    d = (domain or "").lower()
    return any(d == o or d.endswith("." + o) for o in (x.lower() for x in ctx.org_domains))


def _short(text, limit: int = 160) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


class SenderDomainAnalyzer:
    name = NAME
    timeout_seconds = 20.0

    def __init__(self, *, collect: Callable | None = None, evaluate: Callable | None = None,
                 assess: Callable | None = None, lookalike: Callable | None = None):
        # Injectable for offline tests; defaults are FailSafe's own audit, reputation and lookalike helpers.
        self._collect = collect or _default_collect
        self._evaluate = evaluate or verdict.evaluate
        self._assess = assess or reputation.assess_reputation
        self._lookalike = lookalike or lookalike_score

    def analyze(self, msg: ParsedMessage, ctx: AnalysisContext) -> list[Signal]:
        domain = (msg.from_domain or "").lower().rstrip(".")
        if not domain:
            return [not_analysed(NAME, "the message has no valid sender domain in From")]
        out: list[Signal] = []
        unchecked: list[str] = []
        own = _is_own(domain, ctx)
        org_dom = organizational_domain(domain) or domain

        if own:
            out.append(Signal(NAME, "own_domain", "info", 0, 1.0, domain,
                              f"{domain} is one of your organisation's verified domains. Header analysis checks whether "
                              "this message really came from your own servers."))

        scan = self._collect(domain)
        if not isinstance(scan, dict) or scan.get("error"):
            unchecked.append("DMARC posture (DNS data unavailable: "
                             f"{_short(scan.get('error') if isinstance(scan, dict) else 'no result', 80)})")
            scan = None
        else:
            out.extend(self._posture(domain, scan, msg))

        if not own:
            if scan is not None:
                out.extend(self._reputation(domain, scan, ctx, unchecked))
            else:
                unchecked.append("domain age and blocklists (they need the DNS data)")
            out.extend(self._tld(org_dom))
            hit = self._lookalike_signal(domain, ctx, unchecked)
            if hit:
                out.append(hit)
            out.extend(self._first_seen(domain, org_dom, ctx, lookalike_hit=hit is not None))

        if unchecked:
            out.append(not_checked(NAME, "; ".join(unchecked)))
        return out

    # ------------------------------------------------------------ posture (FailSafe's own audit)

    def _posture(self, domain: str, scan: dict, msg: ParsedMessage) -> list[Signal]:
        res = self._evaluate(scan) or {}
        code = res.get("verdict")
        if res.get("error") or code not in verdict.VERDICTS:
            return [not_checked(NAME, f"DMARC posture could not be evaluated ({_short(res.get('error') or 'no verdict', 80)})")]
        label = verdict.VERDICT_LABELS.get(code, code)
        ev = f"{domain}: {label}"
        dmarc_failed = (msg.auth or {}).get("dmarc") == "fail"
        if code == verdict.SPOOFABLE:
            return [Signal(NAME, "posture_spoofable", "medium", 10, 0.7, ev,
                           f"{domain} has no DMARC policy that blocks forged mail, so anyone can send mail that looks like "
                           "it comes from this domain. The From address alone proves nothing.")]
        if code == verdict.MONITORING:
            return [Signal(NAME, "posture_monitoring", "low", 5, 0.6, ev,
                           f"{domain} only monitors forged mail (DMARC p=none) and does not ask receivers to block it, "
                           "so the From address is weak proof of who sent this.")]
        if dmarc_failed:
            # Context only: the DMARC failure itself is scored once, by the header analyser (auth_dmarc).
            return [Signal(NAME, "enforced_domain_failed", "high", 0, 0.8, ev,
                           f"The owner of {domain} asks receivers to block or quarantine mail that fails DMARC, and this "
                           "message failed DMARC. Real mail from this domain normally passes. The failure is counted "
                           "once, in the header analysis.")]
        if code == verdict.WEAK_ENFORCEMENT:
            return [Signal(NAME, "posture_weak", "low", 3, 0.5, ev,
                           f"{domain} enforces DMARC, but gaps in its setup let some forged mail through.")]
        return [Signal(NAME, "posture_protected", "info", -5, 0.6, ev,
                       f"{domain} enforces DMARC ({label}), so forged copies of its mail are normally blocked.")]

    # ------------------------------------------------------------ reputation (domain age, TLD feed, blocklists)

    def _reputation(self, domain: str, scan: dict, ctx: AnalysisContext, unchecked: list[str]) -> list[Signal]:
        rep = self._assess(domain, scan, offline=ctx.offline)
        if not isinstance(rep, dict) or rep.get("error"):
            unchecked.append(f"reputation ({_short(rep.get('error') if isinstance(rep, dict) else 'no result', 80)})")
            return []
        parts = {s.get("key"): s for s in rep.get("signals") or [] if isinstance(s, dict)}
        out: list[Signal] = []

        age = parts.get("domain_age") or {}
        status, summary = age.get("status"), _short(age.get("summary"), 200)
        if status == "AT_RISK":
            out.append(Signal(NAME, "young_domain", "high", 25, 0.8, summary,
                              f"{domain} was created very recently. New domains are often set up shortly before they "
                              "are used to imitate someone else."))
        elif status == "FAIR":
            out.append(Signal(NAME, "recent_domain", "medium", 10, 0.6, summary,
                              f"{domain} was created only a few months ago, so it has little history."))
        elif status == "GOOD":
            out.append(Signal(NAME, "established_domain", "info", -5, 0.6, summary,
                              f"{domain} has existed for a long time, which makes it less likely to be a throw-away domain."))
        else:
            unchecked.append(f"domain age ({summary or 'unknown'})")

        tld = parts.get("tld_risk") or {}
        if tld.get("status") == "FAIR":
            out.append(Signal(NAME, "tld_elevated", "medium", 10, 0.6, _short(tld.get("summary"), 200),
                              f"The ending of {domain} is on the configured list of domain endings with more abuse "
                              f"({_short(tld.get('source'), 80)})."))

        bl = parts.get("blocklists") or {}
        if bl.get("status") == "AT_RISK":
            out.append(Signal(NAME, "blocklisted", "high", 35, 0.85, _short(bl.get("summary"), 200),
                              f"{domain} or its mail servers are listed on a DNS blocklist."))
        elif bl.get("status") != "GOOD":
            unchecked.append(f"blocklists ({_short(bl.get('summary'), 100) or 'unknown'})")
        return out

    # ------------------------------------------------------------ TLD hint

    @staticmethod
    def _tld(org_dom: str) -> list[Signal]:
        tld = org_dom.rsplit(".", 1)[-1].lower() if "." in org_dom else ""
        if not tld or tld in COMMON_TLDS or tld in RESERVED_TLDS:
            return []
        return [Signal(NAME, "uncommon_tld", "low", 5, 0.4, f".{tld}",
                       f"The domain ends in .{tld}, which is not one of the widely used endings. On its own this means "
                       "little, but it adds weight to other findings.")]

    # ------------------------------------------------------------ lookalike and first seen

    def _lookalike_signal(self, domain: str, ctx: AnalysisContext, unchecked: list[str]) -> Signal | None:
        if not ctx.org_domains:
            return None
        res = self._lookalike(domain, ctx.org_id, org_domains=list(ctx.org_domains))
        if not isinstance(res, dict) or res.get("error"):
            unchecked.append(f"lookalike comparison ({_short(res.get('error') if isinstance(res, dict) else 'no result', 80)})")
            return None
        try:
            score = int(res.get("score") or 0)
        except (TypeError, ValueError):
            score = 0
        if score < LOOKALIKE_THRESHOLD:
            return None
        reasons = "; ".join(str(r) for r in (res.get("reasons") or [])) or "similar name"
        return Signal(NAME, "sender_lookalike", "high" if score >= 80 else "medium", 0, score / 100,
                      f"{domain} ~ {res.get('closest')}: {reasons}",
                      f"{domain} resembles your domain {res.get('closest')} ({reasons}) and can send email; confirm "
                      "whether it is yours. Its points are counted once, in header analysis.")

    @staticmethod
    def _first_seen(domain: str, org_dom: str, ctx: AnalysisContext, *, lookalike_hit: bool) -> list[Signal]:
        known = {organizational_domain(d) or d for d in ctx.known_sender_domains}
        if org_dom not in known:
            return [Signal(NAME, "first_seen", "info", 0, 0.6, domain,
                           f"This is the first message your organisation has received from {domain}. "
                           "Its points are counted once, in header analysis.")]
        if lookalike_hit:
            return []
        return [Signal(NAME, "known_sender", "info", 0, 0.5, domain,
                       f"Your organisation has received mail from {domain} before. Header analysis scores whether a "
                       "sender is new, so this adds no points here.")]


def make_analyzer() -> SenderDomainAnalyzer:
    """Plug-in hook for the playbook engine (app.automation.playbook.builtin_factory)."""
    return SenderDomainAnalyzer()


def domain_to_eml(text: str) -> tuple[bytes | None, str | None]:
    """A typed domain (or e-mail address) -> a minimal raw message whose From uses that domain, for parse_message().
    Returns (bytes, None) or (None, error)."""
    token = (text or "").strip().split()[0] if (text or "").strip() else ""
    if "@" in token:
        token = token.rsplit("@", 1)[-1]
    domain, err = collector.normalize_domain(token)
    if err or not domain:
        return None, "enter a domain such as example.com, or an e-mail address"
    raw = f"From: <postmaster@{domain}>\r\nSubject: sender domain check\r\n\r\n"
    return raw.encode("ascii"), None
