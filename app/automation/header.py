"""Header analysis (T12). Reads only the headers of a ParsedMessage; never contacts anything.

Signals (each with a plain-language explanation):
  auth_spf / auth_dkim / auth_dmarc   results from the receiving gateway's Authentication-Results
  dkim_aligned_pass                   reassurance: a valid DKIM signature from the From domain's own organisation
  mailing_list                        reassurance: a list relayed it and the From domain's own signature is present
  spf_unaligned                       SPF was checked for a different domain than the visible From
  return_path_mismatch                envelope sender (Return-Path) organisation differs from From
  reply_to_mismatch                   replies go to a different organisation than From
  display_name_impersonation          display name uses an internal person or the brand, address is external
  display_name_address                display name shows an e-mail address that differs from the real one
  received_missing / received_hops / received_time_order   Received-chain anomalies
  message_id_domain / message_id_missing                   Message-ID from an unrelated domain, or none
  first_time_sender                   this organisation has not seen mail from this domain before
  sender_lookalike                    From or Reply-To domain resembles one of the organisation's domains
"""
from __future__ import annotations

import re
from datetime import timedelta
from email.utils import parseaddr, parsedate_to_datetime

from app.automation.contract import AnalysisContext, ParsedMessage, Signal, addr_domain, lookalike_score
from app.dmarc import organizational_domain

NAME = "header"
MAX_HOPS = 15
CLOCK_SKEW = timedelta(minutes=10)
LOOKALIKE_THRESHOLD = 60
FREE_MAIL = frozenset({
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "ymail.com",
    "aol.com", "icloud.com", "me.com", "proton.me", "protonmail.com", "gmx.com", "gmx.net", "mail.com", "yandex.com",
    "yandex.ru", "mail.ru", "zoho.com",
})
_ADDR_IN_TEXT = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,63})")
_RECEIVED_DATE = re.compile(r";\s*([^;]+)$")


def _org(domain: str) -> str:
    return organizational_domain(domain) if domain else ""


def _is_own(domain: str, ctx: AnalysisContext) -> bool:
    d = (domain or "").lower()
    return any(d == o or d.endswith("." + o) for o in (x.lower() for x in ctx.org_domains))


def _received_time(value: str):
    m = _RECEIVED_DATE.search(value or "")
    if not m:
        return None
    try:
        dt = parsedate_to_datetime(m.group(1).strip())
        return dt if dt.tzinfo else None
    except (TypeError, ValueError, IndexError):
        return None


def _word_in(needle: str, hay: str) -> bool:
    return bool(needle) and re.search(r"(?<![a-z0-9])" + re.escape(needle.lower()) + r"(?![a-z0-9])", hay.lower()) is not None


class HeaderAnalyzer:
    name = NAME
    timeout_seconds = 5.0

    def analyze(self, msg: ParsedMessage, ctx: AnalysisContext) -> list[Signal]:
        out: list[Signal] = []
        sig = out.append
        auth = msg.auth or {}
        from_org = _org(msg.from_domain)

        # --- Authentication-Results (topmost header only)
        spf, dkim, dmarc = auth.get("spf", "none"), auth.get("dkim", "none"), auth.get("dmarc", "none")
        if spf in ("fail", "permerror"):
            sig(Signal(NAME, "auth_spf", "medium", 10, 0.9, f"spf={spf} smtp.mailfrom={auth.get('mailfrom_domain') or '?'}",
                       "SPF failed: the server that delivered this message is not on the sender domain's list of allowed servers."))
        elif spf == "softfail":
            sig(Signal(NAME, "auth_spf", "low", 5, 0.7, "spf=softfail",
                       "SPF soft-failed: the sending server is probably not allowed to send for this domain."))
        if dkim in ("fail", "permerror"):
            sig(Signal(NAME, "auth_dkim", "medium", 10, 0.8, f"dkim={dkim} header.d={auth.get('dkim_domain') or '?'}",
                       "The DKIM signature did not verify: the message was changed after signing, or the signature is forged."))
        elif dkim == "none":
            sig(Signal(NAME, "auth_dkim", "low", 5, 0.6, "dkim=none",
                       "The message has no DKIM signature, so nothing proves which domain sent it."))
        if dmarc == "fail":
            pol = auth.get("dmarc_policy") or "none"
            sig(Signal(NAME, "auth_dmarc", "high", 15, 0.9, f"dmarc=fail p={pol} header.from={auth.get('header_from') or msg.from_domain}",
                       f"DMARC failed for {msg.from_domain or 'the From domain'}: neither SPF nor DKIM proves the message "
                       f"came from that domain (its policy is p={pol})."))
        dkim_dom = auth.get("dkim_domain", "")
        if dkim == "pass" and dkim_dom and from_org and _org(dkim_dom) == from_org:
            sig(Signal(NAME, "dkim_aligned_pass", "info", -10, 0.8, f"dkim=pass header.d={dkim_dom}",
                       f"A valid DKIM signature from {dkim_dom} matches the From domain, which suggests the domain owner sent it."))
        list_id = msg.header("List-Id") or msg.header("List-Unsubscribe")
        if list_id and dkim in ("fail", "pass") and dkim_dom and from_org and _org(dkim_dom) == from_org:
            sig(Signal(NAME, "mailing_list", "info", -20, 0.7, f"List-Id {list_id[:120]} · DKIM signed by {dkim_dom}",
                       f"The message came through a mailing list and carries a signature from {dkim_dom}, the From domain "
                       "itself. Lists change messages and break DMARC, so this failure is likely harmless."))
        mf = auth.get("mailfrom_domain", "")
        if mf and from_org and _org(mf) != from_org and spf != "none":
            sig(Signal(NAME, "spf_unaligned", "low", 3, 0.6, f"smtp.mailfrom={mf} From={msg.from_domain}",
                       f"SPF was checked for {mf}, not for the visible From domain {msg.from_domain}."))

        # --- Return-Path vs From
        rp = msg.return_path_domain
        if rp and from_org and _org(rp) != from_org:
            if _is_own(msg.from_domain, ctx):
                sig(Signal(NAME, "return_path_mismatch", "high", 20, 0.85, f"Return-Path {msg.return_path} / From {msg.from_addr}",
                           f"The message claims to come from your own domain {msg.from_domain}, but it was sent from {rp}."))
            else:
                sig(Signal(NAME, "return_path_mismatch", "medium", 8, 0.6, f"Return-Path {msg.return_path} / From {msg.from_addr}",
                           f"Bounces go to {rp}, a different organisation than the From domain {msg.from_domain}. "
                           "Mailing services do this legitimately, but it is also common in spoofed mail."))

        # --- Reply-To vs From
        for rt in msg.reply_to:
            rt_dom = addr_domain(rt)
            if rt_dom and from_org and _org(rt_dom) != from_org:
                free = " a free-mail address" if _org(rt_dom) in FREE_MAIL else ""
                sig(Signal(NAME, "reply_to_mismatch", "high", 20, 0.8, f"Reply-To {rt} / From {msg.from_addr}",
                           f"Replies go to {rt}{free}, not to the sender's domain {msg.from_domain}. A reply would reach "
                           "someone other than the apparent sender."))
                break

        # --- display name
        disp = msg.from_display or ""
        external = not _is_own(msg.from_domain, ctx)
        if disp and external:
            hit = next((n for n in ctx.internal_names if len(n.split()) >= 2 and _word_in(n, disp)), None)
            kind = "a person in your organisation"
            if not hit:
                hit = next((b for b in ctx.brand_names if len(b) >= 4 and _word_in(b, disp)), None)
                kind = "your organisation's name"
            if hit:
                sig(Signal(NAME, "display_name_impersonation", "high", 30, 0.8, f'"{disp}" <{msg.from_addr}>',
                           f'The sender name "{disp}" uses {kind} ({hit}), but the address {msg.from_addr} is outside '
                           "your organisation."))
        m = _ADDR_IN_TEXT.search(disp)
        if m and m.group(1).lower() != (msg.from_domain or "").lower():
            sig(Signal(NAME, "display_name_address", "medium", 15, 0.8, f'"{disp}" <{msg.from_addr}>',
                       f"The sender name shows the address {m.group(0)}, but the message really comes from {msg.from_addr}."))

        # --- Received chain
        if not msg.received:
            sig(Signal(NAME, "received_missing", "medium", 8, 0.6, "0 Received headers",
                       "The message has no Received headers, so its delivery path cannot be traced. Normal delivered mail has at least one."))
        else:
            if len(msg.received) > MAX_HOPS:
                sig(Signal(NAME, "received_hops", "low", 5, 0.5, f"{len(msg.received)} Received headers",
                           f"The message passed through {len(msg.received)} servers, more than usual ({MAX_HOPS})."))
            times = [_received_time(r) for r in msg.received]
            for newer, older in zip(times, times[1:]):
                if newer and older and older - newer > CLOCK_SKEW:
                    sig(Signal(NAME, "received_time_order", "low", 5, 0.5,
                               f"hop at {older.isoformat()} is later than the next hop at {newer.isoformat()}",
                               "The Received timestamps go backwards in time; one of the hops may have been added by the sender."))
                    break

        # --- Message-ID
        if not msg.message_id:
            sig(Signal(NAME, "message_id_missing", "low", 5, 0.5, "no Message-ID",
                       "The message has no Message-ID header. Real mail servers almost always add one."))
        else:
            _, mid = parseaddr(msg.message_id)
            mid_dom = (mid or msg.message_id).rsplit("@", 1)[-1].strip(">").lower() if "@" in (mid or msg.message_id) else ""
            related = {from_org, _org(mf), _org(rp), _org(dkim_dom)} - {""}
            if mid_dom and "." in mid_dom and related and _org(mid_dom) not in related:
                sig(Signal(NAME, "message_id_domain", "low", 5, 0.5, f"Message-ID {msg.message_id}",
                           f"The Message-ID was created by {mid_dom}, which is unrelated to the sender {msg.from_domain}."))

        # --- first time this organisation sees the sender
        if msg.from_domain and external and from_org not in {_org(d) for d in ctx.known_sender_domains}:
            sig(Signal(NAME, "first_time_sender", "low", 5, 0.6, msg.from_domain,
                       f"This is the first message your organisation has received from {msg.from_domain}."))

        # --- lookalike (Pair C's lookalike_score; stub until it lands)
        if ctx.org_domains:
            seen = set()
            for dom in [msg.from_domain] + [addr_domain(r) for r in msg.reply_to]:
                if not dom or dom in seen or _is_own(dom, ctx):
                    continue
                seen.add(dom)
                res = lookalike_score(dom, ctx.org_id, org_domains=list(ctx.org_domains))
                if not res.get("error") and int(res.get("score") or 0) >= LOOKALIKE_THRESHOLD:
                    score = int(res["score"])
                    sig(Signal(NAME, "sender_lookalike", "high", max(15, score // 3), score / 100,
                               f"{dom} ~ {res.get('closest')}: {'; '.join(res.get('reasons') or [])}",
                               f"The domain {dom} resembles your domain {res.get('closest')} "
                               f"({'; '.join(res.get('reasons') or ['similar name'])}) and can send email; confirm whether it is yours."))
        return out


def headers_to_eml(text: str) -> bytes:
    """Pasted header text -> raw message bytes (headers + empty body) for parse_message()."""
    lines = (text or "").replace("\r\n", "\n").replace("\r", "\n").strip("\n").split("\n")
    head = []
    for line in lines:
        if not line.strip():
            break
        head.append(line)
    return ("\r\n".join(head) + "\r\n\r\n").encode("utf-8", errors="replace")
