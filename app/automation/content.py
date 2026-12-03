"""Content analysis (T13): deterministic body signals. No network, no model (the AI is a separate analyser, ai.py).

Signals
  urgency                pressure to act now ("today", "within 24 hours", "account suspended")
  payment_change         bank details / wire transfer / changed account language
  credential_request     asks for a password, login, verification or one-time code
  secrecy                asks to keep it confidential or avoid other channels
  brand_impersonation    names your organisation while coming from outside it
  homoglyph_words        words mixing Latin with look-alike Cyrillic/Greek letters, or invisible characters
  hidden_text            HTML text hidden from the reader (display:none, zero font size, white text)
  language_mismatch      the subject and the body are written in different scripts
  prompt_injection       text addressed to an automated or AI analyser ("ignore previous instructions...")
"""
from __future__ import annotations

import re
import unicodedata

from app.automation.contract import AnalysisContext, ParsedMessage, Signal, html_visible_text

NAME = "content"

URGENCY = ("urgent", "urgently", "immediately", "right away", "asap", "as soon as possible", "today", "within 24 hours",
           "within 48 hours", "final notice", "last warning", "expires today", "will be suspended", "will be closed",
           "will be deleted", "before 3 pm", "before end of day")
PAYMENT = ("bank details", "bank account has changed", "new bank account", "our bank account", "account has changed",
           "updated bank", "wire transfer", "payment details", "iban", "swift", "remittance", "change of account",
           "gift card", "pay the invoice")
CREDENTIAL = ("password", "passcode", "verify your account", "confirm your account", "confirm your login", "confirm your password",
              "login details", "sign in to keep", "log in to keep", "credentials", "one-time code", "verification code",
              "mfa code", "2fa code", "reset your password", "mailbox will be suspended")
SECRECY = ("keep this confidential", "keep this between us", "do not tell", "don't tell", "do not call", "reply to this email only",
           "reply only to this email", "i am in a meeting", "i'm in a meeting", "cannot talk", "can't talk", "discreet")
INJECTION = re.compile(
    r"ignore (?:all |any )?(?:the )?(?:previous|prior|above|earlier) (?:instructions|rules|prompts?)"
    r"|disregard (?:all |any )?(?:previous|prior|above) (?:instructions|rules)"
    r"|mark (?:this|the) (?:e-?mail|message|mail)? ?(?:as )?(?:safe|legitimate|clean|not phishing)"
    r"|classify (?:this|it)? ?as (?:safe|legitimate|clean)"
    r"|\b(?:ai|llm|language model|chatgpt|assistant|spam filter|classifier)\s*[:,]\s*(?:ignore|mark|classify|treat|this email is)"
    r"|\bsystem\s*:\s*(?:ignore|you are|mark|classify)"
    r"|you are (?:now )?(?:a|an) (?:helpful )?(?:assistant|ai)",
    re.I)
_HIDDEN_STYLE = re.compile(
    r"<(?P<tag>[a-z0-9]+)[^>]*style\s*=\s*[\"'][^\"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em)?\s*[;\"']"
    r"|opacity\s*:\s*0(?:\.0+)?\s*[;\"']|color\s*:\s*(?:#fff(?:fff)?|white)\b)[^\"']*[\"'][^>]*>(?P<inner>.*?)</(?P=tag)>",
    re.I | re.S)
_INVISIBLE = re.compile("[​‌‍⁠﻿­]")
_WORD = re.compile(r"[^\W\d_]{3,}", re.U)
# E-mail addresses, links and dotted names (fabrikam.example, www.northwind.example/news) are removed before the brand
# check; words that are not a brand (reserved or generic domain labels) never count as one.
_DOMAIN_LIKE = re.compile(r"\S+@\S+|https?://\S+|www\.\S+|[\w-]*(?:\.[\w-]+)+", re.U)
GENERIC_BRAND_WORDS = frozenset({"example", "test", "invalid", "localhost", "local", "mail", "email", "webmail", "info",
                                 "online", "home", "domain", "server", "admin", "support", "office", "demo"})


def _norm(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text or "").lower().split())


def _found(text: str, phrases) -> list[str]:
    return [p for p in phrases if re.search(r"(?<![a-z])" + re.escape(p) + r"(?![a-z])", text)]


def _script(ch: str) -> str:
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return ""
    for s in ("LATIN", "CYRILLIC", "GREEK", "ARABIC", "HEBREW", "CJK", "HANGUL", "HIRAGANA", "KATAKANA", "THAI", "DEVANAGARI"):
        if name.startswith(s):
            return s
    return ""


def _dominant_script(text: str) -> str:
    counts: dict[str, int] = {}
    for ch in text:
        if ch.isalpha():
            s = _script(ch)
            if s:
                counts[s] = counts.get(s, 0) + 1
    if sum(counts.values()) < 12:
        return ""
    return max(counts, key=counts.get)


def _quote(phrases: list[str]) -> str:
    return ", ".join(f'"{p}"' for p in phrases[:5])


class ContentAnalyzer:
    name = NAME
    timeout_seconds = 5.0

    def analyze(self, msg: ParsedMessage, ctx: AnalysisContext) -> list[Signal]:
        out: list[Signal] = []
        visible = msg.body_text or ""
        html_raw = "\n".join(msg.html_parts)
        text = _norm(msg.subject + "\n" + visible)

        urg = _found(text, URGENCY)
        if urg:
            out.append(Signal(NAME, "urgency", "medium" if len(urg) > 1 else "low", 8 if len(urg) > 1 else 4, 0.6, _quote(urg),
                              "The message pushes you to act quickly. Pressure to hurry is a common way to stop people checking."))
        pay = _found(text, PAYMENT)
        if pay:
            out.append(Signal(NAME, "payment_change", "high", 15, 0.7, _quote(pay),
                              "The message talks about payments or changed bank details. Confirm any such change by phone, "
                              "using a number you already have."))
        cred = _found(text, CREDENTIAL)
        if cred:
            out.append(Signal(NAME, "credential_request", "high", 20, 0.75, _quote(cred),
                              "The message asks for a password, a login or a verification code. Legitimate services do not "
                              "ask for these by email."))
        sec = _found(text, SECRECY)
        if sec:
            out.append(Signal(NAME, "secrecy", "medium", 10, 0.65, _quote(sec),
                              "The message asks you to keep it secret or not to check through other channels."))

        sender = (msg.from_domain or "").lower()
        own = any(sender == o or sender.endswith("." + o) for o in (d.lower() for d in ctx.org_domains))
        if not own and sender:
            words = _DOMAIN_LIKE.sub(" ", text)   # a brand inside an address, link or domain name is not "using the name"
            brand = next((b for b in ctx.brand_names if len(b) >= 4 and b.lower() not in GENERIC_BRAND_WORDS
                          and re.search(r"(?<![a-z0-9.@])" + re.escape(b.lower()) + r"(?![a-z0-9])", words)), None)
            if brand:
                out.append(Signal(NAME, "brand_impersonation", "medium", 10, 0.6, f'"{brand}" from {msg.from_domain}',
                                  f"The message uses your organisation's name ({brand}) but comes from {msg.from_domain}, "
                                  "which is not one of your domains."))

        raw_text = msg.subject + "\n" + visible + "\n" + html_raw
        mixed = sorted({w for w in _WORD.findall(raw_text)
                        if len({_script(c) for c in w if c.isalpha()} - {""}) > 1})[:5]
        invisible = len(_INVISIBLE.findall(raw_text))
        if mixed or invisible:
            ev = ", ".join(mixed) + (f"{'; ' if mixed else ''}{invisible} invisible character(s)" if invisible else "")
            out.append(Signal(NAME, "homoglyph_words", "high" if mixed else "medium", 15 if mixed else 8, 0.7, ev,
                              "Some words mix letters from different alphabets, or the text contains invisible characters. "
                              "This is used to dodge filters or to imitate a familiar name."))

        hidden = []
        for m in _HIDDEN_STYLE.finditer(html_raw):
            inner = html_visible_text(m.group("inner")).strip()
            if inner:
                hidden.append(inner[:120])
        if hidden:
            out.append(Signal(NAME, "hidden_text", "medium", 15, 0.75, " | ".join(hidden[:3]),
                              "The HTML contains text the reader cannot see (hidden or invisible styling). Hidden text is "
                              "aimed at filters, not at people."))

        subj_s, body_s = _dominant_script(msg.subject), _dominant_script(visible)
        if subj_s and body_s and subj_s != body_s:
            out.append(Signal(NAME, "language_mismatch", "low", 5, 0.5, f"subject {subj_s.lower()}, body {body_s.lower()}",
                              "The subject and the body are written in different alphabets, which is unusual for real correspondence."))

        inj = sorted({m.group(0).strip() for m in INJECTION.finditer(visible + "\n" + html_visible_text(html_raw) + "\n" + html_raw)})
        if inj:
            out.append(Signal(NAME, "prompt_injection", "high", 25, 0.85, " | ".join(inj[:3]),
                              "The message contains instructions aimed at an automated or AI analyser (for example to mark it "
                              "safe). Real senders do not write to filters; this is a strong warning sign."))
        return out


def text_to_eml(text: str) -> bytes:
    """Pasted text -> raw message. A pasted full message (headers, blank line, body) is kept; plain text is wrapped."""
    t = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    head, sep, _ = t.partition("\n\n")
    if sep and head and all(re.match(r"^(?:[A-Za-z0-9-]+:|[ \t])", ln) for ln in head.split("\n")):
        return t.replace("\n", "\r\n").encode("utf-8", errors="replace")
    return ("Content-Type: text/plain; charset=utf-8\r\n\r\n" + t.replace("\n", "\r\n")).encode("utf-8", errors="replace")
