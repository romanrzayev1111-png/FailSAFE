"""Playbook engine (T14): parse -> run analysers in parallel -> score -> decide. Actions are carried out by the caller
(app/main.py), which also stores the run and writes the audit log. This module is pure: no database, no network.

Playbooks are data (JSON, versioned): app/automation/playbooks/default.json, or an organisation's own copy.

Scoring is transparent (the same idea as "How verdicts work"):
  score          = sum of every signal's score_delta, clamped to 0..100
  non-AI score   = the same without the AI analyser's signals
  rules, first match wins:
    R1  a critical finding from a non-AI analyser                    -> phishing, block
    R2  score >= block threshold and non-AI score >= block threshold  -> phishing, block
    R3  score >= block threshold, but only because of the AI          -> suspicious, review   (AI cannot block alone)
    R4  score >= review threshold                                     -> suspicious, review
    R5  an analyser failed, timed out or reported "not analysed"      -> suspicious, review   (never a silent pass)
    R6  non-AI score >= review threshold (the AI pulled it below)     -> suspicious, review   (AI cannot release alone)
    R7  the message passed SPF, DKIM and DMARC                        -> clean, release
    R8  otherwise                                                     -> false_positive, release
"""
from __future__ import annotations

import copy
import importlib
import json
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from app.automation import ai as ai_mod
from app.automation.content import ContentAnalyzer
from app.automation.contract import AnalysisContext, AnalyzerRun, ParsedMessage, Signal, TriageResult, not_checked, run_analyzer
from app.automation.header import HeaderAnalyzer

DEFAULT_PATH = Path(__file__).parent / "playbooks" / "default.json"
KNOWN_ANALYSERS = ("header", "content", "attachment", "url", "sender_domain", "ai")
STEP_TYPES = ("parse", "analyse", "score", "decide", "act")
MAX_TIMEOUT = 120
MAX_RETRIES = 3
AI = "ai"


def load_default() -> dict:
    return json.loads(DEFAULT_PATH.read_text(encoding="utf-8"))


def builtin_factory(name: str):
    """Analyser factory, or None when that analyser is not installed yet.
    Pair B's analysers plug in by adding app/automation/<name>.py with `def make_analyzer() -> Analyzer`."""
    if name == "header":
        return HeaderAnalyzer
    if name == "content":
        return ContentAnalyzer
    if name == AI:
        return ai_mod.AIAnalyzer
    try:
        mod = importlib.import_module(f"app.automation.{name}")
    except ImportError:
        return None
    return getattr(mod, "make_analyzer", None)


def analyser_status() -> dict[str, bool]:
    return {n: builtin_factory(n) is not None for n in KNOWN_ANALYSERS}


def validate_playbook(pb) -> tuple[dict | None, str | None]:
    """Check a playbook document. Returns (normalised copy, None) or (None, error)."""
    if not isinstance(pb, dict):
        return None, "playbook must be a JSON object"
    pb = copy.deepcopy(pb)
    for key in ("id", "name", "trigger", "steps"):
        if key not in pb:
            return None, f"playbook needs '{key}'"
    if not isinstance(pb["id"], str) or not pb["id"].strip() or len(pb["id"]) > 60:
        return None, "id must be short text"
    if not isinstance(pb["name"], str) or len(pb["name"]) > 120:
        return None, "name must be text up to 120 characters"
    if pb["trigger"] != "case.created":
        return None, "trigger must be case.created"
    steps = pb["steps"]
    if not isinstance(steps, list) or [s.get("type") if isinstance(s, dict) else None for s in steps] != list(STEP_TYPES):
        return None, "steps must be, in order: parse, analyse, score, decide, act"
    an = steps[1]
    names = an.get("analysers")
    if not isinstance(names, list) or not names or any(n not in KNOWN_ANALYSERS for n in names) or len(set(names)) != len(names):
        return None, "analyse.analysers must list analysers from: " + ", ".join(KNOWN_ANALYSERS)
    if not {"header", "content"} <= set(names):
        return None, "the header and content analysers cannot be removed"
    t, r = an.get("timeout_seconds", 20), an.get("retries", 1)
    if isinstance(t, bool) or not isinstance(t, (int, float)) or not 1 <= t <= MAX_TIMEOUT:
        return None, f"analyse.timeout_seconds must be 1 to {MAX_TIMEOUT}"
    if isinstance(r, bool) or not isinstance(r, int) or not 0 <= r <= MAX_RETRIES:
        return None, f"analyse.retries must be 0 to {MAX_RETRIES}"
    th = steps[2].get("thresholds")
    if not isinstance(th, dict) or set(th) != {"block", "review"}:
        return None, "score.thresholds must have block and review"
    b, rv = th["block"], th["review"]
    if any(isinstance(x, bool) or not isinstance(x, int) for x in (b, rv)) or not 1 <= rv < b <= 100:
        return None, "thresholds must be whole numbers with 1 <= review < block <= 100"
    pb["version"] = int(pb.get("version") or 1) if not isinstance(pb.get("version"), bool) else 1
    return pb, None


@dataclass
class Node:
    analyser: str
    status: str                  # ok | failed | timeout | not_installed | skipped
    duration_ms: int = 0
    attempts: int = 0
    findings: int = 0
    signals: list[Signal] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict:
        return {"analyser": self.analyser, "status": self.status, "duration_ms": self.duration_ms, "attempts": self.attempts,
                "findings": self.findings, "points": sum(s.score_delta for s in self.signals), "error": self.error,
                "signals": [s.to_dict() for s in self.signals]}


@dataclass
class PlaybookRun:
    playbook_id: str
    playbook_version: int
    nodes: list[Node]
    triage: TriageResult
    breakdown: dict
    steps: list[dict]
    duration_ms: int

    def to_dict(self) -> dict:
        return {"playbook_id": self.playbook_id, "playbook_version": self.playbook_version,
                "nodes": [n.to_dict() for n in self.nodes], "triage": self.triage.to_dict(), "breakdown": self.breakdown,
                "steps": self.steps, "duration_ms": self.duration_ms}


def _run_one(name: str, factory, msg: ParsedMessage, ctx: AnalysisContext, timeout: float, retries: int) -> Node:
    if factory is None:
        return Node(name, "not_installed", error="analyser not installed yet")
    if name == AI and not (isinstance(ctx.ai, ai_mod.AIService) and ctx.ai.enabled):
        return Node(name, "skipped", error="AI analyst is off for this organisation",
                    signals=[not_checked(AI, "the AI analyst is off for this organisation")])
    started = time.monotonic()
    run: AnalyzerRun | None = None
    attempts = 0
    for attempts in range(1, retries + 2):
        try:
            analyser = factory()
        except Exception as exc:
            return Node(name, "failed", attempts=attempts, error=f"could not start: {type(exc).__name__}",
                        signals=[Signal(name, "not_analysed", "info", 0, 0.0, "analyser could not start",
                                        f"The {name} check did not run. The message is not treated as safe.")])
        run = run_analyzer(analyser, msg, ctx, timeout)
        if run.status == "ok":
            break
    ms = int((time.monotonic() - started) * 1000)
    return Node(name, run.status, ms, attempts, run.findings, run.signals, run.error)


def score(nodes: list[Node], thresholds: dict, msg: ParsedMessage) -> tuple[TriageResult, dict]:
    signals = [s for n in nodes for s in n.signals]
    total = sum(s.score_delta for s in signals)
    non_ai = sum(s.score_delta for n in nodes if n.analyser != AI for s in n.signals)
    sc, nsc = max(0, min(100, total)), max(0, min(100, non_ai))
    block, review = thresholds["block"], thresholds["review"]
    critical = [s for n in nodes if n.analyser != AI for s in n.signals if s.severity == "critical"]
    broken = sorted({n.analyser for n in nodes if n.status in ("failed", "timeout") or any(s.not_analysed for s in n.signals)})
    if critical:
        rule, verdict, action = "R1", "phishing", "block"
        why = f"A critical finding ({critical[0].analyser}: {critical[0].name}) blocks the message regardless of the score."
    elif sc >= block and nsc >= block:
        rule, verdict, action = "R2", "phishing", "block"
        why = f"The score {sc} reaches the block threshold ({block})."
    elif sc >= block:
        rule, verdict, action = "R3", "suspicious", "review"
        why = (f"The score {sc} reaches the block threshold only because of the AI suggestion (without it: {nsc}). "
               "The AI cannot block on its own, so a person reviews it.")
    elif sc >= review:
        rule, verdict, action = "R4", "suspicious", "review"
        why = f"The score {sc} is between the review threshold ({review}) and the block threshold ({block})."
    elif broken:
        rule, verdict, action = "R5", "suspicious", "review"
        why = f"These checks did not complete: {', '.join(broken)}. An unchecked message is never released automatically."
    elif nsc >= review:
        rule, verdict, action = "R6", "suspicious", "review"
        why = (f"Without the AI suggestion the score would be {nsc}, above the review threshold ({review}). "
               "The AI cannot release on its own.")
    elif not msg.auth_failed():
        rule, verdict, action = "R7", "clean", "release"
        why = f"The message passed SPF, DKIM and DMARC and scored {sc}."
    else:
        rule, verdict, action = "R8", "false_positive", "release"
        why = (f"The score {sc} is below the review threshold ({review}): the authentication failure looks like a "
               "forwarding or configuration problem, not an attack.")
    per = {n.analyser: sum(s.score_delta for s in n.signals) for n in nodes}
    top = sorted((s for s in signals if s.score_delta > 0), key=lambda s: -s.score_delta)[:4]
    lead = "; ".join(f"{s.analyser} {s.name} +{s.score_delta}" for s in top)
    explanation = why + (f" Largest findings: {lead}." if lead else "")
    breakdown = {"score": sc, "raw_total": total, "non_ai_score": nsc, "thresholds": {"block": block, "review": review},
                 "rule": rule, "per_analyser": per, "not_completed": broken}
    return TriageResult(verdict, sc, signals, action, explanation), breakdown


def run_playbook(pb: dict, msg: ParsedMessage, ctx: AnalysisContext, *, factories=None) -> PlaybookRun:
    """Run a validated playbook on a parsed message. Never raises for analyser problems."""
    started = time.monotonic()
    steps: list[dict] = [{"id": "parse", "status": "ok" if not msg.error else "partial", "detail": msg.error or ""}]
    an = pb["steps"][1]
    names, timeout, retries = an["analysers"], float(an.get("timeout_seconds", 20)), int(an.get("retries", 1))
    get = factories.get if factories is not None else (lambda n: builtin_factory(n))
    t0 = time.monotonic()
    with ThreadPoolExecutor(max_workers=max(1, len(names)), thread_name_prefix="playbook") as pool:
        futures = [(n, pool.submit(_run_one, n, get(n), msg, ctx, timeout, retries)) for n in names]
        nodes = []
        for n, fut in futures:
            try:
                nodes.append(fut.result(timeout=timeout * (retries + 1) + 5))
            except Exception as exc:
                nodes.append(Node(n, "failed", error=type(exc).__name__,
                                  signals=[Signal(n, "not_analysed", "info", 0, 0.0, "engine error",
                                                  f"The {n} check did not run. The message is not treated as safe.")]))
    steps.append({"id": "analyse", "status": "ok", "duration_ms": int((time.monotonic() - t0) * 1000)})
    triage, breakdown = score(nodes, pb["steps"][2]["thresholds"], msg)
    steps.append({"id": "score", "status": "ok", "detail": f"{breakdown['score']} points ({breakdown['rule']})"})
    steps.append({"id": "decide", "status": "ok", "detail": f"{triage.verdict} -> {triage.recommended_action}"})
    return PlaybookRun(pb["id"], int(pb.get("version") or 1), nodes, triage, breakdown, steps,
                       int((time.monotonic() - started) * 1000))
