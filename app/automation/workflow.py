"""Workflow engine (v14 A2): an n8n-style graph of nodes that analyses one case.

A workflow is versioned JSON data (app/automation/workflows/default.json, or an organisation's own version):
  nodes  [{id, type, config, position}]
  edges  [{from, to, branch?}]          branch is "yes" or "no", only on edges that leave an IF node

Node types are plug-ins in a registry (NODE_TYPES): trigger, parse, the analysers (header, content, url, attachment,
sender_domain, ai), IF and verdict. Later tasks register more (A3: VirusTotal, dynamic analysis, IOC extract, DeepSeek)
with register_node_type().

Executor
  - nodes run in topological order; nodes whose inputs are all ready run in parallel
  - each analyser node has a timeout and retries (node config, else the workflow settings)
  - an IF node evaluates one condition on earlier outputs and activates only its YES or its NO edges
  - a node runs when at least one incoming edge is active; when none is, it is "skipped" (and so are its successors)
  - every step is reported to on_step() when it starts and when it ends, so the caller can persist it live

Verdict (fail-closed)
  The verdict node scores every signal of the analyser nodes that ran, with the playbook rules R1-R8, and maps them to
  TP (phishing confirmed), FP (legitimate / wrongly flagged) or REVIEW (not enough evidence). A failed or timed-out node,
  or an IF condition that could not be evaluated, adds a "not analysed" signal, so the case can never become FP
  (rule R5). A run that ends without reaching a verdict node is REVIEW. The AI can never decide alone (R3/R6).

This module is pure: no database, no network. app/main.py stores runs and steps and writes the audit log.
"""
from __future__ import annotations

import copy
import json
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from app.automation import playbook
from app.automation.contract import AnalysisContext, ParsedMessage, Signal, TriageResult

log = logging.getLogger("failsafe.workflow")
DEFAULT_PATH = Path(__file__).parent / "workflows" / "default.json"
MAX_NODES = 60
MAX_TIMEOUT = playbook.MAX_TIMEOUT
MAX_RETRIES = playbook.MAX_RETRIES
OUTCOMES = {"phishing": "TP", "suspicious": "REVIEW", "false_positive": "FP", "clean": "FP"}
OUTCOME_TEXT = {"TP": "malicious (true positive)", "FP": "legitimate (false positive)", "REVIEW": "needs review"}
IF_OPS = ("==", "!=", ">", ">=", "<", "<=", "contains", "exists", "not_exists")
STEP_STATUSES = ("running", "ok", "failed", "timeout", "not_checked", "skipped")


# ---------------------------------------------------------------- node registry

@dataclass
class NodeType:
    type: str
    label: str
    kind: str                 # trigger | parse | analyser | condition | verdict | action
    description: str
    run: Callable | None = None          # run(node, state) -> StepResult, for plug-in nodes (A3)
    config_keys: tuple = ()


NODE_TYPES: dict[str, NodeType] = {}


def register_node_type(nt: NodeType) -> None:
    """Add a node type (later tasks register their nodes here). The type name must be new."""
    if nt.type in NODE_TYPES:
        raise ValueError(f"node type {nt.type!r} is already registered")
    NODE_TYPES[nt.type] = nt


for _t, _label, _kind, _desc, _keys in (
    ("trigger", "New case", "trigger", "Starts the workflow when a case is opened (mailbox or upload).", ()),
    ("parse", "Parse", "parse", "Splits the mail into headers, bodies, links and attachments (T10 parser).", ()),
    ("header", "Header analysis", "analyser", "SPF/DKIM/DMARC, alignment, Reply-To / Return-Path, display-name spoof.",
     ("timeout_seconds", "retries")),
    ("content", "Content analysis", "analyser", "Urgency, payment change, credential request, hidden text, injection.",
     ("timeout_seconds", "retries")),
    ("url", "URL check", "analyser", "Link mismatch, lookalikes, punycode, shorteners, young domains.",
     ("timeout_seconds", "retries")),
    ("attachment", "Attachment static", "analyser", "File type, hashes, archives, macros, PDF JavaScript, YARA.",
     ("timeout_seconds", "retries")),
    ("sender_domain", "Sender domain", "analyser", "The sender domain's DMARC posture, age and reputation.",
     ("timeout_seconds", "retries")),
    ("ai", "AI analyst", "analyser", "One capped suggestion from the organisation's AI analyst (off by default).",
     ("timeout_seconds", "retries")),
    ("if", "IF", "condition", "Follows the YES or the NO branch depending on a condition on earlier results.",
     ("left", "op", "right")),
    ("verdict", "Verdict", "verdict", "Scores all findings: TP (malicious), FP (legitimate) or REVIEW.", ()),
):
    register_node_type(NodeType(_t, _label, _kind, _desc, config_keys=_keys))


def node_types() -> list[dict]:
    """The registry for the editor: type, label, kind, description, whether it is available on this server."""
    out = []
    for nt in NODE_TYPES.values():
        available = True
        if nt.kind == "analyser":
            available = playbook.builtin_factory(nt.type) is not None
        out.append({"type": nt.type, "label": nt.label, "kind": nt.kind, "description": nt.description,
                    "config_keys": list(nt.config_keys), "available": available})
    return out


def load_default() -> dict:
    return json.loads(DEFAULT_PATH.read_text(encoding="utf-8"))


# ---------------------------------------------------------------- validation

def _num(v, lo, hi) -> bool:
    return not isinstance(v, bool) and isinstance(v, (int, float)) and lo <= v <= hi


def validate_workflow(wf) -> tuple[dict | None, str | None]:
    """Check a workflow document. Returns (normalised copy, None) or (None, a plain-language error)."""
    if not isinstance(wf, dict):
        return None, "the workflow must be a JSON object"
    wf = copy.deepcopy(wf)
    for key in ("id", "name", "nodes", "edges"):
        if key not in wf:
            return None, f"the workflow needs '{key}'"
    if not isinstance(wf["id"], str) or not wf["id"].strip() or len(wf["id"]) > 60:
        return None, "id must be short text"
    if not isinstance(wf["name"], str) or len(wf["name"]) > 120:
        return None, "name must be text up to 120 characters"
    settings = wf.setdefault("settings", {})
    if not isinstance(settings, dict):
        return None, "settings must be an object"
    settings.setdefault("timeout_seconds", 20)
    settings.setdefault("retries", 1)
    settings.setdefault("thresholds", {"block": 70, "review": 35})
    if not _num(settings["timeout_seconds"], 1, MAX_TIMEOUT):
        return None, f"settings.timeout_seconds must be 1 to {MAX_TIMEOUT}"
    if isinstance(settings["retries"], bool) or not isinstance(settings["retries"], int) or not 0 <= settings["retries"] <= MAX_RETRIES:
        return None, f"settings.retries must be 0 to {MAX_RETRIES}"
    th = settings["thresholds"]
    if not isinstance(th, dict) or set(th) != {"block", "review"} or any(
            isinstance(x, bool) or not isinstance(x, int) for x in th.values()) or not 1 <= th["review"] < th["block"] <= 100:
        return None, "thresholds must be whole numbers with 1 <= review < block <= 100"

    nodes, edges = wf["nodes"], wf["edges"]
    if not isinstance(nodes, list) or not nodes or len(nodes) > MAX_NODES:
        return None, f"nodes must be a list of 1 to {MAX_NODES} nodes"
    if not isinstance(edges, list):
        return None, "edges must be a list"
    by_id = {}
    for n in nodes:
        if not isinstance(n, dict) or not isinstance(n.get("id"), str) or not n["id"].strip() or len(n["id"]) > 40:
            return None, "every node needs a short text id"
        if n["id"] in by_id:
            return None, f"node id {n['id']!r} is used twice"
        if n.get("type") not in NODE_TYPES:
            return None, f"node {n['id']!r} has an unknown type {n.get('type')!r}"
        cfg = n.setdefault("config", {})
        if not isinstance(cfg, dict):
            return None, f"node {n['id']!r}: config must be an object"
        if "timeout_seconds" in cfg and not _num(cfg["timeout_seconds"], 1, MAX_TIMEOUT):
            return None, f"node {n['id']!r}: timeout_seconds must be 1 to {MAX_TIMEOUT}"
        if "retries" in cfg and (isinstance(cfg["retries"], bool) or not isinstance(cfg["retries"], int)
                                 or not 0 <= cfg["retries"] <= MAX_RETRIES):
            return None, f"node {n['id']!r}: retries must be 0 to {MAX_RETRIES}"
        if n["type"] == "if":
            err = _check_condition(cfg)
            if err:
                return None, f"node {n['id']!r}: {err}"
        pos = n.setdefault("position", {"x": 0, "y": 0})
        if not isinstance(pos, dict) or not all(_num(pos.get(k, 0), -100000, 100000) for k in ("x", "y")):
            return None, f"node {n['id']!r}: position must have numbers x and y"
        by_id[n["id"]] = n

    triggers = [n for n in nodes if n["type"] == "trigger"]
    if len(triggers) != 1:
        return None, "the workflow needs exactly one 'New case' trigger"
    if not any(n["type"] == "verdict" for n in nodes):
        return None, "the workflow needs a verdict node"
    seen_edges = set()
    for e in edges:
        if not isinstance(e, dict) or e.get("from") not in by_id or e.get("to") not in by_id:
            return None, "every edge must connect two existing nodes"
        if e["from"] == e["to"]:
            return None, "a node cannot connect to itself"
        branch = e.get("branch")
        src_if = by_id[e["from"]]["type"] == "if"
        if src_if and branch not in ("yes", "no"):
            return None, f"edges leaving IF node {e['from']!r} must be marked yes or no"
        if not src_if and branch is not None:
            return None, f"only edges leaving an IF node can be marked yes or no ({e['from']!r} is not an IF node)"
        key = (e["from"], e["to"], branch)
        if key in seen_edges:
            return None, f"the edge {e['from']} -> {e['to']} is listed twice"
        seen_edges.add(key)
        if by_id[e["to"]]["type"] == "trigger":
            return None, "nothing can connect into the trigger"
    for n in nodes:
        if n["type"] == "if":
            branches = {e.get("branch") for e in edges if e["from"] == n["id"]}
            if branches != {"yes", "no"}:
                return None, f"IF node {n['id']!r} needs one YES and one NO connection"
        if n["type"] == "verdict" and any(e["from"] == n["id"] for e in edges):
            return None, "a verdict node ends the workflow; it cannot connect onwards"
    order = _topological(nodes, edges)
    if order is None:
        return None, "the workflow has a loop; connections must always go forward"
    reach = _reachable(triggers[0]["id"], edges)
    unreachable = [n["id"] for n in nodes if n["id"] not in reach]
    if unreachable:
        return None, "these nodes cannot be reached from the trigger: " + ", ".join(unreachable)
    for n in nodes:                                   # every path must end in a verdict
        if n["type"] != "verdict" and not any(e["from"] == n["id"] for e in edges):
            return None, f"node {n['id']!r} is a dead end: every path must end in a verdict node"
    wf["version"] = int(wf.get("version") or 1) if not isinstance(wf.get("version"), bool) else 1
    wf["trigger"] = "case.created"
    return wf, None


def _check_condition(cfg: dict) -> str | None:
    left, op = cfg.get("left"), cfg.get("op")
    if not isinstance(left, str) or not left.strip() or len(left) > 120 or "." not in left:
        return "the condition needs 'left' like message.attachment_count or <node id>.points"
    if op not in IF_OPS:
        return "op must be one of " + ", ".join(IF_OPS)
    if op not in ("exists", "not_exists"):
        if "right" not in cfg:
            return "the condition needs a 'right' value"
        r = cfg["right"]
        if not isinstance(r, (str, int, float, bool)) or (isinstance(r, str) and len(r) > 200):
            return "'right' must be a short text, a number or true/false"
    return None


def _topological(nodes, edges) -> list[str] | None:
    indeg = {n["id"]: 0 for n in nodes}
    out: dict[str, list[str]] = {n["id"]: [] for n in nodes}
    for e in edges:
        indeg[e["to"]] += 1
        out[e["from"]].append(e["to"])
    ready = [n["id"] for n in nodes if indeg[n["id"]] == 0]
    order = []
    while ready:
        nid = ready.pop(0)
        order.append(nid)
        for t in out[nid]:
            indeg[t] -= 1
            if indeg[t] == 0:
                ready.append(t)
    return order if len(order) == len(nodes) else None


def _reachable(start: str, edges) -> set[str]:
    seen, todo = {start}, [start]
    while todo:
        cur = todo.pop()
        for e in edges:
            if e["from"] == cur and e["to"] not in seen:
                seen.add(e["to"])
                todo.append(e["to"])
    return seen


# ---------------------------------------------------------------- execution

@dataclass
class Step:
    node_id: str
    type: str
    status: str = "running"
    started_at: str = ""
    ended_at: str = ""
    duration_ms: int = 0
    attempts: int = 0
    output: dict = field(default_factory=dict)
    signals: list[Signal] = field(default_factory=list)
    error: str | None = None
    branch: str | None = None          # IF nodes: "yes" or "no"

    def to_dict(self) -> dict:
        return {"node_id": self.node_id, "type": self.type, "status": self.status, "started_at": self.started_at,
                "ended_at": self.ended_at, "duration_ms": self.duration_ms, "attempts": self.attempts,
                "output": self.output, "error": self.error, "branch": self.branch,
                "points": sum(s.score_delta for s in self.signals), "findings": len(self.signals),
                "signals": [s.to_dict() for s in self.signals]}


@dataclass
class WorkflowRun:
    workflow_id: str
    workflow_version: int
    steps: list[Step]
    nodes: list[playbook.Node]          # analyser results, the shape the case views already read
    triage: TriageResult
    breakdown: dict
    outcome: str                        # TP | FP | REVIEW
    duration_ms: int

    def to_dict(self) -> dict:
        return {"workflow_id": self.workflow_id, "workflow_version": self.workflow_version, "outcome": self.outcome,
                "graph_steps": [s.to_dict() for s in self.steps], "nodes": [n.to_dict() for n in self.nodes],
                "triage": self.triage.to_dict(), "breakdown": self.breakdown, "duration_ms": self.duration_ms}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def message_facts(msg: ParsedMessage) -> dict:
    """The message values a condition can use as message.<key>."""
    return {"attachment_count": len(msg.attachments), "url_count": len(msg.urls), "auth_failed": msg.auth_failed(),
            "from_domain": msg.from_domain or "", "has_reply_to": bool(getattr(msg, "reply_to", None)),
            "size": msg.size or 0, "parse_error": bool(msg.error)}


def _lookup(path: str, outputs: dict, facts: dict):
    head, _, rest = path.partition(".")
    if head == "message":
        if rest not in facts:
            raise KeyError(path)
        return facts[rest]
    if head not in outputs:
        raise KeyError(path)
    cur = outputs[head]
    for part in rest.split("."):
        if not isinstance(cur, dict) or part not in cur:
            raise KeyError(path)
        cur = cur[part]
    return cur


def evaluate_condition(cfg: dict, outputs: dict, facts: dict) -> bool:
    """True / False, or KeyError / TypeError when the value is missing or not comparable (the caller fails closed)."""
    op = cfg["op"]
    if op in ("exists", "not_exists"):
        try:
            _lookup(cfg["left"], outputs, facts)
            found = True
        except KeyError:
            found = False
        return found if op == "exists" else not found
    left, right = _lookup(cfg["left"], outputs, facts), cfg["right"]
    if op == "contains":
        if isinstance(left, (list, str)):
            return right in left
        raise TypeError("contains needs a list or text")
    if op == "==":
        return left == right
    if op == "!=":
        return left != right
    if isinstance(left, bool) or isinstance(right, bool) or not isinstance(left, (int, float)) or not isinstance(right, (int, float)):
        raise TypeError("compare numbers only")
    return {">": left > right, ">=": left >= right, "<": left < right, "<=": left <= right}[op]


def _analyser_output(step: Step) -> dict:
    return {"status": step.status, "points": sum(s.score_delta for s in step.signals), "findings": len(step.signals),
            "signals": [s.name for s in step.signals],
            "severities": sorted({s.severity for s in step.signals}), "duration_ms": step.duration_ms}


def run_workflow(wf: dict, msg: ParsedMessage, ctx: AnalysisContext, *, factories=None,
                 on_step: Callable[[Step], None] | None = None) -> WorkflowRun:
    """Run a validated workflow on a parsed message. Never raises for node problems."""
    started = time.monotonic()
    settings = wf.get("settings") or {}
    thresholds = settings.get("thresholds") or {"block": 70, "review": 35}
    nodes = {n["id"]: n for n in wf["nodes"]}
    edges = wf["edges"]
    incoming: dict[str, list[dict]] = {nid: [] for nid in nodes}
    for e in edges:
        incoming[e["to"]].append(e)
    order = _topological(wf["nodes"], edges) or []
    get = factories.get if factories is not None else (lambda n: playbook.builtin_factory(n))
    facts = message_facts(msg)
    steps: dict[str, Step] = {}
    outputs: dict[str, dict] = {}
    analyser_nodes: list[playbook.Node] = []
    verdict_result: tuple | None = None
    done: set[str] = set()

    def notify(step: Step) -> None:
        if on_step:
            try:
                on_step(step)
            except Exception as exc:       # persistence problems never stop the analysis
                log.warning("could not store workflow step %s: %s", step.node_id, type(exc).__name__)

    def edge_active(e: dict) -> bool:
        src = steps.get(e["from"])
        if src is None or src.status == "skipped":
            return False
        if e.get("branch") is None:
            return True
        return src.branch == e["branch"]

    def run_node(nid: str) -> Step:
        node = nodes[nid]
        ntype = node["type"]
        nt = NODE_TYPES[ntype]
        step = Step(nid, ntype, started_at=_now())
        notify(step)
        t0 = time.monotonic()
        cfg = node.get("config") or {}
        try:
            if nt.kind == "trigger":
                step.status, step.output = "ok", {"event": "case.created"}
            elif nt.kind == "parse":
                step.status = "ok" if not msg.error else "failed"
                step.output = {**facts, "error": msg.error or None}
                if msg.error:
                    step.signals = [Signal("parse", "not_analysed", "info", 0, 0.0, "parse error",
                                           f"The message could not be parsed completely ({msg.error}). It is not "
                                           "treated as safe.")]
            elif nt.kind == "analyser":
                timeout = float(cfg.get("timeout_seconds", settings.get("timeout_seconds", 20)))
                retries = int(cfg.get("retries", settings.get("retries", 1)))
                res = playbook._run_one(ntype, get(ntype), msg, ctx, timeout, retries)
                status = {"skipped": "not_checked", "not_installed": "not_checked"}.get(res.status, res.status)
                step.status, step.attempts, step.signals, step.error = status, res.attempts, res.signals, res.error
                analyser_nodes.append(res)
            elif nt.kind == "condition":
                try:
                    result = evaluate_condition(cfg, outputs, facts)
                    step.status, step.branch = "ok", "yes" if result else "no"
                    step.output = {"condition": f"{cfg['left']} {cfg['op']} {cfg.get('right', '')}".strip(),
                                   "result": result}
                except (KeyError, TypeError) as exc:
                    # fail closed: the NO side runs, and a "not analysed" signal keeps the case out of FP
                    step.status, step.branch, step.error = "failed", "no", f"condition could not be evaluated: {exc}"
                    step.signals = [Signal("workflow", "not_analysed", "info", 0, 0.0, f"IF {nid}",
                                           f"The condition of step {nid} could not be evaluated, so the workflow "
                                           "followed its NO side. The message is not treated as safe.")]
            elif nt.kind == "verdict":
                step.status = "ok"
            elif nt.run is not None:                       # plug-in node types (A3)
                res = nt.run(node, {"msg": msg, "ctx": ctx, "outputs": outputs, "facts": facts, "settings": settings})
                step.status = res.get("status", "ok")
                step.output, step.signals = res.get("output", {}), list(res.get("signals", []))
                step.error = res.get("error")
            else:
                step.status, step.error = "failed", "this node type cannot run"
        except Exception as exc:                            # never let one node stop the run
            step.status, step.error = "failed", f"node error: {type(exc).__name__}"
            step.signals = [Signal(ntype, "not_analysed", "info", 0, 0.0, "node error",
                                   f"Step {nid} did not run. The message is not treated as safe.")]
        if nt.kind != "verdict":
            step.output = {**_analyser_output(step), **step.output} if nt.kind == "analyser" else step.output
        step.duration_ms = int((time.monotonic() - t0) * 1000)
        step.ended_at = _now()
        return step

    while len(done) < len(order):
        ready = [nid for nid in order if nid not in done
                 and all(e["from"] in done for e in incoming[nid])]
        if not ready:
            break
        to_run, to_skip = [], []
        for nid in ready:
            ins = incoming[nid]
            if not ins or any(edge_active(e) for e in ins):
                to_run.append(nid)
            else:
                to_skip.append(nid)
        for nid in to_skip:
            st = Step(nid, nodes[nid]["type"], status="skipped", started_at=_now(), ended_at=_now())
            steps[nid] = st
            done.add(nid)
            notify(st)
        verdicts = [nid for nid in to_run if nodes[nid]["type"] == "verdict"]
        others = [nid for nid in to_run if nid not in verdicts]
        if others:
            with ThreadPoolExecutor(max_workers=max(1, len(others)), thread_name_prefix="workflow") as pool:
                results = list(pool.map(run_node, others))
            for st in results:
                steps[st.node_id] = st
                outputs[st.node_id] = st.output
                done.add(st.node_id)
                notify(st)
            continue                                        # verdicts wait until everything before them has run
        for nid in verdicts:
            st = run_node(nid)
            # every other step with findings (parse, IF, plug-in nodes such as VirusTotal) is scored under its own type;
            # a failed or timed-out one counts as "not completed" (rule R5), exactly like an analyser
            extra = [playbook.Node(x.type, x.status if x.status in ("failed", "timeout") else "ok", signals=x.signals)
                     for x in steps.values() if NODE_TYPES[x.type].kind != "analyser" and x.signals]
            scored = analyser_nodes + extra
            triage, breakdown = playbook.score(scored, thresholds, msg)
            outcome = OUTCOMES.get(triage.verdict, "REVIEW")
            st.output = {"outcome": outcome, "verdict": triage.verdict, "score": triage.score, "rule": breakdown["rule"],
                         "explanation": triage.explanation}
            if verdict_result is None:
                verdict_result = (triage, breakdown, outcome)
            st.duration_ms = max(st.duration_ms, 0)
            steps[nid] = st
            outputs[nid] = st.output
            done.add(nid)
            notify(st)

    if verdict_result is None:                              # fail closed: no verdict reached -> REVIEW
        signals = [s for n in analyser_nodes for s in n.signals]
        triage = TriageResult("suspicious", 0, signals, "review",
                              "The workflow ended without reaching a verdict node, so a person reviews the message.")
        breakdown = {"score": 0, "rule": "W1", "thresholds": thresholds, "not_completed": [], "per_analyser": {}}
        verdict_result = (triage, breakdown, "REVIEW")
    triage, breakdown, outcome = verdict_result
    breakdown = {**breakdown, "outcome": outcome}
    ordered = [steps[nid] for nid in order if nid in steps]
    # analyser results in graph order; an analyser on a path that was not taken is listed as skipped (shown on the map)
    by_type = {n.analyser: n for n in analyser_nodes}
    display = [by_type.get(s.type) or playbook.Node(s.type, "skipped", error="not on the path this message took")
               for s in ordered if NODE_TYPES[s.type].kind == "analyser"]
    return WorkflowRun(wf["id"], int(wf.get("version") or 1), ordered, display, triage, breakdown, outcome,
                       int((time.monotonic() - started) * 1000))


def load_plugins() -> None:
    """Register the plug-in node types (A3). Imported here, at the end, because they register themselves."""
    from app.automation import hybrid_analysis, ioc, virustotal  # noqa: F401


def from_playbook(pb: dict, wf: dict | None = None) -> dict:
    """The default workflow with the thresholds, timeout and retries of an organisation's playbook, so playbook edits
    keep working until the Playbooks page is retired (A6)."""
    wf = copy.deepcopy(wf or load_default())
    an, sc = pb["steps"][1], pb["steps"][2]
    wf["settings"] = {**wf.get("settings", {}), "timeout_seconds": an.get("timeout_seconds", 20),
                      "retries": an.get("retries", 1), "thresholds": dict(sc["thresholds"])}
    return wf


load_plugins()
