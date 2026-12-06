"""Case reports (v14 A5): one report per Automation case, built from the case, its latest workflow run and its events.

build_case_report() returns a plain dict (the JSON export, the HTML page and the PDF all use it):
  case                 who sent what to whom, authentication results, source, status
  summary              outcome TP / FP / REVIEW, verdict, score, rule, why, shadow mode, what the engine did
  timeline             every workflow step in run order: node, result, branch taken, duration, points
  findings             every node's signals with evidence and explanation
  iocs                 indicators of compromise (type, value, defanged value, where found, reputation if looked up)
  recommended_actions  plain next steps for the outcome and the evidence
  decision             the analyst's decision and note, when a person decided
Indicators are shown defanged everywhere (example[.]com, hxxps://); the raw value is kept in the JSON export for tools.
Nothing here reads the database or the network: app/main.py passes the data in. render_pdf() makes the PDF (fpdf2).
"""
from __future__ import annotations

from datetime import datetime, timezone

from fpdf import FPDF

from app.automation import workflow

OUTCOME_LABELS = {"TP": "TP - malicious (true positive)", "FP": "FP - legitimate (false positive)",
                  "REVIEW": "REVIEW - needs a person", None: "not analysed yet"}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
STATUS_LABELS = {"ok": "ran", "failed": "failed", "timeout": "timed out", "not_checked": "not checked",
                 "skipped": "skipped", "running": "running"}
DECISION_LABELS = {"block": "blocked", "release": "released", "review": "sent to review"}


def _label(node_type: str) -> str:
    nt = workflow.NODE_TYPES.get(node_type)
    return nt.label if nt else node_type


def reputation(ioc: dict) -> str:
    """One line on what earlier lookups said about an indicator, or 'not checked'."""
    parts = []
    for item in ioc.get("intel") or []:
        if "malicious" in item:
            if item.get("found") is False:
                parts.append("VirusTotal: not known")
            else:
                parts.append(f"VirusTotal: {item.get('malicious', 0)} malicious, {item.get('suspicious', 0)} suspicious")
        elif "verdict" in item or "threat_score" in item:
            if item.get("found") is False:
                parts.append("sandbox reports: none")
            else:
                score = item.get("threat_score")
                parts.append(f"sandbox report: {item.get('verdict') or 'no verdict'}"
                             + (f" (threat score {score})" if score is not None else ""))
    return "; ".join(parts) if parts else "not checked"


def _iocs(steps: list[dict], fallback: list[dict] | None) -> list[dict]:
    raw = None
    for s in steps:
        if s.get("type") == "ioc" and isinstance((s.get("output") or {}).get("iocs"), list):
            raw = s["output"]["iocs"]
    if raw is None:
        raw = fallback or []
    out = []
    for i in raw:
        if not isinstance(i, dict) or not i.get("value"):
            continue
        out.append({"type": i.get("type", ""), "value": i["value"], "defanged": i.get("defanged") or i["value"],
                    "found_in": i.get("source", ""), "note": i.get("note") or "", "reputation": reputation(i)})
    order = {"email": 0, "domain": 1, "url": 2, "ip": 3, "sha256": 4}
    return sorted(out, key=lambda x: (order.get(x["type"], 9), x["defanged"]))


def _actions(outcome: str | None, case: dict, iocs: list[dict], timeline: list[dict], decision: dict | None) -> list[str]:
    acts: list[str] = []
    types = {i["type"] for i in iocs}
    flagged = [i for i in iocs if "malicious" in i["reputation"] and not i["reputation"].startswith("VirusTotal: 0 ")]
    unchecked = [t["node_id"] for t in timeline if t["status"] in ("failed", "timeout", "not_checked")]
    sender = case.get("from_domain") or "the sender domain"
    if outcome == "TP":
        acts.append("Keep the message as evidence and do not release it.")
        acts.append(f"Search the other mailboxes for mail from {sender} with the same subject and remove it.")
        if "url" in types or "domain" in types:
            acts.append("Block the link domains and addresses in the IOC table at the web proxy or DNS filter.")
        if "sha256" in types:
            acts.append("Block the attachment hashes in the IOC table in the endpoint protection.")
        acts.append("Ask the recipient whether they clicked a link or opened an attachment; if so, reset their password "
                    "and review their recent sign-ins.")
    elif outcome == "FP":
        acts.append("Release the message to the recipient if it is still held (shadow mode: a person confirms).")
        acts.append(f"Tell the owner of {sender} that its mail fails SPF, DKIM or DMARC so they can fix their setup.")
    elif outcome == "REVIEW":
        acts.append("A person should read the findings below and decide: block, release or keep in review.")
        acts.append("Check with the recipient whether they expected this message.")
    else:
        acts.append("Run the workflow on this case to get a verdict.")
    if flagged:
        acts.append("Reputation services flag: " + ", ".join(i["defanged"] for i in flagged[:5]) + ".")
    if unchecked:
        acts.append("These steps did not give a result, so the verdict is not complete without them: "
                    + ", ".join(unchecked) + ".")
    if decision and decision.get("final_decision"):
        acts.append(f"A person already decided: {DECISION_LABELS.get(decision['final_decision'], decision['final_decision'])}"
                    f" by {decision.get('decided_by') or 'an analyst'}.")
    return acts


def build_case_report(case: dict, run: dict | None, *, iocs_fallback: list[dict] | None = None,
                      generated_at: str | None = None) -> dict:
    """The report for one case. `run` is a stored run row (db.list_automation_runs: {id, run, shadow,
    action_result, ...}) or None when the case was never analysed."""
    doc = (run or {}).get("run") or {}
    steps = [s for s in doc.get("graph_steps") or [] if isinstance(s, dict)]
    triage = doc.get("triage") or case.get("triage") or {}
    breakdown = doc.get("breakdown") or triage.get("breakdown") or {}
    outcome = doc.get("outcome") or triage.get("outcome")
    timeline = [{"node_id": s.get("node_id"), "type": s.get("type"), "label": _label(s.get("type", "")),
                 "status": s.get("status"), "branch": s.get("branch"), "started_at": s.get("started_at"),
                 "duration_ms": s.get("duration_ms", 0), "points": s.get("points", 0), "findings": s.get("findings", 0),
                 "error": s.get("error")} for s in steps]
    findings = []
    for s in steps:
        sigs = [x for x in s.get("signals") or [] if isinstance(x, dict)]
        if not sigs:
            continue
        sigs = sorted(sigs, key=lambda x: (SEVERITY_ORDER.get(x.get("severity"), 9), -(x.get("score_delta") or 0)))
        findings.append({"node_id": s.get("node_id"), "label": _label(s.get("type", "")),
                         "signals": [{k: x.get(k) for k in ("name", "severity", "score_delta", "evidence", "explanation")}
                                     for x in sigs]})
    iocs = _iocs(steps, iocs_fallback)
    decision = None
    if case.get("final_decision"):
        decision = {"final_decision": case["final_decision"], "decided_by": case.get("decided_by_email"),
                    "decided_at": case.get("decided_at"), "note": case.get("decision_note") or "",
                    "by_engine": (case.get("decided_by_email") or "").startswith("engine")}
    auth = {k: case.get(k) or "none" for k in ("spf", "dkim", "dmarc")}
    return {
        "report": "failsafe.case_report", "format_version": 1,
        "generated_at": generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "case": {"id": case.get("id"), "subject": case.get("subject") or "", "from": case.get("header_from") or "",
                 "from_domain": case.get("from_domain") or "", "rcpt": case.get("rcpt") or "",
                 "received_at": case.get("created_at"), "source": case.get("source"), "status": case.get("status"),
                 "sha256": case.get("sha256"), "auth": auth},
        "summary": {"outcome": outcome, "outcome_label": OUTCOME_LABELS.get(outcome, outcome),
                    "verdict": triage.get("verdict"), "score": triage.get("score"), "rule": breakdown.get("rule"),
                    "explanation": triage.get("explanation") or "", "shadow": bool((run or {}).get("shadow")),
                    "engine_action": triage.get("recommended_action"), "action_result": (run or {}).get("action_result"),
                    "run_id": (run or {}).get("id"), "workflow": doc.get("workflow_id"),
                    "workflow_version": doc.get("workflow_version")},
        "timeline": timeline,
        "findings": findings,
        "iocs": iocs,
        "ioc_counts": {t: sum(1 for i in iocs if i["type"] == t) for t in sorted({i["type"] for i in iocs})},
        "recommended_actions": _actions(outcome, case, iocs, timeline, decision),
        "decision": decision,
        "error": None,
    }


# ---------------------------------------------------------------- PDF

def _p(text) -> str:
    """Text the PDF core fonts can print (cp1252), control characters removed."""
    clean = "".join(c if c >= " " or c == "\n" else " " for c in str(text if text is not None else ""))
    return clean.encode("cp1252", "replace").decode("cp1252")


class _ReportPDF(FPDF):
    def header(self):
        self.set_font("Helvetica", "B", 10)
        self.set_text_color(14, 104, 151)
        self.cell(0, 7, "FAILSAFE  /  AUTOMATION CASE REPORT", new_x="LMARGIN", new_y="NEXT")
        self.ln(2)

    def footer(self):
        self.set_y(-14)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(100, 110, 125)
        self.cell(0, 6, f"Indicators are defanged.  Page {self.page_no()}", align="R")

    def heading(self, text, size=13):
        if self.will_page_break(18):
            self.add_page()
        self.ln(2)
        self.set_font("Helvetica", "B", size)
        self.set_text_color(15, 23, 42)
        self.multi_cell(0, 7, _p(text), new_x="LMARGIN", new_y="NEXT")

    def para(self, text, size=9.5):
        self.set_font("Helvetica", "", size)
        self.set_text_color(51, 65, 85)
        self.multi_cell(0, 5, _p(text), new_x="LMARGIN", new_y="NEXT")

    def grid(self, head, rows, widths):
        self.set_font("Helvetica", "", 8.5)
        self.set_text_color(30, 41, 59)
        with self.table(col_widths=widths, text_align="LEFT", line_height=4.6, first_row_as_headings=True) as t:
            r = t.row()
            for c in head:
                r.cell(_p(c))
            for row in rows:
                r = t.row()
                for c in row:
                    r.cell(_p(c))


def render_pdf(report: dict) -> bytes:
    c, s = report["case"], report["summary"]
    pdf = _ReportPDF()
    pdf.core_fonts_encoding = "cp1252"
    pdf.set_title(f"FailSafe case report #{c['id']}")
    pdf.set_author("FailSafe")
    pdf.set_auto_page_break(auto=True, margin=16)
    pdf.add_page()
    pdf.heading(f"Case #{c['id']}: {c['subject'] or '(no subject)'}", 15)
    pdf.para(f"From {c['from']}  to {c['rcpt']}  |  received {c['received_at']}  |  source {c['source']}  |  "
             f"SPF {c['auth']['spf']}, DKIM {c['auth']['dkim']}, DMARC {c['auth']['dmarc']}")
    pdf.para(f"Report generated {report['generated_at']}. Message SHA-256 {c['sha256']}.", 8)

    pdf.heading("Summary")
    pdf.para(f"Outcome: {s['outcome_label']}  |  verdict {s['verdict'] or '-'}  |  score {s['score'] if s['score'] is not None else '-'}"
             f"  |  rule {s['rule'] or '-'}  |  workflow {s['workflow'] or '-'} v{s['workflow_version'] or '-'}")
    if s["explanation"]:
        pdf.para(s["explanation"])
    if s["action_result"]:
        pdf.para("Engine: " + s["action_result"])
    d = report["decision"]
    if d:
        pdf.para(f"Decision: {DECISION_LABELS.get(d['final_decision'], d['final_decision'])} by {d['decided_by']} "
                 f"at {d['decided_at']}" + (f". Note: {d['note']}" if d["note"] else "."))

    pdf.heading("Recommended actions")
    for a in report["recommended_actions"]:
        pdf.para("- " + a)

    pdf.heading(f"Indicators of compromise ({len(report['iocs'])})")
    if report["iocs"]:
        pdf.grid(["Type", "Value (defanged)", "Found in", "Reputation"],
                 [[i["type"], i["defanged"] + (f" ({i['note']})" if i["note"] else ""), i["found_in"], i["reputation"]]
                  for i in report["iocs"]], (14, 92, 20, 54))
    else:
        pdf.para("No indicators were collected.")

    pdf.heading("Timeline of the run")
    if report["timeline"]:
        pdf.grid(["Step", "Node", "Result", "Duration", "Points"],
                 [[t["label"], t["node_id"], STATUS_LABELS.get(t["status"], t["status"] or "")
                   + (f" -> {t['branch'].upper()}" if t["branch"] else "")
                   + (f" ({t['error']})" if t["error"] else ""), f"{t['duration_ms']} ms",
                   str(t["points"]) if t["findings"] else ""] for t in report["timeline"]], (38, 34, 72, 18, 18))
    else:
        pdf.para("The case has no workflow run yet.")

    pdf.heading("Findings per step")
    if not report["findings"]:
        pdf.para("No findings.")
    for f in report["findings"]:
        pdf.heading(f"{f['label']} ({f['node_id']})", 11)
        for sig in f["signals"]:
            delta = sig.get("score_delta") or 0
            pdf.para(f"[{(sig.get('severity') or '').upper()}] {sig.get('name')} ({'+' if delta >= 0 else ''}{delta})"
                     + (f": {sig['evidence']}" if sig.get("evidence") else ""))
            if sig.get("explanation"):
                pdf.para("    " + sig["explanation"], 8.5)
    return bytes(pdf.output())
