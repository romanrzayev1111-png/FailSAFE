"""Generate a portable PDF from a saved audit and its remediation plan."""
from datetime import date

from fpdf import FPDF

from app import db
from app.roadmap import dated_roadmap, executive_summary
from app.rua import BUCKETS
from app.verdict import VERDICT_LABELS, reject_readiness


def _portable(text) -> str:
    clean = "".join(c if c >= " " or c == "\n" else " " for c in str(text))
    return clean.encode("cp1252", "backslashreplace").decode("cp1252")


class _AuditPDF(FPDF):
    def header(self):
        self.set_font("Helvetica", "B", 11)
        self.set_text_color(14, 104, 151)
        self.cell(0, 8, "FAILSAFE  /  EMAIL SECURITY AUDIT", new_x="LMARGIN", new_y="NEXT")
        self.ln(4)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "", 9)
        self.set_text_color(71, 85, 105)
        self.cell(0, 6, f"FailSafe audit  /  {self.page_no()}", align="R")

    def heading(self, text: str, size: int = 15) -> None:
        if self.will_page_break(20):
            self.add_page()
        self.set_font("Helvetica", "B", size)
        self.set_text_color(15, 23, 42)
        self.multi_cell(0, 8, _portable(text), new_x="LMARGIN", new_y="NEXT")

    def paragraph(self, text: str) -> None:
        self.set_font("Helvetica", "", 10)
        self.set_text_color(51, 65, 85)
        self.multi_cell(0, 5.5, _portable(text), new_x="LMARGIN", new_y="NEXT")
        self.ln(2)


def build_lookalike_pdf(domain: str, source: str, columns: list[str], rows: list[list[str]]) -> bytes:
    pdf = FPDF()
    pdf.core_fonts_encoding = "cp1252"
    pdf.set_title("FailSafe Lookalike Domains")
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.multi_cell(0, 9, _portable(f"Lookalike domains: {domain}"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    pdf.multi_cell(0, 6, _portable(f"{source}\n{len(rows)} matching candidates"), new_x="LMARGIN", new_y="NEXT")
    for row in rows:
        if pdf.will_page_break(36):
            pdf.add_page()
        pdf.ln(2)
        pdf.set_font("Helvetica", "B", 11)
        pdf.multi_cell(0, 6, _portable(row[0]), new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 9)
        for start, end in ((1, 4), (4, 8), (8, len(columns))):
            line = "  |  ".join(f"{label}: {value}" for label, value in zip(columns[start:end], row[start:end]))
            pdf.multi_cell(0, 5, _portable(line), new_x="LMARGIN", new_y="NEXT")
    return bytes(pdf.output())


def build_pdf(verdict: dict, roadmap: dict, start: date, inventory: dict | None = None) -> bytes:
    pdf = _AuditPDF()
    pdf.core_fonts_encoding = "cp1252"
    pdf.set_title("FailSafe Audit Report")
    pdf.set_author("FailSafe")
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()
    pdf.heading(verdict["domain"], 22)
    v_label = VERDICT_LABELS.get(verdict["verdict"], verdict["verdict"])
    ready = verdict.get("reject_readiness") or reject_readiness(verdict, scan=verdict.get("records"), inventory=inventory)
    pdf.paragraph(f"{v_label} ({verdict['verdict']})  |  Ready for p=reject: {ready['label']}  |  Scan date {start.isoformat()}")
    if verdict.get("offline"):
        # Same rule as every HTML page: cached results are never presented as a live scan.
        pdf.paragraph(f"Cached DNS data captured {verdict.get('cached_at') or 'earlier'} "
                      "(offline demo mode), not a live scan.")
    pdf.heading("Executive summary")
    for paragraph in executive_summary(verdict, roadmap, inventory):
        pdf.paragraph(paragraph)

    pdf.heading("DNS posture and findings")
    for key, label in (("spf", "SPF"), ("dmarc", "DMARC"), ("mta_sts", "MTA-STS")):
        record = (verdict.get("records") or {}).get(key) or {}
        pdf.paragraph(f"{label}: {record.get('error') or record.get('record') or 'No record found'}")
        if key == "spf" and "lookup_count" in record:
            pdf.paragraph(f"SPF DNS lookups: {record['lookup_count']} / {record.get('lookup_limit', 10)}")
    for key in ((verdict.get("records") or {}).get("dkim") or {}).get("found", []):
        details = f"{key['key_bits']} bits" if key.get("key_bits") else "key length unavailable"
        pdf.paragraph(f"DKIM: {key['selector']} ({key['key_type']}, {details})")
    for finding in verdict["reason_chain"]:
        pdf.heading(f"{finding['severity'].upper()}  |  {finding['title']}", 11)
        pdf.paragraph(finding["evidence"])
        if finding.get("explanation"):
            pdf.paragraph(finding["explanation"])
        pdf.paragraph(finding["fix"])

    if inventory and roadmap["inventory_used"]:
        pdf.heading("DMARC aggregate reports")
        pdf.paragraph(", ".join(inventory["policy_domains"]))
        for bucket in BUCKETS:
            stats = inventory["buckets"][bucket]
            pdf.paragraph(f"{bucket.title()}: {stats['volume']:,} messages from {stats['senders']:,} sources")

    lookalike = db.lookalike_report(verdict["domain"])   # None unless a check at most 7 days old is stored
    if lookalike:
        p, c = lookalike["panel"], lookalike["counts"]
        pdf.heading("Lookalike exposure")
        pdf.paragraph(f"DMARC protects only {lookalike['domain']}. {lookalike['checked']} names that resemble it "
                      f"were checked on {lookalike['stored_at']}"
                      + (f" (cached data captured {lookalike['cached_at']})" if lookalike["offline"] else "") + ".")
        pdf.paragraph(f"Mail-ready: {p['mail']}  |  Website only: {p['web']}  |  Defensive or yours: {p['yours']} "
                      f"({c.get('defensive', 0)} defensive, {c.get('marked', 0)} marked)  |  Locked down: {p['locked']}  |  "
                      f"Do not resolve: {c.get('unresolved', 0)}")
        for h in lookalike["high"]:
            pdf.heading(h["ascii"] if h["ascii"] == h["domain"] else f"{h['ascii']} ({h['domain']})", 11)
            pdf.paragraph(h["why"])

    pdf.heading("Dated remediation roadmap")
    pdf.paragraph("Dates are earliest estimates. Follow the observation periods and resolve sender blockers before enforcement.")
    for note in roadmap["notes"]:
        pdf.paragraph(note)
    for phase in dated_roadmap(roadmap, start):
        days = f"{phase['first_day']}-{phase['last_day']}" if phase["last_day"] else "22+"
        dates = f"{phase['start']} to {phase['end']}" if phase["end"] else f"from {phase['start']}"
        pdf.heading(f"Days {days}  |  {dates}", 12)
        if not phase["steps"]:
            pdf.paragraph("Monitor reports and scheduled checks.")
        for step in phase["steps"]:
            pdf.heading(f"{step['earliest']}  |  {step['title']}", 11)
            pdf.paragraph(step["why"])
            if step["note"]:
                pdf.paragraph(step["note"])
            for record in step["records"]:
                pdf.paragraph(f"{record['type']}  {record['name']}  {record['value']}")
            for blocker in step["blockers"]:
                pdf.paragraph(blocker["text"])
            pdf.paragraph(f"Effort: {step['effort']}. Observe for: {step['wait']['label']}.")
    return bytes(pdf.output())
