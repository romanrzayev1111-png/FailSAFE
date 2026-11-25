"""NiceGUI audit app for the FastAPI service (mounted at /).

Visual identity comes from /static/failsafe.css (shared with the Jinja pages) plus
app/dashboard.css (Quasar overrides). All data is rendered through NiceGUI labels,
which escape text, so DNS- and report-derived strings are never interpreted as HTML.
"""
from __future__ import annotations

import json
import re
import time
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from fastapi import FastAPI, Request
from nicegui import events, run, ui
from nicegui.elements.mixins.text_element import TextElement

from app import db
from app.collector import offline_info, offline_mode
from app.db import History
from app.lookalike_ui import lookalike_panel
from app.pdf_report import build_pdf
from app.roadmap import build_roadmap, dated_roadmap
from app.rua import BUCKETS, MAX_UPLOAD_BYTES
from app.smtp_demo import (
    DEMO_ENVELOPE,
    DEMO_FROM,
    DEMO_RECIPIENT,
    create_challenge,
    run_local_demo,
    verify_challenge,
)
from app.verdict import VERDICT_LABELS, VERDICTS

BAKU = ZoneInfo("Asia/Baku")
STYLE = Path(__file__).with_suffix(".css")
DEMO_XML = Path(__file__).resolve().parents[1] / "fixtures" / "yahoo.com!northwind.example!1794960000!1795046399.xml"

# Chart marks use the validated mark steps from failsafe.css (dataviz validator, dark surface).
BUCKET_MARKS = {"AUTHORIZED": "#33D17A", "FORWARDER": "#3A80E4", "UNAUTHORIZED": "#FF4F5E", "UNKNOWN": "#F2B52E"}
BUCKET_LABELS = {
    "AUTHORIZED": "Authorized",
    "FORWARDER": "Forwarder",
    "UNAUTHORIZED": "Unauthorized",
    "UNKNOWN": "Unknown",
}
SEVERITIES = ("critical", "high", "medium", "low", "info")
WATCH_DEFAULT_INTERVAL = 86400   # "Watch this domain" schedules a daily re-scan
ROW_FIELDS = (("source", "Source IP"), ("ptr", "Reverse DNS"), ("provider", "Provider"), ("count", "Messages"),
              ("category", "Classification"), ("reason", "Reason"))


def _local_date(entry: dict) -> datetime:
    return datetime.fromisoformat(entry["created_at"]).astimezone(BAKU)


# ---------------------------------------------------------------- small building blocks

def _el(tag: str, classes: str = ""):
    return ui.element(tag).classes(classes)


def _t(tag: str, value, classes: str = ""):
    """Escaped text in a real <tag> element (TextElement sets textContent, never HTML)."""
    return TextElement(tag=tag, text="" if value is None else str(value)).classes(classes)


def _h(label: str, right: str | None = None):
    with _el("div", "fs-h"):
        ui.label(label)
        if right:
            ui.label(right).classes("r")


def _button(label, action, *, primary=False, small=False):
    # "fs-sm", not "sm": "sm" is Quasar's breakpoint helper and hides the element outside 600-1023 px
    classes = "fs-btn" + (" primary" if primary else "") + (" fs-sm" if small else "")
    # color=None: no Quasar palette class, so failsafe.css alone colours the button
    return ui.button(label, on_click=action, color=None).props("unelevated no-caps").classes(classes)


_QUALIFIER = re.compile(r"^[+\-~?][A-Za-z0-9.]{1,10}$")


def _tokens(tag: str, value, classes: str = ""):
    """DNS text as escaped spans; short qualifier tokens (-all, ~all, +mx) never break after the hyphen."""
    with _el(tag, classes) as box:
        for token in re.split(r"(\s+)", "" if value is None else str(value)):
            if token:
                _t("span", token, "fs-tok" if _QUALIFIER.match(token) else "")
    return box


def _rec(value: str, dim: bool = False):
    _tokens("pre", value, "fs-rec" + (" dim" if dim else "")).style("width:100%")


def _copy(value: str):
    def copy():
        ui.clipboard.write(value)
        ui.notify("Copied")

    _button("Copy", copy, small=True).props('title="Copy the record value"')


def _dns_record(record: dict, *, copy=False):
    with _el("div", "fs-col").style("gap:3px;margin-top:6px"):
        with _el("div", "fs-row-x"):
            ui.label(f"{record['type']}  {record['name']}").classes("mono t3").style("font-size:11px")
            if copy:
                _copy(record["value"])
        _rec(record["value"])


def _kv(rows):
    with _el("dl", "fs-kv").style("margin:6px 0 0"):
        for key, value in rows:
            _t("dt", key)
            _tokens("dd", value)


def _readout(label: str, value: str, sub: str | None = None, classes: str = ""):
    with _el("div", f"fs-readout {classes}"):
        ui.label(label).classes("k")
        ui.label(value).classes("v")
        if sub:
            ui.label(sub).classes("s")


def _frame(current_user: dict | None = None, csrf_token: str | None = None) -> None:
    """Deep Blue top bar + cached-data marker matching all classic Jinja pages."""
    ui.add_head_html('<link rel="stylesheet" href="/static/failsafe.css?v=4">'
                     '<link rel="icon" href="/static/brand/favicon.ico?v=3" sizes="16x16 32x32 48x48">')
    ui.add_css(STYLE)
    ui.query("body").classes("fs")
    with _el("header", "fs-top"):
        with ui.link(target="/dashboard").classes("fs-brand"):
            with _el("span", "fs-logo-wrap"):
                _el("img", "fs-brand-mark").props('src=/static/brand/FAILSAFE_logo.png alt=""')
            _el("img", "fs-brand-word").props('src=/static/brand/FAILSAFE_wordmark.png alt=FailSafe')
        with _el("nav", "fs-nav"):
            ui.link("Overview", "/dashboard")
            ui.link("Domain Audit", "/").classes("on")
            ui.link("Quick Scan", "/scan")
            ui.link("Sender Inventory", "/senders")
            ui.link("Lookalikes", "/lookalike")
        with _el("div", "fs-top-meta"):
            ui.label("Offline cache" if offline_mode() else "Live DNS").classes("fs-badge neutral")
            if current_user:
                ui.link(current_user["username"], "/account").classes("fs-user-link")

                async def sign_out():
                    tok = json.dumps(csrf_token)
                    await ui.run_javascript(
                        f'fetch("/logout", {{method: "POST", headers: {{"X-CSRF-Token": {tok}}}}})'
                        '.finally(() => { window.location.href = "/login"; })'
                    )

                _button("Sign out", sign_out, small=True)
    info = offline_info()
    if info:
        with _el("div", "fs-cached offline-marker"):
            _t("b", "Cached data")
            _t("span", f"Offline demo mode · DNS snapshot {info['captured_at'] or 'unknown'} · not live · "
                       f"{len(info['domains'])} cached domains · 127.0.0.1 loopback only")
            if info.get("error"):
                _t("span", info["error"], "err")


class Dashboard:
    def __init__(self, history: History, session_id: str, scan_domain, analyze_rua,
                 current_user: dict | None = None, csrf_token: str | None = None,
                 permissions: frozenset[str] | None = None) -> None:
        self.history = history
        self.session_id = session_id
        self.scan_domain = scan_domain
        self.analyze_rua = analyze_rua
        self.current_user = current_user
        self.org_id = int((current_user or {}).get("org_id") or 1)
        self.permissions = permissions if permissions is not None else frozenset()
        self.csrf_token = csrf_token or ""
        self.scan_entry = None
        self.rua_entry = None
        self.entries = []
        self.scanning = False
        self.analyzing = False
        self.challenge = None
        self.verified_challenge = None
        self.demo_running = False

    async def load(self) -> None:
        self.scan_entry = await run.io_bound(lambda: self.history.latest(self.session_id, "scan", org_id=self.org_id))
        self.rua_entry = await run.io_bound(lambda: self.history.latest(self.session_id, "rua", org_id=self.org_id))
        self.entries = await run.io_bound(lambda: self.history.recent(self.session_id, org_id=self.org_id))

    def render(self) -> None:
        _frame(self.current_user, self.csrf_token)
        with _el("div", "fs-app fs-col"):
            with ui.tabs().props("align=left no-caps dense inline-label").classes("fs-tabs") as tabs:
                ui.tab("dns", label="DNS Posture & Verdict")
                ui.tab("rua", label="DMARC RUA Analyzer")
                ui.tab("redteam", label="Controlled Red Team Spoof Proof")
                ui.tab("roadmap", label="Remediation Roadmap & Export")
                ui.tab("lookalike", label="Lookalike Domains")
            with ui.tab_panels(tabs, value="dns", keep_alive=True).props("animated=false").classes("fs-panels") as self.panels:
                with ui.tab_panel("dns"):
                    self.dns_panel()
                with ui.tab_panel("rua"):
                    self.rua_panel()
                with ui.tab_panel("redteam"):
                    self.red_team_panel()
                with ui.tab_panel("roadmap"):
                    self.roadmap_view()
                    self.history_view()
                with ui.tab_panel("lookalike"):
                    lookalike_panel(self)

    # ---------------------------------------------------------------- DNS
    def dns_panel(self) -> None:
        with _el("div", "fs-row-x").style("max-width:960px;flex-wrap:nowrap"):
            selected = self.scan_entry["subject"] if self.scan_entry else ""
            self.domain = ui.input("Domain", placeholder="example.com", value=selected) \
                .props("outlined dense maxlength=300").style("flex:1")
            self.domain.on("keydown.enter", self.scan)
            self.scan_button = _button("Scan domain", self.scan, primary=True).style("min-height:40px")
        self.scan_view()

    async def scan(self) -> None:
        if self.scanning:
            return
        if "scan.run" not in self.permissions:
            ui.notify("Permission 'scan.run' required.", type="negative")
            return
        self.scanning = True
        self.scan_button.props("loading")
        try:
            result, _status, entry = await self.scan_domain(self.domain.value, self.session_id, org_id=self.org_id)
            if entry:
                self.scan_entry = entry
                self.domain.set_value(entry["subject"])
                await self.scan_view.refresh()
                await self.refresh_history_and_roadmap()
            if result["error"]:
                ui.notify(result["error"], type="negative")
        finally:
            self.scanning = False
            self.scan_button.props(remove="loading")

    def plan(self):
        verdict = self.scan_entry["payload"]
        inventory = self.rua_entry["payload"] if self.rua_entry else None
        return build_roadmap(verdict, inventory), inventory

    @ui.refreshable_method
    def scan_view(self) -> None:
        result = self.scan_entry["payload"] if self.scan_entry else None
        with _el("div", "fs-col").style("margin-top:14px;width:100%"):
            if not result:
                with _el("div", "fs-verdict st-none"):
                    ui.label("AWAITING SCAN").classes("word").style("font-size:28px")
                    with _el("div", "body"):
                        ui.label("Enter a domain above to start.").classes("sum")
                        self.verdict_legend()
                return
            verdict = result["verdict"] or "SCAN ERROR"
            with _el("div", f"fs-verdict st-{result['verdict'] or 'SPOOFABLE'}"):
                ui.label(verdict).classes("word")
                with _el("div", "body"):
                    ui.label(result.get("scanned_domain") or self.scan_entry["subject"]).classes("dom")
                    ui.label(result["error"] or result["summary"]).classes("sum")
                    if not result["error"]:
                        self.severity_line(result["reason_chain"])
                    with _el("div", "meta"):
                        if result.get("offline") and result.get("cached_at"):
                            ui.label(f"Cached data captured {result['cached_at']} · not a live scan") \
                                .classes("fs-badge neutral") \
                                .props('title="Loaded from offline DNS snapshot — not a live DNS query"')
                        if not result["error"]:
                            self.watch_control(result.get("scanned_domain") or self.scan_entry["subject"])
                        self.verdict_legend()
            if result["error"]:
                return
            with _el("div", "fs-grid").style("margin-top:6px"):
                with _el("section", "span-8"):
                    self.findings(result)
                with _el("aside", "span-4"):
                    self.protocols(result["records"])
            plan, _inventory = self.plan()
            self.dns_fixes(plan, result["records"])

    def watch_control(self, domain: str) -> None:
        """"Watch this domain" (24 h default), or "Watching" once a watch exists."""
        if db.get_watch(domain, org_id=self.org_id):
            ui.label("Watching").classes("fs-badge info") \
                .props('title="This domain is watched · manage it on Overview"')
            return
        if "monitor.manage" not in self.permissions:
            return

        async def add():
            if "monitor.manage" not in self.permissions:
                return
            await run.io_bound(lambda: db.add_watch(domain, None, WATCH_DEFAULT_INTERVAL, org_id=self.org_id))
            await self.scan_view.refresh()

        _button("Watch this domain", add, small=True)

    @staticmethod
    def verdict_legend() -> None:
        with _el("div", "fs-legend"):
            for verdict in VERDICTS:
                ui.label(VERDICT_LABELS[verdict]).classes(f"fs-tag st-{verdict}")

    @staticmethod
    def severity_line(chain) -> None:
        counts = {}
        for finding in chain:
            counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
        with _el("div", "fs-sevline"):
            for severity in SEVERITIES:
                if counts.get(severity):
                    ui.label(f"{counts[severity]} {severity.capitalize()}").classes(f"fs-sev sev-{severity}")

    def protocols(self, records: dict) -> None:
        _h("DNS posture")
        spf, dkim = records.get("spf") or {}, records.get("dkim") or {}
        dmarc, sts = records.get("dmarc") or {}, records.get("mta_sts") or {}
        rows = []
        if spf.get("error"):
            rows.append(("spf", spf["error"]))
        elif spf.get("found"):
            rows.append(("spf", spf["record"]))
            rows.append(("spf lookups", f"{spf['lookup_count']} / {spf['lookup_limit']} · "
                                        f"{spf.get('all_qualifier') or 'no all mechanism'}"))
        else:
            rows.append(("spf", "No TXT record"))
        if dmarc.get("error"):
            rows.append(("dmarc", dmarc["error"]))
        elif dmarc.get("found"):
            rows.append(("dmarc", dmarc["record"]))
            rows.append(("policy", f"p={dmarc['effective_policy']} · pct={dmarc['pct']} · sp={dmarc['sp']} · "
                                   f"adkim={dmarc['adkim']} · aspf={dmarc['aspf']}"))
            rows.append(("rua", ", ".join(dmarc["rua"]) or "No rua address"))
        else:
            rows.append(("dmarc", "No TXT record"))
        keys = []
        for selector in dkim.get("found", []):
            if selector["revoked"]:
                status = "revoked"
            else:
                length = f"{selector['key_bits']} bit" if selector.get("key_bits") else "key length unknown"
                status = f"{selector['key_type'].upper()} · {length}" + (" · t=y" if selector["testing"] else "")
            keys.append(f"{selector['selector']} · {status}")
        if dkim.get("wildcard"):
            keys.append("Wildcard response detected")
        rows.append(("dkim", "\n".join(keys) or "No key at the probed selectors"))
        rows.append(("mta-sts", f"TXT published · id={sts['id'] or '—'} · HTTPS policy file not fetched by this scan"
                     if sts.get("found") else "No TXT record"))
        _kv(rows)
        if spf.get("found") and not spf.get("error"):
            count, limit = spf["lookup_count"], spf["lookup_limit"]
            state = "st-SPOOFABLE" if count > limit else ("st-PARTIALLY_PROTECTED" if count >= limit - 1 else "st-ENFORCED")
            with _el("div", f"fs-rule {state}").props(f'title="{count} of {limit} SPF DNS lookups"'):
                _el("div").style(f"width:{min(count / limit, 1) * 100:.0f}%")

    def findings(self, result: dict) -> None:
        chain = sorted(result["reason_chain"], key=lambda f: SEVERITIES.index(f["severity"]))
        _h("Reason chain", f"{len(chain)} findings, most severe first")
        with _el("div", "fs-finds"):
            for finding in chain:
                with _el("article", f"fs-find sev-row-{finding['severity']}"):
                    with _el("div"):
                        ui.label(finding["severity"].capitalize()).classes(f"fs-sev sev-{finding['severity']}")
                    with _el("div"):
                        ui.label(finding["title"]).classes("title")
                        ui.label(finding["code"]).classes("code")
                        if finding.get("explanation"):
                            ui.label(finding["explanation"]).classes("prose")
                    with _el("div"):
                        _rec(finding["evidence"])
                        with _el("div", "fix"):
                            _t("b", "FIX")
                            _t("span", finding["fix"])

    def dns_fixes(self, plan: dict, records: dict) -> None:
        seen = set()
        offered = False
        _h("DNS fix", "records you can publish now; enforcement steps are in the roadmap")
        with _el("div", "fs-col").style("gap:10px;margin-top:6px"):
            for step in plan["steps"]:
                for record in step["records"]:
                    name = record["name"]
                    if name in seen:
                        continue
                    seen.add(name)
                    if step["blockers"]:
                        continue
                    if step["kind"] == "spf":
                        spf = records["spf"]
                        if spf["exceeds_lookup_limit"] or (record["value"] == spf["record"] and not spf["multiple_records"]):
                            continue
                    offered = True
                    with _el("div", "fs-col"):
                        ui.label(step["title"]).classes("t1").style("font-weight:600")
                        if step["note"]:
                            ui.label(step["note"]).classes("prose")
                        _dns_record(record, copy=True)
            if not offered:
                ui.label("See the Remediation Roadmap tab for DNS changes and their preconditions.").classes("prose")

    # ---------------------------------------------------------------- RUA
    def rua_panel(self) -> None:
        with _el("div", "fs-row-x"):
            ui.label("Upload DMARC aggregate reports").classes("mono t1").style("font-weight:600;text-transform:uppercase;letter-spacing:.06em;font-size:12px")
            self.demo_button = _button("Load Demo RUA Report", self.load_demo)
        self.uploader = ui.upload(
            multiple=True, on_multi_upload=self.upload_rua, auto_upload=True,
            max_file_size=MAX_UPLOAD_BYTES, max_total_size=60 * 1024 * 1024, max_files=20,
            label="Drop .xml, .gz or .zip files here, or use the + button",
            on_rejected=lambda: ui.notify("Check the file type and the 10 MB limit.", type="warning"),
        ).props("accept=.xml,.gz,.zip flat square").classes("fs-upload").style("margin-top:8px")
        if self.csrf_token:
            self.uploader.props(f":headers='[{{\"name\":\"X-CSRF-Token\",\"value\":{json.dumps(self.csrf_token)}}}]'")
        self.rua_view()

    async def upload_rua(self, event: events.MultiUploadEventArguments) -> None:
        if len(event.files) > 20 or any(file.size() > MAX_UPLOAD_BYTES for file in event.files):
            ui.notify("Check the file limits: at most 10 MB per file.", type="negative")
            return
        if sum(file.size() for file in event.files) > 60 * 1024 * 1024:
            ui.notify("At most 60 MB per upload.", type="negative")
            return
        files = [(file.name[-200:], await file.read()) for file in event.files]
        await self.process_rua(files)
        self.uploader.reset()

    async def load_demo(self) -> None:
        try:
            data = await run.io_bound(DEMO_XML.read_bytes)
        except OSError:
            ui.notify("Demo XML file not found.", type="negative")
            return
        await self.process_rua([(DEMO_XML.name, data)], demo=True)

    async def process_rua(self, files, *, demo=False) -> None:
        if "rua.upload" not in self.permissions:
            ui.notify("Permission 'rua.upload' required.", type="negative")
            return
        if self.analyzing:
            ui.notify("A report is already being processed.")
            return
        self.analyzing = True
        self.demo_button.disable()
        self.uploader.disable()
        try:
            result, _status, entry = await self.analyze_rua(files, self.session_id, demo=demo, org_id=self.org_id)
            if result["error"]:
                ui.notify(result["error"], type="negative")
                return
            self.rua_entry = entry
            await self.rua_view.refresh()
            await self.scan_view.refresh()
            await self.refresh_history_and_roadmap()
        finally:
            self.analyzing = False
            self.demo_button.enable()
            self.uploader.enable()

    @ui.refreshable_method
    def rua_view(self) -> None:
        result = self.rua_entry["payload"] if self.rua_entry else None
        with _el("div", "fs-col").style("margin-top:6px;width:100%"):
            _h("Volume by classification",
               f"{', '.join(result['policy_domains']) or 'RUA'} · {result['total_volume']:,} messages" if result else None)
            with _el("div", "fs-readouts").style("margin-top:8px"):
                for bucket in BUCKETS:
                    value = result["buckets"][bucket] if result else None
                    _readout(BUCKET_LABELS[bucket], f"{value['volume']:,}" if value else "—",
                             f"{value['senders']:,} senders" if value else "Messages", f"b-{bucket}")
            if not result:
                return
            total = result["total_volume"]
            with _el("div", "fs-grid").style("margin-top:4px"):
                with _el("section", "span-4"):
                    _h("DMARC traffic by classification")
                    if total:
                        self.bucket_chart(result)
                    for error in result["errors"]:
                        ui.label(error).classes("fs-error")
                with _el("section", "span-8"):
                    _h("Sender classification", f"{len(result['senders'])} senders · click a column to sort")
                    columns = [{"name": key, "field": key, "label": label, "sortable": True, "align": "left",
                                "classes": "col-prose" if key == "reason" else ("" if key == "ptr" else "col-nowrap")}
                               for key, label in ROW_FIELDS]
                    rows = [{"source": sender["source_ip"] or "—", "ptr": sender["rdns"] or "—",
                             "provider": sender.get("provider") or "unrecognised",
                             "count": sender["volume"], "category": sender["bucket"], "reason": sender["reason"]}
                            for sender in result["senders"]]
                    table = ui.table(columns=columns, rows=rows, row_key="source", pagination=12) \
                        .props("flat square dense").classes("fs-qtable").style("margin-top:8px;width:100%")
                    # Vue mustache interpolation escapes the value; the class comes from a fixed bucket name.
                    table.add_slot("body-cell-category", """
                        <q-td :props="props" class="col-nowrap">
                          <span :class="'fs-tag b-' + props.value">{{ props.value.charAt(0) + props.value.slice(1).toLowerCase() }}</span>
                        </q-td>""")

    @staticmethod
    def bucket_chart(result: dict) -> None:
        """Horizontal bars, one per bucket, direct-labelled (a donut hides the small buckets that matter)."""
        mono = "'JetBrains Mono', Consolas, monospace"
        data = [{"value": result["buckets"][b]["volume"], "itemStyle": {"color": BUCKET_MARKS[b], "borderRadius": [0, 4, 4, 0]}}
                for b in BUCKETS]
        ui.echart({
            "animation": False,
            "grid": {"left": 118, "right": 60, "top": 8, "bottom": 22},
            "tooltip": {"trigger": "item", "backgroundColor": "#0F172A", "borderColor": "#2C3D5A", "borderWidth": 1,
                        "textStyle": {"color": "#F1F5F9", "fontFamily": mono}},
            "xAxis": {"type": "value", "splitLine": {"lineStyle": {"color": "#1E293B"}},
                      "axisLabel": {"color": "#7B8FA8", "fontFamily": mono, "fontSize": 11}},
            "yAxis": {"type": "category", "inverse": True, "data": [BUCKET_LABELS[b] for b in BUCKETS],
                      "axisLine": {"lineStyle": {"color": "#2C3D5A"}}, "axisTick": {"show": False},
                      "axisLabel": {"color": "#94A3B8", "fontFamily": "'Inter', sans-serif", "fontSize": 12}},
            "series": [{"type": "bar", "data": data, "barWidth": "56%",
                        "label": {"show": True, "position": "right", "color": "#F1F5F9", "fontFamily": mono, "fontSize": 12}}],
        }).style("height:220px;width:100%;margin-top:8px")

    # ---------------------------------------------------------------- red team
    def red_team_panel(self) -> None:
        with _el("div", "fs-grid"):
            with _el("section", "span-6"):
                _h("Domain ownership", "15-minute TXT challenge")
                ui.label("Generate a 15-minute token and publish it as a TXT record on your domain.").classes("prose").style("margin:6px 0")
                with _el("div", "fs-row-x").style("flex-wrap:nowrap"):
                    self.ownership_domain = ui.input("Domain", placeholder="example.com", on_change=self.clear_challenge) \
                        .props("outlined dense").style("flex:1")
                    _button("Generate TXT token", self.generate_challenge)
                self.challenge_view()
                self.verification = ui.label().classes("mono t2").style("margin-top:6px;font-size:12px")
            with _el("section", "span-6"):
                _h("Local SMTP simulation", "loopback only · nothing leaves this machine")
                ui.label("The app's loopback receiver accepts one fixed demo message with reserved .example addresses.") \
                    .classes("prose").style("margin:6px 0")
                with _el("div", "fs-row-x"):
                    self.bypass = ui.switch("Local demo bypass", on_change=self.update_demo).props("dense")
                    self.policy = ui.select({"none": "p=none", "quarantine": "p=quarantine", "reject": "p=reject"},
                                            value="reject", label="DMARC policy").props("outlined dense").style("min-width:180px")
                _rec(f"Header From: {DEMO_FROM}\nMAIL FROM:   {DEMO_ENVELOPE}\nRCPT TO:     {DEMO_RECIPIENT}")
                with _el("div", "fs-row-x").style("margin-top:8px"):
                    self.run_demo = _button("Run local SMTP demo", self.simulate, primary=True)
                    self.run_demo.disable()
                self.demo_status = ui.label().classes("mono t1").style("margin-top:6px;font-size:13px")

    def clear_challenge(self) -> None:
        if self.challenge is not None:
            self.challenge = self.verified_challenge = None
            self.verification.set_text("")
            self.challenge_view.refresh()
            self.update_demo()

    def generate_challenge(self) -> None:
        result = create_challenge(self.ownership_domain.value)
        self.challenge = result["challenge"]
        self.verified_challenge = None
        self.verification.set_text(result["error"] or "")
        self.challenge_view.refresh()
        self.update_demo()

    @ui.refreshable_method
    def challenge_view(self) -> None:
        if self.challenge:
            _dns_record({"type": "TXT", "name": self.challenge.name, "value": self.challenge.value}, copy=True)
            with _el("div").style("margin-top:6px"):
                _button("Verify TXT record", self.verify)

    async def verify(self) -> None:
        challenge = self.challenge
        if challenge is None:
            return
        self.verification.set_text("Checking TXT record…")
        result = await run.io_bound(verify_challenge, challenge)
        if challenge == self.challenge:
            self.verified_challenge = challenge if result["verified"] else None
            self.verification.set_text(result["error"] or f"TXT verified · {challenge.name}")
            if result["verified"]:
                ui.timer(max(challenge.expires_at - time.monotonic(), 0.01), self.update_demo, once=True)
            self.update_demo()

    def update_demo(self) -> None:
        verified = self.verified_challenge is not None and time.monotonic() < self.verified_challenge.expires_at
        self.run_demo.set_enabled(not self.demo_running and (self.bypass.value or verified))

    async def simulate(self) -> None:
        self.update_demo()
        if not self.run_demo.enabled:
            return
        self.demo_running = True
        self.run_demo.props("loading")
        self.update_demo()
        try:
            result = await run_local_demo(self.policy.value)
            if result["error"] or not result.get("captured"):
                self.demo_status.set_text(result["error"] or "The SMTP receiver did not capture the demo message.")
            else:
                self.demo_status.set_text(
                    f"SMTP 250 · demo message captured. Modeled DMARC result: fail → {result['disposition']}.")
        finally:
            self.demo_running = False
            self.run_demo.props(remove="loading")
            self.update_demo()

    # ---------------------------------------------------------------- roadmap + history
    @ui.refreshable_method
    def roadmap_view(self) -> None:
        entry = self.scan_entry
        with _el("div", "fs-row-x").style("justify-content:space-between"):
            ui.label(f"{entry['subject']} · earliest dates" if entry and not entry["payload"]["error"]
                     else "Dated remediation plan").classes("mono t1").style("font-size:15px;font-weight:700")
            export = _button("Download PDF Audit Report", self.download_pdf, primary=True)
        if not entry or entry["payload"]["error"]:
            export.disable()
            ui.label("Run a successful domain scan to build the plan and the PDF.").classes("prose").style("margin-top:8px")
            return
        plan, _inventory = self.plan()
        for note in plan["notes"]:
            ui.label(note).classes("mono t3").style("font-size:12px;margin-top:6px")
        for phase in dated_roadmap(plan, _local_date(entry).date()):
            days = f"{phase['first_day']}-{phase['last_day']}" if phase["last_day"] else "22+"
            dates = f"{phase['start']} – {phase['end']}" if phase["end"] else f"{phase['start']} onwards"
            _h(f"Days {days}", dates)
            if not phase["steps"]:
                ui.label("Monitor reports and earlier changes.").classes("prose").style("padding:8px 0")
            for step in phase["steps"]:
                with _el("div", "fs-find").style("grid-template-columns:120px minmax(0,1fr) minmax(0,1.15fr)"):
                    with _el("div"):
                        ui.label(str(step["earliest"])).classes("mono t1").style("font-weight:700")
                        ui.label(step["kind"]).classes("mono t3").style("font-size:11px;text-transform:uppercase")
                    with _el("div"):
                        ui.label(step["title"]).classes("title")
                        ui.label(step["why"]).classes("prose")
                        if step["note"]:
                            ui.label(step["note"]).classes("prose t1")
                        ui.label(f"Observe for · {step['wait']['label']}").classes("mono t3").style("font-size:12px;margin-top:4px")
                        for blocker in step["blockers"]:
                            ui.label(blocker["text"]).classes("fs-banner st-SPOOFABLE").style("margin-top:6px;font-size:13px")
                    with _el("div"):
                        for record in step["records"]:
                            _dns_record(record)

    async def download_pdf(self) -> None:
        if "report.export" not in self.permissions:
            ui.notify("Permission 'report.export' required.", type="negative")
            return
        entry = self.scan_entry
        if not entry or entry["payload"]["error"]:
            return
        plan, inventory = self.plan()
        content = await run.io_bound(build_pdf, entry["payload"], plan, _local_date(entry).date(), inventory)
        ui.download.content(content, f"failsafe-{entry['subject']}.pdf", "application/pdf")

    async def refresh_history_and_roadmap(self) -> None:
        self.entries = await run.io_bound(lambda: self.history.recent(self.session_id, org_id=self.org_id))
        await self.history_view.refresh()
        await self.roadmap_view.refresh()

    @ui.refreshable_method
    def history_view(self) -> None:
        _h("Scan and RUA history", "this browser session")
        if not self.entries:
            ui.label("No history in this session yet.").classes("prose").style("margin-top:6px")
            return
        with _el("table", "fs-table").style("margin-top:6px"):
            with _el("tbody"):
                for entry in self.entries:
                    kind = "DNS" if entry["kind"] == "scan" else "RUA"
                    when = _local_date(entry).strftime("%Y-%m-%d %H:%M")
                    status_class = f"fs-tag solid st-{entry['status']}" if entry["status"] in VERDICTS else "t2"
                    with _el("tr"):
                        with _el("td"):
                            ui.label(kind).classes("t3")
                        with _el("td"):
                            ui.label(entry["subject"]).classes("t1")
                        with _el("td"):
                            ui.label(entry["status"]).classes(status_class)
                        with _el("td"):
                            ui.label(when).classes("t2")
                        with _el("td").style("text-align:right"):
                            _button("Open", lambda entry_id=entry["id"]: self.open_entry(entry_id), small=True)

    async def open_entry(self, entry_id: int) -> None:
        entry = await run.io_bound(lambda: self.history.load(self.session_id, entry_id, org_id=self.org_id))
        if entry is None:
            return
        if entry["kind"] == "scan":
            self.scan_entry = entry
            self.domain.set_value(entry["subject"])
            self.panels.set_value("dns")
        else:
            self.rua_entry = entry
            await self.rua_view.refresh()
            self.panels.set_value("rua")
        await self.scan_view.refresh()
        await self.roadmap_view.refresh()


def mount_dashboard(app: FastAPI, history: History, scan_domain, analyze_rua) -> None:
    from nicegui import core as ng_core

    @ui.page("/")
    async def dashboard(request: Request):
        page = Dashboard(
            history,
            request.state.audit_session,
            scan_domain,
            analyze_rua,
            current_user=getattr(request.state, "user", None),
            csrf_token=getattr(request.state, "csrf_token", "") or "",
            permissions=getattr(request.state, "permissions", frozenset()),
        )
        await page.load()
        page.render()

    # Allow in-process importlib.reload(app.main) (used in tests) after NiceGUI has already handled a request.
    if ng_core.app.middleware_stack is not None:
        ng_core.app.middleware_stack = None
    ui.run_with(app, title="FailSafe · Email Security Audit", favicon=Path(__file__).parent / "static" / "brand" / "favicon.ico", dark=True,
                language="en-US", show_welcome_message=False)
