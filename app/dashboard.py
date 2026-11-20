"""NiceGUI dashboard for the FastAPI audit service."""
from __future__ import annotations

import time
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from fastapi import FastAPI, Request
from nicegui import events, run, ui

from app.collector import offline_mode
from app.db import History
from app.pdf_report import build_pdf
from app.roadmap import build_roadmap, dated_roadmap
from app.rua import BUCKETS, MAX_UPLOAD_BYTES
from app.smtp_demo import (
    DEMO_ENVELOPE, DEMO_FROM, DEMO_RECIPIENT, create_challenge, run_local_demo, verify_challenge,
)

BAKU = ZoneInfo("Asia/Baku")
STYLE = Path(__file__).with_suffix(".css")
DEMO_XML = Path(__file__).resolve().parents[1] / "fixtures" / "yahoo.com!northwind.example!1794960000!1795046399.xml"
VERDICT_STYLES = {
    "SPOOFABLE": "fs-risk", "MONITORED_ONLY": "fs-warn",
    "PARTIALLY_PROTECTED": "fs-accent", "ENFORCED": "fs-safe",
}
BUCKET_STYLES = {
    "AUTHORIZED": ("fs-safe", "#10b981"), "FORWARDER": ("fs-accent", "#38bdf8"),
    "UNAUTHORIZED": ("fs-risk", "#f43f5e"), "UNKNOWN": ("fs-warn", "#fbbf24"),
}
PROTOCOLS = (("spf", "SPF", "rule"), ("dkim", "DKIM", "key"),
             ("dmarc", "DMARC", "policy"), ("mta_sts", "MTA-STS", "lock"))
ROW_FIELDS = (("source", "Source IP"), ("ptr", "Reverse DNS"), ("count", "Messages"),
              ("category", "Classification"), ("reason", "Reason"))


def _local_date(entry: dict) -> datetime:
    return datetime.fromisoformat(entry["created_at"]).astimezone(BAKU)


def _button(label, action, *, icon=None, primary=False):
    classes = "fs-button fs-primary" if primary else "fs-button fs-secondary"
    return ui.button(label, on_click=action, icon=icon).props("unelevated no-caps").classes(classes)


def _title(text, icon):
    with ui.row().classes("items-center gap-2"):
        ui.icon(icon, size="20px").classes("fs-accent")
        ui.label(text).classes("fs-card-title")


def _code(value: str):
    ui.label(value).classes("fs-code")


def _copy(value: str):
    def copy():
        ui.clipboard.write(value)
        ui.notify("Kopyalandı")

    ui.button(icon="content_copy", on_click=copy).props("flat dense round aria-label=Copy").tooltip("Kopyala")


def _dns_record(record: dict, *, copy=False):
    with ui.column().classes("fs-record"):
        with ui.row().classes("fs-row"):
            ui.label(f"{record['type']}  {record['name']}").classes("fs-muted")
            if copy:
                _copy(record["value"])
        _code(record["value"])


class Dashboard:
    def __init__(self, history: History, session_id: str, scan_domain, analyze_rua) -> None:
        self.history = history
        self.session_id = session_id
        self.scan_domain = scan_domain
        self.analyze_rua = analyze_rua
        self.scan_entry = None
        self.rua_entry = None
        self.entries = []
        self.scanning = False
        self.analyzing = False
        self.challenge = None
        self.verified_challenge = None
        self.demo_running = False

    async def load(self) -> None:
        self.scan_entry = await run.io_bound(self.history.latest, self.session_id, "scan")
        self.rua_entry = await run.io_bound(self.history.latest, self.session_id, "rua")
        self.entries = await run.io_bound(self.history.recent, self.session_id)

    def render(self) -> None:
        ui.add_css(STYLE)
        with ui.element("header").classes("fs-topbar"):
            with ui.row().classes("fs-bar"):
                with ui.row().classes("items-center gap-3"):
                    ui.icon("shield", size="22px").classes("fs-brand-icon")
                    ui.label("FailSafe").classes("fs-brand")
                with ui.row().classes("items-center gap-4"):
                    ui.link("Klassik skan", "/scan").classes("fs-link")
                    ui.link("Domen portfeli", "/dashboard").classes("fs-link")

        with ui.column().classes("fs-main"):
            with ui.column().classes("fs-hero"):
                ui.html("<h1 class='fs-heading'>Email Security Audit</h1>")
                ui.label("Domenin e-poçt autentifikasiyasını və DMARC siyasətini yoxlayın.").classes("fs-muted")
                if offline_mode():
                    ui.label("Offline rejim · DNS skanları keşdən oxunur.").classes("fs-warn")
            with ui.tabs().props("align=justify no-caps mobile-arrows outside-arrows inline-label").classes("fs-tabs") as tabs:
                ui.tab("dns", label="DNS Posture & Verdict", icon="dns")
                ui.tab("rua", label="DMARC RUA Analyzer", icon="donut_large")
                ui.tab("redteam", label="Controlled Red Team Spoof Proof", icon="verified_user")
                ui.tab("roadmap", label="Remediation Roadmap & Export", icon="timeline")
            with ui.tab_panels(tabs, value="dns", keep_alive=True).classes("fs-panels") as self.panels:
                with ui.tab_panel("dns").classes("fs-section"):
                    self.dns_panel()
                with ui.tab_panel("rua").classes("fs-section"):
                    self.rua_panel()
                with ui.tab_panel("redteam").classes("fs-section"):
                    self.red_team_panel()
                with ui.tab_panel("roadmap").classes("fs-section"):
                    self.roadmap_view()
                    self.history_view()

    def dns_panel(self) -> None:
        with ui.card().classes("fs-card"):
            _title("Domen skanı", "manage_search")
            with ui.row().classes("fs-search"):
                selected = self.scan_entry["subject"] if self.scan_entry else ""
                self.domain = ui.input("Domen", placeholder="example.com", value=selected).props("outlined dense maxlength=300")
                self.domain.on("keydown.enter", self.scan)
                self.scan_button = _button("Scan domain", self.scan, icon="search", primary=True)
        self.scan_view()

    async def scan(self) -> None:
        if self.scanning:
            return
        self.scanning = True
        self.scan_button.props("loading")
        try:
            result, _status, entry = await self.scan_domain(self.domain.value, self.session_id)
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
        color = VERDICT_STYLES.get(result["verdict"], "fs-risk") if result else "fs-muted"
        with ui.column().classes("fs-section"):
            with ui.element("div").classes("fs-layout"):
                with ui.card().classes("fs-card fs-empty"):
                    _title("Verdict", "security")
                    verdict = (result["verdict"] or "Skan xətası") if result else "Skan gözlənilir"
                    ui.label(verdict).classes(f"fs-verdict {color}")
                    ui.label((result["error"] or result["summary"]) if result else
                             "Başlamaq üçün yuxarıda domen adı daxil edin.").classes("fs-muted")
                    if result and result.get("offline") and result.get("cached_at"):
                        ui.label(f"Keş tarixi · {result['cached_at']}").classes("fs-warn")
                with ui.card().classes("fs-card"):
                    _title("Verdict səviyyələri", "monitor_heart")
                    for verdict, style in VERDICT_STYLES.items():
                        with ui.row().classes("items-center gap-2"):
                            ui.icon("circle", size="8px").classes(style)
                            ui.label(verdict).classes(style)
            self.protocol_cards(result["records"] if result else {})
            if result and not result["error"]:
                self.findings(result)
                plan, _inventory = self.plan()
                self.dns_fixes(plan, result["records"])

    def protocol_cards(self, records: dict) -> None:
        with ui.element("div").classes("fs-four"):
            for key, name, icon in PROTOCOLS:
                record = records.get(key) or {}
                with ui.card().classes("fs-card"):
                    _title(name, icon)
                    if record.get("error"):
                        ui.label(record["error"]).classes("fs-risk")
                    elif not record:
                        ui.label("Skan gözlənilir").classes("fs-muted")
                    elif key == "spf":
                        count, limit = record["lookup_count"], record["lookup_limit"]
                        ui.label(f"{count} / {limit} DNS lookup").classes("fs-risk" if count > limit else "fs-accent")
                        ui.linear_progress(min(count / limit, 1), color="pink-6" if count > limit else "light-blue").classes("fs-scan-rail")
                        ui.label(record.get("all_qualifier") or "all mexanizmi yoxdur").classes("fs-muted")
                    elif key == "dkim":
                        for selector in record["found"]:
                            length = f"{selector['key_bits']} bit" if selector.get("key_bits") else "açar uzunluğu məlum deyil"
                            status = "ləğv edilib" if selector["revoked"] else f"{selector['key_type'].upper()} · {length}"
                            if selector["testing"]:
                                status += " · t=y"
                            ui.label(f"{selector['selector']} · {status}").classes("fs-muted")
                        if record["wildcard"]:
                            ui.label("Wildcard cavabı aşkarlandı").classes("fs-warn")
                        if not record["found"]:
                            ui.label("Yoxlanan selector-larda açar tapılmadı").classes("fs-muted")
                    elif key == "dmarc" and record["found"]:
                        ui.label(f"{record['effective_policy']} · {record['pct']}%").classes("fs-accent")
                        ui.label(f"_dmarc.{record['policy_domain']} · sp={record['sp']} · adkim={record['adkim']} · aspf={record['aspf']}").classes("fs-muted")
                        ui.label(", ".join(record["rua"]) or "RUA ünvanı yoxdur").classes("fs-muted")
                    elif key == "mta_sts" and record["found"]:
                        ui.label(f"TXT dərc olunub · id={record['id'] or '—'}").classes("fs-safe")
                        ui.label("HTTPS siyasəti bu skana daxil deyil.").classes("fs-muted")
                    else:
                        ui.label("TXT tapılmadı").classes("fs-muted")
                    if key != "dkim" and record.get("record"):
                        _code(record["record"])

    def findings(self, result: dict) -> None:
        with ui.card().classes("fs-card"):
            _title("Why? · Səbəb zənciri", "account_tree")
            for finding in result["reason_chain"]:
                style = {"critical": "fs-risk", "high": "fs-risk", "medium": "fs-warn"}.get(finding["severity"], "fs-accent")
                with ui.column().classes("fs-steps"):
                    with ui.row().classes("items-center gap-2"):
                        ui.label(finding["severity"].upper()).classes(f"fs-pill {style}")
                        ui.label(finding["title"]).classes("fs-card-title")
                    ui.label(finding["evidence"]).classes("fs-muted")
                    if finding.get("explanation"):
                        ui.label(finding["explanation"]).classes("fs-muted")
                    ui.label(finding["fix"])

    def dns_fixes(self, plan: dict, records: dict) -> None:
        seen = set()
        offered = False
        with ui.card().classes("fs-card"):
            _title("DNS Fix", "code")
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
                    ui.label(step["title"]).classes("fs-card-title")
                    if step["note"]:
                        ui.label(step["note"]).classes("fs-muted")
                    _dns_record(record, copy=True)
            if not offered:
                ui.label("DNS dəyişiklikləri və keçid şərtləri üçün Remediation Roadmap tabına baxın.").classes("fs-muted")

    def rua_panel(self) -> None:
        with ui.card().classes("fs-card"):
            with ui.row().classes("fs-row"):
                _title("DMARC hesabatlarını yüklə", "upload_file")
                self.demo_button = _button("Load Demo RUA Report", self.load_demo, icon="science")
            self.uploader = ui.upload(
                multiple=True, on_multi_upload=self.upload_rua, auto_upload=True,
                max_file_size=MAX_UPLOAD_BYTES, max_total_size=60 * 1024 * 1024, max_files=20,
                label=".xml, .gz və ya .zip fayllarını buraya sürüşdürün",
                on_rejected=lambda: ui.notify("Fayl növünü və 10 MB limitini yoxlayın.", type="warning"),
            ).props("accept=.xml,.gz,.zip").classes("fs-upload")
        self.rua_view()

    async def upload_rua(self, event: events.MultiUploadEventArguments) -> None:
        if len(event.files) > 20 or any(file.size() > MAX_UPLOAD_BYTES for file in event.files):
            ui.notify("Fayl limitini yoxlayın. Hər fayl maksimum 10 MB ola bilər.", type="negative")
            return
        if sum(file.size() for file in event.files) > 60 * 1024 * 1024:
            ui.notify("Bir yükləmədə cəmi 60 MB qəbul edilir.", type="negative")
            return
        files = [(file.name[-200:], await file.read()) for file in event.files]
        await self.process_rua(files)
        self.uploader.reset()

    async def load_demo(self) -> None:
        try:
            data = await run.io_bound(DEMO_XML.read_bytes)
        except OSError:
            ui.notify("Demo XML faylı tapılmadı.", type="negative")
            return
        await self.process_rua([(DEMO_XML.name, data)], demo=True)

    async def process_rua(self, files, *, demo=False) -> None:
        if self.analyzing:
            ui.notify("Hesabat artıq emal olunur.")
            return
        self.analyzing = True
        self.demo_button.disable()
        self.uploader.disable()
        try:
            result, _status, entry = await self.analyze_rua(files, self.session_id, demo=demo)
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
        with ui.column().classes("fs-section"):
            with ui.element("div").classes("fs-four"):
                for bucket, (style, _color) in BUCKET_STYLES.items():
                    value = result["buckets"][bucket] if result else None
                    with ui.card().classes("fs-card"):
                        ui.label(bucket.title()).classes("fs-card-title")
                        ui.label(f"{value['volume']:,}" if value else "—").classes(f"fs-stat {style}")
                        ui.label(f"{value['senders']:,} göndərən" if value else "Məktub sayı").classes("fs-muted")
            if not result:
                return
            total = result["total_volume"]
            with ui.card().classes("fs-card"):
                _title("DMARC trafik bölgüsü", "donut_large")
                ui.label(f"{', '.join(result['policy_domains']) or 'RUA'} · {total:,} məktub").classes("fs-muted")
                if total:
                    chart = {
                        "legend": {"bottom": 0, "textStyle": {"color": "#d8e8fa"}},
                        "tooltip": {"trigger": "item"},
                        "series": [{"type": "pie", "radius": ["45%", "72%"], "center": ["50%", "45%"],
                                    "label": {"show": False}, "data": [
                                        {"name": bucket.title(), "value": result["buckets"][bucket]["volume"],
                                         "itemStyle": {"color": BUCKET_STYLES[bucket][1]}} for bucket in BUCKETS
                                    ]}],
                    }
                    ui.echart(chart).classes("w-full").style("height: 275px")
                for error in result["errors"]:
                    ui.label(error).classes("fs-warn")
            with ui.card().classes("fs-card"):
                _title("Göndərənlərin təsnifatı", "table_rows")
                columns = [{"name": key, "field": key, "label": label, "sortable": True, "align": "left"}
                           for key, label in ROW_FIELDS]
                rows = [{"source": sender["source_ip"] or "—", "ptr": sender["rdns"] or "—",
                         "count": sender["volume"], "category": sender["bucket"].title(), "reason": sender["reason"]}
                        for sender in result["senders"]]
                ui.table(columns=columns, rows=rows, row_key="source", pagination=12).classes("fs-table")

    def red_team_panel(self) -> None:
        with ui.element("div").classes("fs-layout"):
            with ui.card().classes("fs-card"):
                _title("Domen sahibliyi", "verified_user")
                ui.label("15 dəqiqəlik token yaradın və domeninizdə TXT qeydi kimi dərc edin.").classes("fs-muted")
                self.ownership_domain = ui.input("Domen", placeholder="example.com", on_change=self.clear_challenge).props("outlined dense").classes("w-full")
                _button("Generate TXT token", self.generate_challenge, icon="key")
                self.challenge_view()
                self.verification = ui.label().classes("fs-muted")
            with ui.card().classes("fs-card"):
                _title("Lokal SMTP simulyasiyası", "mail_outline")
                ui.label("Tətbiqin loopback qəbuledicisi sabit .example ünvanlı demo məktubunu qəbul edir.").classes("fs-muted")
                self.bypass = ui.switch("Local demo bypass", on_change=self.update_demo).props("color=light-blue")
                self.policy = ui.select({"none": "p=none", "quarantine": "p=quarantine", "reject": "p=reject"},
                                        value="reject", label="DMARC siyasəti").props("outlined dense").classes("w-full")
                _code(f"Header From: {DEMO_FROM}\nMAIL FROM: {DEMO_ENVELOPE}\nRCPT TO: {DEMO_RECIPIENT}")
                self.run_demo = _button("Run local SMTP demo", self.simulate, icon="play_arrow", primary=True)
                self.run_demo.disable()
                self.demo_status = ui.label().classes("fs-muted")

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
            _button("Verify TXT record", self.verify, icon="fact_check")

    async def verify(self) -> None:
        challenge = self.challenge
        if challenge is None:
            return
        self.verification.set_text("TXT qeydi yoxlanılır…")
        result = await run.io_bound(verify_challenge, challenge)
        if challenge == self.challenge:
            self.verified_challenge = challenge if result["verified"] else None
            self.verification.set_text(result["error"] or f"TXT təsdiqləndi · {challenge.name}")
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
                self.demo_status.set_text(result["error"] or "SMTP qəbuledicisi demo məktubunu qeydə almadı.")
            else:
                self.demo_status.set_text(f"SMTP 250 · Demo məktubu qəbul edildi. DMARC modeli · fail → {result['disposition']}.")
        finally:
            self.demo_running = False
            self.run_demo.props(remove="loading")
            self.update_demo()

    @ui.refreshable_method
    def roadmap_view(self) -> None:
        entry = self.scan_entry
        with ui.card().classes("fs-card"):
            with ui.row().classes("fs-row"):
                _title("Tarixli keçid planı", "timeline")
                export = _button("Download PDF Audit Report", self.download_pdf, icon="download", primary=True)
            if not entry or entry["payload"]["error"]:
                export.disable()
                ui.label("Plan və PDF üçün uğurlu domen skanı seçin.").classes("fs-muted")
                return
            plan, _inventory = self.plan()
            ui.label(f"{entry['subject']} · Ən erkən tarixlər").classes("fs-muted")
            for note in plan["notes"]:
                ui.label(note).classes("fs-muted")
            for phase in dated_roadmap(plan, _local_date(entry).date()):
                days = f"{phase['first_day']}-{phase['last_day']}" if phase["last_day"] else "22+"
                dates = f"{phase['start']} – {phase['end']}" if phase["end"] else f"{phase['start']} və sonrası"
                with ui.expansion(f"Gün {days} · {dates}", icon="event", value=bool(phase["steps"])).classes("fs-table"):
                    if not phase["steps"]:
                        ui.label("Hesabatları və əvvəlki dəyişiklikləri izləyin.").classes("fs-muted p-3")
                    for step in phase["steps"]:
                        with ui.column().classes("fs-steps m-3"):
                            ui.label(f"{step['earliest']} · {step['title']}").classes("fs-card-title")
                            ui.label(step["why"]).classes("fs-muted")
                            if step["note"]:
                                ui.label(step["note"])
                            ui.label(f"İzləmə müddəti · {step['wait']['label']}").classes("fs-muted")
                            for blocker in step["blockers"]:
                                ui.label(blocker["text"]).classes("fs-warn")
                            for record in step["records"]:
                                _dns_record(record)

    async def download_pdf(self) -> None:
        entry = self.scan_entry
        if not entry or entry["payload"]["error"]:
            return
        plan, inventory = self.plan()
        content = await run.io_bound(build_pdf, entry["payload"], plan, _local_date(entry).date(), inventory)
        ui.download.content(content, f"failsafe-{entry['subject']}.pdf", "application/pdf")

    async def refresh_history_and_roadmap(self) -> None:
        self.entries = await run.io_bound(self.history.recent, self.session_id)
        await self.history_view.refresh()
        await self.roadmap_view.refresh()

    @ui.refreshable_method
    def history_view(self) -> None:
        with ui.card().classes("fs-card"):
            _title("Skan və RUA tarixçəsi", "history")
            if not self.entries:
                ui.label("Bu sessiyada tarixçə boşdur.").classes("fs-muted")
            for entry in self.entries:
                kind = "DNS" if entry["kind"] == "scan" else "RUA"
                when = _local_date(entry).strftime("%Y-%m-%d %H:%M")
                with ui.row().classes("fs-row fs-history"):
                    with ui.column().classes("gap-0"):
                        ui.label(f"{kind} · {entry['subject']}").classes("fs-card-title")
                        ui.label(f"{when} · {entry['status']}").classes("fs-muted")
                    _button("Aç", lambda entry_id=entry["id"]: self.open_entry(entry_id), icon="open_in_new")

    async def open_entry(self, entry_id: int) -> None:
        entry = await run.io_bound(self.history.load, self.session_id, entry_id)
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
    @ui.page("/")
    async def dashboard(request: Request):
        page = Dashboard(history, request.state.audit_session, scan_domain, analyze_rua)
        await page.load()
        page.render()

    ui.run_with(app, title="FailSafe · Email Security Audit", favicon="🛡️", dark=True, show_welcome_message=False)
