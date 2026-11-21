"""NiceGUI "Lookalike Domains" tab.

The tab embeds the classic page in embed mode (/lookalike?embed=1&domain=...) for the domain scanned on the
DNS tab, so the NiceGUI tab and /lookalike always show the same content: the stored check with its age and
Re-run, or a "Check lookalikes" button (nothing runs on its own), counters, table, marks and CSV export.
The embedded page reports its height with postMessage so the frame grows with its content.
"""
from __future__ import annotations

from urllib.parse import quote

from nicegui import ui

_RESIZE_JS = """
<script>
window.addEventListener("message", (e) => {
  if (e.origin !== location.origin || !e.data || !e.data.fsLookalikeHeight) return;
  document.querySelectorAll("iframe.fs-la-frame").forEach((f) => {
    if (f.contentWindow === e.source) f.style.height = (e.data.fsLookalikeHeight + 8) + "px";
  });
});
</script>
"""


def _scanned_domain(page) -> str | None:
    entry = page.scan_entry
    if not entry or entry["payload"].get("error"):
        return None
    return entry["payload"].get("scanned_domain") or entry["subject"]


def lookalike_panel(page) -> None:
    """Content of the tab. `page` is the app.dashboard.Dashboard instance (scan_entry, panels)."""
    ui.add_body_html(_RESIZE_JS)
    hint = ui.label("Scan a domain on the DNS tab first; its lookalikes are checked here.") \
        .classes("prose").style("padding:8px 0")
    frame = ui.element("iframe").classes("fs-la-frame") \
        .style("width:100%;min-height:420px;border:0;background:var(--bg);display:block")

    def sync(_=None) -> None:
        domain = _scanned_domain(page)
        hint.set_visibility(domain is None)
        frame.set_visibility(domain is not None)
        if domain:
            src = f"/lookalike?embed=1&domain={quote(domain)}"
            if frame.props.get("src") != src:
                frame.props["src"] = src
                frame.update()

    sync()
    # Opening the tab picks up whatever domain was scanned since.
    page.panels.on_value_change(lambda e: sync() if e.value == "lookalike" else None)
