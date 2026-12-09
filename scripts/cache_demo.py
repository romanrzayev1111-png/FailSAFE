"""Scan domains live and write the offline demo cache used by FAILSAFE_OFFLINE=1.

Run this while online, before the demo:

    python scripts/cache_demo.py                     # default demo domains
    python scripts/cache_demo.py innoway.az x.com    # your own list
    python scripts/cache_demo.py --out other.json    # different cache path

It also caches what the simulator and the senders page would otherwise look up
(SPF a/mx addresses, reverse DNS of the sample RUA senders) and downloads local
copies of Tailwind and Chart.js into app/static/vendor/, so the pages render with
no network at all.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.pop("FAILSAFE_OFFLINE", None)  # this script must scan live

from app import collector  # noqa: E402
from app.rua import analyze_files  # noqa: E402
from app.spf import parse_spf_record  # noqa: E402

DEFAULT_DOMAINS = [
    "innoway.az", "azercell.com", "ada.edu.az", "mit.edu",                 # SPOOFABLE / MONITORED_ONLY
    "github.com", "bakcell.com", "pashabank.az", "wikipedia.org", "bbc.co.uk",  # PARTIALLY_PROTECTED
    "paypal.com", "google.com", "microsoft.com", "example.com", "gov.az", "kapitalbank.az",  # ENFORCED
    "akm.az",                                                              # lookalike demo
]
VENDOR_DIR = ROOT / "app" / "static" / "vendor"
ASSETS = {
    "tailwind.js": "https://cdn.tailwindcss.com/3.4.17",
    "chart.umd.min.js": "https://cdn.jsdelivr.net/npm/chart.js@4.4.6/dist/chart.umd.min.js",
}


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def spf_targets(node, out_a, out_mx):
    """Every host an SPF a/mx mechanism refers to, anywhere in the include tree."""
    if not node:
        return
    parsed = parse_spf_record(node.get("record") or "")
    for m in parsed.get("mechanisms", []):
        if m["name"] in ("a", "mx"):
            host = (m["value"] or node.get("domain") or "").split("/")[0].lower()
            if host:
                (out_a if m["name"] == "a" else out_mx).add(host)
    for child in node.get("children", []):
        spf_targets(child, out_a, out_mx)


def scan_one(domain):
    scan = collector.collect(domain)
    if scan.get("error"):
        return domain, None, scan["error"]
    scan["cached_at"] = now()
    return domain, scan, None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("domains", nargs="*", help="domains to cache (default: the built-in demo list)")
    ap.add_argument("--out", default=str(collector.DEFAULT_CACHE), help="cache file to write")
    ap.add_argument("--no-assets", action="store_true", help="skip downloading Tailwind / Chart.js")
    args = ap.parse_args(argv)

    domains = []
    for raw in args.domains or DEFAULT_DOMAINS:
        d, err = collector.normalize_domain(raw)
        if err:
            print(f"skip   {raw}: {err}")
        elif d not in domains:
            domains.append(d)

    cache = {"captured_at": now(),
             "note": "Cached live DNS results for FailSafe offline demo mode (FAILSAFE_OFFLINE=1). "
                     "Regenerate with scripts/cache_demo.py.",
             "scans": {}, "addresses": {}, "mx_addresses": {}, "ptr": {}}

    print(f"scanning {len(domains)} domains live ...")
    with ThreadPoolExecutor(max_workers=6) as pool:
        for domain, scan, err in pool.map(scan_one, domains):
            if err:
                print(f"FAIL   {domain}: {err}")
                continue
            cache["scans"][domain] = scan
            print(f"ok     {domain}")

    hosts_a, hosts_mx = set(), set()
    for scan in cache["scans"].values():
        spf_targets((scan.get("spf") or {}).get("tree"), hosts_a, hosts_mx)
    with ThreadPoolExecutor(max_workers=8) as pool:
        cache["addresses"] = dict(zip(sorted(hosts_a), pool.map(collector.get_addresses, sorted(hosts_a))))
        cache["mx_addresses"] = dict(zip(sorted(hosts_mx), pool.map(collector.get_mx_addresses, sorted(hosts_mx))))
    print(f"cached addresses for {len(hosts_a)} a: and {len(hosts_mx)} mx: SPF targets")

    samples = [(p.name, p.read_bytes()) for p in (ROOT / "fixtures").glob("*!*")]
    ips = sorted({s["source_ip"] for s in analyze_files(samples).get("senders", []) if s.get("source_ip")}) \
        if samples else []
    with ThreadPoolExecutor(max_workers=8) as pool:
        cache["ptr"] = {ip: name for ip, name in zip(ips, pool.map(collector.get_ptr, ips)) if name}
    print(f"cached reverse DNS for {len(cache['ptr'])}/{len(ips)} sample-report senders")

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(cache, indent=1, sort_keys=True), encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size // 1024} KB, {len(cache['scans'])} domains)")

    if not args.no_assets:
        VENDOR_DIR.mkdir(parents=True, exist_ok=True)
        for name, url in ASSETS.items():
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "failsafe-cache-demo"})
                with urllib.request.urlopen(req, timeout=30) as resp:
                    data = resp.read()
                (VENDOR_DIR / name).write_bytes(data)
                print(f"asset  {name} ({len(data) // 1024} KB)")
            except Exception as exc:
                print(f"asset  {name} FAILED: {exc}")
    return 0 if cache["scans"] else 1


if __name__ == "__main__":
    sys.exit(main())
