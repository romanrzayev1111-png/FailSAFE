"""Seed demo drift: write a plausible EARLIER scan for a domain, then re-scan it now.

The re-scan is compared against the seeded scan, so change events appear immediately
instead of after a real posture change. Everything this writes is marked as demo data:
the seeded scan has scans.seeded = 1, and every event derived from it has
change_events.seeded = 1 and shows a "SEEDED DEMO DATA" label in the UI.

    python scripts/seed_drift.py innoway.az                      # earlier p=reject + rua, now p=none
    python scripts/seed_drift.py innoway.az --scenario improve   # earlier p=none, no rua
    python scripts/seed_drift.py paypal.com --scenario dkim-loss # earlier had an extra DKIM key
    python scripts/seed_drift.py innoway.az --hours-ago 48

Uses the same database as the app (FAILSAFE_DB_PATH / FAILSAFE_DB, default ./failsafe.db)
and respects FAILSAFE_OFFLINE=1 (the "now" scan then comes from the offline cache).
"""
from __future__ import annotations

import argparse
import copy
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import collector, db  # noqa: E402
from app.dmarc import analyze_dmarc, organizational_domain  # noqa: E402
from app.monitor import rescan_domain  # noqa: E402
from app.verdict import evaluate  # noqa: E402

SCENARIOS = ("downgrade", "improve", "dkim-loss")


def _with_dmarc(scan: dict, domain: str, record: str) -> dict:
    earlier = copy.deepcopy(scan)
    earlier["dmarc"] = analyze_dmarc(domain, lambda name: ([record], "ok") if name == f"_dmarc.{domain}" else ([], "nxdomain"))
    return earlier


def build_earlier(scan: dict, domain: str, scenario: str) -> tuple[dict, str]:
    org = organizational_domain(domain)
    if scenario == "downgrade":
        if (scan.get("dmarc") or {}).get("effective_policy") == "reject":
            scenario = "dkim-loss"   # nothing is stronger than p=reject; show a DKIM regression instead
        else:
            return (_with_dmarc(scan, domain, f"v=DMARC1; p=reject; rua=mailto:dmarc-reports@{org}"),
                    "earlier: p=reject with a rua address")
    if scenario == "improve":
        return _with_dmarc(scan, domain, "v=DMARC1; p=none"), "earlier: p=none without rua"
    earlier = copy.deepcopy(scan)
    dkim = earlier.setdefault("dkim", {"found": [], "error": None})
    dkim["wildcard"] = False
    dkim.setdefault("found", []).append({"selector": "s2024", "name": f"s2024._domainkey.{domain}", "key_type": "rsa",
                                         "key_bits": 2048, "revoked": False, "testing": False,
                                         "record": "v=DKIM1; k=rsa; p=SEEDED-DEMO-KEY"})
    return earlier, "earlier: an extra DKIM key at selector s2024"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("domain")
    ap.add_argument("--scenario", choices=SCENARIOS, default="downgrade")
    ap.add_argument("--hours-ago", type=float, default=24.0, help="age of the seeded earlier scan")
    ap.add_argument("--org-id", type=int, default=1, help="organisation id owning the seeded demo domain")
    args = ap.parse_args(argv)

    domain, err = collector.normalize_domain(args.domain)
    if err:
        print(err)
        return 2
    db.init_db()
    now_scan = collector.collect(domain)
    if now_scan.get("error"):
        print(f"cannot seed {domain}: {now_scan['error']}")
        return 1

    db.upsert_verified_domain(args.org_id, domain, seeded_demo=True)
    earlier, story = build_earlier(now_scan, domain, args.scenario)
    earlier["seeded_demo"] = True
    seeded_at = (datetime.now(timezone.utc) - timedelta(hours=args.hours_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
    seeded_id = db.save_scan(domain, earlier, evaluate(earlier), seeded=True, scanned_at=seeded_at, org_id=args.org_id)
    if not seeded_id:
        print("could not write the seeded scan")
        return 1
    db.add_monitored(domain, org_id=args.org_id)

    result = rescan_domain(domain, baseline=db.scan_by_id(seeded_id, org_id=args.org_id), org_id=args.org_id)
    print(f"SEEDED DEMO DATA for {domain}: {story} ({seeded_at}), scan id {seeded_id}; {domain} is now monitored")
    if result["error"]:
        print(f"re-scan failed: {result['error']}")
        return 1
    print(f"re-scan {result['scan_id']} -> {result['verdict']}; {len(result['events'])} change event(s):")
    for e in result["events"]:
        print(f"  [{e['severity']:8}] {e['type']:20} {e['description']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
