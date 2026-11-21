"""Seed demo lookalike drift: store an EARLIER lookalike scan that lacks one mail-ready lookalike.

Takes the latest real lookalike scan of the domain, picks one HIGH candidate that is not defensive,
likely yours or marked, removes it, and stores the rest as a back-dated scan. The next scheduled
lookalike scan of the watch is compared against it and reports that name as LOOKALIKE_NEW.
Everything this writes is marked as demo data: lookalike_scans.seeded = 1, and the events derived
from it have change_events.seeded = 1 and show a "SEEDED DEMO DATA" label in the UI.
It never invents a candidate: without an eligible one it refuses.

    python scripts/seed_lookalike.py paypal.com
    python scripts/seed_lookalike.py paypal.com --hours-ago 48

The domain becomes a watch with lookalikes on (if it is not one yet) and is due at the next tick.
Uses the same database as the app (FAILSAFE_DB_PATH / FAILSAFE_DB, default ./failsafe.db).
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
from app.dmarc import organizational_domain  # noqa: E402
from app.lookalike import apply_marks  # noqa: E402


def eligible(stored: dict, marks: dict) -> list[dict]:
    """HIGH candidates that are not defensive, likely yours or marked, most deceptive first."""
    return [r for r in apply_marks(stored, marks).get("results") or []
            if r.get("risk") == "HIGH" and not (r.get("defensive") or r.get("likely_yours") or r.get("mark"))]


def build_earlier(stored: dict, ascii_name: str) -> dict:
    earlier = copy.deepcopy(stored)
    earlier.pop("stored_at", None)
    removed = [r for r in earlier["results"] if r.get("ascii") == ascii_name]
    earlier["results"] = [r for r in earlier["results"] if r.get("ascii") != ascii_name]
    for r in removed:   # earlier, the name did not resolve
        earlier.setdefault("not_resolving", []).append(
            {k: r.get(k) for k in ("domain", "ascii", "technique", "detail", "rank")} | {"status": "does not resolve",
                                                                                         "error": None})
    counts = earlier.setdefault("counts", {})
    counts["high"] = max(0, (counts.get("high") or 0) - len(removed))
    counts["unresolved"] = (counts.get("unresolved") or 0) + len(removed)
    earlier["seeded_demo"] = True
    return earlier


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("domain")
    ap.add_argument("--hours-ago", type=float, default=24.0, help="how much earlier than the real scan")
    args = ap.parse_args(argv)

    domain, err = collector.normalize_domain(args.domain)
    if err:
        print(err)
        return 2
    db.init_db()
    org = organizational_domain(domain)
    stored = db.latest_lookalike_scan(org, real_only=True)
    if not stored:
        print(f"cannot seed {org}: no real lookalike scan is stored. Run one first "
              f"(/lookalike?domain={org}, or POST /api/lookalike).")
        return 1
    picks = eligible(stored, db.lookalike_marks(org))
    if not picks:
        print(f"cannot seed {org}: its latest lookalike scan ({stored.get('stored_at')}) has no HIGH lookalike "
              "that is not defensive, likely yours or marked. Nothing was written.")
        return 1
    pick = picks[0]
    real_at = datetime.strptime(stored["stored_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    seeded_at = (real_at - timedelta(hours=args.hours_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
    seeded_id = db.save_lookalike_scan(org, build_earlier(stored, pick["ascii"]), seeded=True, scanned_at=seeded_at)
    if not seeded_id:
        print("could not write the seeded lookalike scan")
        return 1

    watch = db.get_watch(domain)
    if not watch:
        db.add_watch(domain, None, None, lookalikes=True)
        print(f"{domain} is now watched (env default interval) with lookalikes on")
    elif not watch["lookalikes_enabled"]:
        print(f"lookalikes turned on for the existing watch {domain}")
    db.update_watch(domain, lookalikes_enabled=True, lookalike_last_run_at=None, next_run_at=None)   # due now

    print(f"SEEDED DEMO DATA for {org}: lookalike scan {seeded_id} ({seeded_at}) without {pick['domain']} "
          f"({pick['ascii']}, {pick.get('technique')}).")
    print(f"The next monitor run of {domain} reports it as LOOKALIKE_NEW. {len(picks)} eligible candidate(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
