"""Run live lookalike scans and write the offline cache used by FAILSAFE_OFFLINE=1.

Run this while online, before the demo:

    python scripts/cache_lookalike.py                       # innoway.az and paypal.com
    python scripts/cache_lookalike.py innoway.az x.com      # your own list
    python scripts/cache_lookalike.py --out other.json

Domains already in the cache file and not listed are kept. Only real scan results are written:
a domain whose scan fails is reported and left out, never filled in.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.pop("FAILSAFE_OFFLINE", None)  # this script must scan live

from app import lookalike  # noqa: E402
from app.collector import normalize_domain  # noqa: E402
from app.dmarc import organizational_domain  # noqa: E402

DEFAULT_DOMAINS = ["innoway.az", "paypal.com"]


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("domains", nargs="*", help="domains to cache (default: innoway.az paypal.com)")
    ap.add_argument("--out", default=str(lookalike.DEFAULT_LOOKALIKE_CACHE), help="cache file to write")
    args = ap.parse_args(argv)

    out = Path(args.out)
    try:
        cache = json.loads(out.read_text(encoding="utf-8"))
        if not isinstance(cache.get("scans"), dict):
            raise ValueError
    except (OSError, ValueError):
        cache = {"scans": {}}

    ok = 0
    for raw in args.domains or DEFAULT_DOMAINS:
        name, err = normalize_domain(raw)
        if err:
            print(f"skip   {raw}: {err}")
            continue
        org = organizational_domain(name)
        result = lookalike.scan(org)
        if result["error"]:
            print(f"FAIL   {org}: {result['error']}")
            continue
        result["cached_at"] = now()
        cache["scans"][org] = result
        ok += 1
        c = result["counts"]
        print(f"ok     {org}: {result['checked']} checked in {result['scan_ms'] / 1000:.1f} s, "
              f"{c['high']} high, {c['medium']} medium, {c['low']} low, {c['unresolved']} do not resolve, "
              f"{c['check_failed']} check failed")

    cache["captured_at"] = now()
    cache["note"] = ("Cached live lookalike scans for FailSafe offline demo mode (FAILSAFE_OFFLINE=1). "
                     "Regenerate with scripts/cache_lookalike.py.")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(cache, indent=1, sort_keys=True, ensure_ascii=False), encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size // 1024} KB, {len(cache['scans'])} domains)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
