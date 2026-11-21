"""RUA XML -> sender inventory + classification.

Accepts DMARC aggregate reports as .xml, .xml.gz or .zip (a zip may hold several
reports). Uploads are untrusted: XML is parsed with defusedxml only, and every
decompression step is size-capped. Public functions return dicts with an `error`
key and never raise.
"""
from __future__ import annotations

import gzip
import io
import ipaddress
import zipfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Callable

from defusedxml import DefusedXmlException
from defusedxml import ElementTree as DET

from app.dmarc import organizational_domain
from app.vendors import identify_sender

MAX_UPLOAD_BYTES = 10 * 1024 * 1024     # one uploaded file, compressed
MAX_XML_BYTES = 25 * 1024 * 1024        # one decompressed report
MAX_TOTAL_XML_BYTES = 60 * 1024 * 1024  # everything decompressed from one upload
MAX_ZIP_MEMBERS = 50
MAX_RECORDS = 50_000
UNAUTHORIZED_MIN_VOLUME = 5             # "real volume": below this a double failure is UNKNOWN

AUTHORIZED, FORWARDER, UNAUTHORIZED, UNKNOWN = "AUTHORIZED", "FORWARDER", "UNAUTHORIZED", "UNKNOWN"
BUCKETS = (AUTHORIZED, FORWARDER, UNAUTHORIZED, UNKNOWN)
_BUCKET_RISK = {UNAUTHORIZED: 3, UNKNOWN: 2, FORWARDER: 1, AUTHORIZED: 0}  # tie-break: worst wins
FORWARD_REASONS = {"forwarded", "mailing_list", "trusted_forwarder"}

RdnsLookup = Callable[[str], "str | None"]


class _TooBig(Exception):
    pass


# ---------------------------------------------------------------- unpacking

def _gunzip(data: bytes, limit: int) -> bytes:
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
        out = gz.read(limit + 1)
    if len(out) > limit:
        raise _TooBig("decompressed gzip exceeds size limit")
    return out


def extract_documents(data: bytes, filename: str = "") -> dict:
    """Unpack an upload into XML documents: {"documents": [(name, bytes)], "errors": [], "error"}."""
    out = {"documents": [], "errors": [], "error": None}
    name = filename or "upload"
    try:
        if not isinstance(data, (bytes, bytearray)) or not data:
            out["error"] = f"{name}: empty file"
            return out
        if len(data) > MAX_UPLOAD_BYTES:
            out["error"] = f"{name}: file larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB"
            return out
        if data[:2] == b"\x1f\x8b":
            out["documents"].append((name, _gunzip(data, MAX_XML_BYTES)))
        elif data[:4] == b"PK\x03\x04":
            total = 0
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                members = [i for i in zf.infolist() if not i.is_dir()]
                if len(members) > MAX_ZIP_MEMBERS:
                    out["error"] = f"{name}: zip has more than {MAX_ZIP_MEMBERS} files"
                    return out
                for info in members:
                    label = f"{name}/{info.filename}"
                    try:
                        if info.flag_bits & 0x1:
                            raise ValueError("encrypted zip member")
                        if info.file_size > MAX_XML_BYTES:
                            raise _TooBig("member exceeds size limit")
                        with zf.open(info) as fh:
                            blob = fh.read(MAX_XML_BYTES + 1)  # don't trust the header size
                        if len(blob) > MAX_XML_BYTES:
                            raise _TooBig("member exceeds size limit")
                        if blob[:2] == b"\x1f\x8b":
                            blob = _gunzip(blob, MAX_XML_BYTES)
                        total += len(blob)
                        if total > MAX_TOTAL_XML_BYTES:
                            raise _TooBig("zip contents exceed total size limit")
                        out["documents"].append((label, blob))
                    except _TooBig as exc:
                        out["errors"].append(f"{label}: {exc}")
                        if "total" in str(exc):
                            break
                    except Exception as exc:
                        out["errors"].append(f"{label}: could not read ({exc.__class__.__name__})")
        else:
            out["documents"].append((name, bytes(data)))
        if not out["documents"] and not out["error"]:
            out["error"] = f"{name}: no readable report inside"
    except _TooBig as exc:
        out["error"] = f"{name}: {exc}"
    except zipfile.BadZipFile:
        out["error"] = f"{name}: corrupt zip file"
    except (OSError, EOFError):
        out["error"] = f"{name}: corrupt gzip file"
    except Exception as exc:
        out["error"] = f"{name}: could not unpack ({exc.__class__.__name__})"
    return out


# ---------------------------------------------------------------- XML

def _local(tag) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _kids(el, name):
    return [c for c in list(el) if _local(c.tag) == name] if el is not None else []


def _kid(el, name):
    k = _kids(el, name)
    return k[0] if k else None


def _text(el, *path):
    for p in path:
        el = _kid(el, p)
        if el is None:
            return None
    t = (el.text or "").strip()
    return t or None


def _int(value, default=None):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _lower(v):
    return v.strip().lower() if isinstance(v, str) else None


def parse_report_xml(data: bytes, source: str = "") -> dict:
    """Parse one aggregate report: {"report": {...} | None, "error": str | None}."""
    out = {"report": None, "error": None}
    label = source or "report"
    try:
        if len(data) > MAX_XML_BYTES:
            out["error"] = f"{label}: report too large"
            return out
        root = DET.fromstring(data, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except DefusedXmlException as exc:
        out["error"] = f"{label}: rejected unsafe XML ({exc.__class__.__name__})"
        return out
    except DET.ParseError as exc:
        out["error"] = f"{label}: malformed XML ({exc})"
        return out
    except Exception as exc:
        out["error"] = f"{label}: could not parse XML ({exc.__class__.__name__})"
        return out

    try:
        if _local(root.tag) != "feedback":
            out["error"] = f"{label}: not a DMARC aggregate report (root <{_local(root.tag)}>)"
            return out
        meta = _kid(root, "report_metadata")
        pol = _kid(root, "policy_published")
        if meta is None or pol is None:
            out["error"] = f"{label}: missing report_metadata or policy_published"
            return out
        policy = {
            "domain": _lower(_text(pol, "domain")),
            "p": _lower(_text(pol, "p")), "sp": _lower(_text(pol, "sp")),
            "pct": _int(_text(pol, "pct")),
            "adkim": _lower(_text(pol, "adkim")) or "r", "aspf": _lower(_text(pol, "aspf")) or "r",
        }
        report = {
            "source": label,
            "org_name": _text(meta, "org_name"),
            "email": _text(meta, "email"),
            "report_id": _text(meta, "report_id"),
            "begin": _int(_text(meta, "date_range", "begin")),
            "end": _int(_text(meta, "date_range", "end")),
            "policy": policy,
            "records": [],
            "warnings": [],
        }
        for rec in _kids(root, "record"):
            row = _kid(rec, "row")
            pe = _kid(row, "policy_evaluated")
            ident = _kid(rec, "identifiers")
            auth = _kid(rec, "auth_results")
            count = _int(_text(row, "count"), 0)
            if count < 0:
                count = 0
            ip = _text(row, "source_ip")
            try:
                ip = str(ipaddress.ip_address(ip)) if ip else None
            except ValueError:
                report["warnings"].append(f"invalid source_ip {ip!r}")
                ip = None
            report["records"].append({
                "source_ip": ip,
                "count": count,
                "disposition": _lower(_text(pe, "disposition")),
                "pe_dkim": _lower(_text(pe, "dkim")),
                "pe_spf": _lower(_text(pe, "spf")),
                "reasons": [r for r in (_lower(_text(x, "type")) for x in _kids(pe, "reason")) if r],
                "header_from": _lower(_text(ident, "header_from")) or policy["domain"],
                "envelope_from": _lower(_text(ident, "envelope_from")),
                "dkim": [{"domain": _lower(_text(d, "domain")), "selector": _text(d, "selector"),
                          "result": _lower(_text(d, "result"))} for d in _kids(auth, "dkim")],
                "spf": [{"domain": _lower(_text(s, "domain")), "scope": _lower(_text(s, "scope")),
                         "result": _lower(_text(s, "result"))} for s in _kids(auth, "spf")],
            })
            if len(report["records"]) > MAX_RECORDS:
                out["error"] = f"{label}: more than {MAX_RECORDS} records"
                return out
        if not report["records"]:
            report["warnings"].append("report contains no records")
        out["report"] = report
    except Exception as exc:
        out["error"] = f"{label}: unexpected report structure ({exc.__class__.__name__})"
    return out


# ---------------------------------------------------------------- classification

def _aligned(domain, header_from, mode) -> bool:
    if not domain or not header_from:
        return False
    domain, header_from = domain.rstrip("."), header_from.rstrip(".")
    if mode == "s":
        return domain == header_from
    return organizational_domain(domain) == organizational_domain(header_from)


def classify_record(rec: dict, policy: dict) -> dict:
    """Return {"bucket", "reason", "spf_aligned", "dkim_aligned", display fields...}."""
    hf = rec.get("header_from")
    spf_res, dkim_res = rec.get("spf") or [], rec.get("dkim") or []

    if rec.get("pe_spf") in ("pass", "fail"):
        spf_aligned = rec["pe_spf"] == "pass"
    else:
        spf_aligned = any(s["result"] == "pass" and _aligned(s["domain"] or rec.get("envelope_from"), hf, policy.get("aspf"))
                          for s in spf_res)
    if rec.get("pe_dkim") in ("pass", "fail"):
        dkim_aligned = rec["pe_dkim"] == "pass"
    else:
        dkim_aligned = any(d["result"] == "pass" and _aligned(d["domain"], hf, policy.get("adkim")) for d in dkim_res)

    spf_pass = spf_aligned or any(s["result"] == "pass" for s in spf_res)
    dkim_pass_any = any(d["result"] == "pass" for d in dkim_res)

    spf_show = next((s for s in spf_res if s["result"] == "pass"), spf_res[0] if spf_res else {})
    dkim_show = (next((d for d in dkim_res if d["result"] == "pass" and _aligned(d["domain"], hf, policy.get("adkim"))), None)
                 or next((d for d in dkim_res if d["result"] == "pass"), None)
                 or (dkim_res[0] if dkim_res else {}))
    no_data = not spf_res and not dkim_res and rec.get("pe_spf") is None and rec.get("pe_dkim") is None

    if spf_aligned:
        bucket, reason = AUTHORIZED, "SPF passes and is aligned with the From domain"
    elif dkim_aligned and spf_pass:
        bucket, reason = AUTHORIZED, "DKIM passes aligned; SPF passes for the sender's own bounce domain"
    elif dkim_aligned:
        bucket, reason = FORWARDER, "SPF fails but the aligned DKIM signature survived: forwarded or mailing-list mail"
    elif set(rec.get("reasons") or []) & FORWARD_REASONS:
        bucket, reason = FORWARDER, "receiver identified this as forwarded / mailing-list traffic"
    elif no_data or not rec.get("source_ip"):
        bucket, reason = UNKNOWN, "report gives no usable authentication results for this source"
    elif dkim_pass_any:
        bucket, reason = UNKNOWN, (f"DKIM passes only for another domain ({dkim_show.get('domain')}): "
                                   "possible list re-signing or an unconfigured vendor; review")
    elif rec.get("count", 0) >= UNAUTHORIZED_MIN_VOLUME:
        bucket, reason = UNAUTHORIZED, "SPF and DKIM both fail: spoofing or an unapproved sending service"
    else:
        bucket, reason = UNKNOWN, (f"SPF and DKIM both fail, but only {rec.get('count', 0)} message(s): "
                                   "too little volume to call; review")

    return {
        "bucket": bucket, "reason": reason,
        "spf_aligned": spf_aligned, "dkim_aligned": dkim_aligned,
        "spf_result": spf_show.get("result") or rec.get("pe_spf"),
        "spf_domain": spf_show.get("domain") or rec.get("envelope_from"),
        "dkim_result": dkim_show.get("result") or rec.get("pe_dkim"),
        "dkim_domain": dkim_show.get("domain"),
        "dkim_selector": dkim_show.get("selector"),
    }


# ---------------------------------------------------------------- inventory

def _iso(ts):
    if ts is None:
        return None
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def analyze_files(files, rdns: RdnsLookup | None = None) -> dict:
    """files: iterable of (filename, bytes). Returns the sender inventory dict."""
    out = {
        "files": [], "reports": [], "policy_domains": [], "reporting_orgs": [],
        "date_range": {"begin": None, "end": None},
        "total_volume": 0, "pass_volume": 0, "pass_rate": None,
        "buckets": {b: {"senders": 0, "volume": 0} for b in BUCKETS},
        "senders": [], "top_senders": [], "errors": [], "error": None,
    }
    try:
        reports = []
        for filename, data in files:
            ex = extract_documents(data, filename)
            out["files"].append(filename)
            if ex["error"]:
                out["errors"].append(ex["error"])
            out["errors"].extend(ex["errors"])
            for name, doc in ex["documents"]:
                parsed = parse_report_xml(doc, name)
                if parsed["error"]:
                    out["errors"].append(parsed["error"])
                else:
                    reports.append(parsed["report"])
        if not reports:
            out["error"] = out["errors"][0] if out["errors"] else "no reports uploaded"
            return out

        groups = defaultdict(list)
        for rep in reports:
            for rec in rep["records"]:
                c = classify_record(rec, rep["policy"])
                rec.update(c)
                rec["dmarc_pass"] = c["spf_aligned"] or c["dkim_aligned"]
                groups[rec["source_ip"] or "unknown"].append(rec)
            out["reports"].append({
                "source": rep["source"], "org_name": rep["org_name"], "email": rep["email"],
                "report_id": rep["report_id"], "begin": _iso(rep["begin"]), "end": _iso(rep["end"]),
                "policy": rep["policy"], "records": len(rep["records"]),
                "volume": sum(r["count"] for r in rep["records"]), "warnings": rep["warnings"],
            })

        names = {}
        if rdns:
            ips = [ip for ip in groups if ip != "unknown"]
            def safe(ip):
                try:
                    return rdns(ip)
                except Exception:
                    return None
            with ThreadPoolExecutor(max_workers=16) as pool:
                names = dict(zip(ips, pool.map(safe, ips)))

        senders = []
        for ip, recs in groups.items():
            by_bucket = defaultdict(int)
            disp = defaultdict(int)
            for r in recs:
                by_bucket[r["bucket"]] += r["count"]
                disp[r["disposition"] or "unknown"] += r["count"]
            bucket = max(by_bucket, key=lambda b: (by_bucket[b], _BUCKET_RISK[b]))
            lead = max((r for r in recs if r["bucket"] == bucket), key=lambda r: r["count"])
            volume = sum(r["count"] for r in recs)
            # Who operates the server (a label only: it never changes the bucket).
            provider = identify_sender(names.get(ip), lead["spf_domain"], lead["spf_result"])
            senders.append({
                "source_ip": None if ip == "unknown" else ip,
                "rdns": names.get(ip),
                "volume": volume,
                "pass_volume": sum(r["count"] for r in recs if r["dmarc_pass"]),
                "bucket": bucket, "reason": lead["reason"],
                "spf_result": lead["spf_result"], "spf_domain": lead["spf_domain"],
                "dkim_result": lead["dkim_result"], "dkim_domain": lead["dkim_domain"],
                "dkim_selector": lead["dkim_selector"],
                "spf_aligned": lead["spf_aligned"], "dkim_aligned": lead["dkim_aligned"],
                "header_from": sorted({r["header_from"] for r in recs if r["header_from"]}),
                "dispositions": dict(disp),
                "bucket_volumes": dict(by_bucket),
                "records": len(recs),
                "provider": provider["name"] if provider else None,
                "provider_category": provider["category"] if provider else None,
                "provider_match": ({"by": provider["matched_by"], "value": provider["matched_value"],
                                    "pattern": provider["pattern"]} if provider else None),
            })
        senders.sort(key=lambda s: (-s["volume"], s["source_ip"] or ""))

        total = sum(s["volume"] for s in senders)
        passed = sum(s["pass_volume"] for s in senders)
        for s in senders:
            out["buckets"][s["bucket"]]["senders"] += 1
            out["buckets"][s["bucket"]]["volume"] += s["volume"]
        begins = [r["begin"] for r in reports if r["begin"] is not None]
        ends = [r["end"] for r in reports if r["end"] is not None]
        out.update({
            "senders": senders,
            "top_senders": senders[:10],
            "total_volume": total,
            "pass_volume": passed,
            "pass_rate": round(passed / total, 4) if total else None,
            "date_range": {"begin": _iso(min(begins)) if begins else None,
                           "end": _iso(max(ends)) if ends else None},
            "policy_domains": sorted({r["policy"]["domain"] for r in reports if r["policy"]["domain"]}),
            "reporting_orgs": sorted({r["org_name"] for r in reports if r["org_name"]}),
        })
    except Exception as exc:
        out["error"] = f"report analysis failed: {exc.__class__.__name__}"
    return out


def analyze_file(data: bytes, filename: str = "", rdns: RdnsLookup | None = None) -> dict:
    return analyze_files([(filename, data)], rdns=rdns)
