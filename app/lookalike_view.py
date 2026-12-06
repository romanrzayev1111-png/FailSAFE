"""Shared projection for the lookalike table and its exports."""
import hashlib
import json

from app.lookalike import RISK_ORDER, TECHNIQUE_LABELS

COLUMNS = (
    ("candidate", "Candidate"), ("technique", "Technique"), ("resolves", "Resolves"),
    ("mx", "MX"), ("mail", "Mail capability"), ("web", "Website"), ("ct", "Certificate"),
    ("risk", "Risk"), ("first", "First seen (UTC)"), ("changed", "Last change (UTC)"), ("status", "Status"),
)
FILTERS = {"all": "All candidates", "resolves": "Resolves", "unresolved": "Does not resolve",
           "unavailable": "Check unavailable", "mail": "Mail evidence", "marked": "Marked"}
DISPOSITIONS = {"owned": "Ours", "known": "Known", "ignore": "Ignored"}


def _row(candidate, marks):
    hosts = [host for host in candidate.get("mx", []) if host.get("exchange") not in (None, "", ".")]
    status = candidate.get("status", "resolves" if candidate.get("resolves") else None)
    receive = candidate.get("can_receive_email")
    if candidate.get("sending_dns_evidence") and receive is True:
        mail = "Sending and receiving evidence"
    elif candidate.get("sending_dns_evidence") or candidate.get("spf_authorizes"):
        mail = "Sending evidence"
    elif receive is True or any(host.get("usable") is True for host in hosts):
        mail = "Receiving evidence"
    else:
        mail = "Not established"
    observed = candidate.get("web_available")
    mark = marks.get(candidate["ascii"], {}).get("mark") or candidate.get("mark")
    return {
        "ascii": candidate["ascii"],
        "candidate": candidate["domain"],
        "technique": TECHNIQUE_LABELS.get(candidate.get("technique"), candidate.get("technique", "Not recorded")),
        "resolves": {"resolves": "Yes", "does not resolve": "No"}.get(status, "Unknown"),
        "mx": "Null MX" if candidate.get("null_mx") else "Unusable" if hosts and all(
            host.get("usable") is False for host in hosts) else "Present" if hosts else
              "None observed" if candidate.get("mx_observed") else "Not checked",
        "mail": mail,
        "web": "Observed available" if observed is True else "Observed unavailable" if observed is False else "Not checked",
        "ct": "Seen" if candidate.get("certificates") or candidate.get("certificate_seen") is True else "Not observed",
        "risk": (candidate.get("risk") or "Not assessed").capitalize(),
        "first": candidate.get("first_seen") or "Not recorded",
        "changed": candidate.get("last_changed") or "Not recorded",
        "status": DISPOSITIONS.get(mark) or {"resolves": "Unmarked", "does not resolve": "Unresolved"}.get(status, "Unavailable"),
        "mark": mark,
        "evidence": candidate,
    }


def results_view(snapshot, marks, *, query="", category="all", sort="risk", direction="asc"):
    query = query.strip()[:100]
    category = category if category in FILTERS else "all"
    sort = sort if sort in dict(COLUMNS) else "risk"
    direction = direction if direction in ("asc", "desc") else "asc"
    candidates = {row["ascii"]: dict(row) for row in [*snapshot.get("results", []), *snapshot.get("not_resolving", [])]}
    for observation in (snapshot.get("discovery") or {}).get("results", []):
        row = candidates.setdefault(observation["ascii"], dict(observation))
        for key in ("certificates", "sources", "web_available"):
            if row.get(key) is None and key in observation:
                row[key] = observation[key]
    rows = [_row(row, marks) for row in candidates.values()]
    checks = {
        "all": lambda row: True,
        "resolves": lambda row: row["resolves"] == "Yes",
        "unresolved": lambda row: row["resolves"] == "No",
        "unavailable": lambda row: row["resolves"] == "Unknown",
        "mail": lambda row: row["mail"] != "Not established",
        "marked": lambda row: bool(row["mark"]),
    }
    needle = query.casefold()
    selected = [row for row in rows if checks[category](row) and needle in
                " ".join(row[key] for key in ("candidate", "ascii", "technique", "status")).casefold()]
    selected.sort(key=lambda row: row["ascii"])
    selected.sort(key=lambda row: RISK_ORDER.get(row["risk"].upper(), len(RISK_ORDER)) if sort == "risk"
                  else row[sort].casefold(), reverse=direction == "desc")
    values = [[row[key] for key, _ in COLUMNS] for row in selected]
    revision = hashlib.sha256(json.dumps([snapshot.get("stored_at"), snapshot.get("cached_at"), values]).encode()).hexdigest()
    return {"rows": selected, "values": values, "columns": COLUMNS, "filters": FILTERS, "revision": revision,
            "query": query, "category": category, "sort": sort, "direction": direction, "total": len(rows)}
