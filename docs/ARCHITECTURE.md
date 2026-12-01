# FailSafe architecture

## Purpose

FailSafe audits a domain's email authentication (SPF, DKIM, DMARC, MX, MTA-STS), returns a verdict
backed by the published DNS records, models whether a forged `From:` would be delivered, turns DMARC
aggregate (RUA) reports into an inventory of who actually sends as the domain, and builds an ordered
path to `p=reject`. Watched domains are re-scanned on a schedule, and lookalike domains that can send
or receive email are listed.

It is a single Python process: a FastAPI app with Jinja pages, a NiceGUI app mounted at `/`, an
asyncio background monitor, and one SQLite file.

## The four flows

```mermaid
flowchart LR
    subgraph Audit
        C["collector.py<br/>DNS lookups or offline cache"] --> P["spf.py · dkim.py · dmarc.py<br/>parsers"]
        P --> V["verdict.py<br/>decision tree + reason chain"]
        V --> S["simulator.py<br/>forged From:, in memory"]
        V --> R["roadmap.py<br/>ordered fix steps"]
    end
    subgraph Senders
        U["RUA upload<br/>.xml · .xml.gz · .zip"] --> K["rua.py + vendors.py<br/>buckets + provider label"]
        K --> I[("inventories /<br/>audit_history")]
        I --> R
    end
    subgraph Monitoring
        M["monitor.py<br/>scheduled watches"] --> C
        M --> D[("change_events<br/>drift")]
        D --> PR["posture report<br/>/api/posture · dashboard"]
    end
    subgraph Lookalikes
        L["lookalike.py<br/>generate → two-phase DNS → assess"] --> LS[("lookalike_scans")]
        M --> L
    end
```

1. **Audit.** `collector.collect(domain)` gathers SPF (with recursion), DKIM (selector probe),
   DMARC (with organizational-domain fallback), MX and the `_mta-sts` TXT record. `verdict.evaluate()`
   walks a fixed decision tree and returns one of five verdicts, a 0–100 posture score and a reason
   chain in which every finding quotes its DNS evidence and a one-line fix. `simulator.simulate()`
   evaluates a forged message against the domain's own records today, at `p=quarantine` and at
   `p=reject`. `roadmap.build_roadmap()` orders the remaining steps: SPF faults → DKIM → `rua` →
   monitor → `p=quarantine; pct=25` → `pct=100` → `p=reject`, skipping steps already done.
2. **Senders.** `rua.analyze_files()` unpacks uploads, parses every report with defusedxml,
   groups rows by source IP and assigns one bucket per source. `vendors.identify_sender()` adds a
   provider label from a static table. The inventory is stored per browser session and feeds the
   roadmap, which then names the senders that block enforcement.
3. **Monitoring.** `monitor.Monitor` is an asyncio task started from the FastAPI lifespan. Each
   tick it claims due watches atomically in SQLite, re-scans them on a small separate thread pool,
   compares the new scan with the previous one (`detect_changes`, a pure function) and stores
   drift events such as `verdict_changed`, `dmarc_p_changed`, `rua_removed`, `spf_lookup_limit`,
   `dkim_key_removed` or `mx_changed`. Failed runs back off 60 s, 120 s, 240 s… capped at the
   watch interval. Watches with lookalikes enabled also get periodic lookalike scans
   (`LOOKALIKE_NEW`, `LOOKALIKE_MAIL_READY` events).
4. **Lookalikes.** `lookalike.generate()` produces ranked candidates (IDN and ASCII homoglyphs,
   TLD swaps, typos, hyphenation, brand + keyword). `check()` resolves them in two phases (NS,
   A/AAAA and MX for all; MX hosts, SPF and `_dmarc` only for names that resolve). `assess()` rates
   each name HIGH / MEDIUM / LOW with a one-sentence reason and separates defensive registrations
   and names the owner marks as theirs.

## Modules

| Module | Responsibility |
|---|---|
| `app/main.py` | FastAPI routes, Jinja pages, session cookie middleware, input validation, static files |
| `app/dashboard.py` | NiceGUI app mounted at `/` (DNS, RUA, red-team, roadmap and lookalike tabs) |
| `app/lookalike_ui.py` | NiceGUI lookalike tab; embeds `/lookalike?embed=1` |
| `app/collector.py` | DNS lookups through pinned public resolvers, domain normalisation, offline cache |
| `app/spf.py` | SPF parser: `include`/`redirect` recursion, 10-lookup limit, qualifiers, `ptr` |
| `app/dmarc.py` | DMARC parser (`p`, `sp`, `pct`, `rua`, `ruf`, `adkim`, `aspf`, `fo`) and organizational domain |
| `app/dkim.py` | Probes 14 common selectors, reports key type and length |
| `app/verdict.py` | Decision tree → verdict, score, reason chain with evidence and fixes |
| `app/simulator.py` | Receiver-side DMARC model for a forged `From:`; builds the message in memory only |
| `app/rua.py` | RUA unpacking (size-capped), defusedxml parsing, bucket classification |
| `app/vendors.py` | Static provider table (SPF includes, rDNS patterns, DKIM selectors); no lookups |
| `app/roadmap.py` | Verdict + inventory → ordered remediation steps with exact DNS records |
| `app/monitor.py` | Scheduled re-scans, claim lock, backoff, drift detection, lookalike drift, posture report |
| `app/lookalike.py` | Candidate generation, two-phase DNS check, risk assessment, offline lookalike cache |
| `app/smtp_demo.py` | `_failsafe.<domain>` TXT ownership challenge and the loopback-only SMTP demo |
| `app/pdf_report.py` | Downloadable PDF audit report (fpdf2) |
| `app/db.py` | SQLite schema, idempotent migrations and all queries; errors return `None`/`[]`, never raise |
| `app/templates/` | Jinja pages (`scan`, `senders`, `report`, `dashboard`, `lookalike`) and partials |
| `app/static/` | `failsafe.css` design system, brand assets, vendored Chart.js |
| `scripts/` | Demo launcher and report renderer (PowerShell), cache refresh and demo-seed scripts |

## Data model (SQLite, `app/db.py`)

One file, default `./failsafe.db` (`FAILSAFE_DB_PATH`). Each call opens a short-lived connection;
WAL mode is enabled. `init_db()` creates missing tables and adds missing columns, so older
databases upgrade in place.

| Table | Contents |
|---|---|
| `scans` | One row per scan: domain, time, verdict, summary, policy/SPF/DKIM summaries, offline flag and cache time, error, findings JSON, full collector output JSON, posture `score`, `seeded` flag for demo data |
| `inventories` | Latest RUA sender inventory per browser session (`session_id`, upload time, policy domains, inventory JSON) |
| `audit_history` | Per-session history of scans and RUA uploads shown in the NiceGUI app (`kind` = `scan` or `rua`) |
| `monitored_domains` | Watches: label, interval, enabled, next/last run, last status and error, consecutive failures, `claimed_until` run lock, lookalike settings |
| `change_events` | Drift events: type, severity, description, old/new value JSON, scan ids, `seeded`, `acknowledged_at` |
| `lookalike_scans` | Stored lookalike check per organizational domain (counts + full result JSON, `seeded`) |
| `lookalike_marks` | Owner marks per candidate (`owned` / `known`) with an optional note |
| `held_messages` · `holdqueue_settings` | Reject hold queue: raw inbound mail (also the store for Automation cases), retention, per-org switch |
| `automation_cases` · `automation_case_events` | Automation (SOAR) cases: message summary, verdict, score, engine action, shadow flag, analyst, human decision; per-case history |
| `automation_runs` | One row per playbook run: playbook id/version, per-analyser nodes, triage, breakdown, action result |
| `automation_settings` | Per-org intake switch, shadow mode, AI provider/model/approval/redaction/daily cap, the org's playbook JSON |

Automation (SOAR) has its own document: [`AUTOMATION.md`](AUTOMATION.md) (flows, scoring rules, AI rules, API)
and [`AUTOMATION_CONTRACT.md`](AUTOMATION_CONTRACT.md) (shared analyser types).

## Request path

- `GET /` and the NiceGUI websocket: the NiceGUI app, registered with `ui.run_with(app, …)` in
  `app/dashboard.py`.
- Jinja pages: `/scan`, `/senders`, `/report`, `/dashboard`, `/lookalike`.
- JSON API: `POST /api/scan`, `POST /api/scan/batch` (max 50 domains, 6 concurrent, 25 s each),
  `POST /api/rua` (multipart, max 20 files), `POST /api/simulate`, `GET /api/dashboard`,
  `GET /api/changes`, `GET|POST /api/monitor`, `GET /api/posture`, watch CRUD under
  `/api/watches`, `POST /api/events/{id}/ack`, lookalike endpoints under `/api/lookalike`.
- `/static` serves the CSS, brand assets and vendored scripts.
- A middleware gives each browser an opaque `fs_session` cookie (random, 8 h) that scopes the
  uploaded inventory and history. There is no login: FailSafe is meant to run locally or behind
  your own access control.

## Offline mode

`FAILSAFE_OFFLINE=1` makes `collector` answer every lookup from `fixtures/demo_cache.json`
(`FAILSAFE_CACHE`) and `lookalike` from `fixtures/lookalike_cache.json`
(`FAILSAFE_LOOKALIKE_CACHE`). No DNS query is sent. Every page and result carries a "cached data"
marker with the capture time. A domain that is not in the cache returns an error; offline mode never
invents a result. `scripts/cache_demo.py` and `scripts/cache_lookalike.py` refresh the caches
while online.

## Security design

- **Passive, public DNS only.** Audits read published records through public resolvers
  (`1.1.1.1`, `8.8.8.8`, `9.9.9.9` or `FAILSAFE_NAMESERVERS`). No port scans, no mail-server probes.
- **Never sends email.** `simulator.py` builds the forged message in memory; a test replaces
  `socket.socket` and `socket.create_connection` with functions that fail if called, and another
  asserts the module imports no networking library. `smtp_demo.py` talks only to its own aiosmtpd
  listener on `127.0.0.1` with fixed `.example` addresses.
- **Ownership before active steps.** The red-team demo requires a `_failsafe.<domain>` TXT token that
  expires after 15 minutes. A local bypass exists for stage demos and only affects the loopback demo.
- **Untrusted input.** RUA XML is parsed with defusedxml only. Uploads are capped at 10 MB per file,
  25 MB per decompressed report, 60 MB decompressed per upload, 50 zip members and 50 000 records.
  Domain input is normalised and length-limited (300 characters); labels and notes are length-limited.
  Parsers return an `error` field instead of raising.
- **Output escaping.** Jinja autoescaping and NiceGUI labels render DNS- and report-derived strings as
  text, never as HTML.
- **Neutral lookalike wording.** Lookalikes are described by what DNS shows ("resolves", "can send or
  receive email"), never as phishing or malicious; a test enforces this.

## Key decisions

- **Verdict model.** Four verdicts, first matching branch wins, and an unrecognised combination is
  never reported as `ENFORCED`: `SPOOFABLE` (no valid DMARC, `p=none` without `rua`, SPF `+all`/`?all`
  or no `all`), `MONITORED_ONLY` (`p=none` with `rua`), `PARTIALLY_PROTECTED` (`p=quarantine`, `pct`
  below 100, `sp=none`, or an SPF fault), `ENFORCED` (`p=reject` at 100% with valid SPF).
- **RUA buckets.** `AUTHORIZED` (aligned SPF pass, or aligned DKIM pass with SPF passing for the
  sender's own bounce domain), `FORWARDER` (aligned DKIM survived an SPF failure, or the receiver
  reported forwarding), `UNKNOWN` (no usable results, or a double failure on fewer than 5 messages),
  `UNAUTHORIZED` (SPF and DKIM both fail on 5 or more messages).
- **Attribution rules.** A sender is attributed only by its reverse DNS or by an SPF domain that
  passed for that IP. DKIM selectors are a hint about the scanned domain, never an attribution for a
  sender (a forwarder relays mail someone else signed). Patterns are anchored, so a partial match is
  never accepted. A provider label never changes a bucket.
- **One process, SQLite.** No queue, no external services; the monitor runs inside the web process
  and claims work with an atomic `UPDATE`, which also keeps two `--reload` processes from double-running.

## Known limitations

- DKIM is checked only for the 14 probed selectors; keys under other selectors are not seen.
- Organizational-domain detection uses a short built-in suffix list, not the full Public Suffix List.
- MTA-STS: only the `_mta-sts` TXT record is checked, not the HTTPS policy file.
- Offline mode answers only for domains in the cache files.
- RUA reports are uploaded by hand; there is no mailbox ingestion.
- No authentication or multi-tenancy; run it locally or behind a reverse proxy with access control.
