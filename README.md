<p align="center"><img src="docs/brand/banner.png" alt="FailSafe" width="100%"></p>

<p align="center"><b>Find out who can send email as your domain, prove it, and get to <code>p=reject</code> without breaking real mail.</b></p>

<p align="center"><img src="docs/screenshots/audit.png" alt="Audit verdict view: SPOOFABLE verdict, reason chain with DNS evidence, DNS posture" width="100%"></p>

FailSafe audits a domain's email authentication (SPF, DKIM, DMARC, MX, MTA-STS), gives a verdict
backed by the actual DNS records, shows whether a forged message would be delivered, turns DMARC
aggregate reports into a list of who really sends as the domain, and builds the step-by-step path
to an enforcing policy. It keeps watching the domain afterwards and flags lookalike domains that
are set up to send or receive email.

---

## The problem

Email has no built-in sender verification. The `From:` address a person reads is just text chosen
by whoever sent the message. SPF, DKIM and DMARC were added later to let a receiving server check
that claim, but they only protect a domain whose owner has published an **enforcing** DMARC policy
(`p=quarantine` or `p=reject`).

**Business email compromise (BEC)** exploits exactly this. An attacker sends a message that appears
to come from a company's own domain (a "CEO" asking finance for an urgent transfer, a "supplier"
with new bank details). If the domain does not enforce DMARC, the receiving server has no
instruction to reject the forgery, and it lands in the inbox looking legitimate.

**Why so many domains stay at `p=none`.** Turning on `p=reject` tells every receiver to drop mail
that fails authentication. If the owner does not know every service that sends as the domain
(the CRM, the newsletter tool, the ticketing system, a payroll provider), enforcing breaks that
real mail. Nobody wants to be the person who stopped invoices from going out, so the policy stays
at monitoring-only and the domain stays spoofable.

## What FailSafe does

| Step | What you get |
|---|---|
| 1. **Audit** | SPF (with recursive lookup counting and the 10-lookup limit), DKIM selector probe with key length, DMARC tags, MX, MTA-STS TXT. |
| 2. **Verdict with evidence** | One of four verdicts and a reason chain; every finding quotes the DNS record it came from and gives a one-line fix. |
| 3. **Spoofing proof** | The simulator models what a DMARC receiver would do with a forged `From:` today, at `p=quarantine` and at `p=reject`, and shows the forged headers. Nothing is sent. |
| 4. **Sender inventory** | Upload DMARC aggregate (RUA) reports; every sending source is classified into one of four buckets and attributed to a known vendor where the evidence supports it. |
| 5. **Roadmap** | Ordered fix steps from the current state to `p=reject`, naming the unknown senders that block enforcement. Exportable as PDF. |
| 6. **Continuous monitoring** | Watched domains are re-scanned on a schedule; any posture change becomes a drift event with evidence, shown on the portfolio dashboard and in the posture report. |
| 7. **Lookalike exposure** | Typo, homoglyph, TLD-swap and keyword variants of the domain are checked in DNS; names that can send or receive email are listed first. |

> [!NOTE]
> Screenshots come from offline demo mode (`scripts/demo.ps1`); third-party domains, their lookalikes and identifying DNS values are anonymised.

<details open>
<summary><b>Screenshots</b></summary>

**Audit and verdict** (`/`)

![Audit verdict view](docs/screenshots/audit.png)

**Spoofing proof** (`/scan`): today, at p=quarantine and at p=reject, plus the forged headers

![Spoofing simulator](docs/screenshots/simulator.png)

**Sender inventory** (`/senders`, the three sample RUA reports for the fictional northwind.example)

![Sender inventory](docs/screenshots/senders.png)

**Roadmap and report** (page 1 of the report PDF)

<img src="docs/screenshots/report.png" alt="Report PDF, page 1" width="60%">

**Continuous monitoring** (`/dashboard`): posture changes, score over time, portfolio

![Portfolio dashboard](docs/screenshots/dashboard.png)

**Lookalike exposure** (`/lookalike`)

![Lookalike domains](docs/screenshots/lookalike.png)
</details>

## The differentiator: the sender inventory

> [!NOTE]
> The verdict tells you the domain is spoofable. The sender inventory tells you **what will break**
> if you fix it, which is the question that actually keeps domains at `p=none`.

Every row of an aggregate report is a source IP, a message count and the SPF/DKIM results the
receiver saw. FailSafe groups those rows by source and, from a static offline table in
`app/vendors.py`, names the operator when the SPF include, DKIM signing domain or reverse DNS
matches a known provider (Google, Microsoft, SendGrid, Mailchimp and others). Matching is exact
or anchored-wildcard only, so `evilsendgrid.net` never matches SendGrid, and an rDNS-only match is
labelled as such because PTR names are not forward-confirmed here. A vendor label never changes a
bucket.

The resulting list (source, vendor, message count, SPF and DKIM results, bucket) is the work list
for enforcement: fix or authorise each legitimate sender, and the roadmap can move to `p=reject`
without dropping real mail.

## Verdict model

The decision tree in `app/verdict.py` is evaluated top to bottom; the first matching branch wins.
An unrecognised combination is never reported as `ENFORCED`.

| Verdict | Triggered when | Score band |
|---|---|---|
| ![SPOOFABLE](docs/brand/verdict-SPOOFABLE.svg) | No valid DMARC record (missing, multiple or malformed), `p=none` with no `rua`, or an SPF record ending in `+all`, `?all` or with no `all` | 0–24 |
| ![MONITORED_ONLY](docs/brand/verdict-MONITORED_ONLY.svg) | `p=none` with reporting (`rua`) set: forgeries are observed but not blocked | 25–49 |
| ![PARTIALLY_PROTECTED](docs/brand/verdict-PARTIALLY_PROTECTED.svg) | `p=quarantine`, `pct` below 100, `sp=none`, or an SPF fault (missing, multiple records, over the lookup limit, unresolved include) | 50–74 |
| ![ENFORCED](docs/brand/verdict-ENFORCED.svg) | `p=reject` at 100% with a valid SPF record | 75–100 |

### RUA buckets

Classification in `app/rua.py`, also first match wins:

| Bucket | Rule |
|---|---|
| ![AUTHORIZED](docs/brand/bucket-AUTHORIZED.svg) | SPF passes aligned with the `From:` domain, or DKIM passes aligned and SPF passes for the sender's own bounce domain |
| ![FORWARDER](docs/brand/bucket-FORWARDER.svg) | SPF fails but an aligned DKIM signature survived, or the receiver reported the mail as forwarded / mailing-list traffic |
| ![UNKNOWN](docs/brand/bucket-UNKNOWN.svg) | No usable authentication results, DKIM passes only for another domain, or both fail on fewer than 5 messages |
| ![UNAUTHORIZED](docs/brand/bucket-UNAUTHORIZED.svg) | SPF and DKIM both fail on 5 or more messages: spoofing or an unapproved sending service |

<details>
<summary><b>Why a forwarder is not an attack</b></summary>

When a message is forwarded (a university alias, a mailing list, a "forward all my mail" rule), the
forwarding server re-sends it from its own IP address. SPF checks the connecting IP against the
original domain's list, so SPF fails, even though the message is genuine. The DKIM signature,
however, is attached to the message itself and usually survives the trip. An aligned DKIM pass with
an SPF failure is therefore the fingerprint of forwarding, not forgery. Counting those sources as
unauthorized would make the inventory look worse than it is and push owners toward the wrong fix.
This is also why DKIM matters before moving to `p=reject`: forwarded mail survives enforcement
only through its DKIM signature.
</details>

## Architecture

```mermaid
flowchart LR
    classDef src fill:#111316,stroke:#6D737C,color:#E6E8EB
    classDef core fill:#111316,stroke:#A38FFF,color:#E6E8EB
    classDef bad fill:#111316,stroke:#FF4F5E,color:#E6E8EB
    classDef good fill:#111316,stroke:#33D17A,color:#E6E8EB
    classDef warn fill:#111316,stroke:#F2B52E,color:#E6E8EB
    classDef info fill:#111316,stroke:#3A80E4,color:#E6E8EB

    subgraph Audit
        C[DNS collector<br/>collector.py]:::src --> P[SPF / DKIM / DMARC parsers<br/>spf.py · dkim.py · dmarc.py]:::core
        P --> V[Verdict engine<br/>verdict.py]:::core
        V --> S[Spoofing simulator<br/>simulator.py]:::bad
        V --> R[Roadmap<br/>roadmap.py]:::good
    end

    subgraph Senders
        U[RUA upload<br/>zip · gz · xml]:::src --> K[Classifier + vendor attribution<br/>rua.py · vendors.py]:::core
        K --> I[Sender inventory]:::info
        I --> R
    end

    subgraph Monitoring
        M[Monitor<br/>monitor.py]:::src --> D[Drift events<br/>change_events]:::warn
        D --> PR[Posture report<br/>report · PDF]:::info
        M --> C
    end

    subgraph Lookalikes
        L[Lookalike engine<br/>lookalike.py]:::warn --> M
    end
```

<details>
<summary><b>Module tour</b></summary>

| Module | Role |
|---|---|
| `app/collector.py` | DNS lookups (SPF, DKIM, DMARC, MX, MTA-STS) against public resolvers, or from the offline cache when `FAILSAFE_OFFLINE=1`. |
| `app/spf.py` | SPF parser: recursion through `include`/`redirect`, the 10-lookup limit, qualifiers, `ptr`. |
| `app/dmarc.py` | DMARC parser (`p`, `sp`, `pct`, `rua`, `ruf`, `adkim`, `aspf`, `fo`) and organizational-domain lookup. |
| `app/dkim.py` | Probes a fixed list of common selectors and reports key type and length. |
| `app/verdict.py` | Decision tree: verdict, score, and the reason chain with evidence and fixes. |
| `app/simulator.py` | Models a receiver's DMARC decision for a forged `From:`; builds the message in memory only. |
| `app/rua.py` | Unpacks and parses aggregate reports with defusedxml, applies the bucket rules. |
| `app/vendors.py` | Static provider table for vendor attribution; no lookups. |
| `app/roadmap.py` | Verdict + inventory → ordered fix steps toward `p=reject`. |
| `app/monitor.py` | Scheduled re-scans with an atomic claim per watch, drift detection, lookalike drift, posture report. |
| `app/lookalike.py` | Generates lookalike candidates, resolves them, rates risk (mail-ready, website only, locked down). |
| `app/smtp_demo.py` | TXT ownership challenge and the loopback-only SMTP demo. |
| `app/pdf_report.py` | PDF audit report (fpdf2). |
| `app/db.py` | SQLite schema and queries: scans, inventories, history, watches, change events, lookalike scans. |
| `app/main.py` | FastAPI routes and the Jinja pages (`/scan`, `/senders`, `/report`, `/dashboard`, `/lookalike`). |
| `app/dashboard.py` | NiceGUI app mounted at `/` (DNS, RUA, red team, roadmap, lookalike tabs). |
</details>

## Safety and ethics

- **It never sends email.** The simulator builds forged messages in memory; a test blocks
  `socket.socket` and `socket.create_connection` while it runs, and another asserts the module
  imports no networking library. The SMTP demo talks only to its own listener on `127.0.0.1`.
- **Ownership before anything active.** The red-team demo first issues a `_failsafe.<domain>` TXT
  challenge that expires after 15 minutes. A local bypass toggle exists for stage demos and only
  affects the loopback demo.
- **Passive, public DNS only.** Audits read published DNS records through public resolvers. No
  port scans, no mail-server probes, no login attempts.
- **Untrusted reports are parsed safely.** RUA XML goes through defusedxml only; uploads have size,
  decompression and member-count limits; parsers return an `error` field instead of raising.
- **Lookalikes are never called phishing.** A lookalike is described by what DNS shows ("resolves
  and can send or receive email"), never as malicious, phishing or an attacker. Names that look
  like defensive registrations or that the owner marks as theirs are separated out.

## Quick start

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app
```

Open `http://127.0.0.1:8000/`. The Jinja pages are `/scan`, `/senders`, `/report?domain=example.com`,
`/dashboard` and `/lookalike`.

**Stage demo (offline, seeded):**

```powershell
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1           # offline data, fresh demo.db, server on :8765
powershell -ExecutionPolicy Bypass -File scripts\render_report.ps1  # second window: report PDF via headless Chrome
```

`demo.ps1` rebuilds `demo.db` on every run, seeds posture drift and a lookalike check, prefills the
portfolio from the offline cache, and starts the server. `render_report.ps1` prints the executive
report to `demo-out\` without browser headers.

<details>
<summary><b>Environment variables</b></summary>

| Variable | Default | Effect |
|---|---|---|
| `FAILSAFE_OFFLINE` | off | `1` answers every DNS lookup from the cache file; no query is sent. Pages show a "cached data" marker. |
| `FAILSAFE_CACHE` | `fixtures/demo_cache.json` | Offline DNS cache file. |
| `FAILSAFE_LOOKALIKE_CACHE` | `fixtures/lookalike_cache.json` | Offline lookalike cache file. |
| `FAILSAFE_NAMESERVERS` | `1.1.1.1,8.8.8.8,9.9.9.9` | Comma-separated resolvers, or `system` for the OS configuration. |
| `FAILSAFE_DB_PATH` (or `FAILSAFE_DB`) | `failsafe.db` | SQLite database file. |
| `FAILSAFE_MONITOR` | `1` | `0` disables the background monitor. |
| `FAILSAFE_MONITOR_INTERVAL` | `3600` | Seconds between re-scans of a watch that has no interval of its own. |
| `FAILSAFE_MONITOR_TICK` | `15` | Seconds between scheduler ticks. |
| `FAILSAFE_LOOKALIKE_INTERVAL` | `86400` | Minimum seconds between scheduled lookalike scans of a watch. |
</details>

<details>
<summary><b>CLI and scripts</b></summary>

```powershell
python -m app.collector example.com          # raw DNS collection as JSON
python -m app.verdict example.com            # verdict and reason chain
python scripts\cache_demo.py                 # refresh the offline DNS cache
python scripts\cache_lookalike.py            # refresh the offline lookalike cache
python scripts\seed_drift.py <domain>        # demo posture drift (labelled as seeded)
python scripts\seed_lookalike.py <domain>    # demo lookalike drift (labelled as seeded)
```
</details>

## Tests

```powershell
python -m pytest -q
```

379 tests pass (last run on this branch). Tests make no network calls: DNS answers come from
fixtures, and the offline-mode tests replace the resolver, `socket.create_connection` and
`socket.getaddrinfo` with functions that fail the test if called.

## Known limitations

- **DKIM** is checked only for the probed selectors (`default`, `google`, `selector1`, `selector2`,
  `k1`, `k2`, `s1`, `s2`, `mail`, `dkim`, `zoho`, `sendgrid`, `mandrill`, `smtp`). A key under any other
  selector is not seen.
- **Organizational domain** detection uses a short built-in list of multi-label suffixes, not the
  full Public Suffix List.
- **MTA-STS** checks only the `_mta-sts` TXT record, not the HTTPS policy file.
- **Offline mode** can only answer for domains in the cache files; any other domain returns an error.

<details>
<summary><b>Project structure</b></summary>

```
app/                 FastAPI app, NiceGUI dashboard, engines (see the module tour)
app/static/          failsafe.css design system, brand/ (logo, favicons), vendor/ (Chart.js)
app/templates/       Jinja pages and partials
docs/brand/          banner, verdict and bucket badges, palette strip
docs/screenshots/    README screenshots
fixtures/            offline DNS and lookalike caches, sample RUA reports
scripts/             demo launcher, report renderer, cache refresh, seed scripts
tests/               pytest suite
```
</details>

## Team

Contributors (from `git shortlog -sne`):

- Aslan
- Roman
- Raul Askerov

> [!NOTE]
> **TODO (owner):** add each person's role here.

## Palette

![FailSafe palette](docs/brand/palette.svg)
