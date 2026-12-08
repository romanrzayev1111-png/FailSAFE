<p align="center"><img src="docs/brand/banner.png" alt="FailSafe" width="100%"></p>

<p align="center"><b>Find out who can send email as your domain, prove it, and get to <code>p=reject</code> without breaking real mail.</b></p>

<p align="center"><img src="docs/screenshots/audit.png" alt="Domain detail: Spoofable verdict, recommended DNS change, p=reject readiness, key facts" width="100%"></p>

FailSafe audits a domain's email authentication (SPF, DKIM, DMARC, MX, MTA-STS), gives a verdict
backed by the actual DNS records, shows whether a forged message would be delivered, turns DMARC
aggregate reports into a list of who really sends as the domain, and builds the step-by-step path
to an enforcing policy. It keeps watching the domain afterwards and flags lookalike domains that
are set up to send or receive email. Each organisation sees only its own verified domains, and every
user gets a role that decides which pages and actions they can use.

## What's new: Automation and Lookalike domains

Mail that failed SPF, DKIM or DMARC is no longer just refused or sent to spam: FailSafe opens a **case**, analyses it,
and recommends **block**, **release** or **review**. A person can always overrule the engine until the case is closed.

| Task | What it adds | Where |
|---|---|---|
| T10 | Shared analyser contract: one safe `.eml` parser, findings with evidence, "not analysed" / "not checked" instead of a silent pass | `app/automation/contract.py`, [`docs/AUTOMATION_CONTRACT.md`](docs/AUTOMATION_CONTRACT.md) |
| T11 | Intake (IMAP quarantine mailbox, `.eml` upload, hold-queue link) and the **Cases** tab: assignment, history, decisions, statistics API | *Automation → Cases* |
| T12 | **Header analysis**: authentication and alignment, Reply-To / Return-Path, display-name impersonation, Received chain, lookalike sender | workflow node *Header analysis* |
| T13 | **Content analysis + AI**: urgency, payment changes, password requests, hidden text, prompt injection; an optional AI analyst (local Ollama or Claude) with capped weight that never decides alone | workflow node *Content analysis, AI analyst* |
| T14 | **Playbook engine**: versioned JSON playbooks, analysers in parallel with timeout and retry, transparent scoring rules R1–R8, shadow mode, live actions | workflow node *Verdict* |
| T15 | **Workflow map**: every run as intake → parse → analysers → score → decide → act | *Automation → Workflow map* |
| T21 | **Attachment analysis** (Pair B): real file type from magic bytes, programs, scripts and risky file types, double extensions, ZIP archives unpacked in memory with zip-bomb limits, password-protected archives, Office macros, PDF JavaScript, YARA rules, optional hash-only MalwareBazaar lookup; hands each file to the sandbox (T22) when one is configured. Never opens or runs a file | workflow node *Attachment static* |
| T22 | **Attachment sandbox** (Pair B): sends attachments to the organisation's isolated CAPE sandbox (its own VM, never this host) and shows the score, behaviour, processes, defanged network contacts and dropped files; separate `sandbox.submit` permission, hash-only audit, off until configured | workflow node *Attachment static*, [`docs/SANDBOX_SETUP.md`](docs/SANDBOX_SETUP.md) |
| T23 | **URL analysis** (Pair B): every link judged without being opened: displayed text vs real destination, lookalikes of your domains, punycode and mixed-script names, IP-address links, URL shorteners, young domains, optional URLhaus lookup; links shown defanged (`example[.]com`) | workflow node *URL check* |
| T24 | **Sender domain analysis** (Pair B): the sender domain's own DMARC posture, age, reputation, resemblance to your domains, first-time senders | workflow node *Sender domain* |
| T25 | **AI summaries**: the AI analyst explains the attachment, sandbox, URL and sender-domain findings of a case in plain language, with up to three next steps. It explains only: it never changes a score or a decision. Off with the AI analyst; findings are fenced as untrusted data; every call audited by hash | *AI summary* in a case |
| T26 | **YARA with `yara-x`**: the attachment rules also run with VirusTotal's `yara-x`, which installs on current Python versions where `yara-python` does not | `requirements-optional.txt` |
| T27 | **Slow sandbox reports**: a sandbox report that is not ready during a case run is checked in the background; when it arrives the case is analysed again (given up after 6 hours, case stays in review) | case history, `FAILSAFE_SANDBOX_CHECK_SECONDS` |
| T28 | **Microsoft 365 and Gmail intake**: quarantine mail from an Exchange Online folder (Microsoft Graph) or a Gmail label (Gmail API) besides IMAP; release moves the original message back to the inbox, nothing is ever sent | `FAILSAFE_INTAKE_GRAPH_*`, `FAILSAFE_INTAKE_GMAIL_*` |
| T31 | **Brand protection: deep lookalikes** (Pair C): candidates from recorded Certificate Transparency and activity snapshots, MX / SPF / DMARC / web changes tracked per candidate as a risk history, watch list per verified domain, `lookalike_score()` for the analysers | *Lookalike domains* |
| A2 | **Workflow engine** (v14): every case now runs through an editable n8n-style workflow: a versioned JSON graph of nodes with **IF** branches (YES / NO), nodes in parallel with timeout and retry, every step stored as it runs, verdict **TP / FP / REVIEW**; fail-closed (a failed step or a broken IF can never give FP); shadow mode stays | `app/automation/workflow.py`, `GET/PUT /api/automation/workflow` |
| A3 | **Node pack** (v14): **VirusTotal** (hash / URL / domain lookups only, never an upload), **dynamic analysis** (existing Hybrid Analysis sandbox reports by hash, never a submission), **IOC extract** (addresses, domains, links, IPs, hashes; defanged, deduplicated) and **DeepSeek** as an AI provider. Each is off until its key is set, has a timeout and a call limit, says *not checked* when off, and every external call is audited | workflow nodes, `FAILSAFE_VIRUSTOTAL_API_KEY`, `FAILSAFE_HYBRID_ANALYSIS_API_KEY`, `FAILSAFE_DEEPSEEK_API_KEY` |
| A1 | **Read-only mailbox intake** (v14): IMAP, Microsoft 365 and Gmail are read **read-only** by default: FailSafe never marks, moves or deletes mail, looks back `FAILSAFE_INTAKE_LOOKBACK_DAYS` days, remembers every message it took (one case per message, Message-ID dedupe), and a *Test connection* button checks the mailbox without reading mail | *Automation → Cases*, `FAILSAFE_INTAKE_READ_ONLY` |
| A4 | **Live workflow map** (v14): the workflow drawn as a graph; a case's run lights up node by node (ran, failed, not checked, skipped branch); click a node for its settings, input, findings and output; engineers edit in place (add, connect, configure, remove nodes), save versions, view old ones and **test-run** a draft on a bundled sample message (offline, no case is opened) | *Automation → Workflow map* |
| A5 | **Case reports** (v14): one report per case: verdict TP / FP / REVIEW and why, recommended actions, IOC table (defanged, with VirusTotal / sandbox reputation), timeline of the run, findings per step, the analyst's decision; **PDF and JSON export** (`report.export`, audited); list with filters for verdict, date and sender domain | *Automation → Reports* |
| A6 | **One Automation section** (v14): the sidebar group is *Automation* with Workflow map, Cases and Reports only; the separate analyser tabs and the Playbooks page became workflow nodes (old addresses open the map), the *Planned* group is gone, AI settings live on Cases and the shadow-mode evaluation on Reports | sidebar |
| B1 | **Real verified domains** (v14): a domain is used for scans, monitoring, mailbox intake, reports and lookalike checks only after a live DNS TXT check of `_failsafe-verify.<domain>` (live even with `FAILSAFE_OFFLINE=1`); *Verify now* / *Retry verification* with the last-checked time, periodic re-verification, and *Verification lost* pauses monitoring and intake. *Demo-verified (seeded)* domains exist only with `FAILSAFE_DEMO_MODE=1` | *Domains* |
| B2 | **One upload control** (v14): every file upload (hold queue, cases, senders) uses the same drop zone with accepted types, size limit, file list and remove button; server-side checks unchanged | `_upload.html`, `static/fs-upload.js` |
| B3 | **Credential leaks removed** (v14): the cancelled feature is gone (pages, API, `leak.view`, breach-notice alerts); old addresses return 404 and existing databases drop the table | — |
| B4 | **Sidebar cleanup** (v14): Overview · Domains · Senders · Monitoring · Automation (Workflow map, Cases, Reports) · Lookalike domains · Reports · How verdicts work · Team & access · My account; every item has an icon in the collapsed sidebar and every link is tested for every role | sidebar |
| C1 | **Real lookalike discovery** (v14): typo, homoglyph/IDN, hyphen, subdomain and TLD candidates for each verified domain, live DNS (A/AAAA, MX, SPF, DMARC, NS) with timeouts, retry and rate limits, optional Certificate Transparency from crt.sh (`FAILSAFE_LOOKALIKE_CT_PROVIDER=crtsh`, approved domains in `FAILSAFE_LOOKALIKE_CT_DOMAINS`), first seen / last change and change events in Monitoring | *Lookalike domains* |
| C2 | **Lookalike domains page** (v14): verified-domain selector, *Scan now*, off / daily / weekly schedule, sortable and filterable results, a detail drawer (DNS, certificates, history), *ours / known / ignore*, CSV and PDF export of the current view | *Lookalike domains* |
| C3 | **Moved settings** (v14): alert channels to *Team & access → Integrations*, periodic posture PDFs to *Reports → Periodic posture reports*; old addresses redirect | *Team & access*, *Reports* |
| T33 | **Alerts and periodic reports** (Pair C): Telegram and webhook alerts for verdict regressions, new active lookalikes and case spikes, each sent at most once; weekly or monthly posture PDFs built from stored data only | *Team & access → Integrations*, *Reports → Periodic posture reports*, [`docs/ALERTS_AND_REPORTS.md`](docs/ALERTS_AND_REPORTS.md) |

Safe by default: intake is off, mailboxes are read read-only, shadow mode is on (decisions are logged, no action is taken), the AI is off, and live alert delivery is off. FailSafe never sends mail. Every page has its own permission, organisation scoping and audit log entries.
Every case runs through the default workflow: parse, then the header, content, URL and sender-domain checks in
parallel; IF the mail has links, a VirusTotal link lookup; IF it has attachments, the attachment check, a VirusTotal
hash lookup and, unless VirusTotal already flags the file, existing sandbox reports; then IOC extraction, the AI
analyst and the verdict. Without API keys the external steps say *not checked* and the result is the same as the
playbook's. Install the optional
packages (`python -m pip install -r requirements-optional.txt`: `yara-x`, `oletools`, `pefile`) so harmless
attachments can be released automatically; without a YARA engine part of the attachment check is *not analysed*
and mail with attachments goes to a person for review. Quarantine mail can come from an IMAP mailbox, a Microsoft 365
folder or a Gmail label, and slow sandbox reports are picked up in the background.
In live mode a person can still undo a decision the engine made (for example a false block); a person's own
decision is final. The optional URLhaus link check never sends a link's query string, which can hold personal
tokens. A full
automated QA pass (221 checks: API, headless browser, permissions, CSRF, cross-organisation isolation) is in
[`reports/AUTOMATED_QA_T10_T15_T24.md`](reports/AUTOMATED_QA_T10_T15_T24.md).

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
| 2. **Verdict with evidence** | One of five protection verdicts, a separate *Ready for p=reject?* check, and a reason chain; every finding quotes the DNS record it came from and gives a one-line fix. |
| 3. **Spoofing proof** | The simulator models what a DMARC receiver would do with a forged `From:` today, at `p=quarantine` and at `p=reject`, and shows the forged headers. Nothing is sent. |
| 4. **Sender inventory** | Upload DMARC aggregate (RUA) reports; every sending source is classified into one of four buckets and attributed to a known vendor where the evidence supports it. |
| 5. **Roadmap** | Ordered fix steps from the current state to `p=reject`, naming the unknown senders that block enforcement. Exportable as PDF. |
| 6. **Continuous monitoring** | Watched domains are re-scanned on a schedule; any posture change becomes a drift event with evidence, shown on the portfolio dashboard and in the posture report. |
| 7. **Lookalike exposure** | Typo, homoglyph, TLD-swap and keyword variants of the domain are checked in DNS; names that can send or receive email are listed first. *Lookalike domains* keeps a watch list per verified domain and a risk history per candidate (MX, SPF, DMARC and web changes over time). |
| 8. **Sender reputation** | Domain age (RDAP), DNS hygiene, optional DNSBL and TLD-risk signals, shown next to the verdict and never changing it. |
| 9. **Organisations and roles** | Local login, verified domains per organisation, six default roles (org owner, SOC admin, security engineer, SOC analyst, system admin, read-only auditor) and custom roles; every sensitive action lands in an append-only audit log. *My account* (own username and password) is separate from *Team & access* (organisation, users, roles, activity log), and every destructive change asks for confirmation. The SOC analyst is the entry-level role: no administration, integrations or automation. |
| 10. **Reject hold queue** | Inbound mail that failed DMARC can be held for review instead of refused: per-organisation on/off switch, retention limit, header and authentication view, discard or approve-for-release, each decision in the audit log. Release delivery is disabled (FailSafe never sends mail). |
| 11. **Supplier and partner check** | Saved supplier domains are rated for invoice-spoofing risk and re-checked daily; each row shows when the next check runs. |
| 12. **Automation** | Inbound mail that failed SPF, DKIM or DMARC becomes a **case**. A versioned, editable workflow (a graph with YES/NO branches) runs the header, content, attachment, URL, sender-domain and (optional) AI analysers in parallel, plus optional VirusTotal, sandbox-report and IOC steps, scores every finding transparently, and decides TP / FP / REVIEW: **block** and keep as evidence, **release** to the inbox, or **review**. Shadow mode (the default) only logs decisions until the false-positive and false-negative rates are measured. A person can always override. Three pages: a live, editable *Workflow map*, *Cases* and *Reports* (one per case, PDF and JSON export). See [`docs/AUTOMATION.md`](docs/AUTOMATION.md). |
| 14. **Alerts and periodic reports** | Telegram and webhook alerts (verdict regression, new active lookalike, spike in automation cases), each sent at most once and audit-logged. Weekly or monthly posture PDFs (verdict history, drift, sender inventory changes, automation statistics, lookalikes) from stored data only. |

> [!NOTE]
> Screenshots come from offline demo mode (`scripts/demo.ps1`). Real domain names from the demo DNS cache are
> replaced with `.example` names, and lookalike names are blurred. A fresh install starts empty: the
> organisation adds and verifies its own domains on **Domains**.

<details open>
<summary><b>Screenshots</b></summary>

**Overview** (`/`): spoofable domains, mean posture score, DMARC pass rate, unacknowledged drift

![Overview](docs/screenshots/dashboard.png)

**Domains** (`/domains`): every verified domain of the organisation with verdict, score and watch state

![Domains](docs/screenshots/domains.png)

**Domain ownership** (`/domains` → *Add domain*): the exact `_failsafe-verify` TXT record to publish, *Verify now* /
*Retry verification* against live DNS, the last-checked time and the reason when the record is not found yet

![Domain verification](docs/screenshots/domain-verify.png)

**Domain detail: posture** (`/domains/<domain>`): verdict, next DNS change, *Ready for p=reject?*, sender reputation

![Domain posture](docs/screenshots/audit.png)

**Spoof proof**: what a receiver does with a forged `From:` today, at `p=quarantine` and at `p=reject`

![Spoofing simulator](docs/screenshots/simulator.png)

**Roadmap**: dated, phased rollout to `p=reject`, one reversible DNS change per step

![Roadmap](docs/screenshots/roadmap.png)

**Senders** (`/senders`, the three sample RUA reports for the fictional northwind.example)

![Sender inventory](docs/screenshots/senders.png)

**Domain detail: Lookalikes**: names that resemble the domain and can send or receive email

![Lookalike domains](docs/screenshots/lookalike.png)

**Lookalike domains** (`/lookalike`): pick a verified domain, *Scan now* or schedule daily / weekly, filter and sort the
candidates (technique, resolves, MX, mail capability, website, certificate, risk, first seen, last change), export CSV
or PDF. Candidate names are blurred in the screenshot

![Lookalike domains](docs/screenshots/lookalike-domains.png)

**Lookalike domains: candidate evidence**: why the name resembles the domain, its DNS records, certificates and history,
and *Mark as ours* / *Known* / *Ignore*

![Lookalike candidate evidence](docs/screenshots/lookalike-detail.png)

**Integrations** (Team & access → Integrations, `/team?tab=integrations`): alert channels and periodic report settings

![Integrations](docs/screenshots/integrations.png)

**Periodic posture reports** (Reports → Periodic posture reports, `/reports?tab=periodic`): scheduled weekly or monthly PDFs

![Periodic posture reports](docs/screenshots/periodic-reports.png)

**Monitoring** (`/monitoring`): scheduled watches and drift events

![Monitoring](docs/screenshots/monitoring.png)

**Hold queue** (`/hold-queue`): inbound DMARC-fail mail held for review, the three demo messages

![Hold queue](docs/screenshots/hold-queue.png)

**Executive report** (`/reports`), also downloadable as PDF

![Executive report](docs/screenshots/reports.png)

**How verdicts work** (`/how-verdicts-work`): what each page is for, the decision tree, scoring and p=reject readiness

![How verdicts work](docs/screenshots/how-verdicts-work.png)

**Team & access: users and roles** (`/team`)

![Team and access](docs/screenshots/users.png)

**Automation: Cases** (`/automation/cases`): every failing message is a case with a verdict, a score and the engine's recommended action (here in shadow mode)

![Automation cases](docs/screenshots/automation-cases.png)

**Automation: one case**: the engine's recommendation, why it was made, and every finding grouped by analyser with its points and evidence

![Automation case](docs/screenshots/automation-case.png)

**Automation: Workflow map** (`/automation/workflow?case=N`): the workflow as a graph with one case's run drawn on it:
green steps ran, dashed grey steps were not checked (no API key offline), the bold line is the path the run took through
the YES / NO branches. The side panel shows the outcome, score, rule and what the engine did

![Workflow map](docs/screenshots/automation-workflow.png)

**Automation: a step of the run**: click a node for its settings, its input, its result and every finding with points
and a plain-language explanation

![Workflow node](docs/screenshots/automation-workflow-node.png)

**Automation: edit mode** (security engineers): add a node from the list (analysers, VirusTotal, dynamic analysis, IOC
extract, IF, AI), connect it, set its timeout and retries, then test-run the draft on a bundled sample message before
saving it as a new version

![Workflow edit mode](docs/screenshots/automation-workflow-edit.png)

**Automation: Reports** (`/automation/reports`): one report per case, filtered by verdict, date and sender domain,
with PDF and JSON download; the shadow-mode evaluation (false positives and false negatives) is at the bottom

![Case reports](docs/screenshots/automation-reports.png)

**Automation: one case report** (`/automation/reports/N`): summary, recommended actions, the IOC table (defanged, so
nothing can be clicked), the timeline of the run and the findings of every step

![Case report](docs/screenshots/automation-report.png)

**Automation: AI summary** (T25): with the AI analyst switched on, each case gets a short plain-language summary and
next steps. It only explains; the points stay the same. (Screenshot: the answer comes from a local stand-in model on
this PC, not a real model.)

![AI summary](docs/screenshots/automation-ai-summary.png)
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
An unrecognised combination falls back to *Weak enforcement*, never to *Protected*.

| Verdict | Triggered when | Score band |
|---|---|---|
| **Spoofable** | No valid DMARC record (missing, multiple or malformed), `p=none` with no `rua`, SPF `+all`, or `?all` / no `all` without an enforcing policy | 0–24 |
| **Monitoring** | `p=none` with reporting (`rua`) set: forgeries are observed but not blocked | 25–49 |
| **Weak enforcement** | `p=quarantine` or `p=reject` with a gap forged mail can use: `pct` below 100, `sp=none`, a very broad SPF range, a weak (<1024-bit) DKIM key | 50–69 |
| **Protected · quarantine** | `p=quarantine` at 100% with no bypass gap: forgeries go to spam | 70–89 |
| **Protected · reject** | `p=reject` at 100% with no bypass gap: forgeries are refused | 90–100 |

*Ready for p=reject?* is a separate operational check: it says whether moving to `p=reject` would
break legitimate mail (no `rua`, no reports uploaded yet, unapproved senders, SPF faults).
[`docs/CORE_V2.md`](docs/CORE_V2.md) has the full rule set.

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
        V --> RP[Sender reputation<br/>reputation.py]:::info
    end

    subgraph Access
        A[Login + sessions<br/>auth.py]:::src --> RB[Organisations + roles<br/>rbac.py]:::core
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

    subgraph Automation["Automation"]
        IN[Intake: IMAP quarantine · .eml · hold queue<br/>automation/intake.py]:::src --> CA[Case<br/>automation_cases]:::info
        CA --> PB[Workflow engine<br/>automation/workflow.py]:::core
        PB --> AN[Nodes in parallel, IF branches<br/>analysers · VirusTotal · sandbox reports · IOC · AI]:::core
        AN --> SC[Score R1–R8 → TP / FP / REVIEW]:::warn
        SC --> CA
        CA --> RP[Case report · PDF / JSON<br/>automation/report.py]:::info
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
| `app/reputation.py` | Sender reputation signals (RDAP age, DNS hygiene, opt-in DNSBL, TLD-risk feed); SSRF-guarded, offline-safe. |
| `app/auth.py` | Local login (scrypt), server-side sessions, CSRF, lockout, security headers, invites. |
| `app/rbac.py` | Default roles and permissions; per-organisation custom roles. |
| `app/monitor.py` | Scheduled re-scans with an atomic claim per watch, drift detection, lookalike drift, posture report. |
| `app/lookalike.py` | Generates lookalike candidates, resolves them, rates risk (mail-ready, website only, locked down). |
| `app/holdqueue.py` | Reject hold queue: parses untrusted `.eml` (headers, topmost Authentication-Results, attachment list, text preview), decides what is held. No delivery code. |
| `app/smtp_demo.py` | TXT ownership challenge and the loopback-only SMTP demo. |
| `app/pdf_report.py` | PDF audit report (fpdf2). |
| `app/db.py` | SQLite schema and queries: organisations, users, sessions, audit log, domains, scans, inventories, watches, change events, lookalike scans, suppliers, held messages. |
| `app/main.py` | FastAPI routes and the Jinja pages (`/`, `/domains`, `/senders`, `/monitoring`, `/reports`, `/quick-check`, `/hold-queue`, `/lookalike`, `/integrations`, `/reports/periodic`, `/account`, `/team`). |
| `app/dashboard.py` | Earlier NiceGUI dashboard; no longer mounted (the Jinja overview at `/` replaced it), kept with its tests. |
| `app/automation/contract.py` | Automation contract: `ParsedMessage` and the one safe `.eml` parser, `Signal`, `Analyzer`, time-bounded `run_analyzer`, `TriageResult`, `lookalike_score` (stub until the deep lookalike helper lands). |
| `app/automation/intake.py` | Which mail enters Automation (SPF/DKIM/DMARC failed, verified recipient domain); IMAPS quarantine-mailbox poller and release (move the original back to the inbox). |
| `app/automation/cloud_intake.py` | Microsoft 365 (Microsoft Graph) and Gmail (Gmail API) quarantine intake (T28): fetch unread mail, mark it read, release by moving the original message back to the inbox. Fixed endpoints, checked ids, timeouts; secrets only from the environment; never sends mail. |
| `app/automation/header.py` · `content.py` | Header and content analysers: authentication and alignment, Reply-To/Return-Path, display-name impersonation, Received chain, lookalike sender; urgency, payment change, credential requests, hidden text, homoglyphs, prompt injection. |
| `app/automation/ai.py` | AI analyst service (local Ollama, Claude or DeepSeek): off by default, injection-safe prompt, strict JSON schema, no tools, capped weight, hashes in the audit log. |
| `app/automation/attachment.py` | Attachment analyser (T21): real file type from magic bytes, programs and scripts, double extensions, ZIP archives unpacked in memory with zip-bomb limits, password-protected members, Office macros, PDF JavaScript, YARA rules (`app/automation/rules/`), optional hash-only MalwareBazaar lookup; hands files to the sandbox when configured. Never opens or runs a file. |
| `app/automation/url.py` | URL analyser (T23): displayed text vs real destination, lookalikes of the org's domains, punycode and mixed-script names, IP-address links, shorteners, young domains, optional URLhaus lookup. Never visits a link; evidence is defanged. |
| `app/automation/summary.py` | AI summaries (T25): the AI analyst's plain-language summary of the attachment, sandbox, URL and sender-domain findings, with next steps. Explains only (no score or decision changes); findings fenced as untrusted data; strict output schema; audited by hash. |
| `app/automation/sender_domain.py` | Sender domain analyser (T24): the From domain's DMARC posture via FailSafe's own audit, domain age and reputation, resemblance to the organisation's domains, first-seen. |
| `app/automation/playbook.py` | Playbook engine: JSON playbooks, analysers in parallel with timeout and retry, transparent scoring rules R1–R8, decision. |
| `app/automation/workflow.py` | Workflow engine (A2): versioned JSON graph (`workflows/default.json`), node-type registry, IF branches, parallel executor with timeout and retry, every step stored, verdict TP / FP / REVIEW, fail-closed. |
| `app/automation/virustotal.py` · `hybrid_analysis.py` · `ioc.py` | Workflow nodes (A3): VirusTotal reputation lookups (never an upload), existing sandbox reports by hash (never a submission), IOC extraction with defanged values. Off until their keys are set; every call audited. |
| `app/posture_schedule.py` | Alerts and periodic reports (T33): alert rules, at-most-once delivery to Telegram or allow-listed HTTPS webhooks, weekly/monthly posture PDFs. Live delivery only with `FAILSAFE_INTEGRATION_LIVE=1`. |
</details>

## Safety and ethics

- **It never sends email.** The simulator builds forged messages in memory; a test blocks
  `socket.socket` and `socket.create_connection` while it runs, and another asserts the module
  imports no networking library. The SMTP demo talks only to its own listener on `127.0.0.1`.
  The hold queue stores and shows inbound mail but has no delivery path: approving a release only
  records the decision, and a test asserts `app/holdqueue.py` imports no mail library.
- **Ownership before anything active.** The red-team demo first issues a `_failsafe.<domain>` TXT
  challenge that expires after 15 minutes. A local bypass toggle exists for stage demos and only
  affects the loopback demo.
- **Passive, public DNS only.** Audits read published DNS records through public resolvers. No
  port scans, no mail-server probes, no login attempts.
- **Untrusted reports are parsed safely.** RUA XML goes through defusedxml only; uploads have size,
  decompression and member-count limits; parsers return an `error` field instead of raising.
- **Login and least privilege.** Passwords are hashed with scrypt; sessions are server-side and
  HMAC-hashed; there is no self-registration: the first admin gets a one-time random password and
  must change it, then creates users and assigns roles. A user sees only the pages their role allows.
- **Automation never sends mail and never lets the AI decide alone.** A release moves the original
  message back to the inbox through the mailbox API; without a mailbox it is only recorded. The AI
  analyst is off by default, gets no tools, reads the mail only as delimited data, must answer a fixed
  JSON schema, and moves the score by at most 15 points; rules R3 and R6 stop it from blocking or
  releasing on its own. Shadow mode is the default. Every engine and human decision is audited.
- **External lookups never upload.** VirusTotal and the sandbox-report step send only hashes, links without their
  query string, or domains; files are never submitted. Each is off until its key is set, has a timeout and a call
  limit, and is off in offline mode. Write requests from another website are refused (Origin and Sec-Fetch-Site
  checks next to the CSRF token).
- **Lookalikes are never called phishing.** A lookalike is described by what DNS shows ("resolves
  and can send or receive email"), never as malicious, phishing or an attacker. Names that look
  like defensive registrations or that the owner marks as theirs are separated out.

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md): flows, modules, data model, request path, security design, limitations
- [`docs/AUTOMATION.md`](docs/AUTOMATION.md): Automation: intake, analysers, AI analyst, scoring rules, workflow map, case reports, API, permissions
- [`docs/AUTOMATION_CONTRACT.md`](docs/AUTOMATION_CONTRACT.md): the shared analyser contract and synthetic mail fixtures
- [`docs/ALERTS_AND_REPORTS.md`](docs/ALERTS_AND_REPORTS.md): alert rules, channels, periodic posture reports
- [`FAILSAFE_TEAM_WORKFLOW.md`](FAILSAFE_TEAM_WORKFLOW.md): team setup, branch and PR rules, testing standard, report format
- [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md): local offline demo (Windows and Linux/macOS), Docker, Linux host with systemd
- [`.env.example`](.env.example): every configuration variable with its default

## Prerequisites

| Tool | Version | Needed for |
|---|---|---|
| Python | 3.11 or newer (tested: 3.12.16 in Docker, 3.14.0 on Windows) | everything |
| pip | bundled with Python | installing dependencies |
| Git | any recent version (tested: 2.52) | cloning |
| Windows PowerShell | 5.1 | only `scripts\demo.ps1` and `scripts\render_report.ps1` |
| Google Chrome | current | only `scripts\render_report.ps1` |
| Docker | optional (tested: 29.1.2) | only the container path in `docs/DEPLOYMENT.md` |

Python packages are listed in `requirements.txt`. Versions tested together: fastapi 0.165.0,
uvicorn 0.54.0, nicegui 3.19.0, dnspython 2.9.2, jinja2 3.1.6, python-multipart 0.0.34, defusedxml 0.7.1,
fpdf2 2.9.0, cryptography 50.0.2, aiosmtpd 1.4.6, tzdata 2026.6, pytest 9.2.0.

## Setup, run, test

Run every command from the repository root.

1. **Clone**

   ```bash
   git clone https://github.com/URLeeo/FailSafe.git
   cd FailSafe
   ```

2. **Create and activate a virtual environment**

   ```powershell
   # Windows (PowerShell)
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   # if PowerShell refuses to run the activation script, first run:
   #   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   # if "python" is not found, use the launcher: py -3 -m venv .venv
   ```

   ```bash
   # Linux / macOS
   python3 -m venv .venv
   source .venv/bin/activate
   ```

   Keep the name `.venv` in the repository root: `scripts\demo.ps1` runs `.venv\Scripts\python.exe`.

3. **Install the dependencies**

   ```bash
   python -m pip install -r requirements.txt
   ```

4. **Run the tests** (no network access needed)

   ```bash
   python -m pytest -q
   ```

   Expected: `820 passed`.

5. **Run it with live DNS** (development, loopback only)

   ```bash
   uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
   ```

   On first start with an empty database, FailSafe creates an `admin` account with a random password
   printed once to the console and asks for a new password on first login. Open
   `http://127.0.0.1:8000/login`. Add and verify a domain on **Domains**, then use Overview, Senders,
   Monitoring, Reports and the Hold queue; **My account** changes your own username and password, and
   **Team & access** holds the organisation, users, roles and the activity log. **How verdicts work** explains
   what each page is for and which pages need extra access. The database is
   `failsafe.db` in the current folder. Stop with Ctrl+C.
   Live lookups use UDP/TCP port 53 to `1.1.1.1`, `8.8.8.8` and `9.9.9.9`; if your network blocks
   that, set `FAILSAFE_NAMESERVERS=system` to use the operating system's resolver.

6. **Run the offline demo** (no network, seeded data, loopback port 8765)

   ```powershell
   # Windows
   powershell -ExecutionPolicy Bypass -File scripts\demo.ps1
   powershell -ExecutionPolicy Bypass -File scripts\render_report.ps1   # optional, second window: report PDF
   ```

   On Linux/macOS, run the commands in [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md#a-local-offline-demo).
   `demo.ps1` creates a Demo Org with one account per default role (`owner@demo.failsafe.example`,
   `socadmin@…`, `engineer@…`, `analyst@…`, `sysadmin@…`, `auditor@…`) and prints their random
   passwords once. Passwords survive later runs; `-ResetAuth` rotates them. The server binds to
   `127.0.0.1:8765` only and runs in that window until you press Ctrl+C.
   Each run first stops whatever is listening on port 8765, resets the demo data in `demo.db`, seeds
   posture drift, a lookalike check and the sample RUA inventory, prefills the portfolio from the
   offline cache, and starts the server.
   `render_report.ps1` prints the executive report to `demo-out\` without browser headers.

   **Live run for a real domain** (real DNS, live TXT verification, live lookalike checks):

   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\live.ps1                       # port 8000, live.db
   powershell -ExecutionPolicy Bypass -File scripts\live.ps1 -CtDomains "akm.az"   # crt.sh only for these
   ```

   Unlike `demo.ps1`, `live.ps1` never resets its database, so a domain's TXT verification value stays the
   same between runs. The first start prints a one-time `admin` password that must be changed at first login.
   Then: *Domains* → add the domain → publish the `_failsafe-verify` TXT record it shows → *Verify now* →
   *Lookalike domains* → *Scan now*.

7. **Or run it in Docker**

   ```bash
   docker build -t failsafe .
   docker run --rm -p 8765:8765 failsafe
   ```

   Offline demo by default; live DNS and a persistent database are described in
   [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md#b-docker).

<details>
<summary><b>Environment variables</b></summary>

All optional; [`.env.example`](.env.example) lists them with defaults. The app reads the process
environment and does not load `.env` by itself (export the values, or use `docker --env-file` /
systemd `EnvironmentFile`).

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
| `FAILSAFE_SUPPLIER_INTERVAL` | `86400` | Seconds between automatic re-checks of each saved supplier domain. |
| `FAILSAFE_SECRET_KEY` | random key stored in the database | HMAC signing secret for sessions, invites and login CSRF tokens. Set it on a server so the key is not stored next to the data. |
| `FAILSAFE_SESSION_MAX_AGE` | `28800` | Authenticated session lifetime in seconds (default 8 hours). |
| `FAILSAFE_LOGIN_MAX_ATTEMPTS` | `5` | Consecutive failed logins before temporary lockout. |
| `FAILSAFE_LOGIN_LOCKOUT_SECONDS` | `900` | Temporary lockout window in seconds (default 15 minutes). |
| `FAILSAFE_DNSBL_ENABLED` | `0` | Opt-in (`1`) Spamhaus DBL / ZEN sender reputation checks. Spamhaus public mirrors permit low-volume non-commercial use only; verify licensing before enabling. |
| `FAILSAFE_TLD_RISK_FILE` | unset | Optional path to a versioned static JSON TLD risk feed (`source_name`, `source_url`, `published_at`, `elevated_tlds`). Sample fixtures (`sample: true`) are badged *"Sample data — not a real feed"*. |
| `FAILSAFE_REP_AGE_RISK_DAYS` / `FAILSAFE_REP_AGE_FAIR_DAYS` | `30` / `180` | Authoritative RDAP domain age thresholds (days) for `At risk` and `Fair` sender reputation ratings. |
| `FAILSAFE_INTEGRATION_LIVE` | unset | `1` allows real alert and report delivery. Without it, alerts are recorded as *not checked* and nothing leaves the host. Ignored when `FAILSAFE_OFFLINE=1`. |
| `FAILSAFE_WEBHOOK_ALLOWED_HOSTS` | empty | Comma-separated host names webhooks may be sent to (HTTPS, port 443 only). |
| `FAILSAFE_INTEGRATION_<org id>_TELEGRAM_TOKEN` / `_TELEGRAM_CHAT_ID` / `_WEBHOOK_URL` / `_WEBHOOK_TOKEN` | empty | Per-organisation alert destinations, e.g. `FAILSAFE_INTEGRATION_1_WEBHOOK_URL`. Keep the values only in `.env`. |
</details>

<details>
<summary><b>CLI and scripts</b></summary>

```bash
python -m app.collector example.com          # raw DNS collection as JSON
python -m app.verdict example.com            # verdict and reason chain
python scripts/cache_demo.py                 # refresh the offline DNS cache
python scripts/cache_lookalike.py            # refresh the offline lookalike cache
python scripts/seed_drift.py <domain>        # demo posture drift (labelled as seeded)
python scripts/seed_lookalike.py <domain>    # demo lookalike drift (labelled as seeded)
```
</details>

## Tests

```bash
python -m pytest -q
```

820 tests pass. Tests make no network calls: DNS answers come from fixtures in `tests/fixtures/`, and
the offline-mode tests replace the resolver, `socket.create_connection` and `socket.getaddrinfo` with
functions that fail the test if called. `tests/test_simulator.py` blocks `socket.socket` while the
simulator runs, proving it never opens a connection.

## Development

```bash
python -m pip install -r requirements-dev.txt   # runtime dependencies + pytest + ruff
ruff check .                                    # lint (config in ruff.toml: E, F, W, I; line length 160)
python -m pytest -q                             # full suite
```

- `.editorconfig` sets UTF-8, LF line endings (CRLF for `*.ps1`), 4-space Python and 2-space
  HTML/CSS/JS/YAML/JSON/Markdown.
- Work on one branch per task (`<name>/<Tnn>-<short-name>`), open a Draft PR, and Aslan merges it into `main`
  with `--no-ff`. `main` is always the working version; each stable point is tagged `demo-ready-vN`.
  The full process (setup, testing standard, `=== REPORT ===`) is in [`FAILSAFE_TEAM_WORKFLOW.md`](FAILSAFE_TEAM_WORKFLOW.md).
- Optional packages (for example `anthropic` for the Claude AI analyst) are in `requirements-optional.txt`;
  everything runs and every test passes without them.
- Parsers of untrusted input (DNS strings, RUA XML, uploads) return a result with an `error` field
  instead of raising; RUA XML is parsed with defusedxml only; tests never touch the network.

## Known limitations

- **DKIM** is checked only for the probed selectors (`default`, `google`, `selector1`, `selector2`,
  `k1`, `k2`, `s1`, `s2`, `mail`, `dkim`, `zoho`, `sendgrid`, `mandrill`, `smtp`). A key under any other
  selector is not seen.
- **Organizational domain** detection uses a short built-in list of multi-label suffixes, not the
  full Public Suffix List.
- **MTA-STS** checks only the `_mta-sts` TXT record, not the HTTPS policy file.
- **Offline mode** can only answer for domains in the cache files; any other domain returns an error.
- **Live mailbox intake and the external lookups** (IMAP, Microsoft 365, Gmail, VirusTotal, Hybrid Analysis,
  DeepSeek) are tested with recorded responses and mocked servers only; they have not yet been run against a
  real mailbox or a real API key. Mail refused under `p=reject` never reaches a mailbox: catching it needs
  FailSafe as the mail gateway (MX), which is phase 2.

<details>
<summary><b>Project structure</b></summary>

```
app/                 FastAPI app, NiceGUI dashboard, engines (see the module tour)
app/automation/      Automation: contract, intake, analysers, AI, playbook and workflow engines, workflow nodes, case reports, playbooks/ and workflows/*.json
app/static/          failsafe.css design system, brand/ (logo, favicons), vendor/ (Chart.js)
app/templates/       Jinja pages and partials
docs/ARCHITECTURE.md architecture overview
docs/DEPLOYMENT.md   deployment paths (offline demo, Docker, systemd)
docs/brand/          banner, verdict and bucket badges, palette strip
docs/screenshots/    README screenshots
fixtures/            offline DNS and lookalike caches, sample RUA reports, holdqueue/ and automation/ synthetic .eml
reports/             one === REPORT === per finished task
scripts/             demo launcher, report renderer, cache refresh, seed scripts
tests/               pytest suite (tests/fixtures/: fake DNS answers)
.env.example         configuration variables with defaults
Dockerfile           container image (offline demo by default)
ruff.toml            lint config; requirements-dev.txt adds pytest + ruff; requirements-optional.txt (e.g. anthropic)
FAILSAFE_TEAM_WORKFLOW.md  team process: setup, branches, testing standard, reports
```
</details>

## Future plans

Items with a **Status** line are built (fully or in part); the rest are not built yet. Each item says
what is possible, what is not, and what it needs.

### 1. Reject hold queue: nothing silently disappears

**Goal.** With `p=quarantine`, failing mail lands in the company's spam folder. With `p=reject`, it
is refused and nobody sees it. We want the refused mail kept in FailSafe instead, where the company
reviews it and approves or discards each message.

**What is possible.** DMARC is applied by the *receiving* server, so the direction matters:

| Mail | Who rejects it | Can FailSafe keep it? |
|---|---|---|
| **Inbound**: someone else's message to the company's mailboxes | The company's own mail gateway | **Yes.** FailSafe sits in the inbound path and holds the message instead of refusing it. |
| **Outbound spoofing**: a forgery of the company's domain sent to Gmail, Outlook and other providers | The outside provider | **No.** The provider refuses it at SMTP and keeps no copy. FailSafe sees only counts in the aggregate (RUA) reports it already imports, and occasionally a sample in failure (RUF) reports, which most large providers do not send. |

So the hold queue covers **inbound** mail. How it connects to the company's mail:
- **Microsoft 365 / Google Workspace**: set DMARC-fail handling to quarantine instead of reject,
  then read and release messages through the Microsoft Graph / Defender quarantine API or the
  Gmail API. No change to MX records; this is the easiest place to start.
- **Self-hosted mail**: a milter or SMTP relay in front of the mail server (Postfix/Exim) accepts
  DMARC-fail mail with `250 OK` and stores it in the hold queue instead of returning `550`.

**Trade-off.** Accepting a message the sender's domain asked to reject means the real sender never
gets a bounce. The queue needs a retention limit, an audit trail for every release, and a
per-organisation switch to keep plain rejection.

**Rule change.** Releasing a held message to an inbox means FailSafe delivers mail. The current rule
is that the product never sends real email, so this needs an explicit project decision and its own
safety rules: release only to the original recipient, only by a permitted role, and logged.

**Status: built, without delivery.** The *Hold queue* page (`/hold-queue`) holds inbound mail that
failed DMARC and is addressed to one of the organisation's verified domains. What exists:
- **Per-organisation switch**, off by default (plain rejection). Turning it on or off and changing the
  retention period (1 to 90 days, default 30) needs `settings.manage` and is audited.
- **Intake** by `.eml` upload or *Load demo messages* (three fictional `northwind.example` messages
  in `fixtures/holdqueue/`), standing in for the gateway connector. Only the topmost
  `Authentication-Results` header (the receiving gateway's own) is trusted, so a header the sender
  added cannot turn a fail into a pass. Mail that passed DMARC, mail to other domains, malformed and
  oversized (over 1 MB) messages are not held. The same message is never held twice.
- **Review**: sender, envelope sender, recipient, SPF/DKIM/DMARC results, the sender's published
  policy, all headers, attachment names, types, sizes and SHA-256 (never opened) and a plain-text
  preview. HTML is never rendered.
- **Decisions** need `holdqueue.manage` and a confirmation with an optional reason. *Discard*
  deletes the raw message at once and keeps the metadata and hash. *Approve release* records that
  the message may go to its original recipient, and only to that recipient. Every hold, decision,
  settings change and expiry lands in the audit log.
- **Retention**: expired messages are deleted, whatever their status.
- **Permissions**: `holdqueue.view` (org owner, SOC admin, security engineer, SOC analyst,
  read-only auditor) and `holdqueue.manage` (org owner, SOC admin). Existing organisations get them
  once on upgrade.

Not built yet: the delivery step that moves an approved message to the inbox (it needs the rule change
above), and the Microsoft 365, Google Workspace and milter connectors that feed the queue
automatically.

### 2. Automated triage: analysis, verdict, release or alert

Every held message (item 1) and every message an employee reports goes through one pipeline:

1. **Header analysis**: Received chain, Authentication-Results, From/Return-Path alignment, compared
   with the domain's posture in FailSafe and with stored lookalike scans.
2. **Static analysis** of attachments and links: hashes, real file type compared with the extension,
   archive listing with decompression limits, Office macros (oletools), PDF JavaScript, YARA rules, a
   hash-only reputation lookup (VirusTotal and similar). URLs are extracted but never opened on the host.
3. **Dynamic analysis** only in an isolated sandbox, never on the FailSafe host: self-hosted CAPE,
   or a vendor API (Joe Sandbox, ANY.RUN, Hybrid Analysis).
4. **Verdict**
   - **False positive**: the message goes back to the recipient's inbox (item 1 release path).
   - **True positive**: an **ALERT** goes to the SOC with the evidence, and the message stays held.
   - **Unsure**: an analyst queue. Analyst decisions are recorded and tune the automatic thresholds.

The verdict thresholds start strict (more messages to the analyst queue) and loosen only as analyst
decisions show the automatic verdicts are right.

**Status: built (T10–T15, T21–T28, v14 A1–A6), merged into `main`.** *Automation* in the sidebar (Workflow map, Cases, Reports): read-only intake from an IMAPS
quarantine mailbox, a Microsoft 365 folder, a Gmail label, `.eml` upload or the hold queue; header, content, attachment
(static, plus the sandbox when configured, with slow reports picked up in the background),
URL and sender-domain analysers; the optional AI analyst
(local Ollama or Claude, off by default, capped weight); the playbook engine with scoring rules R1–R8,
shadow mode, live block/release/review and human override; the live, editable workflow map; case reports with PDF/JSON export; FP/FN statistics. Details:
[`docs/AUTOMATION.md`](docs/AUTOMATION.md). AI summaries of the findings (T25) are built. Still open: an SMTP relay /
Postfix milter as a further intake source, and agreeing the weight of DMARC failures counted by both the header and
the sender-domain analyser during shadow-mode evaluation.

### 3. Playbooks and integrations (SOAR-style)

After triage, each organisation adds its own steps, in the style of
[Shuffle](https://shuffler.io): send the result to Splunk / Microsoft Sentinel / Elastic, add the sender
or URL to a watchlist, open a TheHive / Jira / ServiceNow ticket, notify Slack / Teams / Telegram,
share indicators with the community through MISP.

The lean way to build it: FailSafe emits signed JSON webhooks for every event (triage verdict, drift,
lookalike, alert) and connects to an existing open-source SOAR (Shuffle itself) instead of writing a
workflow engine. A small set of built-in actions covers the common cases (Splunk HEC, generic webhook,
Slack). Outbound calls keep the existing rules: explicit opt-in, allowlisted destinations, no redirects,
timeouts, and nothing sent when `FAILSAFE_OFFLINE=1`.

**Status: in part.** FailSafe now has its own workflow engine (v14 A2): a versioned, editable graph per
organisation with IF branches, parallel nodes and every step recorded per run, plus VirusTotal, sandbox-report,
IOC and DeepSeek nodes (A3), drawn and edited on a live map (A4). Alert channels (Telegram, allow-listed webhooks) and
weekly/monthly posture reports are built (T33; *Team & access → Integrations* and *Reports → Periodic posture reports*). Not built yet:
SIEM and ticketing connectors, signed webhooks.

**Hard-to-read reports.** Aggregate reports that are malformed or come from unusual providers can be
passed to an established parser or DMARC vendor (`parsedmarc`, dmarcian, Valimail, EasyDMARC) as a
fallback import. FailSafe's own defusedxml parser stays the default.

### 4. Deeper lookalike discovery

Today candidates are generated from the domain and checked in DNS. More sources:
- **Certificate Transparency** logs (crt.sh, CertStream): new certificates for similar names, often
  before the name sends any mail.
- **Newly registered domain feeds and zone files** (ICANN CZDS for gTLDs, WhoisDS and similar).
- **Passive DNS** (SecurityTrails, DomainTools, Farsight DNSDB): names that resolved in the past.
- **URL scanners and public blocklists** (urlscan.io, OpenPhish, PhishTank) filtered for the domain.
- **Dark-web and underground monitoring** through licensed threat-intelligence providers (Flashpoint,
  Recorded Future, Cyble, SpyCloud) rather than crawling Tor ourselves, which carries legal and
  operational risk.

Every new source feeds the existing DNS check and wording rules: a name *resembles* the domain and
*can send or receive email*.

**Status: in part (T31, v14 C1/C2).** Live DNS checks of every candidate, live Certificate Transparency from crt.sh
(opt-in per domain), a risk history per candidate, change events, schedules and exports are built. crt.sh may refuse
a very broad search (a three-letter brand); FailSafe then says *certificate transparency unavailable* and the DNS check
still runs. Passive DNS, newly-registered-domain feeds and URL scanners are not connected yet.

### 6. Accounts and access

- **No public registration.** This is already the case: the first start creates one admin with a
  one-time random password that must be changed, and only that admin (or a permitted role) creates
  users and assigns roles. Optional extra: a setup token printed at first start, needed for that
  first login.
- **Roles with only the pages they need.** The six default roles exist; next is a clearer split of
  what an entry-level analyst sees (Overview, Senders, triage queue) and what is hidden (Settings,
  users, integrations, automation), plus SSO (OIDC/SAML); the user table already has the fields for
  an external identity.

**Status: role split built.** The default *SOC analyst* role is now the entry-level role: it sees
Overview, Domains, Senders, Monitoring, Lookalike domains, Reports and the Hold queue (read-only), and has no administration, integration or automation permission. *Team & access* (users,
roles, activity log) appears only with `user.manage`, `role.manage`, `audit.view` or `settings.manage`;
*Team & access → Integrations* only with `integration.manage`; *Automation* only with `automation.view`.
Existing organisations lose `automation.view` from their SOC analyst role once on upgrade; an admin can
grant it back in Team & access. Not built yet: the first-start setup token and SSO (OIDC/SAML).

### 7. Quick check: repurpose instead of remove

Scanning random domains makes little sense for a company that bought the product for its own domains.
Rather than removing it, repurpose it as **supplier and partner check**: check the domains the
company's mail comes from (the senders in the RUA inventory, suppliers, banks, payroll providers). A
supplier with `p=none` can be impersonated in invoices sent to the company, which is a main
business email compromise (BEC) route. Results are saved per supplier and re-checked on a schedule,
instead of the current one-off look.

**Status: built.** The *Supplier & partner check* panel on the Quick check page saves supplier domains
per organisation, rates the invoice-spoofing risk (high for no enforcing DMARC policy), flags a supplier
whose protection got weaker since the last check, suggests third-party sending services found in the
latest RUA inventory, and re-checks every supplier daily from the monitor
(`FAILSAFE_SUPPLIER_INTERVAL`, seconds, default 86400). Each row shows when the next automatic check
runs. Adding, editing (label or domain) and removing suppliers need `monitor.manage`; users without it
see the list read-only. An organisation can keep up to 200 suppliers, and a manual re-check within 30 s
of the last one returns the stored result instead of querying DNS again.

### 8. Deployment and secure CI/CD

- **CI (GitHub Actions)** on every pull request: `pytest`, `ruff`, `bandit`, `pip-audit`, secret scanning
  (gitleaks), CodeQL; actions pinned to commit SHAs; minimal `GITHUB_TOKEN` permissions.
- **Branch protection** on `main`: pull request with passing checks and one review required, no force push.
- **Supply chain**: hashed, pinned requirements (`pip-compile --generate-hashes`), Dependabot, an SBOM
  (CycloneDX) per release, container image signed with cosign.
- **Deploy**: Docker image (the documented optional path) behind a TLS reverse proxy; secrets
  (`FAILSAFE_SECRET_KEY`, API keys) from the platform's secret store, never from the repository;
  OIDC from GitHub Actions to the host or cloud, so there are no long-lived deploy keys.


## Team

| Name | Role | GitHub |
|---|---|---|
| Roman Rzayev | Team Captain | [romanrzayev1111-png](https://github.com/romanrzayev1111-png) |
| Aslan Mammadzada | Software Engineer | [URLeeo](https://github.com/URLeeo) (repository owner) |
| Raul Asgerov | Team Member | [RRaul7](https://github.com/RRaul7) |
| Nuray Quliyeva | Hackathon lab challenges (extra-credit track) | [nuray-guliyeva](https://github.com/nuray-guliyeva) |
| Sevinc Haciyeva | Hackathon lab challenges (extra-credit track) | — |
| Selcan Mamedova | Team Member | — |

## License

No license is granted; all rights reserved by the team.

## Palette

![FailSafe palette](docs/brand/palette.svg)
