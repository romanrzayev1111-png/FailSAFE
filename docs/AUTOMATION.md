# Automation (SOAR)

Inbound mail that fails SPF, DKIM or DMARC is diverted into FailSafe instead of the spam folder. FailSafe
opens a **case**, analyses each part of the message, scores it, and decides: **phishing → block and keep as
evidence**, **false positive → release to the inbox**, **unsure → human review**. Every decision lands in the
audit log and in the statistics used by reports.

The shared types are specified in [`AUTOMATION_CONTRACT.md`](AUTOMATION_CONTRACT.md).

```
 quarantine mailbox (IMAPS) ─┐
 .eml upload / demo ─────────┼─► intake ─► case ─► playbook: parse ─► analysers in parallel ─► score ─► decide ─► act
 hold-queue message ─────────┘                                         header · content · AI                     shadow: log only
                                                                        sender domain · attachment · URL (Pair B)   live: block / release / review
```

## Sidebar

Since v14 A6 the sidebar group is called **Automation** and has three pages. Every check is a node of the workflow.

| Tab | Route | Permission | Task |
|---|---|---|---|
| Workflow map | `/automation/workflow[?case=N]` | `automation.view` (edit and test run: `automation.manage`) | T15, v14 A4 |
| Cases | `/automation/cases` (also mailbox connection, settings, AI analyst settings) | `automation.view` | T11, v14 A1 |
| Reports | `/automation/reports[/N]` (also the shadow-mode evaluation) | `automation.view` (export: `report.export`) | v14 A5 |

Retired pages (v14 A6) redirect to the workflow map, so old bookmarks keep working: `/automation/analyse/{header,
content,sender_domain,attachment,url,sandbox}` (now the Header, Content, Sender domain, Attachment static, URL check
and Dynamic analysis nodes), `/automation/playbooks` (steps on the map, scoring rules in the playbook document,
AI settings on Cases, evaluation on Reports) and the planned pages `/planned/{email-analysis,inbox-triage,attachments,
automation}`. The analysis APIs `POST /api/automation/analyse/{slug}` stay for scripts (`analysis.submit`).

## Intake (T11), `app/automation/intake.py`

- **Only failing mail.** `intake_decision()` accepts a message when the gateway's topmost
  `Authentication-Results` shows SPF, DKIM or DMARC `fail`/`softfail`/`permerror`, and the recipient is in a
  verified organisation domain. Mail that passed is delivered normally and never enters Automation.
- **Storage reuses the hold queue.** The raw message is stored once, in `held_messages`, with the hold-queue
  retention. A case (`automation_cases`) points at it. A hold-queue message can be opened as a case
  ("Open as Automation case"). Once a message is a case, the hold queue sends its decisions to the case.
- **Sources.**
  1. A quarantine mailbox polled over IMAPS. The mail gateway routes failing mail to a dedicated mailbox;
     `FAILSAFE_INTAKE_IMAP_*` in the environment configures it (never the database or UI). A background task
     polls every `FAILSAFE_INTAKE_POLL_SECONDS` while the org has intake on. *Check quarantine mailbox now*
     polls on demand. Processed messages are flagged `\Seen`.
  2. **Microsoft 365** (T28, `app/automation/cloud_intake.py`): a quarantine folder in an Exchange Online mailbox,
     read through Microsoft Graph with an app registration (client credentials, application permission
     `Mail.ReadWrite`, limited to that mailbox with an application access policy). `FAILSAFE_INTAKE_GRAPH_*`.
     Processed mail is marked read; release **moves** the original message to the inbox.
  3. **Gmail** (T28): a quarantine label read through the Gmail API with an OAuth refresh token (scope
     `gmail.modify`). `FAILSAFE_INTAKE_GMAIL_*`. Processed mail is marked read; release puts the original message
     back in the inbox (adds `INBOX`, removes the quarantine label).
  4. `.eml` upload and *Load demo messages* (`fixtures/automation/*.eml`) for the demo.
  5. A hold-queue message (`POST /api/automation/cases/from-held/{id}`).

  One mailbox source at a time: IMAP, then Microsoft 365, then Gmail (the first one fully configured wins). The
  case's `source` is `imap`, `graph` or `gmail`. Only fixed Microsoft / Google endpoints are called, ids are
  checked before they go into a URL, answers are size-capped, every call has a 20 s timeout, and secrets come only
  from the environment (never stored, logged or shown). Nothing sends mail.
- **Read-only access (v14 A1, the default for every source).** With `FAILSAFE_INTAKE_READ_ONLY=1` FailSafe only
  reads the folder: it never sets `\Seen`, marks mail as read, relabels, moves or deletes anything. Each poll looks
  at mail of the last `FAILSAFE_INTAKE_LOOKBACK_DAYS` days (default 7), downloads only messages it has not taken
  before, and remembers every taken message id in `automation_mailbox_refs` (created, duplicate or rejected), so a
  message becomes a case once. A release on such a case is recorded and the analyst moves the message back by hand.
  `FAILSAFE_INTAKE_READ_ONLY=0` restores the managed behaviour described above (flag / mark read, release moves).
- **Junk folder of our own domain (the v14 live test).** A test domain with DMARC `p=quarantine` makes receivers
  put failing mail in Junk; point `FAILSAFE_INTAKE_IMAP_FOLDER` (or `_GRAPH_FOLDER` / `_GMAIL_LABEL`) at that
  folder. Mail that a receiver *rejects* under `p=reject` never reaches a mailbox: catching it needs FailSafe as
  the MX / gateway (public server, port 25, TLS), which is phase 2.
- **Duplicates.** The same bytes (SHA-256) are always one case. For mailbox sources a message with the same
  Message-ID, sender domain, recipient and subject is also a duplicate (a provider can rewrite headers); an
  analyst's upload is always a new case.
- **Connection test.** The *Mailbox connection* panel on the Cases page (`automation.manage`) shows the source,
  account, folder, access mode and last result, and *Test connection* signs in and opens the folder read-only
  without reading a message (`POST /api/automation/intake/test`, audited as `automation.mailbox_test`). Errors
  show a safe reason only, never a server answer or a credential.
- **Later option** behind the same `Mailbox` protocol (`fetch_new`, `mark_processed`, `release`, `check`): an SMTP
  relay or Postfix milter that accepts DMARC-fail mail with `250` and hands it to FailSafe.
- **Per-organisation switch**, off by default: *Take in mail that failed SPF, DKIM or DMARC*
  (`automation.manage`).

## Analysers

| Analyser | Module | What it reports |
|---|---|---|
| header | `app/automation/header.py` | SPF/DKIM/DMARC results and alignment, mailing-list reassurance, Return-Path and Reply-To mismatch, display-name impersonation (people and brand), an address in the display name, Received chain (missing, too long, backwards), Message-ID, first-time sender, sender lookalike (`lookalike_score`) |
| content | `app/automation/content.py` | urgency, payment/bank change, credential request, secrecy, brand impersonation, homoglyphs and invisible characters, hidden HTML text, language mismatch, prompt injection aimed at an AI |
| ai | `app/automation/ai.py` | one capped suggestion from the AI analyst (below) |
| sender_domain | `app/automation/sender_domain.py` (T24) | the From domain's own DMARC posture (FailSafe's audit engine), domain age, TLD risk feed and opt-in blocklists (sender reputation), an uncommon-TLD hint, resemblance to the org's domains and first-seen. Resemblance and first-seen carry 0 points here because header analysis already scores them. Parts it cannot check (offline, no DNS, not configured) are listed in one `not_checked` signal |
| attachment | `app/automation/attachment.py` (T21) | real file type (magic bytes) vs name, programs, scripts and risky file types, double extensions, ZIP archives unpacked in memory with depth/member/size limits, password-protected members, Office macros (oletools), PDF JavaScript/launch actions, imphash (pefile), YARA rules (`app/automation/rules/`), optional hash-only MalwareBazaar lookup (`FAILSAFE_MALWAREBAZAAR_KEY`); then hands each file to the sandbox. A missing optional package is `not_analysed` (the case goes to review) |
| url | `app/automation/url.py` (T23) | displayed text vs real destination (compared by organisation), lookalikes of the org's domains, punycode and mixed-script names, IP-address links, shorteners, young domains; `mailto:`/`tel:` links are skipped. Optional URLhaus lookup (`FAILSAFE_URLHAUS_KEY`) sends only scheme, host and path: never the query string, which can carry personal tokens. Never visits a link; evidence is defanged |
| sandbox | `app/automation/sandbox.py` (T22) | what the isolated CAPEv2 sandbox observed when it ran each attachment: score (critical / high / medium, with the CAPE signatures behind it), processes, defanged network contacts, dropped files. Off until `FAILSAFE_SANDBOX_URL` is set. Runs inside the attachment analyser (T21) in the playbook, waiting at most 5 s there; a slower report is checked in the background (see below). Setup: [`SANDBOX_SETUP.md`](SANDBOX_SETUP.md) |

**Slow sandbox reports (T27).** A real sandbox needs minutes per file. When a report is not ready during a case
run, the task is remembered (`automation_sandbox_pending`) and the case history says *sandbox_waiting*; the case stays
in review as before. A background job (started with the app only when a sandbox is configured; every
`FAILSAFE_SANDBOX_CHECK_SECONDS`, default 60) asks the sandbox for each waiting task. When the report is ready the
playbook runs again on the case (`trigger: sandbox.report`, actor `system:sandbox`, audited as
`automation.sandbox_report`); the file is found by its hash and not sent again. A case already closed by then only gets
a history note. A failed analysis is recorded (`sandbox_failed`); a report that has not arrived after 6 hours is given
up (`sandbox_expired`) and the case stays in review. An unreachable sandbox leaves the tasks waiting for the next check.

## AI analyst (T13), `app/automation/ai.py`

- **Off by default, per organisation.** Providers: `ollama` (local model on this host, mail stays local) and
  `anthropic` (Claude via the optional `anthropic` package; key `ANTHROPIC_API_KEY`). An external provider
  needs the organisation's explicit *approved for mail content* switch.
- **Untrusted input.** The mail goes to the model only inside a block delimited by a random nonce.
  Look-alike markers in the mail are neutralised. The system prompt says the block is data. The model gets
  **no tools** and must answer one JSON object (`verdict`, `confidence`, `explanation`, `evidence`). Any
  other output is rejected and the analyser reports "not analysed". Evidence that does not appear in the
  mail is dropped.
- **Capped weight.** The result is one signal worth at most ±15 points. Scoring rules R3 and R6 stop the
  AI from blocking or releasing on its own. The prompt-injection fixture stays blocked even when the model
  obeys the injected text (tested).
- **Privacy and cost.** Optional PII redaction (on by default), at most 8000 characters per prompt, a
  per-org daily call cap, a 25 s timeout. Only the SHA-256 of the prompt and of the answer go to the audit
  log (`automation.ai_call`).
- **Pair B:** call `AIService.assess(msg)` through the `ctx.ai` object an analyser receives. The same
  rules apply.

## AI summaries (T25), `app/automation/summary.py`

- The AI analyst turns the text findings of the **attachment, sandbox, URL and sender-domain** analysers into a short
  plain-language summary with up to three next steps for the analyst. It **only explains**: it never changes a
  score, a verdict or an action, and it is not stored as a finding.
- **Where:** the *AI summary* button in a case (`POST /api/automation/cases/{id}/summary`, `automation.run`,
  summarises the latest run) and the Attachment, URL, Sender domain and Attachment sandbox tabs. With the AI off
  it shows *AI summary: not checked*.
- **Same guard rails as the AI analyst:** off by default, approved provider only, daily limit, timeout. Only finding
  names, severities, evidence and explanations are sent (never file content, the mail body or a raw sandbox report).
  The findings are untrusted (file names and links come from the sender): they are fenced with a random marker that a
  finding cannot close, and the model must answer `{"summary", "next_steps"}` or the answer is rejected. Every call
  is audited by SHA-256 only (`automation.ai_call`), plus `automation.ai_summary` for the case button.

## Playbook engine (T14), `app/automation/playbook.py`

The playbook is a versioned JSON document (`app/automation/playbooks/default.json`), editable per
organisation through `PUT /api/automation/playbook` (`automation.manage`). Each save makes a new version.

```
trigger: case.created
steps:   parse → analyse (analysers in parallel, timeout_seconds, retries) → score (block / review thresholds) → decide → act
```

**Scoring** adds every signal's points (clamped to 0–100). The first matching rule wins:

| Rule | When | Outcome |
|---|---|---|
| R1 | a critical finding from a non-AI analyser | phishing · block |
| R2 | score ≥ block and still ≥ block without the AI | phishing · block |
| R3 | score ≥ block only because of the AI | suspicious · review |
| R4 | score ≥ review | suspicious · review |
| R5 | an analyser failed, timed out or reported "not analysed" | suspicious · review |
| R6 | below review only because of the AI | suspicious · review |
| R7 | the message passed SPF, DKIM and DMARC | clean · release |
| R8 | anything else | false positive · release |

An analyser that is not installed yet (Pair B), or the AI when it is off, is shown as *not installed* /
*not checked* and does not force review. An analyser that crashes, times out or reports `not_analysed`
always does (R5).

**Actions.**
- **Shadow mode (default):** the engine decides and logs; no action; the case waits in *Review*.
- **Live:** *block* keeps the message as evidence (retention extended to 90 days); *release* moves the
  original message back to the inbox through the mailbox API (IMAP `COPY` + delete). FailSafe never
  sends a new message; without a mailbox the release is only recorded. *Review* waits for a person.
- **Human override** is always possible (`triage.decide`) until a person closes the case. A case the engine
  closed in live mode (blocked or released) can still be changed once by a person, for example to undo a false
  block; a person's decision is final. Each decision is audited with the engine's recommendation and an
  `override` flag; changing an engine decision also records `overrides_engine` and adds the engine's decision to
  the case history. Blocking a message the engine already released cannot pull it back: the outcome says so.
- **Shadow-mode evaluation**: the Reports page compares engine and human decisions. A false positive
  is mail the engine would block that a person released. A false negative is mail the engine would
  release that a person blocked. Switch shadow mode off only when both rates are acceptable.

## Workflow engine (v14 A2), `app/automation/workflow.py`

Cases now run through a **workflow**: an n8n-style graph stored as versioned JSON
(`app/automation/workflows/default.json`, or the organisation's own saved version).

```
nodes  [{id, type, config, position}]      edges  [{from, to, branch?}]   branch = "yes" | "no" (only out of an IF node)
```

- **Node types** are a registry: `trigger` (New case), `parse`, the analysers `header`, `content`, `url`, `attachment`,
  `sender_domain`, `ai`, `if` and `verdict`. A3 adds VirusTotal, dynamic analysis, IOC extraction and DeepSeek with
  `register_node_type()`.
- **IF** compares one value with `==, !=, >, >=, <, <=, contains, exists, not_exists`. The value is `message.<key>`
  (`attachment_count`, `url_count`, `auth_failed`, `from_domain`, `has_reply_to`, `size`, `parse_error`) or an earlier
  node's output, e.g. `header.points`, `url.signals` (list of finding names), `<node>.status`.
- **Executor:** topological order; nodes whose inputs are ready run in parallel; each analyser node has a timeout and
  retries (node `config`, else `settings`). A node runs when at least one incoming edge is active, otherwise it is
  *skipped* (the path not taken). Every step is stored when it starts and when it ends (`automation_run_steps`), so the
  map can show a run live: `GET /api/automation/cases/{id}/steps`.
- **Verdict:** the verdict node scores the findings with the rules R1-R8 and maps them to **TP** (phishing), **FP**
  (false positive / clean) or **REVIEW** (suspicious), with score, rule and explanation. **Fail-closed:** a failed or
  timed-out node, or an IF that cannot be evaluated (it then follows its NO side), adds a "not analysed" finding, so the
  case cannot become FP (R5); a run that never reaches a verdict is REVIEW (rule W1). The AI can never decide alone.
- **Shadow mode stays:** the engine decides and logs; no mailbox action; a person confirms.
- **Validation** before a save: one trigger, at least one verdict, known node types, IF nodes with one YES and one NO
  edge, no loops, every node reachable, every path ends in a verdict.
- **Versions:** `PUT /api/automation/workflow` (`automation.manage`) saves a new version; `DELETE` goes back to the default
  as a new version; `GET` (`automation.view`) returns the active workflow, the versions and the node types. Audited as
  `automation.workflow_saved` / `automation.workflow_reset`. Until an organisation saves a workflow, the default
  workflow uses the thresholds, timeout and retries of its playbook (its page was retired in A6).
- The default workflow gives the same verdict and score as the playbook engine on all shared fixtures (tested).

### Node pack (v14 A3)

Plug-in node types register themselves with `workflow.register_node_type()` (loaded by `workflow.load_plugins()`).
Each one is off until its key is set in the environment, always off in offline mode, has a timeout on every call and a
cap on calls per step, and reports "not checked" (0 points, never safe) when it is off. A lookup that fails is
"not analysed", so the case cannot become FP. Every external call is audited as `automation.external_call` with the
node, service, indicator type and result: never the indicator's content, the file or the key.

| Node | Module | Key | What it does |
|---|---|---|---|
| `virustotal` (config `lookup`: hash / url / domain) | `app/automation/virustotal.py` | `FAILSAFE_VIRUSTOTAL_API_KEY` | Reputation lookups only, never an upload. Links without their query string; our own domains are skipped. At most 4 lookups per step, 10 s each. 5+ engines = critical (blocks, R1), 1-4 = high. |
| `hybrid_analysis` | `app/automation/hybrid_analysis.py` | `FAILSAFE_HYBRID_ANALYSIS_API_KEY` | Dynamic analysis: existing sandbox reports looked up by SHA-256. Files are never submitted (free tiers can make them public). No report = "not checked". |
| `ioc` | `app/automation/ioc.py` | none | Collects sender/Return-Path/Reply-To addresses, domains, links (no query string), public IPs from Received, attachment hashes; deduplicated and defanged, with any reputation an earlier node found. No points, no calls. Used by the case report (A5). |
| `ai` with provider `deepseek` | `app/automation/ai.py` (`DeepSeekProvider`) | `FAILSAFE_DEEPSEEK_API_KEY` | DeepSeek chat API at its fixed endpoint, JSON mode, no tools. External: the organisation must approve mail content (`ai_approved`). Same injection defence, schema check, daily cap and capped weight as the other providers: it can never decide TP/FP alone (the prompt-injection fixture stays TP even when the model obeys the injection). |

The default workflow now uses them: IF the mail has links → VirusTotal URL lookup; IF it has attachments → static
attachment check → VirusTotal hash lookup → IF VirusTotal flags it, straight to IOC extract, otherwise dynamic analysis
→ IOC extract; then the AI analyst and the verdict. Without keys the result is the same as before.

## Workflow map (v14 A4, replaces the T15 pipeline view)

`/automation/workflow` draws the organisation's workflow as a real graph (SVG, no library, works offline): every
node at its saved position, every connection, IF branches labelled YES / NO. The version list shows every saved
version (`GET /api/automation/workflow?version=N`).

- **A case run** (`?case=N[&run=M]`): node colours by step status (ran, running, failed / timed out, not checked,
  skipped), the path the run took drawn bold, the version the run used, and the verdict TP / FP / REVIEW with score,
  rule, explanation and what the engine did (in shadow mode: "would block; no action taken"). While a run is
  still going the map reloads its steps every 2 seconds (`/api/automation/cases/{id}/steps`). Clicking a node
  shows its settings, its input (the nodes before it and what they did), its result, its findings and its output.
- **Edit mode** (`automation.manage`): *+ Add node* lists the node registry (analysers, lookups and enrichment,
  IF, verdict; types not installed on this server are disabled); *Connect to…* (IF nodes: *Connect YES / NO to…*)
  then click the target; drag nodes to move them; configure a node (IF: value, operator, compare with;
  VirusTotal: hash / URL / domain; analysers: timeout and retries); remove connections or nodes. *Save as new
  version* sends the draft to `PUT /api/automation/workflow`, which validates it (one trigger, a verdict, no
  loops, no dead ends, YES and NO on every IF) and stores it as the next version: **the next case runs it**.
  *Reset to default* saves the default as a new version; older versions stay.
- **Test run** (`POST /api/automation/workflow/test-run {fixture, workflow?}`, `automation.manage`): runs the saved
  workflow, or the unsaved draft, on one bundled synthetic message from `fixtures/automation/`. Offline: no
  external lookup, no AI call, no sandbox submission; no case is opened and nothing is stored except the audit
  entry `automation.workflow_test_run`. Only the listed fixture names are accepted.

## Case reports (v14 A5), `app/automation/report.py`

Every case has a report, built from the case, its latest workflow run and the analyst's decision:
summary (TP / FP / REVIEW, verdict, score, rule, why, what the engine did), recommended actions for the outcome
and the evidence, the IOC table (type, value **defanged**, where it was found, reputation from VirusTotal or sandbox
reports, or *not checked*), the timeline of the run (every node, result, branch, start, duration, points), the findings
of every node with evidence and explanation, and the decision with its note. When the workflow had no IOC node (or
the run is older) the indicators are collected from the stored message.

- **Case reports page** `/automation/reports` (`automation.view`): every case with its verdict, score and decision;
  filters: verdict (TP, FP, REVIEW, not analysed), received from / until, sender domain (subdomains included).
  `GET /api/automation/reports?outcome=&since=&until=&domain=` returns the same list.
- **One report** `/automation/reports/{id}` (`automation.view`), or `GET /api/automation/cases/{id}/report`.
- **Export** `GET /api/automation/cases/{id}/report?format=pdf|json` needs `automation.view` and `report.export`,
  is audited as `automation.report_export` (format, outcome, number of IOCs). The JSON keeps the raw indicator
  next to the defanged one for tools; the page and the PDF show only defanged values (no clickable link).

## Statistics for reports (Pair C)

`GET /api/automation/stats?since=YYYY-MM-DD` (`automation.view`), or `db.automation_case_stats(org_id, since)`:
totals, blocked / released / in review / open, engine block/review/release counts, human-decided,
agreements, false positives / negatives and their rates.

## API summary

| Method | Route | Permission |
|---|---|---|
| GET | `/api/automation/cases?status=open\|all\|<status>` | automation.view |
| GET | `/api/automation/cases/{id}` · `/runs` | automation.view |
| POST | `/api/automation/cases/ingest` (multipart `file`) · `/demo` · `/from-held/{held_id}` | automation.run |
| POST | `/api/automation/cases/{id}/assign` `{user_id}` · `/run` · `/summary` (T25) | automation.run |
| POST | `/api/automation/cases/{id}/decide` `{decision: block\|release\|review, note}` | triage.decide |
| POST | `/api/automation/intake/poll` · `/api/automation/run` | automation.run |
| POST | `/api/automation/intake/test` (connection test, reads no message) | automation.manage |
| GET | `/api/automation/workflow[?version=N]` | automation.view |
| GET | `/api/automation/reports` · `/api/automation/cases/{id}/report` | automation.view |
| GET | `/api/automation/cases/{id}/report?format=pdf\|json` | automation.view + report.export |
| PUT / DELETE | `/api/automation/workflow` · POST `/api/automation/workflow/test-run` `{fixture, workflow?}` | automation.manage |
| POST | `/api/automation/analyse/{header\|content\|sender_domain\|url\|attachment}` (JSON `{text}` or multipart `file`) | analysis.submit |
| POST | `/api/automation/analyse/sandbox` (multipart `file`: any file, or an .eml) | analysis.submit + sandbox.submit |
| GET / PUT | `/api/automation/settings` | automation.view / automation.manage |
| GET / PUT / DELETE | `/api/automation/playbook` | automation.view / automation.manage |
| GET | `/api/automation/stats` | automation.view |

Every route is org-scoped: another organisation's case id returns 404.

## Default role permissions

| Role | view | run | manage | triage.decide | analysis.submit | sandbox.submit |
|---|---|---|---|---|---|---|
| Org owner | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Security engineer | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| SOC admin | ✓ | | | | | |
| Read-only auditor | ✓ | | | | | |
| SOC analyst, System admin | | | | | | |

The SOC analyst role was deliberately limited to working pages (no automation) in an earlier change.
An admin can grant `automation.view`, `triage.decide` and `analysis.submit` to it, or to a custom role.
`sandbox.submit` (T22) sends attachments to the isolated sandbox; each file sent is audit-logged as `sandbox.submit` with its SHA-256 only.
