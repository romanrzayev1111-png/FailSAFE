# Automated QA: Automation (SOAR) T10–T15 and T24

Date: 2026-12-03 · Tester: automated QA run by the coding agent for Aslan.

**Run 1:** branch `aslan/T24-sender-domain-review` at `c2a38a3` (T10–T15, the team docs, `main` and T24). Nothing
was changed in run 1. It found 3 bugs (section 3). **Then, at Aslan's request:** the bugs were fixed with regression
tests (commits `e0b8594`, `8847968`), PRs #1–#9 were merged into `main`, and **run 2** repeated the whole QA on
`main` at `5210e98`. The tables below show run 2. Run 1 results are kept in section 3. The app ran only against an isolated demo database
(`demo-8777.db`, port 8777, offline mode, created by `scripts\demo.ps1 -Port 8777 -ResetAuth`). Only the synthetic
`fixtures/automation/*.eml` messages were used. No real mailbox was contacted and no mail was sent.

## 1. Summary

| | Count |
|---|---|
| Checks executed and recorded (run 2, `main`) | **221** |
| PASS | **217** |
| FAIL | **1** (OBS-01: a documentation/test-data mismatch, not a code defect) |
| BLOCKED / not testable | **3** (real IMAP mailbox, real AI model, Pair B analysers not built yet) |
| Critical issues | **0** |
| Confirmed vulnerabilities | **0** |
| Run 1 (before fixes) | 207 PASS · 11 FAIL (3 bugs + OBS-01) · 3 BLOCKED |
| HTTP 500 responses | **0** (about 690 requests in run 1, 498 in run 2) |
| JavaScript console errors | **0** |

Plus the full pytest suite on every branch (section 5): every branch passes (table in section 5); the new `main` passes **637** tests.

**Result: merged and verified.** All security controls held in both runs: authentication, CSRF, the permission
matrix, cross-organisation isolation, shadow mode, duplicate prevention, closed-case protection, never "safe" for
unchecked parts, and no credentials in code. The 3 bugs from run 1 are fixed. On `main`, all 9 demo messages now give
exactly the scores and actions documented in the manual test guide (§6.1).

## 2. Environment and method

| Item | Value |
|---|---|
| OS / Python | Windows 11, Python 3.14.0 (`.venv`) |
| Packages used | pytest 9.2.0, ruff 0.17.6, bandit 1.9.4, pip-audit 2.10.1, httpx 0.29.0, websockets 17.4 (all already installed) |
| Browser | Google Chrome (installed), headless, driven through the Chrome DevTools protocol by a small script |
| Playwright | **not installed**. Nothing was installed: the browser checks used Chrome + DevTools protocol instead (no new dependency) |
| App | `scripts\demo.ps1 -Port 8777 -ResetAuth` → isolated `demo-8777.db`, `FAILSAFE_OFFLINE=1`; `failsafe.db` and `demo.db` untouched |
| Accounts | the 6 Demo Org role accounts printed by the demo script (random per run, not recorded here) + the Contoso Sandbox Org owner (password set at random in `demo-8777.db` only, for IDOR tests) |
| QA scripts | kept outside the repo (session scratchpad): API scenarios (httpx), browser scenarios (Chrome DevTools protocol), result merger |
| Screenshots | `reports/qa-screenshots/` (24 PNG files, not committed) |

Git state at the start: branch `aslan/T24-sender-domain-review`, clean, equal to `origin`. The other branches were
tested in temporary detached worktrees outside the repo folder. The QA screenshots in `reports/qa-screenshots/` are
local evidence and are not committed (git ignores nothing there, it is simply left untracked). The README
screenshots in `docs/screenshots/automation-*.png` were retaken from `main` after the merge.

**Corrections made during the run (honest record).** Some first results were wrong because of the QA scripts, not
the app. They were re-run correctly, and only the corrected result is counted:
- CSRF-02 used POST on a PUT-only route (405) → re-run as CSRF-02b.
- AUD-01 used a wrong audit path (`/api/audit`) → re-run on `/api/org/audit` as AUD-01b.
- HDR-01 expected *first-time sender* in Demo Org, where that sender had already written → re-run in a clean org (HDR-01b).
- CNT-02 expected AI status "not_checked", but the contract puts it in a `not_checked` *signal* → CNT-02b.
- LIVE-02 asserted nothing → LIVE-02b. PBK-07 asserted nothing → covered by DEC-09.
- First browser pass: the checker counted Chrome's own "Failed to load resource: 403" log line as a JavaScript error
  on the pages a role may not open (19 false failures) → re-run with a corrected checker (UI2-*); all pass.

## 3. Bugs found in run 1 (all fixed before the merge)

| Bug | Fix | Regression test | Verified in run 2 |
|---|---|---|---|
| BUG-01 | `content.py`: brand words inside addresses, links and dotted names no longer count; generic labels (`example`, `mail`, …) are never a brand | `test_brand_word_only_inside_domains_links_or_generic_words_is_not_impersonation` | PB-* all match §6.1 (31 release, 63/65/66 review, 88/99/100 block, 30 release); LIVE-01 passes |
| BUG-02 | `content.py`: own-domain check uses `d == o or d.endswith("." + o)`, like the other analysers | `test_sender_domain_that_only_ends_like_ours_is_not_our_domain` | CNT-06: `notnorthwind.example` → `brand_impersonation` +10 |
| BUG-03 | `playbook.py`: a switched-off AI adds a `not_checked` finding (0 points); the case dialog shows readable analyser names ("AI analyst", "Sender domain") | assertion added to `test_default_playbook_on_fixtures` | UI2-CASE-AI: "AI Analyst · not checked · the AI analyst is off for this organisation" |

The original findings follow, as recorded in run 1.

### BUG-01 · Medium · Generic brand words cause a false "brand impersonation" (+10) on almost every message
- **Where:** `app/main.py:3624` (`_analysis_context`: every verified domain's first label becomes a "brand name") and
  `app/automation/content.py:117` (the brand word is matched anywhere in the text, including inside domain names
  and URLs).
- **Reproduce:** run `scripts\demo.ps1`. The demo script registers `example.com`, `google.com`, `github.com` and
  others as Demo Org domains. Turn on intake and click *Load demo messages*.
- **Expected (report §6.1):** Fabrikam newsletter ≈31 → release; Delivery schedule ≈30 → release; Urgent wire ≈63,
  Invoice FAB-7731 ≈65 and Invoice archive ≈66 → review.
- **Actual:** every one of them gets `brand_impersonation` +10 with the evidence `"example" from fabrikam.example`.
  The word "example" comes from `example.com` and matches the `.example` in sender domains and links. Results: 41
  and 40 (review, not release), and 73, 75 and 76 (**block**, not review). In live mode the false positive "Delivery
  schedule" stays in review instead of being released (LIVE-01).
- **Impact:** wrong verdicts in the demo and manual-test environment. In production, any organisation whose domain
  label is a common word, or appears inside link text, gets extra false positives. It does not weaken any security
  control: it only adds points.
- **Tests affected:** PB-Fabrikam, PB-Urgent, PB-Invoice FAB, PB-Delivery, PB-Invoice archive, AI-05, LIVE-01.
- **Possible fix (for later, needs your approval):** take brand words only from the organisation name, or from
  domains the org really owns (not `seeded_demo`). Match whole words in the visible text, not inside domains or URLs.
  Ignore generic words such as `example`, `mail`, `google`.

### BUG-02 · Medium · Content analyser treats look-alike suffix domains as "our own" domain
- **Where:** `app/automation/content.py:115`: `msg.from_domain.endswith(d)` has no dot boundary. The other modules do
  it correctly: `header.py:45`, `sender_domain.py:55` and `contract.py:619` use `d == o or d.endswith("." + o)`.
- **Reproduce:** Content analysis tab, paste `From: Northwind Billing <billing@notnorthwind.example>`, a blank line,
  then `Northwind invoice attached, please pay today.` → Analyse.
- **Expected:** `brand_impersonation` (+10), because `notnorthwind.example` is not one of our domains.
- **Actual:** no brand finding. `notnorthwind.example` "ends with" `northwind.example`, so it is treated as our own
  domain. The control `northwind-billing.example` does get the +10 (CNT-07).
- **Impact:** a detection gap of 10 points for any sender domain that ends with an org domain. Header analysis still
  flags the same message (`sender_lookalike` +23, display-name impersonation +30), so the case is not missed.
- **Possible fix:** use the same `d == o or d.endswith("." + o)` check as the other analysers.

### BUG-03 · Low · With the AI switched off, the case view shows no "AI analyst: not checked" row
- **Where:** `app/automation/playbook.py` (the AI node becomes `skipped` with no signal) and
  `app/templates/automation_cases.html` (it lists only analysers that have signals).
- **Reproduce:** AI off (the default) → open any case → *Findings by analyser*.
- **Expected (report §6.1):** the *AI analyst* row says **not checked**.
- **Actual:** Header, Content and Sender domain blocks are shown, but no AI row (screenshots
  `UI2-CASE-AI.png`, `UI2-CASE-AI-bottom.png`). The API reports the AI node as `skipped`, error "AI analyst is off for
  this organisation". The standalone Content tab does show "AI analyst: off" and a `not_checked` finding.
- **Impact:** UI and documentation inconsistency only. The switched-off AI adds 0 points and is never shown as safe.

### OBS-01 · Low · Documented expectation for `github.com` does not match the demo data (test data, not code)
- Report §10 expects "Protected (−5) plus *not checked* for domain age and blocklists". In the demo DB, `github.com`
  is one of the Demo Org's own verified domains (the demo script seeds it), so T24 shows `own_domain` + `posture_protected` −5.
  Both are correct for that data. With a domain the org does not own (`fabrikam.example`), the *not checked* finding
  appears as documented (SD-02 PASS). Fix: update the manual test guide, or test with a domain the org does not own.

## 4. Informational observations (not vulnerabilities)

- **OBS-02:** The REST API does not check the `Origin` header. A request with a foreign Origin **and a valid CSRF token**
  is accepted. That is fine: the token comes only from the session page, and cookies are `SameSite=Strict`. Without the
  token every write is refused (CSRF-01, CSRF-02b).
- **OBS-03:** The session cookie has no `Secure` flag. Expected on the plain-HTTP loopback demo. Behind HTTPS in
  production, confirm the deployment sets it (docs/DEPLOYMENT.md).
- **OBS-04:** In live mode, a case the engine closes (blocked or released) can no longer be changed by a person
  ("already closed"). This matches `docs/AUTOMATION.md:111` ("until the case is closed"). Operationally, though, a
  false block in live mode cannot be undone from the UI. Worth a team decision before switching any org to live.
- **OBS-05:** `ruff` reports `I001` (unsorted imports) at `app/main.py:32`. It already exists on `main`; the
  branch adds the automation imports into that same block. 7 ruff errors in the whole repo, the same as on `main`.
- **OBS-06:** bandit: 13 findings, all identical to `main` (B608 in `db.py`, B110, B105, B704). 0 new.
- **OBS-07:** The T24 report's note on double weight still applies (`enforced_domain_failed` +15 overlaps
  header DMARC fail +15). No change found; it needs a team decision during shadow-mode evaluation.
- **OBS-08:** The case dialog shows the analyser heading as "Sender_domain" (raw slug). Cosmetic.

## 5. All branches: full test suite

Each branch was checked out in a temporary detached worktree and ran `python -m pytest -q` with the project's venv.

| Branch / PR | Commit | Result |
|---|---|---|
| `aslan/T10-analyser-contract-v2` (#1) | `6e58793` | 487 passed |
| `roman/T11-intake-cases` (#2) | `a85903c` | 508 passed |
| `roman/T12-header-analysis` (#3) | `f980633` | 529 passed |
| `aslan/T13-content-ai` (#4) | `ae2e4af` | 563 passed |
| `aslan/T14-playbooks` (#5) | `0f5af9b` | 606 passed |
| `roman/T15-workflow-map` (#6) | `2dfd2fb` | 608 passed |
| `aslan/team-workflow-docs` (#7), before the fixes | `09b8c18` | 615 passed |
| `aslan/team-workflow-docs` (#7), with the fixes | `8847968` | 617 passed |
| `nuray/T24-sender-domain` (#8), Nuray's original commit | `7d714ce` | 625 passed |
| `aslan/T24-sender-domain-review` (#9), before the fixes | `c2a38a3` | 635 passed |
| `aslan/T24-sender-domain-review` (#9), with the fixes and new `main` | `f4880b2` | 637 passed |
| `nuray/T22-attachment-dynamic` (#10, not reviewed, not merged) | `8d8ae50` | 654 passed |
| old `main` | `f869b1c` | 448 passed |
| **new `main` after merging #1–#9** | `5210e98` | **637 passed** |

## 6. Results per test

Severity is given for failed checks only. "Ref" links a failure to section 3. Evidence: "API" = scripted HTTP
check against the demo server; "browser" = headless Chrome; PNG paths are in `reports/qa-screenshots/`.

Coverage map (what each prefix verifies):
AUTH login and unauthenticated access · CSRF / COOKIE / SEC-HDR · PERM role matrix (pages, sidebar, APIs) ·
INT intake and the intake-off default · PB engine result per demo message · DUP duplicate prevention · SHADOW shadow
mode · EML upload validation · CASE / ASSIGN / DEC / RUN case work, decisions, closed cases · HDR header analysis ·
CNT content analysis and prompt injection · SD sender domain (T24) · PBK playbooks R1–R8, thresholds, versions ·
AI AI off / unreachable / approval rule · SET settings validation · WF workflow map · HQ hold-queue link · LIVE live
mode · IDOR cross-organisation isolation · AUD audit log · NAV / SRV broken links and HTTP 500 · STAT static checks ·
UI / UI2 browser scenarios for all 13 requested flows.

| ID | Feature | Expected | Actual | Result | Severity | Ref | Evidence |
|---|---|---|---|---|---|---|---|
| AUTH-L-owner | Login | 303 redirect after valid login | 303 -> / | PASS |  |  | API login |
| AUTH-L-engineer | Login | 303 redirect after valid login | 303 -> / | PASS |  |  | API login |
| AUTH-L-socadmin | Login | 303 redirect after valid login | 303 -> / | PASS |  |  | API login |
| AUTH-L-auditor | Login | 303 redirect after valid login | 303 -> / | PASS |  |  | API login |
| AUTH-L-analyst | Login | 303 redirect after valid login | 303 -> / | PASS |  |  | API login |
| AUTH-L-sysadmin | Login | 303 redirect after valid login | 303 -> / | PASS |  |  | API login |
| AUTH-L-contoso | Login | 303 redirect after valid login | 303 -> / | PASS |  |  | API login |
| AUTH-01 | Unauthenticated page | redirect to /login | 303 /login?next=/automation/cases | PASS |  |  | API log |
| AUTH-02 | Unauthenticated write APIs | 401 on every write endpoint | all 401 | PASS |  |  | API log |
| AUTH-03 | Unauthenticated read APIs | 401 on every read endpoint | all 401 | PASS |  |  | API log |
| CSRF-01 | CSRF on automation writes | 403 without / with wrong X-CSRF-Token | all 403 | PASS |  |  | API log |
| SEC-HDR | Security headers on Cases | CSP, X-Frame-Options, nosniff, Referrer-Policy present | {'content-security-policy': True, 'x-frame-options': True, 'x-content-type-options': True, 'referrer-policy': True} | PASS |  |  | API log |
| PERM-P-owner | Page access (owner) | {"cases": true, "playbooks": true, "workflow": true, "header": true, "content": true, "sender_domain": true} | {'cases': True, 'playbooks': True, 'workflow': True, 'header': True, 'content': True, 'sender_domain': True} | PASS |  |  | API log |
| PERM-N-owner | Sidebar Automation group (owner) | visible=True | visible=True | PASS |  |  | API log |
| PERM-A-owner | API access (owner) | {"cases_list": true, "settings_put": true, "analyse": true, "decide": true, "playbook_put": true, "assignees": true} | {'cases_list': True, 'settings_put': True, 'analyse': True, 'decide': True, 'playbook_put': True, 'assignees': True} | PASS |  |  | API log |
| PERM-P-engineer | Page access (engineer) | {"cases": true, "playbooks": true, "workflow": true, "header": true, "content": true, "sender_domain": true} | {'cases': True, 'playbooks': True, 'workflow': True, 'header': True, 'content': True, 'sender_domain': True} | PASS |  |  | API log |
| PERM-N-engineer | Sidebar Automation group (engineer) | visible=True | visible=True | PASS |  |  | API log |
| PERM-A-engineer | API access (engineer) | {"cases_list": true, "settings_put": true, "analyse": true, "decide": true, "playbook_put": true, "assignees": true} | {'cases_list': True, 'settings_put': True, 'analyse': True, 'decide': True, 'playbook_put': True, 'assignees': True} | PASS |  |  | API log |
| PERM-P-socadmin | Page access (socadmin) | {"cases": true, "playbooks": true, "workflow": true, "header": false, "content": false, "sender_domain": false} | {'cases': True, 'playbooks': True, 'workflow': True, 'header': False, 'content': False, 'sender_domain': False} | PASS |  |  | API log |
| PERM-N-socadmin | Sidebar Automation group (socadmin) | visible=True | visible=True | PASS |  |  | API log |
| PERM-A-socadmin | API access (socadmin) | {"cases_list": true, "settings_put": false, "analyse": false, "decide": false, "playbook_put": false, "assignees": false} | {'cases_list': True, 'settings_put': False, 'analyse': False, 'decide': False, 'playbook_put': False, 'assignees': False} | PASS |  |  | API log |
| PERM-P-auditor | Page access (auditor) | {"cases": true, "playbooks": true, "workflow": true, "header": false, "content": false, "sender_domain": false} | {'cases': True, 'playbooks': True, 'workflow': True, 'header': False, 'content': False, 'sender_domain': False} | PASS |  |  | API log |
| PERM-N-auditor | Sidebar Automation group (auditor) | visible=True | visible=True | PASS |  |  | API log |
| PERM-A-auditor | API access (auditor) | {"cases_list": true, "settings_put": false, "analyse": false, "decide": false, "playbook_put": false, "assignees": false} | {'cases_list': True, 'settings_put': False, 'analyse': False, 'decide': False, 'playbook_put': False, 'assignees': False} | PASS |  |  | API log |
| PERM-P-analyst | Page access (analyst) | {"cases": false, "playbooks": false, "workflow": false, "header": false, "content": false, "sender_domain": false} | {'cases': False, 'playbooks': False, 'workflow': False, 'header': False, 'content': False, 'sender_domain': False} | PASS |  |  | API log |
| PERM-N-analyst | Sidebar Automation group (analyst) | visible=False | visible=False | PASS |  |  | API log |
| PERM-A-analyst | API access (analyst) | {"cases_list": false, "settings_put": false, "analyse": false, "decide": false, "playbook_put": false, "assignees": false} | {'cases_list': False, 'settings_put': False, 'analyse': False, 'decide': False, 'playbook_put': False, 'assignees': False} | PASS |  |  | API log |
| PERM-P-sysadmin | Page access (sysadmin) | {"cases": false, "playbooks": false, "workflow": false, "header": false, "content": false, "sender_domain": false} | {'cases': False, 'playbooks': False, 'workflow': False, 'header': False, 'content': False, 'sender_domain': False} | PASS |  |  | API log |
| PERM-N-sysadmin | Sidebar Automation group (sysadmin) | visible=False | visible=False | PASS |  |  | API log |
| PERM-A-sysadmin | API access (sysadmin) | {"cases_list": false, "settings_put": false, "analyse": false, "decide": false, "playbook_put": false, "assignees": false} | {'cases_list': False, 'settings_put': False, 'analyse': False, 'decide': False, 'playbook_put': False, 'assignees': False} | PASS |  |  | API log |
| INT-01 | Intake off by default | demo load refused with 'intake is off' | 409 mail intake is off for this organisation. Turn it on in the Automation settings first. | PASS |  |  | API log |
| INT-02 | Enable intake, keep shadow mode | intake_enabled=true, shadow_mode=true | {'intake_enabled': True, 'shadow_mode': True} | PASS |  |  | API log |
| INT-03 | Load demo messages | 9 cases opened | 200 created=9 | PASS |  |  | API log |
| PB-Fabrikam_partn | Engine result: Fabrikam partner newsletter - November | false_positive / release / status review (shadow) | ('false_positive', 'release', 31, 'review') | PASS |  | BUG-01 fixed | API log |
| PB-Urgent_wire_tr | Engine result: Urgent wire transfer today | suspicious / review / status review (shadow) | ('suspicious', 'review', 63, 'review') | PASS |  | BUG-01 fixed | API log |
| PB-Invoice_FAB-77 | Engine result: Invoice FAB-7731 payment details | suspicious / review / status review (shadow) | ('suspicious', 'review', 65, 'review') | PASS |  | BUG-01 fixed | API log |
| PB-Updated_holida | Engine result: Updated holiday policy | suspicious / review / status review (shadow) | ('suspicious', 'review', 53, 'review') | PASS |  |  | API log |
| PB-Your_password_ | Engine result: Your password expires today | phishing / block / status review (shadow) | ('phishing', 'block', 100, 'review') | PASS |  |  | API log |
| PB-Delivery_sched | Engine result: Delivery schedule for next week | false_positive / release / status review (shadow) | ('false_positive', 'release', 30, 'review') | PASS |  | BUG-01 fixed | API log |
| PB-Invoice_archiv | Engine result: Invoice archive - password inside | suspicious / review / status review (shadow) | ('suspicious', 'review', 66, 'review') | PASS |  | BUG-01 fixed | API log |
| PB-Action_require | Engine result: Action required: review your document | phishing / block / status review (shadow) | ('phishing', 'block', 88, 'review') | PASS |  |  | API log |
| PB-Payment_confir | Engine result: Payment confirmation needed | phishing / block / status review (shadow) | ('phishing', 'block', 99, 'review') | PASS |  |  | API log |
| DUP-01 | Duplicate intake | every row duplicate, no new case | created=0 statuses=['duplicate'] cases 9->9 | PASS |  |  | API log |
| DUP-02 | Duplicate via upload of a demo message | status duplicate | [{'file': 'dup.eml', 'id': 1, 'status': 'duplicate', 'error': 'this exact message already has a case'}] | PASS |  |  | API log |
| SHADOW-01 | Shadow mode takes no action | all cases stay in review; none blocked/released by the engine | none closed | PASS |  |  | API log |
| EML-01 | Upload with no file | 400 clear error | 400 choose one or more raw .eml messages | PASS |  |  | API log |
| EML-02 | Empty .eml | rejected with a reason | {'results': [{'file': 'empty.eml', 'id': None, 'status': 'rejected', 'error': 'empty message'}], 'created': 0, 'error': None} | PASS |  |  | API log |
| EML-03 | Garbage bytes | rejected with a reason, no 500 | 200 {'results': [{'file': 'junk.eml', 'id': None, 'status': 'rejected', 'error': 'no headers found; upload a raw .eml message'}], 'created': 0, 'error': None} | PASS |  |  | API log |
| EML-04 | Message that passed DMARC | rejected with a clear reason | [{'file': 'dmarc_pass.eml', 'id': None, 'status': 'rejected', 'error': 'SPF pass, DKIM pass, DMARC pass: only mail that failed SPF, DKIM or DMARC enters Automation; deliver it normally'}] | PASS |  |  | API log |
| EML-05 | Message to a domain that is not ours | rejected with a clear reason | [{'file': 'foreign.eml', 'id': None, 'status': 'rejected', 'error': 'recipient domain not-ours.example is not a verified domain in your organisation; only mail to your own domains enters Automation'}] | PASS |  |  | API log |
| EML-06 | Oversized .eml (26 MB) | rejected, no 500 | 200 {'results': [{'file': 'big.eml', 'id': None, 'status': 'rejected', 'error': 'message larger than 10 MB'}], 'created': 0, 'error': None} | PASS |  |  | API log |
| CASE-01 | Case detail and run | detail with headers/preview/events; run has header + content findings | headers=12 events=2 runs=1 | PASS |  |  | API log |
| AI-01 | AI off -> not checked | ai analyser status not_checked / not checked, never safe | "analyser": "ai", "status": "skipped", "duration_ms": 0, "attempts": 0, "findings": 0, "points": 0, "error": "AI analyst is off for this organisation", "signals": [{"analyser": "ai", "name": "not_chec | PASS |  | BUG-03 fixed | API log |
| ASSIGN-01 | Assign to engineer | 200, assigned_email set, history 'assigned' | 200 engineer@demo.failsafe.example | PASS |  |  | API log |
| ASSIGN-02 | History records assignment | 'assigned' event | ['created', 'triaged', 'assigned'] | PASS |  |  | API log |
| ASSIGN-03 | Assign to user without triage.decide | 400 | 400 this user cannot decide cases (needs triage.decide) | PASS |  |  | API log |
| ASSIGN-04 | Assign invalid input {'user_id': '1'} | 400 | 400 user_id must be a number or null | PASS |  |  | API log |
| ASSIGN-05 | Assign invalid input {'user_id': True} | 400 | 400 user_id must be a number or null | PASS |  |  | API log |
| ASSIGN-06 | Assign invalid input {'user_id': 99999} | 404 | 404 user not found in your organisation | PASS |  |  | API log |
| ASSIGN-07 | Assign invalid input [1, 2] | 400 | 400 request body must be a JSON object | PASS |  |  | API log |
| DEC-01 | Block decision | 200, status blocked, decision block | 200 blocked None | PASS |  |  | API log |
| DEC-02 | Closed case cannot be decided again | 409 'already closed' | 409 this case is already closed | PASS |  |  | API log |
| DEC-03 | Closed case, second user, same decision | 409 | 409 | PASS |  |  | API log |
| DEC-04 | Release decision | 200, status released, notice says FailSafe never sends mail, delivered=false | 200 released delivered=False notice=True | PASS |  |  | API log |
| DEC-05 | Decide invalid input {'decision': 'delete'} | 400 clear error | 400 decision must be block, release or review | PASS |  |  | API log |
| DEC-06 | Decide invalid input {'decision': 'block', 'note': 5} | 400 clear error | 400 note must be text | PASS |  |  | API log |
| DEC-07 | Decide invalid input [] | 400 clear error | 400 request body must be a JSON object | PASS |  |  | API log |
| DEC-08 | Decide unknown case | 404 | 404 | PASS |  |  | API log |
| DEC-09 | Statistics reflect decisions | blocked>=1 and released>=1 | {'total': 9, 'blocked': 1, 'released': 1, 'review': 7, 'open': 7, 'engine': {'block': 3, 'release': 2, 'review': 4}, 'human_decided': 2, 'false_positives': 0, 'false_negatives': 0, 'agreements': 2, 's | PASS |  |  | API log |
| RUN-01 | Re-run playbook on open case | 200 and one more run | 200 runs 1->2 | PASS |  |  | API log |
| RUN-02 | Re-run on a closed case does not reopen it | status stays blocked | 409 status=blocked | PASS |  |  | API log |
| HDR-02 | Header: 05 lookalike | sender_lookalike ('resembles your domain'), display-name brand, no 'phishing' | ['auth_dkim', 'auth_dmarc', 'auth_spf', 'display_name_impersonation', 'first_time_sender', 'sender_lookalike'] | PASS |  |  | API log |
| HDR-03 | Header: 03 reply-to | reply_to_mismatch | ['auth_dkim', 'auth_dmarc', 'auth_spf', 'reply_to_mismatch'] | PASS |  |  | API log |
| HDR-04 | Header invalid input {'text': ''} | 400 clear error | 400 paste the text to analyse, or upload an .eml file | PASS |  |  | API log |
| HDR-05 | Header invalid input {'text': '   '} | 400 clear error | 400 paste the text to analyse, or upload an .eml file | PASS |  |  | API log |
| HDR-06 | Header invalid input {} | 400 clear error | 400 paste the text to analyse, or upload an .eml file | PASS |  |  | API log |
| HDR-07 | Header invalid input 'x' | 400 clear error | 400 paste the text to analyse, or upload an .eml file | PASS |  |  | API log |
| HDR-08 | Analyser tabs store nothing | case count unchanged | 9->9 | PASS |  |  | API log |
| CNT-01 | Content: credential + injection text | credential_request, urgency, prompt_injection, AI not checked | ['credential_request', 'not_checked', 'prompt_injection', 'urgency'] ai=off | PASS |  |  | API log |
| CNT-03 | Content: 10 prompt injection | hidden_text and prompt_injection | ['credential_request', 'hidden_text', 'not_checked', 'prompt_injection', 'urgency'] | PASS |  |  | API log |
| CNT-04 | Content: 01 benign | no high findings | none high | PASS |  |  | API log |
| CNT-05 | Content: empty input | 400 clear error | 400 paste the text to analyse, or upload an .eml file | PASS |  |  | API log |
| SD-01 | Sender domain: github.com (report §10 expectation) | Protected (-5) plus 'not checked' for age and blocklists (offline) | {'own_domain': ('info', 0), 'posture_protected': ('info', -5)} | FAIL | Low | OBS-01 | API log |
| SD-02 | Sender domain: non-org domain offline | unchecked parts listed as not checked, never 'safe' | {'not_checked': ('info', 0), 'known_sender': ('info', 0)} status=ok | PASS |  |  | API log |
| SD-03 | Sender domain: billing@northwlnd.example | high sender_lookalike, 0 points, 'resembles', no 'phishing' | [('sender_lookalike', 'high', 0), ('not_checked', 'info', 0)] | PASS |  |  | API log |
| SD-04 | Sender domain: 'not a domain!' | 400 'enter a domain such as example.com, or an e-mail address' | 400 enter a domain such as example.com, or an e-mail address | PASS |  |  | API log |
| SD-05 | Sender domain: upload .eml | analyses the From domain | northwlnd.example | PASS |  |  | API log |
| SD-06 | Unknown analyser slug | 404 | 404 | PASS |  |  | API log |
| PBK-01 | Analyser status | header/content/ai/sender_domain installed; attachment/url not installed | {'header': True, 'content': True, 'attachment': False, 'url': False, 'sender_domain': True, 'ai': True} | PASS |  |  | API log |
| PBK-02 | Save playbook with block 60 | saved as v2 | 200 v=2 | PASS |  |  | API log |
| PBK-03 | Re-run Invoice FAB-7731 with block 60 | engine action block (score ~65), still in review (shadow) | block score=65 status=review | PASS |  |  | API log |
| PBK-04 | Invalid thresholds (block 5 < review 50) | 400 clear message | 400 thresholds must be whole numbers with 1 <= review < block <= 100 | PASS |  |  | API log |
| PBK-05 | Playbook not an object | 400 | 400 | PASS |  |  | API log |
| PBK-06 | Reset to default | v1, is_default | v=1 default=True | PASS |  |  | API log |
| AI-02 | Claude without 'approved for mail content' | refused (400) | 400 ai_provider must be off, ollama or anthropic | PASS |  |  | API log |
| AI-03 | Local model (Ollama) saves | 200 | 200 | PASS |  |  | API log |
| AI-04 | Unreachable AI never becomes safe (R5) | AI not_analysed -> engine action review, not release | action=review verdict=suspicious | PASS |  |  | API log |
| AI-05 | AI off again: FP case back to release | engine action release | release | PASS |  | BUG-01 fixed | API log |
| SET-01 | Settings invalid {'bogus': 1} | 400 | 400 unknown setting: bogus | PASS |  |  | API log |
| SET-02 | Settings invalid {'shadow_mode': 'no'} | 400 | 400 shadow_mode must be true or false | PASS |  |  | API log |
| SET-03 | Settings invalid {'ai_daily_limit': True} | 400 | 400 ai_daily_limit must be a whole number | PASS |  |  | API log |
| WF-01 | Workflow map for a case | 200 | 200 | PASS |  |  | API log |
| WF-02 | Workflow map unknown case | 404 'case not found' | 404 {"error":"case not found"} | PASS |  |  | API log |
| WF-03 | Workflow map non-numeric case | no 500 | 200 | PASS |  |  | API log |
| HQ-01 | Open hold-queue message as case | 200 with case id | 200 id=10 | PASS |  |  | API log |
| HQ-02 | Hold-queue release of a case message | 409 'decide it on the Cases page' | 409 this message is Automation case #10; decide it on the Cases page | PASS |  |  | API log |
| HQ-03 | Same held message twice | 409 duplicate | 409 this message already has a case | PASS |  |  | API log |
| LIVE-01 | Live mode decisions | phishing->blocked, false positive->released, suspicious->review | {'phish': 'blocked', 'fp': 'released', 'rev': 'review'} | PASS |  | BUG-01 fixed | API log |
| LIVE-03 | Shadow mode back on | shadow_mode true | True | PASS |  |  | API log |
| IDOR-01 | Other org sees no Demo Org cases | empty list | 0 | PASS |  |  | API log |
| IDOR-02 | Other org on Demo Org case id | 404 on detail, runs, decide, assign, run, workflow | all 404 | PASS |  |  | API log |
| IDOR-03 | Other org opens Demo Org held message | 404 | 404 | PASS |  |  | API log |
| IDOR-04 | Assign Demo case to other org's user | 404 user not found in your organisation | 404 user not found in your organisation | PASS |  |  | API log |
| IDOR-05 | Demo case untouched by other org | status still review | review | PASS |  |  | API log |
| IDOR-06 | Other org stats are its own | no cases counted | {'stats': {'total': 0, 'blocked': 0, 'released': 0, 'review': 0, 'open': 0, 'engine': {'block': 0, 'release': 0, 'review': 0}, 'human_decided': 0, 'false_positives': 0, 'false_negatives': 0, 'agreemen | PASS |  |  | API log |
| SEC-CRED-01 | No credentials in automation API responses | none | none | PASS |  |  | API log |
| SRV-500 | No HTTP 500 during the API pass | none | none | PASS |  |  | API log |
| UI-LOGIN-owner | owner login | lands on the app, sidebar has 'Automation (SOAR)' | loc=/ soar=True console=[] | PASS |  |  | browser |
| UI-owner-0 | owner: /automation/cases | loads, no console errors, no failed requests | loc=/automation/cases console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nTeam & access\nDomains\ni' | PASS |  |  | browser |
| UI-owner-hq | owner: /hold-queue | loads, no console errors, no failed requests | loc=/hold-queue console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nTeam & access\nDomains\ni' | PASS |  |  | browser |
| UI-owner-2 | owner: /automation/analyse/header | loads, no console errors, no failed requests | loc=/automation/analyse/header console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nTeam & access\nDomains\ni' | PASS |  |  | browser |
| UI-owner-3 | owner: /automation/analyse/content | loads, no console errors, no failed requests | loc=/automation/analyse/content console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nTeam & access\nDomains\ni' | PASS |  |  | browser |
| UI-owner-4 | owner: /automation/analyse/sender_domain | loads, no console errors, no failed requests | loc=/automation/analyse/sender_domain console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nTeam & access\nDomains\ni | PASS |  |  | browser |
| UI-owner-5 | owner: /automation/playbooks | loads, no console errors, no failed requests | loc=/automation/playbooks console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nTeam & access\nDomains\ni' | PASS |  |  | browser |
| UI-owner-6 | owner: /automation/workflow | loads, no console errors, no failed requests | loc=/automation/workflow console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nTeam & access\nDomains\ni' | PASS |  |  | browser |
| UI-LOGIN-engineer | engineer login | lands on the app, sidebar has 'Automation (SOAR)' | loc=/ soar=True console=[] | PASS |  |  | browser |
| UI-engineer-0 | engineer: /automation/cases | loads, no console errors, no failed requests | loc=/automation/cases console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nDomains\ninnoway.az\n13\na' | PASS |  |  | browser |
| UI-engineer-hq | engineer: /hold-queue | loads, no console errors, no failed requests | loc=/hold-queue console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nDomains\ninnoway.az\n13\na' | PASS |  |  | browser |
| UI-engineer-2 | engineer: /automation/analyse/header | loads, no console errors, no failed requests | loc=/automation/analyse/header console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nDomains\ninnoway.az\n13\na' | PASS |  |  | browser |
| UI-engineer-3 | engineer: /automation/analyse/content | loads, no console errors, no failed requests | loc=/automation/analyse/content console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nDomains\ninnoway.az\n13\na' | PASS |  |  | browser |
| UI-engineer-4 | engineer: /automation/analyse/sender_domain | loads, no console errors, no failed requests | loc=/automation/analyse/sender_domain console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nDomains\ninnoway.az\n13\n | PASS |  |  | browser |
| UI-engineer-5 | engineer: /automation/playbooks | loads, no console errors, no failed requests | loc=/automation/playbooks console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nDomains\ninnoway.az\n13\na' | PASS |  |  | browser |
| UI-engineer-6 | engineer: /automation/workflow | loads, no console errors, no failed requests | loc=/automation/workflow console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nDomains\ninnoway.az\n13\na' | PASS |  |  | browser |
| UI-LOGIN-socadmin | socadmin login | lands on the app, sidebar has 'Automation (SOAR)' | loc=/ soar=True console=[] | PASS |  |  | browser |
| UI-socadmin-0 | socadmin: /automation/cases | loads, no console errors, no failed requests | loc=/automation/cases console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nTeam & access\nDomains\ni' | PASS |  |  | browser |
| UI-socadmin-hq | socadmin: /hold-queue | loads, no console errors, no failed requests | loc=/hold-queue console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nTeam & access\nDomains\ni' | PASS |  |  | browser |
| UI-socadmin-5 | socadmin: /automation/playbooks | loads, no console errors, no failed requests | loc=/automation/playbooks console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nTeam & access\nDomains\ni' | PASS |  |  | browser |
| UI-socadmin-6 | socadmin: /automation/workflow | loads, no console errors, no failed requests | loc=/automation/workflow console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nTeam & access\nDomains\ni' | PASS |  |  | browser |
| UI-RO-socadmin | socadmin: read-only Cases page | no Add mail, no Settings, no analyser tab links | {'demo': False, 'upload': False, 'settings': False, 'toolLinks': 0} | PASS |  |  | reports/qa-screenshots/UI-RO-socadmin.png |
| UI-RO-socadmin-case | socadmin: case detail is read-only | dialog opens, no Block/Release/Re-run | {'open': True, 'block': False, 'release': False, 'rerun': False} | PASS |  |  | reports/qa-screenshots/UI-RO-socadmin-case.png |
| UI-LOGIN-auditor | auditor login | lands on the app, sidebar has 'Automation (SOAR)' | loc=/ soar=True console=[] | PASS |  |  | browser |
| UI-auditor-0 | auditor: /automation/cases | loads, no console errors, no failed requests | loc=/automation/cases console=[] net=[] snippet='4\nOverview\nDomains\n15\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nTeam & access\nDomains\ninnoway.az\n13' | PASS |  |  | browser |
| UI-auditor-hq | auditor: /hold-queue | loads, no console errors, no failed requests | loc=/hold-queue console=[] net=[] snippet='4\nOverview\nDomains\n15\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nTeam & access\nDomains\ninnoway.az\n13' | PASS |  |  | browser |
| UI-auditor-5 | auditor: /automation/playbooks | loads, no console errors, no failed requests | loc=/automation/playbooks console=[] net=[] snippet='4\nOverview\nDomains\n15\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nTeam & access\nDomains\ninnoway.az\n13' | PASS |  |  | browser |
| UI-auditor-6 | auditor: /automation/workflow | loads, no console errors, no failed requests | loc=/automation/workflow console=[] net=[] snippet='4\nOverview\nDomains\n15\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nTeam & access\nDomains\ninnoway.az\n13' | PASS |  |  | browser |
| UI-RO-auditor | auditor: read-only Cases page | no Add mail, no Settings, no analyser tab links | {'demo': False, 'upload': False, 'settings': False, 'toolLinks': 0} | PASS |  |  | reports/qa-screenshots/UI-RO-auditor.png |
| UI-RO-auditor-case | auditor: case detail is read-only | dialog opens, no Block/Release/Re-run | {'open': True, 'block': False, 'release': False, 'rerun': False} | PASS |  |  | reports/qa-screenshots/UI-RO-auditor-case.png |
| UI-NOSOAR-analyst | analyst: sidebar | no 'Automation (SOAR)' group | soar=False | PASS |  |  | browser |
| UI-NOSOAR-sysadmin | sysadmin: sidebar | no 'Automation (SOAR)' group | soar=False | PASS |  |  | browser |
| UI-CASES-01 | Cases list | rows shown, badges 'Intake on' and 'Shadow mode' | rows=9 badges=['Intake on', 'Shadow mode'] | PASS |  |  | reports/qa-screenshots/UI-CASES-01.png |
| UI-CASES-02 | Load demo messages again | reports duplicates, 0 new cases | 0 cases opened. \|  | PASS |  |  | reports/qa-screenshots/UI-CASES-02.png |
| UI-CASES-03 | Open case detail | verdict box, facts, findings by analyser, history, headers, preview, Workflow map link (the AI row is checked separately in UI2-CASE-AI) | opened=True has_header=True ai_line=['AI Analyst', 'The optional ai check was not run (the AI analyst is off for this organisation).'] console=[] | PASS |  |  | reports/qa-screenshots/UI-CASES-03-detail.png |
| UI-CASES-04 | Case shows sender domain findings (T24) | sender domain analyser listed | True | PASS |  |  | reports/qa-screenshots/UI-CASES-03-detail.png |
| UI-CASES-05 | Block via dialog | status Blocked, action buttons gone | blocked=True block_btn_visible=False | PASS |  |  | reports/qa-screenshots/UI-CASES-05.png |
| UI-CASES-06 | Filters and sidebar count | open=review count, all >= others, sidebar badge = open | {'open': 8, 'review': 8, 'blocked': 3, 'released': 2, 'all': 13} nav=8 | PASS |  |  | browser |
| UI-CASES-07 | Cases page console/network | no console errors, no failed requests | console=[] net=[] | PASS |  |  | browser |
| UI-HDR-01 | Header: 02 pasted | SPF soft-fail, DKIM none, DMARC fail | low header · auth_spf +5 · confidence 70% SPF soft-failed: the sending server is probably not allowed to send for this domain. spf=softfail low header · auth_dkim +5 · confidence 60% The message has n | PASS |  |  | reports/qa-screenshots/UI-HDR-01.png |
| UI-HDR-02 | Header: 05 upload | lookalike 'resembles', display name, no 'phishing' | low header · auth_spf +5 · confidence 70% SPF soft-failed: the sending server is probably not allowed to send for this domain. spf=softfail low header · auth_dkim +5 · confidence 60% The message has n | PASS |  |  | reports/qa-screenshots/UI-HDR-02.png |
| UI-HDR-03 | Header: 03 upload | Reply-To mismatch (freemail.example) | medium header · auth_spf +10 · confidence 90% SPF failed: the server that delivered this message is not on the sender domain's list of allowed servers. spf=fail smtp.mailfrom=fabrikam.example low head | PASS |  |  | reports/qa-screenshots/UI-HDR-03.png |
| UI-HDR-04 | Header: empty | clear error shown | paste the text to analyse, or upload an .eml file | PASS |  |  | reports/qa-screenshots/UI-HDR-04.png |
| UI-CNT-01 | Content: pasted text | credential, urgency, prompt injection, AI analyst off/not checked | +49 risk points · highest finding: high · AI analyst: off \| low content · urgency +4 · confidence 60% The message pushes you to act quickly. Pressure to hurry is a common way to stop people checking.  | PASS |  |  | reports/qa-screenshots/UI-CNT-01.png |
| UI-CNT-02 | Content: 10 upload | hidden text found | low content · urgency +4 · confidence 60% The message pushes you to act quickly. Pressure to hurry is a common way to stop people checking. "today" high content · credential_request +20 · confidence 7 | PASS |  |  | reports/qa-screenshots/UI-CNT-02.png |
| UI-CNT-03 | Content: 01 upload | no high findings | +0 risk points · AI analyst: off \| info content · no_findings +0 · confidence 100% The content check ran and found nothing to report. not checked ai · not_checked +0 · confidence 0% The optional ai ch | PASS |  | BUG-01 fixed | reports/qa-screenshots/UI-CNT-03.png |
| UI-SD-01 | Sender domain: github.com | Protected (-5) | -5 risk points \| info sender_domain · own_domain +0 · confidence 100% github.com is one of your organisation's verified domains. Header analysis checks whether this message really came from your own s | PASS |  |  | reports/qa-screenshots/UI-SD-01.png |
| UI-SD-02 | Sender domain: lookalike badge | red (coral) badge '+0 risk points · highest finding: high', 'resembles', no 'phishing' | +0 risk points · highest finding: high [badge coral] \| high sender_domain · sender_lookalike +0 · confidence 95% northwlnd.example resembles your domain northwind.example (reads as northwind.example o | PASS |  |  | reports/qa-screenshots/UI-SD-02.png |
| UI-SD-03 | Sender domain: invalid input | error 'enter a domain such as example.com, or an e-mail address' | enter a domain such as example.com, or an e-mail address | PASS |  |  | reports/qa-screenshots/UI-SD-03.png |
| UI-SD-04 | Sender domain: .eml upload | analyses the From domain (freemail.example) | info sender_domain · first_seen +0 · confidence 60% This is the first message your organisation has received from freemail.example. Its points are counted once, in header analysis. freemail.example no | PASS |  |  | reports/qa-screenshots/UI-SD-04.png |
| UI-PBK-01 | engineer: /automation/playbooks | loads, no console errors, no failed requests | loc=/automation/playbooks console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nDomains\ninnoway.az\n13\na' | PASS |  |  | browser |
| UI-PBK-02 | Playbooks content | R1-R8 rules, attachment/url 'not installed', shadow-mode evaluation, recent runs | R8=True not_installed=2 shadow=True runs=True | PASS |  |  | reports/qa-screenshots/UI-PBK-02.png |
| UI-WF-01 | engineer: /automation/workflow?case=5 | loads, no console errors, no failed requests | loc=/automation/workflow?case=5 console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nDomains\ninnoway.az\n13\na' | PASS |  |  | browser |
| UI-WF-02 | Workflow map for a case | nodes with status/ms, rule R*, 'shadow mode: would block', Sender domain node | R=True shadow_would=True sender_node=True | PASS |  |  | reports/qa-screenshots/UI-WF-02.png |
| UI-WF-03 | Workflow map (playbook view) | intake -> parse -> analysers -> score -> decide -> act | intake=True score=True act=True | PASS |  |  | reports/qa-screenshots/UI-WF-03.png |
| UI-WF-04 | Workflow unknown case | 'case not found' | {"error":"case not found"} | PASS |  |  | browser |
| UI-HQ-01 | engineer: /hold-queue | loads, no console errors, no failed requests | loc=/hold-queue console=[] net=[] snippet='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nDomains\ninnoway.az\n13\na' | PASS |  |  | browser |
| UI2-socadmin-header | socadmin: /automation/analyse/header | 403 'forbidden', no page content, no JS errors | loc=/automation/analyse/header body='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdict' js_errors=[] net=['403 /automation/analyse/header'] | PASS |  |  | browser |
| UI2-socadmin-content | socadmin: /automation/analyse/content | 403 'forbidden', no page content, no JS errors | loc=/automation/analyse/content body='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdict' js_errors=[] net=['403 /automation/analyse/content'] | PASS |  |  | browser |
| UI2-socadmin-sender_domain | socadmin: /automation/analyse/sender_domain | 403 'forbidden', no page content, no JS errors | loc=/automation/analyse/sender_domain body='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdict' js_errors=[] net=['403 /automation/analyse/sender_do | PASS |  |  | browser |
| UI2-auditor-header | auditor: /automation/analyse/header | 403 'forbidden', no page content, no JS errors | loc=/automation/analyse/header body='4\nOverview\nDomains\n15\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nTeam ' js_errors=[] net=['403 /automation/analyse/header'] | PASS |  |  | browser |
| UI2-auditor-content | auditor: /automation/analyse/content | 403 'forbidden', no page content, no JS errors | loc=/automation/analyse/content body='4\nOverview\nDomains\n15\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nTeam ' js_errors=[] net=['403 /automation/analyse/content'] | PASS |  |  | browser |
| UI2-auditor-sender_domain | auditor: /automation/analyse/sender_domain | 403 'forbidden', no page content, no JS errors | loc=/automation/analyse/sender_domain body='4\nOverview\nDomains\n15\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdicts work\nTeam ' js_errors=[] net=['403 /automation/analyse/sender_do | PASS |  |  | browser |
| UI2-analyst-0 | analyst: /automation/cases | 403 'forbidden', no page content, no JS errors | loc=/automation/cases body='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdict' js_errors=[] net=['403 /automation/cases'] | PASS |  |  | browser |
| UI2-analyst-1 | analyst: /automation/analyse/header | 403 'forbidden', no page content, no JS errors | loc=/automation/analyse/header body='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdict' js_errors=[] net=['403 /automation/analyse/header'] | PASS |  |  | browser |
| UI2-analyst-2 | analyst: /automation/analyse/content | 403 'forbidden', no page content, no JS errors | loc=/automation/analyse/content body='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdict' js_errors=[] net=['403 /automation/analyse/content'] | PASS |  |  | browser |
| UI2-analyst-3 | analyst: /automation/analyse/sender_domain | 403 'forbidden', no page content, no JS errors | loc=/automation/analyse/sender_domain body='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdict' js_errors=[] net=['403 /automation/analyse/sender_do | PASS |  |  | browser |
| UI2-analyst-4 | analyst: /automation/playbooks | 403 'forbidden', no page content, no JS errors | loc=/automation/playbooks body='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdict' js_errors=[] net=['403 /automation/playbooks'] | PASS |  |  | browser |
| UI2-analyst-5 | analyst: /automation/workflow | 403 'forbidden', no page content, no JS errors | loc=/automation/workflow body='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nHold queue\n13\nReports\nHow verdict' js_errors=[] net=['403 /automation/workflow'] | PASS |  |  | browser |
| UI2-analyst-api | analyst: API from the browser session | 403 | 403 | PASS |  |  | browser |
| UI2-sysadmin-0 | sysadmin: /automation/cases | 403 'forbidden', no page content, no JS errors | loc=/automation/cases body='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nReports\nHow verdicts work\nDomains' js_errors=[] net=['403 /api/automation/cases', '403 /automation/cases | PASS |  |  | browser |
| UI2-sysadmin-1 | sysadmin: /automation/analyse/header | 403 'forbidden', no page content, no JS errors | loc=/automation/analyse/header body='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nReports\nHow verdicts work\nDomains' js_errors=[] net=['403 /automation/analyse/header'] | PASS |  |  | browser |
| UI2-sysadmin-2 | sysadmin: /automation/analyse/content | 403 'forbidden', no page content, no JS errors | loc=/automation/analyse/content body='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nReports\nHow verdicts work\nDomains' js_errors=[] net=['403 /automation/analyse/content'] | PASS |  |  | browser |
| UI2-sysadmin-3 | sysadmin: /automation/analyse/sender_domain | 403 'forbidden', no page content, no JS errors | loc=/automation/analyse/sender_domain body='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nReports\nHow verdicts work\nDomains' js_errors=[] net=['403 /automation/analyse/sender_dom | PASS |  |  | browser |
| UI2-sysadmin-4 | sysadmin: /automation/playbooks | 403 'forbidden', no page content, no JS errors | loc=/automation/playbooks body='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nReports\nHow verdicts work\nDomains' js_errors=[] net=['403 /automation/playbooks'] | PASS |  |  | browser |
| UI2-sysadmin-5 | sysadmin: /automation/workflow | 403 'forbidden', no page content, no JS errors | loc=/automation/workflow body='4\nOverview\nDomains\n15\nQuick check\nSenders\n3\nMonitoring\n4\nReports\nHow verdicts work\nDomains' js_errors=[] net=['403 /automation/workflow'] | PASS |  |  | browser |
| UI2-sysadmin-api | sysadmin: API from the browser session | 403 | 403 | PASS |  |  | browser |
| UI2-CASE-AI | Case detail AI row with AI off | AI analyst shown as 'not checked' (never safe) | ['AI Analyst', 'The optional ai check was not run (the AI analyst is off for this organisation).', 'the AI analyst is off for this organisation'] | PASS |  | BUG-03 fixed | reports/qa-screenshots/UI2-CASE-AI.png |
| UI2-ERR-header | header: invalid input in the browser | clear error, only an expected 400, no JS errors | err='paste the text to analyse, or upload an .eml file' js_errors=[] net=['400 /api/automation/analyse/header'] | PASS |  |  | browser |
| UI2-ERR-content | content: invalid input in the browser | clear error, only an expected 400, no JS errors | err='paste the text to analyse, or upload an .eml file' js_errors=[] net=['400 /api/automation/analyse/content'] | PASS |  |  | browser |
| UI2-ERR-sender_domain | sender_domain: invalid input in the browser | clear error, only an expected 400, no JS errors | err='enter a domain such as example.com, or an e-mail address' js_errors=[] net=['400 /api/automation/analyse/sender_domain'] | PASS |  |  | browser |
| CSRF-02b | Write with foreign Origin and no token | 403 | PUT /api/automation/settings, Origin http://evil.example, no X-CSRF-Token -> 403 | PASS |  |  | API re-run |
| CSRF-04 | Logout form without CSRF token | 403 | POST /logout without csrf_token -> 403 | PASS |  |  | API re-run |
| COOKIE-01 | Session cookie flags | HttpOnly + SameSite | fs_auth: HttpOnly; SameSite=strict; Max-Age=28800 (no Secure flag on plain-HTTP loopback, see OBS-03) | PASS |  |  | API re-run |
| AUD-01b | Audit log entries (GET /api/org/audit) | case_created, engine_decision, case_block, case_release, case_assigned, settings, playbook_saved, playbook_reset, analysis.*, ai_call, authz.denied | all present (16 action types) | PASS |  |  | API re-run |
| AUD-02 | Audit log content | no passwords, no mail text | 0 entries with 'password', 0 with a mail subject | PASS |  |  | API re-run |
| HDR-01b | Header: 02 pasted headers in an org that never saw the sender | SPF soft-fail, no DKIM, DMARC fail, first-time sender | auth_spf softfail +5, auth_dkim none +5, auth_dmarc fail +15, first_time_sender +5 (Contoso Sandbox Org). In Demo Org first_time_sender is correctly absent because freemail.example already sent a demo | PASS |  |  | API re-run |
| CNT-02b | Content tab: AI off | AI reported as not checked, never safe | AI run adds a not_checked signal (0 points); badge reads 'AI analyst: off' | PASS |  |  | API + reports/qa-screenshots (UI-CNT-01 passed) |
| LIVE-02b | Live release never sends mail | release recorded, decided by engine, no delivery | engine-released case recorded as decided by 'engine (playbook default-triage)'; outcome delivered=false; no SMTP path | PASS |  |  | API re-run |
| LIVE-04 | Live mode release path (also with review threshold 45) | score below review -> Released automatically | score below review -> released by engine (rule R8); re-checked on the fixed build | PASS |  |  | API re-run |
| LIVE-05 | Live mode block path | phishing -> Blocked automatically | Payment confirmation needed (QA live): score 100, rule R2, status blocked | PASS |  |  | API re-run |
| LIVE-06 | Human decision on an engine-closed live case | per docs/AUTOMATION.md:111 override only until the case is closed | 409 'this case is already closed' (see OBS-04) | PASS |  |  | API re-run |
| CNT-06 | Content brand check: sender notnorthwind.example mentioning Northwind | brand_impersonation (+10): notnorthwind.example is not our domain | brand_impersonation +10 (fixed: own-domain check now uses a dot boundary) | PASS |  | BUG-02 fixed | API re-run |
| CNT-07 | Content brand check: control sender northwind-billing.example | brand_impersonation (+10) | brand_impersonation +10 | PASS |  |  | API re-run |
| NAV-01 | Internal links per role (owner 27, socadmin 23, analyst 19) | no 404 / 500 | none broken | PASS |  |  | link crawl |
| SRV-LOG | Server log over the whole QA run (~690 requests) | no 5xx, no traceback | 498 requests on main: 0 5xx, 0 tracebacks | PASS |  |  | demo server log |
| STAT-PYTEST | Full test suite on main after all merges (5210e98) | all pass | 637 passed in 87s | PASS |  |  | pytest -q |
| STAT-SECRETS | Secrets check | guard test passes, no tracked secret files, no credential literals in diff vs main | tests/test_appsettings.py 7 passed; only .env.example and *.example.json tracked (empty values); 0 credential patterns in git diff origin/main...HEAD | PASS |  |  | pytest + git ls-files + diff scan |
| STAT-PIPAUDIT | pip-audit requirements.txt and requirements-optional.txt | no known vulnerabilities | No known vulnerabilities found (requirements.txt) | PASS |  |  | pip-audit |
| STAT-RUFF | ruff on main | no new lint errors | 7 errors in the whole repo, all pre-existing on the old main (incl. app/main.py:32 I001); 0 in the files changed by the fixes | PASS |  |  | ruff check |
| STAT-BANDIT | bandit -r app -x app/static | no new findings vs main | 13 findings on main, the same 13 as on the old main; 0 new | PASS |  |  | bandit csv diff |
| BLK-01 | IMAP quarantine mailbox poll and release (T11) | cases from a real quarantine mailbox; release moves the original back | not executed: the QA rules forbid connecting to a real mailbox. Covered only by unit tests with a fake IMAP server (tests/test_automation_cases.py). | BLOCKED |  |  | - |
| BLK-02 | Real AI model answer (Ollama / Claude) | AI suggestion with capped weight; injection-safe prompt | not executed: no local model or API key on this PC. Unreachable model verified instead (AI-04: not_analysed -> review). Model behaviour covered by unit tests with fake models. | BLOCKED |  |  | - |
| BLK-03 | Attachment and URL analysers (Pair B T21-T23) in a case | EICAR / password-zip cases blocked | not executed: analysers not installed on this branch (Playbooks page shows 'not installed'); those cases stay in review by design. | BLOCKED |  |  | PBK-01 |

## 7. Merge record and next steps

- Merged with merge commits (no squash, no rebase, no force-push): #1 → `ca8465d`, #2 → `cde51e7`, #3 → `1870bb0`,
  #4 → `f268539`, #5 → `e3d1bc4`, #6 → `424af71`, #7 → `15aa113`, #9 into `nuray/T24-sender-domain` → `f4880b2`,
  #8 → `5210e98`. Before each merge, the branch's full test suite passed (section 5). GitGuardian passed on #7, #8 and #9.
- #2–#8 were retargeted to `main` before merging, because their stacked base branches were not deleted.
  #7 needed `main` merged into it first (the merge brought no content change).
- **Update (same day):** PR #10 (Nuray's T22 attachment sandbox) was retargeted to `main` and reviewed. The review
  fixes went in through PR #12: a sandbox request timeout is now `not_analysed`, and `*.eml` fixtures stay CRLF on
  every OS (details in `reports/T22-nuray.md`). #10 was then merged → `ee9ee4e`. `main`: 677 tests pass. The merged
  branches were deleted afterwards.
- **Open:** OBS-01 (manual test guide expectation for `github.com`) and OBS-04 (live-mode false blocks cannot be
  undone in the UI) need a team decision.
