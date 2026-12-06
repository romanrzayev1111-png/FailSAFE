# Project: FailSafe — Email Authentication, Anti-Spoofing and Automation (SOAR)
Team project (6 people in 3 pairs). The core audit product is done. The team is now building the
**Automation (SOAR)** and **Brand protection** sections. Most teammates are beginners: explain what you do
in plain words and follow the workflow below exactly.

## FIRST: agent workflow for every session (team members)
1. **Find out who the user is and which task.** If the user did not say, ask: "What is your name and which
   task (Tnn)?" Then open their pair's file. Task files are **not in the repository**: Aslan shares them privately,
   and each person keeps them in a local `Tasks/` folder (git-ignored, never commit it). If the file is missing,
   ask the user to get it from Aslan and put it there:
   - Roman, Aslan → `Tasks/TASKS_PAIR_A_Roman_Aslan.md` (T10–T15, done)
   - Raul, Nuray → `Tasks/TASKS_PAIR_B_Raul_Nuray.md` (T21–T24)
   - Sevinc, Selcan → `Tasks/TASKS_PAIR_C_Sevinc_Selcan.md` (T31–T33)
   Work only on tasks owned by that person (task card "Owner") unless they say their pair partner asked them to.
2. **Read before coding:** this file, `FAILSAFE_TEAM_WORKFLOW.md` (git, testing, report rules),
   the pair task file, `docs/AUTOMATION_CONTRACT.md` (shared types) and `docs/AUTOMATION.md` (how
   intake, analysers, AI, playbooks and permissions already work). Then read the code you will touch.
3. **Branch:** `git checkout main && git pull origin main && git checkout -b <name>/<Tnn>-<short-name>`
   (exact branch name from the task card). Never work on `main`.
4. **Plan** (files to add/change, tests to write), and show it to the user in simple words before writing code.
5. **Build in small steps.** After each step that works: run the tests, then commit (rules below).
6. **Full test cycle** (`FAILSAFE_TEAM_WORKFLOW.md` §5): `python -m pytest -q`, `ruff check <changed files>`,
   `bandit -q -r app -x app/static`, `pip-audit -r requirements.txt`, and a **browser check** of every page
   you added or changed (start the app, use the page, no console errors). If bandit or pip-audit is not
   installed, tell the user the install command (`python -m pip install bandit pip-audit`) and ask them to run it.
   **Secrets check:** `python -m pytest -q tests/test_appsettings.py` passes and `git diff main...HEAD` contains no
   password, key or token (rules in "Passwords and secrets"). Fix it before you go on.
7. **Write the report** (format at the end of this file) to `reports/<Tnn>-<name>.md` and commit it.
8. **Push the task branch and open a Draft PR** (the user authorises this by asking you to do the task):
   `git push -u origin <branch>` then `gh pr create --draft --base main --title "<Tnn>: <title>" --body-file reports/<Tnn>-<name>.md`.
   If `gh` is missing or not logged in, tell the user to run `gh auth login` (or open the PR on github.com).
   Never push to `main`, never merge, never force-push. Aslan reviews and merges.
9. **Finish** by printing the `=== REPORT ===` block and the PR link in the chat.
If anything is unclear (task scope, a failing test you did not cause, a merge conflict), stop and ask.

## Language
English only in the project: code, comments, docs, commit messages, PR text, reports, UI text and every
committed file. Users may prompt in another language (e.g. Azerbaijani); reply to them in chat however you like,
but keep everything in the repository in English.

## Git rules
- Commit with the user's own git identity. NEVER add "Co-Authored-By: Claude", "Generated with Claude Code",
  session links, or any attribution trailer to commit messages or PR descriptions. Plain messages only.
- Short imperative subject lines ("add spf lookup counter"). No body unless asked.
- Commit after every step that works. Never commit broken code.
- Never commit secrets (`.env`, keys, tokens), databases (`*.db`), real mail, real leaked data or real malware.
- No passwords, keys or tokens in any commit, not even fake ones: see "Passwords and secrets" below.

## Passwords and secrets (MANDATORY - GitGuardian scans every push)
GitGuardian flags every password-like value, even a made-up test value, so these rules have no exceptions:
- **Never type a password, API key, token, secret key or private key into any file that git tracks**: code, tests,
  fixtures, docs, scripts, `.env.example`, commit messages, PR text. That includes "fake", "test", "demo" or
  "example" values: a short word with digits and a symbol, a "changeme"-style placeholder, or a key-looking string.
- **Tests** read every credential from the git-ignored `tests/appsettings.test.json` through `tests/appsettings.py`:
  ```python
  from tests.appsettings import password, setting
  monkeypatch.setenv("FAILSAFE_SECRET_KEY", setting("secret_key"))
  login_pw = setting("admin_password")          # shared test user
  imap_pw = setting("imap_password")            # fake mailbox
  new_pw = password("rotated")                  # any extra password a test needs: pick a short label
  ```
  The file is created with random values on the first test run. A new fixed setting goes into `KEYS` in
  `tests/appsettings.py` and, with an empty value, into `tests/appsettings.test.example.json` (the only committed copy).
- **The app** reads secrets only from environment variables (`.env`, git-ignored; `.env.example` lists the names
  with empty values). Never a default secret in code.
- **Never commit** `appsettings*.json` (except `*.example.json`), `.env` / `.env.*` (except `.env.example`),
  `*.key`, `*.pem`, `*.pfx`, `*.p12`, `id_rsa*`, `secrets.json`, `credentials*`. `.gitignore` already blocks them:
  never force-add them (`git add -f`) and never remove those lines from `.gitignore`.
- **Before every commit:** `python -m pytest -q tests/test_appsettings.py` (fails on password-like strings in test
  code) and check `git diff --cached` for anything that looks like a credential. If GitGuardian still reports one,
  stop and tell the user. Do not "fix" it with a different hard-coded value.

## Stack - fixed, do not deviate
Python 3.11+, FastAPI, uvicorn, dnspython, sqlite3 (stdlib), Jinja2,
defusedxml, pytest, nicegui, fpdf2 (PDF export),
cryptography (DKIM key length), aiosmtpd (loopback SMTP demo), tzdata.
- Styling: app/static/failsafe.css (plain CSS, served locally) is the one design system for every page.
  New pages copy the structure of an existing one (e.g. `automation_cases.html`): `_shell_open.html`,
  panels, badges, `tpl-reading` layout. Tailwind is no longer loaded; its vendored copy stays in app/static/vendor/.
- Chart.js: vendored in app/static/vendor/; the CDN copy is used online, the local copy offline.
- **Optional packages** (only when your task file names them, e.g. oletools, yara-python, anthropic): import them
  lazily inside a function with `try/except ImportError` → "not analysed", list them in
  `requirements-optional.txt` with a comment, and keep every test passing without them (mock them).
  Never add them to `requirements.txt` without Aslan's approval in the PR.

## Hard rules
- NEVER add: React, npm, any build step, SQLAlchemy, Alembic, Celery, Redis, cloud deploy config.
- Docker is allowed only as the documented optional deployment path in docs/DEPLOYMENT.md.
- NEVER add a new CDN. Every asset must work with the network unplugged (FAILSAFE_OFFLINE=1).
- The product never sends real email. The simulator builds messages in memory; smtp_demo.py talks only to its
  own 127.0.0.1 listener; Automation "release" moves the ORIGINAL message through the mailbox API, never SMTP.
- NEVER refactor a module that already works. Add, don't restructure. Extend the hold queue / cases, don't duplicate them.
- One file per concern (see tree below). New modules only when your task asks for them
  (Automation analysers live in `app/automation/<name>.py`).
- Any function parsing untrusted input (DNS strings, RUA XML, uploaded files, mail, model output, API
  responses) must return a result object with an `error` field on failure - never raise to the caller.
- Parse RUA XML with defusedxml only. Never stdlib ElementTree on uploads.
- No network calls in tests. Use fixtures (`tests/fixtures/`, `fixtures/automation/`) and mocks.
- Every new tab or action: a permission (`app/rbac.py`, checked server-side with `_require_perm`), org scoping
  (another org's id → 404), an audit log entry (`_audit`), a permission-matrix test and an IDOR test.
- No credential values in tracked files, not even fake ones (section "Passwords and secrets").
- External services and AI: off by default, per-org config, keys only from environment variables, a timeout on every
  call, "not checked / not analysed" when unavailable, never "safe".
- Never fetch user-supplied URLs from the FailSafe host (SSRF). Never execute attachments. Sandboxes run only on an
  isolated VM, never on a laptop or the FailSafe host.
- AI never decides alone: use `app/automation/ai.py` (`ctx.ai.assess(msg)`); mail content is untrusted input.
- Fixtures: synthetic only, `.example` domains, no personal data, no real phishing or malware. EICAR only via
  `tests/automation_fixtures.py` (assembled in memory).

## Automation contract (read docs/AUTOMATION_CONTRACT.md)
- Parse mail only with `app.automation.contract.parse_message(raw) -> ParsedMessage`.
- An analyser is a class with `name`, `timeout_seconds`, `analyze(msg, ctx) -> list[Signal]`. Put it in
  `app/automation/<name>.py` with `def make_analyzer()`; names Pair B uses: `attachment`, `url`, `sender_domain`.
  The playbook engine picks it up automatically (no change to playbook.py needed).
- Signals: text-only evidence, plain-language explanation; failures → `not_analysed(...)`, never a silent pass.
- No standalone tabs since v14 A6: a new check is a workflow node (`register_node_type` in `app/automation/workflow.py`).
  `ANALYSER_TABS` in `app/main.py` keeps only the script API `POST /api/automation/analyse/<slug>` (`analysis.submit`);
  the old page routes redirect to the workflow map. The Automation sidebar group is Workflow map, Cases, Reports.
- `lookalike_score(domain, org_id, *, org_domains=None) -> {score, closest, reasons, error}`: Pair C adds the real
  function to `app/lookalike.py` with this exact signature; `contract.lookalike_score` then uses it automatically.
- Automation statistics for reports/alerts: `db.automation_case_stats(org_id, since)` / `GET /api/automation/stats`.

## Tree
app/__init__.py      package marker
app/main.py          FastAPI routes and Jinja pages (automation routes: "automation (SOAR)" sections)
app/auth.py          local login, sessions, CSRF, lockout, security headers, invites
app/rbac.py          permissions, default roles, backfill of new permissions
app/db.py            sqlite3 schema + queries (orgs, users, scans, inventories, watches, hold queue, automation cases/runs/settings)
app/collector.py     DNS lookups: SPF, DKIM, DMARC, MX, MTA-STS
app/spf.py · dmarc.py · dkim.py   record parsers / selector probe
app/verdict.py       decision tree -> verdict + reason chain
app/rua.py · vendors.py           RUA XML -> sender inventory, vendor attribution
app/roadmap.py       verdict + sender inventory -> ordered fix steps
app/simulator.py     forged From: -> would a DMARC receiver accept it?
app/monitor.py       scheduled watches, drift detection, posture report, supplier checks
app/reputation.py    sender reputation (RDAP age, DNS hygiene, opt-in DNSBL, TLD risk)
app/lookalike.py     lookalike domains: generate, two-phase DNS check, risk assessment (Pair C extends it)
app/lookalike_ui.py · dashboard.py · dashboard.css   earlier NiceGUI views (kept with their tests)
app/holdqueue.py     reject hold queue: .eml parsing, hold decision
app/pdf_report.py    downloadable PDF audit report (fpdf2)
app/smtp_demo.py     TXT ownership challenge + loopback-only SMTP demo
app/automation/contract.py   T10 shared types, safe parser, run_analyzer, lookalike_score stub
app/automation/intake.py     T11 intake rules, IMAP quarantine mailbox
app/automation/cloud_intake.py  T28 Microsoft 365 (Graph) and Gmail quarantine intake (same Mailbox protocol)
app/automation/header.py     T12 header analyser
app/automation/content.py    T13 content analyser
app/automation/ai.py         T13 AI analyst service (Ollama / Claude), injection-safe, capped
app/automation/playbook.py   T14 playbook engine + scoring rules R1-R8
app/automation/sender_domain.py  T24 sender domain analyser (posture, age, reputation, lookalike, first seen)
app/automation/playbooks/default.json   default playbook (data)
app/automation/sandbox.py    T22 CAPEv2 sandbox adapter (off unless FAILSAFE_SANDBOX_URL; docs/SANDBOX_SETUP.md)
app/automation/attachment.py T21 attachment analyser (file type, archives, macros, scripts, YARA rules in rules/)
app/automation/url.py        T23 URL analyser (link mismatch, lookalikes, shorteners, young domains; never visits links)
app/automation/summary.py    T25 AI summaries of attachment, URL and sender-domain findings (explain only)
app/automation/workflow.py   v14 A2 workflow engine: JSON graph, node registry, IF yes/no, parallel executor, TP/FP/REVIEW
app/automation/workflows/default.json   default workflow (data)
app/automation/virustotal.py · hybrid_analysis.py · ioc.py   v14 A3 workflow nodes (lookups only, off until keys are set)
app/automation/report.py     v14 A5 case report builder (summary, timeline, findings, defanged IOC table) + PDF
app/templates/       Jinja pages; automation_cases/_tool/_playbooks/_workflow.html; _shell_open.html = sidebar
app/static/          failsafe.css (design system), brand/, vendor/
docs/                ARCHITECTURE.md, AUTOMATION.md, AUTOMATION_CONTRACT.md, CORE_V2.md, DEPLOYMENT.md, SANDBOX_SETUP.md, screenshots/
fixtures/            offline DNS/lookalike caches, sample RUA, holdqueue/*.eml, automation/*.eml (shared synthetic mail), automation/sandbox/*.json (recorded CAPE reports)
reports/             one === REPORT === file per finished task
scripts/             demo.ps1, cache/seed scripts
Tasks/               local only, git-ignored: the pair task files Aslan shares privately (never commit them)
tests/               pytest suite; tests/automation_fixtures.py loads the shared mail fixtures (+ EICAR in memory)
FAILSAFE_TEAM_WORKFLOW.md   setup, git, testing standard, report, PR process

## Environment
FAILSAFE_OFFLINE=1            serve cached data; no DNS
FAILSAFE_DB_PATH / FAILSAFE_DB  SQLite file (default ./failsafe.db)
FAILSAFE_MONITOR=0            disable the monitoring scheduler
FAILSAFE_INTAKE_IMAP_HOST/_PORT/_USER/_PASSWORD/_FOLDER/_RELEASE_FOLDER, FAILSAFE_INTAKE_ORG_ID,
FAILSAFE_INTAKE_POLL_SECONDS  quarantine mailbox for Automation intake (off when HOST is empty)
FAILSAFE_AI_OLLAMA_URL        local model for the AI analyst; ANTHROPIC_API_KEY for Claude (optional package)
All variables with defaults: .env.example

## Lookalike wording
Say a name "resolves" / "does not resolve", never "registered". Say it resembles the domain and can send or
receive email. Never "phishing", "malicious", "attacker" or "fraud" in lookalike output (tests enforce this).

## Definition of done per task
Tests pass, the page works in the browser, every step is committed, the report is in `reports/`, and the
branch is pushed with a Draft PR.

## Reporting
End every completed task by printing a block in this exact format (and save it to reports/<Tnn>-<name>.md):

=== REPORT ===
DONE: <what was built, one line per item>
FILES: <files created or changed>
VERIFIED: <commands run and their result>
ISSUES: <anything broken, skipped, or uncertain - write "none" if none>
NEXT: <what the task file says comes next>
=== END ===
