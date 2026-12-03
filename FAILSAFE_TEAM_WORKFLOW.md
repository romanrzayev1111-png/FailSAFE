# FailSafe — team workflow

This file is for every team member **and** their AI agent. Read it with your pair's task file
(`Tasks/TASKS_PAIR_*.md`). `CLAUDE.md` holds the product and code rules, and Claude Code loads it
automatically.

Task files are **not in the repository**. Aslan shares them privately; put yours in a local `Tasks/` folder in the
project. Git ignores that folder: never commit it, and never force-add it.

| Pair | Task file | Tasks |
|---|---|---|
| Roman + Aslan | `Tasks/TASKS_PAIR_A_Roman_Aslan.md` | T10–T15 Automation core (**done**, see `docs/AUTOMATION.md`) |
| Raul + Nuray | `Tasks/TASKS_PAIR_B_Raul_Nuray.md` | T21 attachment static, T22 attachment dynamic, T23 URL, T24 sender domain |
| Sevinc + Selcan | `Tasks/TASKS_PAIR_C_Sevinc_Selcan.md` | T31 lookalike deep, T32 leak monitoring, T33 alerts + periodic reports |

Aslan reviews and merges every pull request. Nobody pushes to `main`.

---

## 1. One-time setup (Windows, PowerShell)

```powershell
git clone https://github.com/URLeeo/FailSafe.git
cd FailSafe
py -3.11 -m venv .venv            # Python 3.11 or newer
.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python -m pytest -q               # must end with "passed" before you change anything
git config user.name  "Your Name"            # your own name and GitHub e-mail
git config user.email "you@example.com"
gh auth login                     # GitHub CLI, to open pull requests (https://cli.github.com)
```

Security tools for the full test cycle (install once):

```powershell
python -m pip install bandit pip-audit
```

## 2. Start a session with your AI agent

Open Claude Code in the `FailSafe` folder and write, for example:

> I am Raul. Do task T21 from my pair's task file. Follow CLAUDE.md and FAILSAFE_TEAM_WORKFLOW.md.

The agent then follows section 3 on its own. Your part: answer its questions, look at the pages it
shows you in the browser, and read the report.

## 3. The task cycle (what the agent does, step by step)

1. **Read.** `CLAUDE.md`, this file, your pair's task file, `docs/AUTOMATION_CONTRACT.md`,
   `docs/AUTOMATION.md`, and the code it will touch.
2. **Update and branch.**
   ```
   git checkout main
   git pull origin main
   git checkout -b <name>/<Tnn>-<short-name>       # e.g. raul/T21-attachment-static (exact name from the task card)
   ```
   If your task builds on a teammate's unmerged branch, branch from that branch and say so in the PR.
3. **Plan.** List the files it will add or change and the tests it will write, and show the plan to
   you before it writes code.
4. **Build in small steps.** After each step that works: run the tests, then commit
   (`git add <files>` and `git commit -m "add attachment magic-byte check"`). Never commit broken code.
5. **Full test cycle** (section 5). Fix everything it finds.
6. **Write the report** to `reports/<Tnn>-<name>.md` in the `=== REPORT ===` format (section 6), and commit it.
7. **Push and open a Draft PR.**
   ```
   git push -u origin <name>/<Tnn>-<short-name>
   gh pr create --draft --base main --title "<Tnn>: <short title>" --body-file reports/<Tnn>-<name>.md
   ```
8. **Tell you** the PR link and print the report in the chat.
9. Aslan reviews it. Fix review comments on the **same branch**, re-run section 5, and push again.

## 4. Git rules

- One task = one branch = one Draft PR. Branch name: `<name>/<Tnn>-<short-name>`, lower case.
- Never push to `main`, never merge your own PR, never `git push --force` on a shared branch,
  never rewrite history that is already pushed.
- Commit messages: short, imperative, lower case (`add url href/text mismatch check`). No body unless asked.
  **No AI attribution lines** (no "Co-Authored-By: Claude", no "Generated with Claude Code").
- Commit with your own git identity (`git config user.name / user.email`).
- Never commit `.env`, keys, tokens, passwords, `*.db`, real mail, real leaked data or real malware.
- Never write a password or key in code, not even a fake one for a test: GitGuardian flags it. Tests use
  `setting(...)` / `password("<label>")` from `tests/appsettings.py`, which read the git-ignored
  `tests/appsettings.test.json` (created automatically on the first test run; template:
  `tests/appsettings.test.example.json`). `.gitignore` already blocks `appsettings*.json`, `.env.*`, `*.key`, `*.pem`.
- If `git pull` reports a merge conflict, stop and ask Aslan. Do not delete someone else's code to
  make a conflict go away.

## 5. Testing standard (every task, before every push)

| Check | Command | Must be |
|---|---|---|
| Unit + integration tests | `python -m pytest -q` | all pass (the count only goes up) |
| Lint, your files | `ruff check <files you changed>` | "All checks passed!" |
| Security lint | `bandit -q -r app -x app/static` | no new HIGH/MEDIUM issue from your code (explain any you keep) |
| Dependency audit | `pip-audit -r requirements.txt` | no known vulnerability, or explained in the report |
| Secrets check | `python -m pytest -q tests/test_appsettings.py` and read `git diff main...HEAD` | no password, key or token anywhere in your changes |
| Browser check | start the app (below), open your page, use it | works, no console errors, matches the existing UI |

Start the app for the browser check:

```powershell
$env:FAILSAFE_OFFLINE = "1"; $env:FAILSAFE_MONITOR = "0"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

On first start with an empty database the console prints a one-time `admin` password.
`scripts\demo.ps1` gives a Demo Org with one user per role.

Every new page or action also needs:
- a **permission** checked on the server (`_require_perm`), never only hidden in the UI;
- **org scoping**: every query filters by `org_id`, and another org's id returns **404**;
- an **audit log** entry (`_audit(...)`) for every change and every decision;
- a **permission-matrix test** (each default role gets 200 or 403 as expected) and an **IDOR test**
  (a user of org B cannot read or change org A's data);
- **offline tests**: recorded or mocked responses only, with no network in tests.

## 6. Report format

The agent ends every task with this block, both in the chat and in `reports/<Tnn>-<name>.md`:

```
=== REPORT ===
DONE: <what was built, one line per item>
FILES: <files created or changed>
VERIFIED: <commands run and their result>
ISSUES: <anything broken, skipped, or uncertain - write "none" if none>
NEXT: <what the task file says comes next>
=== END ===
```

## 7. Safety rules everyone follows

- No real malicious files, no real phishing mail, no leaked passwords, no personal data in the repo.
  Use synthetic fixtures and `.example` domains only. The EICAR test string is assembled in memory
  (`tests/automation_fixtures.py`) so antivirus does not quarantine the checkout.
- External services and AI are optional, behind configuration, off by default. Keys come only from
  environment variables and never from the database, the UI, code or tests. Every external call has a
  timeout. When a service is unavailable the result is "not checked" / "not analysed", never "safe".
- Never fetch user-supplied URLs from the FailSafe host (SSRF). Never execute attachments. The sandbox
  runs only on a separate isolated VM, never on a developer laptop or the FailSafe host.
- The AI never decides alone. Mail content is untrusted input. Use `app/automation/ai.py`; don't
  write your own model call.
- The product never sends mail. Release moves the original message through the mailbox API only.
- Lookalikes: say a name "resembles the domain and can send email; confirm ownership". Never call it
  "phishing", "malicious", "attacker" or "fraud" without evidence.
- Leak monitoring: verified domains only, a legitimate provider only, never store passwords.

## 8. When stuck

Ask your pair, then Aslan. Put the question in the Draft PR so the context stays with the code.
