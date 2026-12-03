# FailSafe — Tasks for Pair C: Sevinc + Selcan
**Section:** Brand protection
Read together with `FAILSAFE_TEAM_WORKFLOW.md` (setup, git rules, prompting method, testing standard, `=== REPORT ===`). Give both files to your AI agent at the start of every session.

## Context
FailSafe `main` already has: audit engine + 5-state Protection verdict, RUA sender inventory, roadmap, monitoring/drift, **basic lookalike domains**, reports/PDF, auth, organisations, verified domain ownership, email users, RBAC panel, audit log, sender reputation, Hold queue, Quick check.

In parallel, Pairs A and B build an **Automation (SOAR)** section that analyses suspicious inbound mail. You build a separate **Brand protection** section.

GUI target:
```
Automation (SOAR)             ← Pair A (Roman + Aslan) + Pair B (Raul + Nuray)
Brand protection              ← YOU
  ├─ Lookalike domains (deep)
  ├─ Credential leaks
  └─ Alerts and periodic reports
```

## Your role
Protect the company's brand **outside** its own mail flow: domains that imitate it, employee accounts exposed in breaches, and alerts/reports that pull everything together — including the **periodic posture report**, which is still an open capstone requirement.

---

## T31 — Lookalike domains (deep) · `sevinc/T31-lookalike-deep`
Extend the existing lookalike engine:
- Certificate Transparency monitoring (new certificates for lookalike names, e.g. via public CT search), newly registered lookalikes.
- IDN/homoglyph and keyboard-typo variants, TLD swaps.
- Activity over time: MX present, web server up, SPF/DMARC changes → risk trend per variant.
- Watch list, alerts, "mark as ours".
- Wording rule: a lookalike "resembles the domain and can send email; confirm ownership" — never "attacker"/"phishing" without evidence.
- Expose `lookalike_score(domain, org) -> score + reasons` as a helper for Pairs A and B (they will stub it until you merge — agree the signature with Pair A on day 1).
Acceptance: offline tests with recorded CT/DNS responses; helper documented; org-scoped and permission-gated.

## T32 — Credential-leak monitoring · `selcan/T32-leak-monitoring`
- Only the org's **verified** domains, via a legitimate breach-data provider (e.g. Have I Been Pwned domain search — requires domain verification and an API key; check its terms).
- **No** scraping of criminal markets, **no** buying data, **no** storing leaked passwords — store only "account X appeared in breach Y on date Z, data classes".
- Permission `leak.view`, audit-logged, notification to the org admin (and optionally the account owner), recommendation: password reset + MFA.
- Write `docs/LEAK_MONITORING.md`: data handled, retention, privacy/legal basis to confirm before enabling for a real company.
Acceptance: tests with recorded provider responses; works with the feature off; IDOR tests across orgs.

## T33 — Alerts, integrations, periodic reports · `sevinc/T33-alerts-reports`
- Channels: Telegram bot and generic webhooks (SIEM/ticketing later). Secrets in env; per-org configuration; test-message button.
- Alerts: verdict regression, new active lookalike, leak found, phishing spike from automation (statistics provided by Pair A).
- **Periodic posture report** (capstone requirement): scheduled weekly/monthly PDF per org — verdict trend, drift events, sender inventory changes, automation statistics (blocked / released / reviewed, FP/FN), lookalikes, leaks. Only real DB data, no invented numbers.
- Scheduler tested with a fake clock; reports downloadable from the GUI and optionally sent via the configured channel.
Acceptance: alert rules unit-tested; permission `integration.manage` for channel setup; audit log for sent alerts.

---

## Interfaces
- You give Pairs A and B: `lookalike_score(domain, org)` (agree the signature with Pair A on day 1, review their T10 contract PR).
- You receive from Pair A: automation statistics for alerts and reports.

## Order
1. Day 1: agree the `lookalike_score` signature, review T10 → 2. T31 and T32 in parallel → 3. T33 (reports can start immediately with existing data; automation statistics plug in later).

## Rules (summary — full list in the workflow file)
New tab/action = new permissions, server-side, org-scoped, audit-logged, tested. No real leaked data, personal data or real company names in fixtures — synthetic only (`*.example`). External services optional, behind config, keys in env, timeouts, "not checked" when unavailable. Each stage: full test cycle + `=== REPORT ===`. One task = one branch = one Draft PR. Never push to `main`.

## Task cards
```text
TASK-ID: T31  Owner: Sevinc  Branch: sevinc/T31-lookalike-deep    Deadline:
TASK-ID: T32  Owner: Selcan  Branch: selcan/T32-leak-monitoring   Deadline:
TASK-ID: T33  Owner: Sevinc  Branch: sevinc/T33-alerts-reports    Deadline:
```
