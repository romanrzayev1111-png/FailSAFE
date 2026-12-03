# FailSafe — Tasks for Pair B: Raul + Nuray
**Section:** Automation (SOAR) — analysers
Read together with `FAILSAFE_TEAM_WORKFLOW.md` (setup, git rules, prompting method, testing standard, `=== REPORT ===`). Give both files to your AI agent at the start of every session.

## Context
FailSafe `main` already has: audit engine + 5-state Protection verdict, RUA sender inventory, roadmap, monitoring/drift, basic lookalikes, reports/PDF, auth, organisations, verified domain ownership, email users, RBAC panel, audit log, sender reputation, Hold queue, Quick check.

This phase builds an **Automation (SOAR)** section: mail that fails SPF/DKIM/DMARC is diverted into FailSafe, each part of the mail is analysed, results are scored, and a decision is made (phishing → block · false positive → release · unsure → review).

GUI target:
```
Automation (SOAR)
  ├─ Cases                    ← Pair A (Roman + Aslan)
  ├─ Header analysis          ← Pair A
  ├─ Content analysis + AI    ← Pair A
  ├─ Attachment analysis      ← YOU
  ├─ URL analysis             ← YOU
  ├─ Sender domain analysis   ← YOU
  └─ Playbooks / Workflow map ← Pair A + YOU, built last
Brand protection              ← Pair C (Sevinc + Selcan)
```
Phase 1: each tab is a standalone tool (manual file / URL / domain / .eml input). Phase 2: Pair A's playbook engine calls your analysers automatically. Phase 3: workflow map + shadow-mode evaluation.

## Your role
You build the **analysers** for attachments, URLs and sender domains, plus their threat-intel connectors. Each one is its own GUI tab in Phase 1 and a plug-in analyser for the playbook engine in Phase 2.

## Before you start
Wait for Pair A's **T10 contract** (`app/automation/contract.py`, day 1) and review that PR. Build only against the contract: `ParsedMessage`, `Signal`, `Analyzer`, shared synthetic fixtures. Every analyser:
- returns `list[Signal]` with plain-language explanations and text-only evidence (never raw malware);
- is time-bounded; on failure/timeout returns a "not analysed" signal — never a silent pass;
- runs offline in tests (recorded/mocked responses).

---

## T21 — Attachment analysis tab: static · `raul/T21-attachment-static`
File type by magic bytes (not extension), hashes (SHA-256, imphash where relevant), archive unpacking with depth/size limits (zip bombs), password-protected archives, Office macros (e.g. oletools), PDF JavaScript/launch actions, double extensions, YARA with a versioned rule set and cited sources. Optional hash-only threat-intel lookup (e.g. MalwareBazaar, VirusTotal) behind config, rate-limited, keys in env. **Never executes anything.**
Standalone tab: upload a file or .eml.
Acceptance: fixtures use benign samples and the EICAR test string only; zip-bomb and nested-archive limits tested.

## T22 — Attachment analysis: dynamic · `nuray/T22-attachment-dynamic`
Adapter to an **isolated** sandbox (e.g. CAPE, or a commercial sandbox API). The sandbox never runs on a developer laptop or the FailSafe host. FailSafe submits the file, reads the report (processes, network IOCs, dropped files) and maps it to Signals.
Write `docs/SANDBOX_SETUP.md`: isolated VM, snapshots, no or controlled internet egress, who may submit files.
Acceptance: adapter tested with recorded/mocked reports; timeouts → "not analysed"; submissions are permission-gated and audit-logged.

## T23 — URL analysis tab · `raul/T23-url-analysis`
Extract URLs from text and HTML (href vs visible-text mismatch), normalise, detect punycode/homoglyph/lookalike domains, shorteners, newly registered domains. Reputation via legitimate feeds/APIs behind config (e.g. Google Safe Browsing, URLhaus, PhishTank/OpenPhish — check each licence and rate limit). **Never visit URLs from the FailSafe host**; redirect unwinding/screenshots only inside the sandbox.
Standalone tab: paste a URL or upload an .eml.
Acceptance: offline tests with recorded feed responses; SSRF-safe (no fetching of user-supplied URLs by the server).

## T24 — Sender domain analysis tab · `nuray/T24-sender-domain`
For the mail's sending domain: reuse FailSafe's own audit (SPF/DKIM/DMARC posture and verdict), sender reputation (age, TLD, blocklists), lookalike score against the org's domains (`lookalike_score()` from Pair C — stub until it lands), first-seen date for this org.
Standalone tab: enter a domain or upload an .eml.
Acceptance: fixture tests for young domain, uncommon TLD, lookalike, clean domain, unknown data.

## AI summaries (after T21–T24)
Use Pair A's AI analyst service (`app/automation/ai.py`) to summarise attachment/URL findings for the analyst. Same rules: off by default, approved provider only, untrusted-input handling, capped weight, never decides alone.

## T15 support (Phase 3)
Provide node status, duration and findings count for your analysers so Pair A's workflow map can display them.

---

## Interfaces
- You receive from Pair A: `contract.py`, `ParsedMessage` parser, AI service.
- You receive from Pair C: `lookalike_score(domain, org)` and reputation helpers.
- You give Pair A: attachment, URL and sender-domain Signals.

## Order
1. Review T10 (day 1) → 2. T21, T23, T24 in parallel (Phase 1); T22 as soon as the sandbox exists → 3. playbook integration with Pair A (Phase 2) → 4. workflow map nodes + evaluation (Phase 3).

## Rules (summary — full list in the workflow file)
New tab/action = new permissions (e.g. `automation.view`, `analysis.submit`), server-side, org-scoped, audit-logged, tested. **No real malware, phishing mail or personal data in the repo** — benign samples + EICAR only. External services optional, behind config, keys in env, timeouts. Each stage: full test cycle + `=== REPORT ===`. One task = one branch = one Draft PR. Never push to `main`.

## Task cards
```text
TASK-ID: T21  Owner: Raul    Branch: raul/T21-attachment-static    Deadline:
TASK-ID: T22  Owner: Nuray   Branch: nuray/T22-attachment-dynamic  Deadline:
TASK-ID: T23  Owner: Raul    Branch: raul/T23-url-analysis         Deadline:
TASK-ID: T24  Owner: Nuray   Branch: nuray/T24-sender-domain       Deadline:
```
