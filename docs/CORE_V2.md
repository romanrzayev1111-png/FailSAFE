# FailSafe Core V2 — Architecture, Data Model, RBAC & Test Plan

**Branch:** `local/core-v2` (branched from `local/ui-v2` at `b25deed`; `origin` push `DISABLED`)  
**Delivery Model:** 3 sequential stages, 1 local commit per stage, full verification cycle (`pytest`, `ruff`, `bandit`, `pip-audit`, isolated test-DB multi-role browser click-through across `1280` / `1440` / `2560 px`, `/review-diff`, and clean `scripts\demo.ps1` restart) after **every** stage.

---

## 1. Guiding Constraints & Non-Goals

- **Fixed local-first stack:** Python 3.11+, FastAPI, NiceGUI, `dnspython`, stdlib `sqlite3` + `urllib.request` + `ipaddress` + `hashlib.scrypt`, Jinja2, `defusedxml`, `fpdf2`, `cryptography`, `aiosmtpd`. **Zero new runtime dependencies**, zero npm/build steps, zero external CDNs.
- **100% offline-capable (`FAILSAFE_OFFLINE=1`):** Every network-backed lookup (DNS, RDAP, DNSBL) reads local caches (`fixtures/demo_cache.json`, `fixtures/lookalike_cache.json`, `fixtures/reputation_cache.json`) when offline and **never fabricates data** — missing offline entries report `Unknown` or a clear cache-miss error.
- **Error-returning untrusted parsers:** All DNS, RUA XML (`defusedxml` only), RDAP JSON, and DNSBL parsers return structured dicts with an `error` field and never raise to callers.
- **Ethics & wording invariants:** Never send real email (`simulator.py` stays in memory; `smtp_demo.py` binds `127.0.0.1` only). Describe lookalike domains strictly by DNS facts (`"resolves"`, `"can send or receive email"`). Never invent statistics, percentages, or citations.

---

## 2. Stage 1 — New 5-State Protection Verdict & `p=reject` Readiness

### 2.1 Motivation
Under RFC 7489, `p=quarantine` at `pct=100` is an enforcing DMARC policy: receivers route unauthenticated messages out of the inbox into spam/quarantine. Organisations frequently adopt `p=quarantine` intentionally while validating complex third-party mail flows so a misconfigured legitimate sender lands in spam rather than hard-bouncing at SMTP. Grouping clean `p=quarantine` with genuinely broken setups (`pct=25`, `sp=none`, SPF `> 10` lookups) misleads operators. Stage 1 separates **real enforcement gaps** (`WEAK_ENFORCEMENT`) from **clean `p=quarantine` enforcement** (`PROTECTED_QUARANTINE`) and **clean `p=reject` enforcement** (`PROTECTED_REJECT`).

### 2.2 Verdict Constants, Display Labels & Palette (`app/verdict.py`, `app/static/failsafe.css`)

| Constant | Display Label | Score Band | UI Badge Tone (Option B Harmonised Palette) |
| :--- | :--- | :--- | :--- |
| `SPOOFABLE` | `Spoofable` | `0–24` | Muted coral (`--st-coral`: `#E06C65`) |
| `MONITORING` | `Monitoring` | `25–49` | Muted slate-blue (`--st-blue`: `#6B9AE8`) |
| `WEAK_ENFORCEMENT` | `Weak enforcement` | `50–69` | Muted mustard/amber (`--st-mustard`: `#D9A74A`) |
| `PROTECTED_QUARANTINE` | `Protected · quarantine` | `70–89` | Muted teal-sage (`--st-teal`: `#4FA89B`) |
| `PROTECTED_REJECT` | `Protected · reject` | `90–100` | Muted logo sage (`--st-sage`: `#56B87A`) |

`VERDICTS = (SPOOFABLE, MONITORING, WEAK_ENFORCEMENT, PROTECTED_QUARANTINE, PROTECTED_REJECT)`  
`VERDICT_RANK = {SPOOFABLE: 0, MONITORING: 1, WEAK_ENFORCEMENT: 2, PROTECTED_QUARANTINE: 3, PROTECTED_REJECT: 4}`

### 2.3 Decision Tree (First Matching Rule Wins)

```mermaid
flowchart TD
    Start["collect(domain) -> DMARC + SPF + DKIM + MX"] --> R1{"1. DMARC missing / multiple / malformed,<br/>OR (p=none and no valid rua),<br/>OR SPF +all (root/redirect/+include),<br/>OR (?all / no-all without enforcing p)?"}
    R1 -- Yes --> V1["SPOOFABLE (0-24)"]
    R1 -- No --> R2{"2. Effective DMARC policy == none<br/>(with valid rua)?"}
    R2 -- Yes --> V2["MONITORING (25-49)"]
    R2 -- No --> R3{"3. Effective policy in (quarantine, reject) AND a bypass gap<br/>that lets forged mail escape DMARC:<br/>pct < 100, sp=none under enforcing p,<br/>broad SPF CIDR (/0../8), factorable DKIM (<1024-bit) / active wildcard?"}
    R3 -- Yes --> V3["WEAK_ENFORCEMENT (50-69)"]
    R3 -- No --> R4{"4. Effective policy == quarantine<br/>(pct=100, no bypass gaps)?"}
    R4 -- Yes --> V4["PROTECTED_QUARANTINE (70-89)"]
    R4 -- No --> R5{"5. Effective policy == reject<br/>(pct=100, no bypass gaps)?"}
    R5 -- Yes --> V5["PROTECTED_REJECT (90-100)"]
    R5 -- No --> VFallback["WEAK_ENFORCEMENT (defensive fallback)"]
```

#### Approved Protocol Rules for SPF & DKIM Under Enforcing DMARC
1. **`SPF +all` -> `SPOOFABLE` regardless of `p=`:**
   Under RFC 7208 and RFC 7489, `v=spf1 +all` (or a `+include:` whose own record grants `+all`) returns SPF `pass` for **every IPv4/IPv6 host on the internet**. An impersonator setting `MAIL FROM` to the target domain achieves aligned SPF `pass`, causing DMARC itself to pass (`app/simulator.py:229-245`). `SPF +all` therefore always lands in `SPOOFABLE`.
2. **`SPF ?all` or missing `all` under `p=quarantine` / `p=reject` -> `Protected`, NOT `Weak enforcement`:**
   Neutral (`?all` / missing `all`) is not SPF `pass`, so DMARC still fails forgeries and the enforcing policy (`quarantine` or `reject`) blocks them. Keeps `PROTECTED_QUARANTINE` / `PROTECTED_REJECT` and emits a **`low` finding** (`-1 pt`): `"SPF ends in ?all (neutral); DMARC still blocks forgeries, but tighten to ~all or -all for receivers that check SPF alone."` (or `"SPF has no all mechanism (neutral)..."`).
3. **SPF syntax error / `> 10` lookups (`permerror`) / missing SPF / unresolved include under `p=quarantine` / `p=reject` -> `Protected`, NOT `Weak enforcement`:**
   SPF `permerror` / `none` is not `pass`, so forgeries still fail DMARC and are quarantined/rejected. The real operational risk is **legitimate mail failing SPF**. Keeps `PROTECTED_QUARANTINE` / `PROTECTED_REJECT`, emits a **`high` finding** (`-5 pts`), flags **`"Not yet"`** in `"Ready for p=reject?"`, and surfaces in Stage 3 Sender reputation (`dns_hygiene`).
4. **`WEAK_ENFORCEMENT` (`50–69`) is strictly reserved for real DMARC bypasses under an enforcing `p`:**
   - `pct < 100` (`DMARC_PCT_PARTIAL`) — `(100 - pct)%` of failing forgeries bypass the policy.
   - `sp=none` under an enforcing `p` (`DMARC_SP_NONE`) — arbitrary subdomains can be spoofed freely.
   - DKIM/SPF state that lets a forged message pass DMARC: overly broad internet CIDR (`SPF_BROAD_CIDR`, e.g. `ip4:0.0.0.0/0`..`/8` or `ip6:::/0`..`/15`), factorable RSA DKIM key `< 1024` bits (`DKIM_WEAK_KEY`), or a non-revoked wildcard `*._domainkey` record (`DKIM_WILDCARD_SIGNING`).
5. **Within-band score & `DMARC_QUARANTINE` severity adjustment:**
   - Formula unchanged: `score = clamp(band_top - sum(SCORE_PENALTY[f.severity]), band_bottom, band_top)` (`critical=8, high=5, medium=3, low=1, info=0`).
   - `DMARC_QUARANTINE` uses **`severity="info"` (`0` penalty)** with copy: `"Forged mail is sent to spam. A valid choice to limit false positives; p=reject is the next step when the sender inventory is clean."`
   - Clean `PROTECTED_QUARANTINE` (`bakcell.com`, `github.com`) scores **`89`**; clean `PROTECTED_REJECT` scores **`100`** (`99` on `example.com` without `rua=`).
6. **Preserved invariants:**
   - `DOMAIN_PARKED` remains a separate `high` finding (`parked=True`).
   - `rua.py`: DKIM pass for an unrelated domain remains `UNKNOWN`, never `FORWARDER`.
   - `_spf_without_enforcement` (`authnone.test`): `SPF -all` + DKIM + `p=none` keeps its accurate non-overstated summary.

### 2.4 Separate Indicator: `"Ready for p=reject?"` (`reject_readiness`)
Added as a pure helper `reject_readiness(verdict_result: dict, scan: dict, inventory: dict | None = None) -> dict` in `app/verdict.py` (attached to API/UI responses, **never** altering `verdict` or `posture_score`):

```python
{
    "status": "already_reject" | "ready" | "not_yet",
    "label": "Already at p=reject" | "Yes" | "Not yet",
    "reasons": [str, ...],   # empty when "already_reject" or "ready"
}
```
Evaluation rules:
1. If `verdict == PROTECTED_REJECT`: `status = "already_reject"`, `label = "Already at p=reject"`.
2. Otherwise collect blocking reasons:
   - Any active SPF or DMARC enforcement fault (`verdict` in `(SPOOFABLE, WEAK_ENFORCEMENT)` and non-`info` SPF/DMARC findings) -> `"Resolve active SPF/DMARC gaps first (<finding codes>)"`.
   - No real DKIM key found in DNS **and** no aligned DKIM pass seen in a matching RUA inventory -> `"DKIM signing not verified (alignment relies on SPF only — forwarded legitimate mail would fail under p=reject)"`.
   - DMARC `rua=` missing -> `"No DMARC rua reporting address configured"`.
   - No matching RUA inventory uploaded for this organizational domain -> `"No DMARC aggregate (RUA) reports uploaded yet for this domain"`.
   - Matching RUA inventory has `UNAUTHORIZED` or `UNKNOWN` senders with `volume > 0` -> `"<N> unauthorized and <M> unknown sender(s) in RUA must be resolved or confirmed as spoofing"`.
3. If `reasons` is empty -> `status = "ready"`, `label = "Yes"`; else `status = "not_yet"`, `label = "Not yet"`.

### 2.5 Roadmap, Drift, Report/PDF & Demo Cache Updates
- **`app/roadmap.py`:**
  - When `verdict == PROTECTED_QUARANTINE`, the `Move to p=reject` step is framed as an **optional hardening step once RUA inventory is clean**, not a defect fix (`timeline.label` notes protection is active at `p=quarantine`).
  - Update `VERDICT_PLAIN` keys to the 5 new constants.
- **`app/monitor.py` & `scripts/seed_drift.py`:**
  - Update `VERDICT_RANK` to 5 levels (`SPOOFABLE < MONITORING < WEAK_ENFORCEMENT < PROTECTED_QUARANTINE < PROTECTED_REJECT`).
  - Moving `PROTECTED_REJECT -> PROTECTED_QUARANTINE` emits `verdict_changed` (`severity="high"`, `direction="regression"`), and `innoway.az` seeded drift transitions `PROTECTED_REJECT -> SPOOFABLE`.
- **15 Cached Snapshot Domains (`fixtures/demo_cache.json`) Under Stage 1:**
  - `SPOOFABLE` (1): `innoway.az`
  - `MONITORING` (3): `ada.edu.az`, `azercell.com`, `mit.edu`
  - `WEAK_ENFORCEMENT` (1): `pashabank.az` (`p=reject` with `sp=none`)
  - `PROTECTED_QUARANTINE` (2): `bakcell.com`, `github.com` (`p=quarantine`, `pct=100`, valid SPF/DKIM, zero gaps)
  - `PROTECTED_REJECT` (8): `bbc.co.uk`, `example.com`, `google.com`, `gov.az`, `kapitalbank.az`, `microsoft.com`, `paypal.com`, `wikipedia.org`

### 2.6 Complete List of Existing Tests With Changed Expectations (Stage 1)

Every changed expectation in `tests/` is purely from renaming/splitting the 4 legacy verdict constants into the 5 Core V2 verdicts:

| File & Test | Old Expectation | New Expectation | Justification |
| :--- | :--- | :--- | :--- |
| `tests/test_verdict.py::test_verdicts` (`enforced.test`, `softall.test`, `mail.enforced.test`) | `ENFORCED` | `PROTECTED_REJECT` | Clean `p=reject` at `pct=100` with valid SPF (`-all`/`~all`) is now `PROTECTED_REJECT`. |
| `tests/test_verdict.py::test_verdicts` (`monitored.test`) | `MONITORED_ONLY` | `MONITORING` | `p=none` with valid `rua=` renamed from `MONITORED_ONLY` to `MONITORING`. |
| `tests/test_verdict.py::test_verdicts` (`quarantine.test`) | `PARTIALLY_PROTECTED` | `PROTECTED_QUARANTINE` | Clean `p=quarantine` (`pct=100`, `v=spf1 -all`, no `sp=none`) is valid RFC 7489 enforcement, no longer penalised as partial. |
| `tests/test_verdict.py::test_verdicts` (`pct.test`, `spnone.test`) | `PARTIALLY_PROTECTED` | `WEAK_ENFORCEMENT` | `pct=25` and `sp=none` under `p=reject` allow forged messages to bypass DMARC enforcement. |
| `tests/test_verdict.py::test_verdicts` (`neutral.test`, `noall-reject.test`) & `test_neutral_spf_under_enforcing_dmarc_explains_no_weight` | `PARTIALLY_PROTECTED`, `SPF_NEUTRAL_ALL`/`SPF_NO_ALL` `medium` (`drives_verdict=True`) | `PROTECTED_REJECT` (driver `DMARC_ENFORCED`), `SPF_NEUTRAL_ALL`/`SPF_NO_ALL` `low` (`drives_verdict=False`) | Neutral SPF is not `pass`, so `p=reject` still blocks forgeries; `noall-quarantine.test` similarly becomes `PROTECTED_QUARANTINE` (driver `DMARC_QUARANTINE`) with `SPF_NO_ALL` `low`. |
| `tests/test_verdict.py::test_verdicts` (`lookups.test`, `badinclude.test`, `nospf.test`) | `PARTIALLY_PROTECTED` | `PROTECTED_REJECT` (driver `DMARC_ENFORCED`) + `high` SPF finding + `reject_readiness == "not_yet"` | SPF `permerror` / `none` does not pass forgeries, so `p=reject` still blocks spoofing; the risk is legitimate mail failing SPF (`high` finding `-5 pts` + `"Not yet"` readiness). |
| `tests/test_verdict.py::test_inherited_policy_with_explicit_sp` (`news.spset.test`) | `PARTIALLY_PROTECTED` | `PROTECTED_QUARANTINE` | Subdomain inherits explicit `sp=quarantine` (`pct=100`) with `v=spf1 -all` and zero gaps -> `PROTECTED_QUARANTINE`. |
| `tests/test_verdict.py::test_parked_finding_is_separate_from_verdict` (`parked.test`, `parkednull.test`) | `PARTIALLY_PROTECTED`, `MONITORED_ONLY` | `PROTECTED_QUARANTINE`, `MONITORING` | `parked.test` has clean `p=quarantine` + `v=spf1 -all` (while still emitting `DOMAIN_PARKED` `high` finding separately); `parkednull.test` has `p=none` + `rua=`. |
| `tests/test_verdict.py::test_parked_with_reject_not_flagged` (`parkedlocked.test`) | `ENFORCED` | `PROTECTED_REJECT` | Locked parked domain at `p=reject; sp=reject` + `v=spf1 -all` maps to `PROTECTED_REJECT`. |
| `tests/test_verdict.py::test_pnone_with_rua_gets_finding_but_monitored_summary` (`authnonerua.test`) | `MONITORED_ONLY` | `MONITORING` | `p=none` with `rua=` maps to `MONITORING`. |
| `tests/test_watches.py::test_score_bands_follow_the_verdict_order` | 4-band `SCORE_BANDS`, `_result("ENFORCED", "low") == 99` | 5-band `SCORE_BANDS` (`0-24`, `25-49`, `50-69`, `70-89`, `90-100`), `_result("PROTECTED_REJECT", "low") == 99` | Updated to the 5 Core V2 bands while preserving exact clamping rules. |
| `tests/test_watches.py::test_score_is_stored_with_each_scan` & `test_run_now_goes_through_the_claim` | `verdict == "ENFORCED"`, `75 <= score <= 100` | `verdict == "PROTECTED_REJECT"`, `90 <= score <= 100` | `make_scan()` (`p=reject`, `sp=reject`, `v=spf1 -all`) lands in `PROTECTED_REJECT` (`90–100`). |
| `tests/test_dashboard.py::test_batch_partial_failure_is_rows_not_failed_batch` & offline tests (`a.test`, `c.test`, `d.test`) | `a=ENFORCED`, `c=PARTIALLY_PROTECTED`, `d=MONITORED_ONLY`, 4-key `counts` | `a=PROTECTED_REJECT`, `c=PROTECTED_QUARANTINE`, `d=MONITORING`, 5-key `counts` (`WEAK_ENFORCEMENT: 0`) | `c.test` has clean `p=quarantine` + `v=spf1 ~all` -> `PROTECTED_QUARANTINE`; `a.test` -> `PROTECTED_REJECT`; `d.test` -> `MONITORING`. |
| `tests/test_monitor.py::test_verdict_regression_and_improvement`, `test_failed_scans_never_produce_events`, `test_posture_report_over_seeded_history` | `"ENFORCED"`, `"MONITORED_ONLY"`, `"PARTIALLY_PROTECTED"` | `"PROTECTED_REJECT"`, `"MONITORING"`, `"PROTECTED_QUARANTINE"` (`WEAK_ENFORCEMENT: 0` in `counts`) | `q.test` (`p=quarantine` + `-all`) is `PROTECTED_QUARANTINE`; `x.test` regresses `PROTECTED_REJECT -> MONITORING`. |
| `tests/test_lookalike_ui.py:129` | `"fs-banner st-ENFORCED"` | `"fs-banner st-PROTECTED_REJECT"` | CSS status class on `/report` banner follows `verdict['verdict']`. |
| `tests/test_ui_v2.py::test_explain_verdict_decision_matches_verdict_engine_across_all_bands` & `test_planned_pages_how_verdicts_work_reports_settings_and_first_login` | 4 bands (`SPOOFABLE`, `MONITORED_ONLY`, `PARTIALLY_PROTECTED`, `ENFORCED`) + `'Why p=quarantine is classed as "Partially protected"'` | All 5 bands (`SPOOFABLE`, `MONITORING`, `WEAK_ENFORCEMENT`, `PROTECTED_QUARANTINE`, `PROTECTED_REJECT`) + `'Why p=quarantine is Protected'` & `'Ready for p=reject?'` | Exercises all 5 Core V2 bands and updated `How verdicts work` section headings. |
| `tests/test_db.py`, `tests/test_auth.py`, `tests/test_nicegui_dashboard.py` | Literal `"ENFORCED"` passed into `db.save_scan` / `history.save` | `"PROTECTED_REJECT"` | Aligns stored test scan fixtures with the new verdict enum. |

*(Note: Stage 2 will additionally update `tests/conftest.py` and route tests where verified-domain ownership and RBAC permissions become required — every Stage 2 test adjustment will likewise be itemised in the Stage 2 report.)*

---

## 3. Stage 2 — Organisations, Verified Domains, Users & Permission RBAC

### 3.1 Multi-Tenant Data Model (`app/db.py`)

```mermaid
erDiagram
    organizations ||--o{ domains : "owns"
    organizations ||--o{ roles : "defines"
    organizations ||--o{ users : "employs"
    roles ||--o{ role_permissions : "grants"
    roles ||--o{ users : "assigned_to"
    organizations ||--o{ scans : "scopes"
    organizations ||--o{ inventories : "scopes"
    organizations ||--o{ monitored_domains : "scopes"
    organizations ||--o{ change_events : "scopes"
    organizations ||--o{ lookalike_scans : "scopes"
    organizations ||--o{ audit_log : "records"

    organizations {
        int id PK
        text name
        text slug UK
        text created_at
        text updated_at
    }
    domains {
        int id PK
        int org_id FK
        text name
        text status "pending|verified|verification_lost|failed"
        text verify_token
        text verified_at
        text last_checked_at
        text last_error
        int seeded_demo "1 = Demo-verified (seeded)"
        int created_by FK
        text created_at
    }
    roles {
        int id PK
        int org_id FK
        text name
        text slug
        text description
        int is_system
        text created_at
        text updated_at
    }
    role_permissions {
        int role_id FK
        text permission
    }
    users {
        int id PK
        int org_id FK
        text email UK
        text username UK
        text display_name
        int role_id FK
        text password_hash
        int must_change_password
        int disabled
        text invite_token_hash
        real invite_expires_at
        text auth_provider "local (ext: oidc|saml)"
        text external_subject
        int mfa_enabled "0 (ext: totp)"
        text created_at
        text updated_at
        text last_login_at
    }
    audit_log {
        int id PK
        int org_id FK
        int actor_user_id FK
        text actor_email
        text action
        text target_type
        text target_id
        text ip_address
        text detail_json
        text created_at
    }
```

### 3.2 Idempotent SQLite Migration Strategy (`init_db()`)
1. **Create new tables (`IF NOT EXISTS`):** `organizations`, `domains` (`UNIQUE(org_id, name)`), `roles` (`UNIQUE(org_id, slug)`, `UNIQUE(org_id, name)`), `role_permissions` (`PRIMARY KEY (role_id, permission)`), and `audit_log`.
2. **Enforce append-only `audit_log` in SQLite:**
   ```sql
   CREATE TRIGGER IF NOT EXISTS audit_log_no_update
   BEFORE UPDATE ON audit_log BEGIN
       SELECT RAISE(ABORT, 'audit_log is append-only');
   END;
   CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
   BEFORE DELETE ON audit_log BEGIN
       SELECT RAISE(ABORT, 'audit_log is append-only');
   END;
   ```
3. **Upgrade existing tables idempotently:**
   - `users`: add `org_id`, `email`, `display_name`, `role_id`, `disabled`, `invite_token_hash`, `invite_expires_at`, `auth_provider`, `external_subject`, `mfa_enabled` (`CREATE UNIQUE INDEX IF NOT EXISTS users_email_uq ON users(email COLLATE NOCASE) WHERE email IS NOT NULL`).
   - `scans`, `change_events`, `lookalike_scans`, `audit_history`: add `org_id INTEGER NOT NULL DEFAULT 1` and composite `(org_id, ...)` indexes.
   - Composite primary-key upgrades (`monitored_domains`, `inventories`, `lookalike_marks`): if `PRAGMA table_info(...)` shows `org_id` is not yet part of the table's primary key, rebuild in a single transaction (`CREATE TABLE <table>_v2 (..., PRIMARY KEY (org_id, ...))`, copy existing rows with `COALESCE(org_id, 1)`, `DROP TABLE <table>`, `ALTER TABLE <table>_v2 RENAME TO <table>`).
   - Backfill any pre-existing `users` rows (`org_id IS NULL`): create Default Organisation (`id = 1`), seed the 6 default roles on `org_id = 1`, assign the earliest existing user to `Org owner`, and backfill `email = username || '@setup.failsafe.internal'` if `email IS NULL`.

### 3.3 Domain Ownership Lifecycle & Quick Check
1. **Onboarding (`POST /api/domains` — requires `domain.manage`):**
   - Normalises domain, inserts into `domains` with `status = 'pending'`, `verify_token = "failsafe-verify=" + secrets.token_hex(24)`.
   - UI shows exact DNS instruction: publish `TXT` at `_failsafe-verify.<domain>` with value `failsafe-verify=<token>`.
   - Writes `domain.add` to `audit_log`.
2. **Verification (`POST /api/domains/{domain}/verify` — requires `domain.verify`):**
   - Reuses shared constant-time TXT verification helper in `app/smtp_demo.py` (`verify_txt_token("_failsafe-verify." + domain, verify_token, lookup=get_txt)`).
   - Match -> `status = 'verified'`, `verified_at = now`, `last_checked_at = now`, `last_error = None` (`audit_log`: `domain.verify.success`), and triggers initial baseline scan.
   - DNS lookup error / no matching TXT -> `status = 'failed'` (or stays `'pending'` with `last_error` populated so operator can retry without losing their token; explicit state `'failed'` recorded when verification attempt fails; `audit_log`: `domain.verify.failure`).
3. **Periodic Re-Verification (`app/monitor.py`):**
   - On scheduled watch cycles (at least once per `FAILSAFE_VERIFY_RECHECK_SECONDS`, default `3600` s; skipped for `seeded_demo = 1` in offline demo mode): checks `_failsafe-verify.<domain>`.
   - If DNS returns `nxdomain` or `nodata` (or `ok` without the token — **not** transient `timeout`/`servfail`, preventing flapping on brief DNS blips!): transitions domain to `status = 'verification_lost'`, pauses its watch (`enabled = 0`), writes a `high` drift event + `domain.verification_lost` audit entry.
4. **Strict Verified-Domain Gate:**
   - Portfolio (`/`, `/domains`, `/domains/{domain}`, `/senders`, `/monitoring`, `/reports`, `/lookalike`), `POST /api/scan`, `POST /api/scan/batch`, `POST /api/watches`, `POST /api/lookalike`, `POST /api/simulate`, `POST /api/smtp-demo/*`, and `GET /api/report/pdf` operate **exclusively** on `status = 'verified'` domains belonging to `request.state.user["org_id"]`.
   - **RUA Upload (`POST /api/rua`):** Parses uploaded XML via `defusedxml`, inspects every `policy_published.domain`, and **rejects with HTTP `403`** (without saving!) unless every `policy_published.domain` equals or is a subdomain of a `status = 'verified'` domain in the actor's organisation (`audit_log`: `rua.rejected` / `rua.upload`).
5. **Quick Check (`/quick-check` & `POST /api/quick-check` — requires `quickcheck.run`):**
   - Passive public DNS lookup (`collect` + `evaluate` + Stage 3 `reputation`) for **any** domain.
   - **Zero persistence:** Never calls `db.save_scan`, never creates a watch, never enters `domains` or `audit_history` (only logs `quickcheck.run` with the domain name in `audit_log`), and displays a prominent banner: *"Ephemeral quick check — passive public DNS only, not saved to your organisation's portfolio or monitored."*

### 3.4 Users, Identity, First-Run Bootstrap & Extension Points
- **Email Login Identity:**
  - Users authenticate with their email (`case-insensitive`, e.g. `analyst@demo.failsafe.example`).
  - Creating a user (`POST /api/org/users`, requires `user.manage`) enforces that the email's domain part matches one of the organisation's `status = 'verified'` domains (`seeded_demo = 0` in live mode; `demo.failsafe.example` in demo mode). Emails on external or `pending`/`failed`/`verification_lost` domains are rejected with `422`.
- **No Self-Signup & Provisioning:**
  - Admin creates a user -> defaults to `Read-only / Auditor` role unless an allowed role is selected -> generates a one-time random 18-byte password **and** an optional 24-hour single-use invite link (`/invite/<raw_token>`, stored only as SHA-256 `invite_token_hash` with `invite_expires_at = now + 86400`), sets `must_change_password = 1`, and displays the one-time credential **once**.
- **Wazuh-Style First Run (`ensure_initial_admin`):**
  - On an empty database (`user_count() == 0`), creates initial `Org owner` (`owner@setup.failsafe.internal`, also accepting `admin` as alias while `must_change_password = 1` so existing first-boot muscle memory works), prints the random password once to stdout, forces password change on first login, and prompts the owner to add & verify their organisation's first domain.
- **Immediate Session Death:**
  - Disabling a user (`disabled = 1`), resetting their password, or revoking sessions deletes all `auth_sessions` rows for `user_id` immediately, and `lookup_session()` enforces `WHERE u.disabled = 0` on every HTTP & WebSocket request.
- **SSO (OIDC/SAML) & MFA (TOTP) Extension Points (Documented, Not Implemented Now):**
  - `users.auth_provider` (`'local'` today; `'oidc'` / `'saml'` later) + `users.external_subject` (`sub` / `NameID`) allow mapping IdP assertions directly to an org user whose email domain matches a verified org domain.
  - `users.mfa_enabled` + `auth_sessions` pre-MFA step (`mfa_verified_at`) provide a clean two-step hook between `authenticate_user()` and full session issuance without restructuring `AuthMiddleware`.

### 3.5 Permission-Based RBAC Matrix (`app/rbac.py`)

**Rule:** Application code checks **permissions only** (`require_permission("scan.run")`), **never role names**.

| Permission | Org owner | SOC admin | Security engineer | SOC analyst | System / Network admin | Read-only / Auditor |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `domain.view` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `domain.manage` | ✓ | — | — | — | ✓ | — |
| `domain.verify` | ✓ | — | — | — | ✓ | — |
| `scan.run` | ✓ | — | ✓ | ✓ | ✓ | — |
| `quickcheck.run` | ✓ | ✓ | ✓ | ✓ | ✓ | — |
| `monitor.view` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `monitor.manage` | ✓ | ✓ | ✓ | — | — | — |
| `event.ack` | ✓ | ✓ | ✓ | ✓ | — | — |
| `rua.upload` | ✓ | — | ✓ | — | — | — |
| `report.view` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `report.export` | ✓ | ✓ | ✓ | ✓ | — | — |
| `lookalike.manage` | ✓ | — | ✓ | — | — | — |
| `validation.run` | ✓ | — | ✓ | — | — | — |
| `automation.view` | ✓ | ✓ | ✓ | ✓ | — | ✓ |
| `automation.run` | ✓ | — | ✓ | — | — | — |
| `automation.manage` | ✓ | — | ✓ | — | — | — |
| `user.manage` | ✓ | ✓ | — | — | — | — |
| `role.manage` | ✓ | ✓ | — | — | — | — |
| `audit.view` | ✓ | ✓ | — | — | — | ✓ |
| `settings.manage` | ✓ | — | — | — | — | — |

#### Separation-of-Duties & Anti-Escalation Enforcement
1. **Grant ceiling:** An actor with `role.manage` or `user.manage` can only create/modify roles or assign roles whose permission set `R` satisfies `R ⊆ actor.permissions`. Thus `SOC admin` cannot assign `Org owner`, `Security engineer`, or `System admin` (each holds permissions `SOC admin` lacks, such as `automation.run`, `validation.run`, `domain.manage`, `settings.manage`), nor add those permissions to any role.
2. **No self-role mutation / self-disable:** `actor.id == target_user.id` is rejected (`403`) on role change and account disable.
3. **Last-owner invariant:** An organisation's last active user holding the full 20-permission `Org owner` set cannot be disabled, deleted, or moved to another role (`409`), and `Org owner` system role cannot lose permissions.
4. **Planned Automation gating:** Sidebar adds `Planned -> Automation` (`/planned/automation`), rendered in `_shell_open.html` **only** when `'automation.view' in user_permissions` and enforced server-side (`403` without `automation.view`; `POST /api/automation/*` stubs gated by `automation.run` / `automation.manage`).

### 3.6 Route-to-Permission Enforcement Map

| Route / Action | Method | Required Permission | Org / Domain Scope Check |
| :--- | :--- | :--- | :--- |
| `/`, `/api/overview`, `/api/dashboard` | `GET` | `domain.view` | `org_id` verified domains only |
| `/domains`, `/api/domains`, `/domains/{d}` | `GET` | `domain.view` | `org_id` + domain belongs to `org_id` (`404` otherwise to prevent cross-org enumeration) |
| `/api/org/domains`, `/api/org/domains/{d}` | `POST`, `DELETE` | `domain.manage` | `org_id` |
| `/api/org/domains/{d}/verify` | `POST` | `domain.verify` | `org_id` |
| `/api/scan`, `/api/scan/batch` | `POST` | `scan.run` | `org_id` + `status == 'verified'` |
| `/quick-check`, `/api/quick-check` | `GET`, `POST` | `quickcheck.run` | Ephemeral, not stored |
| `/monitoring`, `/api/monitor`, `/api/watches`, `/api/changes`, `/api/posture` | `GET` | `monitor.view` | `org_id` |
| `/api/watches`, `/api/watches/{d}`, `/api/watches/{d}/run`, `/api/monitor` | `POST`, `PATCH`, `DELETE` | `monitor.manage` | `org_id` + `status == 'verified'` |
| `/api/events/{id}/ack` | `POST` | `event.ack` | `event.org_id == actor.org_id` (`404` if foreign) |
| `/senders`, `/api/rua/latest` | `GET` | `domain.view` | `org_id` |
| `/api/rua`, `/api/rua/demo` | `POST` | `rua.upload` | `policy_published.domain` verified in `org_id` |
| `/reports`, `/report` | `GET` | `report.view` | `org_id` + verified domain |
| `/api/report/pdf` | `GET` | `report.export` | `org_id` + verified domain |
| `/lookalike`, `/api/lookalike/{d}` | `GET` | `domain.view` | `org_id` + verified domain |
| `/api/lookalike`, `/api/lookalike/mark`, `/lookalike/results` | `POST`, `DELETE` | `lookalike.manage` | `org_id` + verified domain |
| `/api/simulate`, `/api/smtp-demo/*` | `POST` | `validation.run` | `org_id` + verified domain |
| `/planned/automation` | `GET` | `automation.view` | Hidden in nav & `403` without `automation.view` |
| `/settings/org` (`PATCH /api/org`) | `GET` / `PATCH` | `domain.view` / `settings.manage` | `org_id` |
| `/settings/users`, `/api/org/users/*` | `GET`, `POST`, `PATCH` | `user.manage` | `org_id` + grant-ceiling + verified email domain |
| `/settings/roles`, `/api/org/roles/*` | `GET`, `POST`, `PATCH`, `DELETE` | `role.manage` | `org_id` + grant-ceiling |
| `/settings/audit`, `/api/org/audit` | `GET` | `audit.view` | `org_id` |
| NiceGUI `/` / WebSocket | `GET`, `WS` | Authenticated + per-action permission check | `org_id` |

### 3.7 Stage 2 UI & Demo Seed (`scripts/demo.ps1`)
- **Settings Hub (`/settings`):** Tabbed admin workspace (showing only tabs the logged-in user has permission for): **Profile & Password**, **Organisation**, **Users**, **Roles & Permissions**, **Audit Log**.
- **Domains Page (`/domains`):** `"Add domain"` modal + verification banner for `pending` / `failed` / `verification_lost` domains showing the copyable `_failsafe-verify.<domain>` TXT record and `"Verify now"` / `"Retry verification"` button; separate **"Quick check"** page (`/quick-check`) in the sidebar for non-stored lookups of external domains.
- **Demo Seed (`scripts/demo.ps1`):**
  1. **Primary Org — `Demo Org` (`slug: demo-org`):**
     - Verified org identity domain: `demo.failsafe.example` (`status='verified'`) + fictional `northwind.example` (`status='verified'`, `seeded_demo=1` so the 3 RUA fixtures belong to Demo Org cleanly).
     - The 15 cached snapshot domains (`innoway.az`, `github.com`, etc.) seeded with `status='verified'`, `seeded_demo=1` and **visibly badged `"Demo-verified (seeded)"`** in the Domains table, Domain detail header, and Reports.
     - 6 role accounts on `@demo.failsafe.example` (`owner@demo.failsafe.example`, `socadmin@demo.failsafe.example`, `engineer@demo.failsafe.example`, `analyst@demo.failsafe.example`, `sysadmin@demo.failsafe.example`, `auditor@demo.failsafe.example`), preserved across restarts just like our persistent auth fix (printed once when created or when `-ResetAuth` is passed).
  2. **Secondary Isolated Org — `Contoso Sandbox Org` (`slug: sandbox-org`):**
     - Verified domain `contoso-sandbox.example` (`owner@contoso-sandbox.example`) with its own empty/isolated state for automated & manual cross-org IDOR verification.

### 3.8 Complete List of Existing Tests With Changed Expectations (Stage 2)

Every existing HTTP test update in Stage 2 reflects the new **verified-domain ownership gate** (only `status='verified'` domains belonging to `actor.org_id` may be scanned, watched, reported, lookalike-checked, or receive RUA uploads; external unowned domains use `/quick-check`):

| File & Test | Old Setup / Expectation | New Setup / Expectation | Justification |
| :--- | :--- | :--- | :--- |
| `tests/test_auth.py::test_authenticated_pdf_export_returns_pdf` & `test_report_escapes_malicious_txt_record_in_rendered_html` | Queried `/api/report/pdf` and `/report` on unverified `pnone.test` / `xss.test` | Calls `verify_test_domains("pnone.test")` / `verify_test_domains("xss.test")` before generating report | Reports and PDF exports are now restricted to verified organisation domains (`404` otherwise). |
| `tests/test_lookalike.py::test_api_validation`, `test_api_scan_store_mark_and_unmark`, `test_offline_*` | Called `/api/lookalike*` without verified domain registration | `api()` helper calls `verify_test_domains("northwind.example", "innoway.az")` | Lookalike DNS scans and marks are restricted to verified organisation domains (`403`/`404` otherwise). |
| `tests/test_lookalike_ui.py` (`env` fixture) | Rendered `/lookalike`, `/lookalike/results`, and `/report` without verified domain registration | Registers `verify_test_domains("northwind.example", "nothing-stored.example", "github.com")` in fixture | UI lookalike and report routes enforce verified domain ownership per organisation. |
| `tests/test_lookalike_watch.py::test_api_add_and_toggle_lookalikes`, `test_manual_lookalike_scans_*`, `test_dashboard_apis_*` | Created watches and lookalike scans via API on unregistered `a.test`, `b.test`, `c.test`, `brand.test`, `other.test` | Calls `verify_test_domains(...)` for those fixture domains | Watch creation, portfolio dashboard APIs, and manual lookalike scans require verified org domains. |
| `tests/test_monitor.py::test_api_endpoints` | Added `example.com` and queried `/api/posture` on `x.test` without verified registration | Calls `verify_test_domains("x.test", "example.com")` | `POST /api/monitor` (`action=add`) and `GET /api/posture` (`verified_only=True`) require verified org domains. |
| `tests/test_nicegui_dashboard.py::test_app_keeps_existing_endpoints_and_restores_history` | Scanned `pnone.test` and uploaded `northwind.example` RUA without verified registration | Calls `verify_test_domains("pnone.test", "northwind.example")` | `POST /api/scan`, `POST /api/simulate`, and `POST /api/rua` (`policy_published.domain`) enforce verified org domain ownership. |
| `tests/test_ui_overview.py::test_overview_range_filtering_and_ack_persistence` & `test_pages_render_offline_*` | Saved scans for `drift.example` / `secret-tenant.example` without verified registration | Calls `verify_test_domains("drift.example")` / `verify_test_domains("secret-tenant.example")` | `/api/overview`, `/domains/{d}`, `/report`, and `/api/report/pdf` scope strictly to verified org domains. |
| `tests/test_ui_v2.py::test_api_domains_*`, `test_smtp_demo_and_rua_demo_*`, `test_three_layout_templates_*` | `GET /domains/stray-uncached.example` returned `502` (attempted live/offline scan on unowned domain) | Registers `alpha.example`, `zeta.example`, `northwind.example`, `cached.example`; unowned `/domains/stray-uncached.example` now returns `404` while `POST /api/quick-check` returns `502`, and neither pollutes `portfolio(verified_only=True)` | Unowned domains are blocked at the org boundary (`404`) on `/domains/{d}`, while ephemeral `/api/quick-check` handles external lookups without persistence. |
| `tests/test_watches.py::test_watch_validation_*`, `test_env_default_interval_*`, `test_watch_crud_*`, `test_run_now_*` | Created/ran watches via `/api/watches*` on unregistered `a.test` | Calls `verify_test_domains("a.test")` | Scheduled watch APIs require verified domain ownership in the actor's organisation. |

---

## 4. Stage 3 — Sender Reputation (`app/reputation.py`)

### 4.1 Model & Separation Guarantee
- Module: `app/reputation.py` (`assess_reputation(domain, scan, ...) -> dict`, never raises).
- Ratings: `GOOD` (`Good`), `FAIR` (`Fair`), `AT_RISK` (`At risk`), `UNKNOWN` (`Unknown`).
- **Complete separation:** Reputation never modifies `verdict.evaluate()` or `verdict.posture_score()`. Stored in `reputation_checks (id, org_id, domain, checked_at, rating, offline, result_json)` for verified org domains, and computed in-memory for `/quick-check`.

### 4.2 Signals, Provenance & Network Safety

| Signal Key | What Is Checked | Thresholds / Rules | Offline & Safety Behaviour |
| :--- | :--- | :--- | :--- |
| `domain_age` | Authoritative RDAP registration timestamp (`eventAction == "registration"`, RFC 9082 / RFC 9083 / RFC 9224) via vendored IANA `fixtures/rdap_bootstrap.json` (`https://data.iana.org/rdap/dns.json`) | `< 30d` (`FAILSAFE_REP_AGE_RISK_DAYS`): `AT_RISK`; `30..179d` (`FAILSAFE_REP_AGE_FAIR_DAYS`): `FAIR`; `>= 180d`: `GOOD`; no RDAP for TLD (e.g. `.az`) or redacted registration date: `UNKNOWN` | **SSRF-hardened:** HTTPS `:443` only, URL prefix must match IANA bootstrap service list, DNS pre-resolution rejects loopback/private/link-local/multicast/reserved IPs, HTTP redirects disabled, `4.0 s` timeout, `256 KB` body cap. Offline reads `fixtures/reputation_cache.json` or returns `UNKNOWN`. |
| `tld_risk` | Versioned static JSON (`FAILSAFE_TLD_RISK_FILE`, optional) requiring `source_name`, `source_url`, and `published_at` (plus optional `sample: true` flag) | Listed in configured feed -> `FAIR` (cites exact `source_name` + `published_at`); when `sample: true` (e.g. `tests/fixtures/reputation/tld_risk_sample.json`), UI explicitly badges **`"Sample data — not a real feed"`** wherever shown; unconfigured -> `UNKNOWN` (neutral, no penalty) | **Zero unverified data:** Never presents sample or unverified data as real statistics. |
| `blocklists` | `<org_domain>.dbl.spamhaus.org` (`A`) and `<reversed-ip>.zen.spamhaus.org` (`A`) for MX / SPF `ip4` hosts | Controlled by `FAILSAFE_DNSBL_ENABLED` (default `0`; opt-in `1`). DBL `127.0.1.2..106` or ZEN `127.0.0.2..11` -> `AT_RISK`. Spamhaus open-resolver error codes `127.255.255.252..255` -> `UNKNOWN` (`"DNSBL query refused by open resolver"` — **never** misreported as listed!). `NXDOMAIN` -> `GOOD`. | Respects `FAILSAFE_OFFLINE=1` (`reputation_cache.json`). `README.md` + UI note explicitly state Spamhaus free mirror eligibility is limited to low-volume non-commercial use and organisation deployments must verify licensing. |
| `dns_hygiene` | MX presence (or RFC 7505 Null MX `0 .`), MX IP reverse DNS (`PTR`), `_mta-sts` TXT (RFC 8461), `_smtp._tls` TXT (RFC 8460 TLS-RPT), zone `DNSKEY`/`DS` (DNSSEC), DKIM key length, SPF lookup headroom | RSA DKIM `< 1024` bits or SPF `> 10` lookups -> `AT_RISK`; missing MX PTR (on mail-receiving domain), `1024`-bit DKIM, missing MTA-STS/TLS-RPT, or `9–10` SPF lookups -> `FAIR`; all clean -> `GOOD` | Uses passive DNS via `app/collector.py` (`get_txt`, `get_ptr`, plus `get_tls_rpt` and `get_dnssec` helpers backed by `demo_cache.json` / `reputation_cache.json` when offline). |
| `bulk_sender` | Google / Yahoo published DNS-observable bulk-sender baseline: valid SPF, valid DKIM (`>= 1024` bits, `2048` recommended), published DMARC (`>= p=none` with `rua=`), and valid MX/PTR | Missing SPF, DKIM, or DMARC -> `FAIR` (notes bulk receivers may throttle or spam-folder high-volume mail); all present -> `GOOD` | Pure function over collected DNS records; explicitly states non-DNS factors (spam-complaint rate, one-click List-Unsubscribe headers) cannot be observed from DNS. |

### 4.3 UI & Required Offline Fixtures
- **UI surfaces:**
  1. `Domain detail` (`/domains/{domain}`): **Sender reputation** card beside the Protection verdict card, listing rating badge (`Good` / `Fair` / `At risk` / `Unknown`) and every signal row with its source and timestamp.
  2. `Domains` table (`/domains`) & `Quick check` (`/quick-check`): **Reputation** column with badge + hover summary.
  3. `How verdicts work` (`/how-verdicts-work`): new section explaining why **Protection verdict** (anti-spoofing) and **Sender reputation** (deliverability / infrastructure trust) are intentionally independent.
- **Offline test fixtures (`tests/fixtures/reputation/`):**
  1. `young-brand.example` — registered 12 days ago via RDAP -> `AT_RISK` (`domain_age`).
  2. `promo-mail.online` — uncommon/elevated TLD in fixture feed + 90 days old -> `FAIR` (`tld_risk` + `domain_age`).
  3. `listed-sender.example` — Spamhaus DBL `127.0.1.2` / ZEN `127.0.0.4` -> `AT_RISK` (`blocklists`), plus separate test for `127.255.255.254` open-resolver refusal -> `UNKNOWN` (not falsely listed!).
  4. `innoway.az` — ccTLD with no RDAP server in IANA bootstrap -> `domain_age = UNKNOWN` (overall rating driven only by observable DNS hygiene/bulk-sender signals).
  5. `established.example` — 8-year RDAP registration, clean DBL/ZEN (`NXDOMAIN`), 2048-bit DKIM, SPF `-all` (3 lookups), MX PTR, MTA-STS, TLS-RPT, DNSSEC -> `GOOD`.

### 4.4 Stage 3 Implementation Notes & Changed Test Expectations
- **Changed existing test expectations (Stage 3): none.** All pre-Stage-3 tests pass unmodified; Stage 3 only adds `tests/test_reputation.py` (11 tests).
- **Overall rating rule:** worst observable signal wins (`AT_RISK` > `FAIR` > `GOOD`); `UNKNOWN` signals are ignored; all-unknown -> `UNKNOWN`.
- **RDAP client:** connects to the pre-validated public IP and verifies TLS (SNI + certificate) against the hostname, so a DNS answer cannot change between the SSRF check and the connection (no rebinding window).
- **Offline cache honesty:** `fixtures/reputation_cache.json` contains only `example.com` (RDAP registration date, an IANA-reserved domain) and fictional `northwind.example`. Every other cached demo domain reports `domain_age`/DNSSEC/TLS-RPT as `Unknown` offline rather than inventing values.
- **Live collection** now also records `tls_rpt` (`_smtp._tls` TXT) and `dnssec` (DNSKEY/DS presence) in the scan dict; neither is read by `verdict.evaluate()`.
- **Sample TLD feed:** the demo only uses `tests/fixtures/reputation/tld_risk_sample.json` when `FAILSAFE_TLD_RISK_FILE` is set; every surface (Domains column + inspector, Domain detail card + Key facts, Quick check card) then shows "Sample data — not a real feed".
- **New read API:** `GET /api/reputation/{domain}` (`domain.view`, org-scoped, `404` for other orgs' domains).

---

## 5. Continuous Testing & Verification Plan (Executed After Every Stage)

After **Stage 1**, **Stage 2**, and **Stage 3** individually (before moving to the next stage):

1. **Automated Unit & Security Suite (`tests/`):**
   - `.venv\Scripts\python.exe -m pytest -q` — 100% pass, zero skipped tests used to mask failures.
   - Stage 1 adds `tests/test_verdict_v2.py` (all 5 verdicts, `DKIM_MALFORMED`, `SPF +all` vs `?all`, `reject_readiness` matrix).
   - Stage 2 adds `tests/test_rbac_orgs.py`:
     - Full **6 default roles × all protected routes/APIs** permission matrix test (`allow` vs `403`).
     - **Privilege escalation suite:** analyst self-promotes to engineer (`403`); SOC admin attempts to grant `automation.run` or assign `Org owner` (`403`); forged `role_id` / `org_id` payloads (`403`/`404`); demoting/disabling last `Org owner` (`409`).
     - **Cross-org IDOR suite:** Org A user (`demo-org`) vs Org B (`sandbox-org`) probing domains, scans, RUA uploads, watches, drift event ack, reports, PDFs, users, roles, audit log, and NiceGUI WebSocket/session history (`404`/`403` across all vectors).
     - **Lifecycle & auth suite:** disabling an active user kills existing session cookie on the very next request (`401`/`303`); user creation with unverified/external email domain rejected (`422`); RUA XML for unverified domain rejected (`403`); append-only `audit_log` triggers reject `UPDATE`/`DELETE` and record every sensitive action without leaking secrets.
   - Stage 3 adds `tests/test_reputation.py`: all 5 fixtures, SSRF block tests (loopback `127.0.0.1`, RFC 1918 `10.0.0.1`, link-local `169.254.169.254`, IPv6 `::1`, HTTP redirect attempt, oversized response `> 256 KB`, non-HTTPS scheme), Spamhaus `127.255.255.254` open-resolver code handling, and strict offline-mode zero-socket guarantee.
2. **Static Analysis & Dependency Audit:**
   - `.venv\Scripts\python.exe -m ruff check .` (`<= 6` baseline warnings, `0` new).
   - `.venv\Scripts\python.exe -m bandit -r app -q` (`0` High, `<= 5` Medium, `<= 4` Low baseline, `0` new; any delta explained).
   - `.venv\Scripts\python.exe -m pip_audit -r requirements.txt` (`0` CVEs).
3. **Isolated Test-DB Browser Click-Through (`1280`, `1440`, `2560 px`):**
   - Run an isolated server instance on a disposable test SQLite DB (never mutating `demo*.db`).
   - Click every page, tab, form, modal, and filter; in Stage 2 & Stage 3 log in separately as each of the 6 default roles to verify UI visibility + server enforcement; assert `0` console errors, `0` CSP violations, and `0` horizontal overflow at `1280`, `1440`, and `2560 px`.
4. **Diff & Git Safety Review (`/review-diff` vs `origin/main`):**
   - Confirm zero secrets, zero `.db`/`.env`/`.handover` files, zero CDN links, plain commit message without AI attribution, and `origin` push URL still `DISABLED`.
5. **Clean Demo Restart:**
   - Run `scripts\demo.ps1` and verify clean startup and HTTP `200` before emitting the stage `=== REPORT ===` block.

---

## 6. Design Decisions Highlighted for Your OK

1. **Score bands (`0–24`, `25–49`, `50–69`, `70–89`, `90–100`) + `DMARC_QUARANTINE` as `info` (`0` penalty):** Keeps clean `Protected · quarantine` at `89` (never penalised as a defect) and `Protected · reject` at `99–100`.
2. **`SPF +all` stays `SPOOFABLE` even under `p=quarantine`/`p=reject`:** Because `+all` causes SPF to pass in alignment for any sender IP on Earth (so DMARC itself passes in `simulator.py`), keeping `+all` in `SPOOFABLE` prevents the verdict from ever contradicting the spoof simulator, while `?all` / missing `all` under `p=quarantine`/`p=reject` lands in `Weak enforcement`. *(Superseded by approved adjustment #2: `?all` / missing `all` / SPF `permerror` under an enforcing policy stay `Protected` with a Low/High finding; implemented in Stage 1.)*
3. **TLD risk signal provenance rule (Stage 3):** Because Spamhaus's public TLD page has no open-licensed static JSON export and FailSafe forbids unverified/invented statistics, `tld_risk` ships with a validated `FAILSAFE_TLD_RISK_FILE` loader (`source_name` + `source_url` + `published_at` required) and defaults to `Unknown (no static TLD feed configured)` unless an operator provides a dated file (with full unit-test coverage via `tests/fixtures/reputation/tld_risk_sample.json`).
