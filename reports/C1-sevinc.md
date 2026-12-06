=== REPORT ===

TASK: C1 — Lookalike discovery and defensive monitoring.

BRANCH: `sevinc/C1-lookalike-discovery` targets `main` and includes monitor isolation commit `9541677`. Review the monitor isolation draft first. The current remote base `dc9b40e` includes Pair A PR #40.

DONE: Reused the existing candidate generators and added split-label candidates. Bounded DNS queries, cached observations within a scan and added evidence from a small set of DKIM selectors. Added an opt-in fixed-endpoint CT lookup with a response cap, cache and provider cooldown. Recorded certificate evidence separately from passive website observations and DNS addresses. Added first-seen and last-change timestamps, the Ignore disposition and monitoring events from manual and scheduled scans.

DECISIONS: Scan the exact verified organizational domain. Verify again when writing and persist the scan and its events in one SQLite transaction. Keep cached demo observations separate from live monitoring baselines. Live CT requires both the environment selection `FAILSAFE_LOOKALIKE_CT_PROVIDER=crtsh` and an approved domain in `FAILSAFE_LOOKALIKE_CT_DOMAINS`. A blank provider disables live CT. The supported-provider allowlist resolves to the fixed crt.sh endpoint, which requires no credentials. Unsupported values produce an unavailable result before any request. The client rejects redirects, applies a process-wide cooldown and backs off on provider throttling. [Provider rate-limit announcement](https://groups.google.com/g/crtsh/c/NZJntKrBdmg)

FILES: `.env.example`, `app/db.py`, `app/lookalike.py`, `app/main.py`, `app/monitor.py`, `app/templates/_lookalike_results.html`, `docs/AUTOMATION_CONTRACT.md`, `tests/test_lookalike.py`, `tests/test_lookalike_ui.py`, `tests/test_lookalike_watch.py` and this report.

CHANGED TEST EXPECTATIONS: Manual scans emit events when observations change. Scheduled lookalike fixtures verify the domain before discovery. DNS-only evidence describes an address record. The role matrix covers Ignore, and new tests cover CT response parsing and throttling, DNS rate limits, verification of the scan base, passive DKIM evidence and candidate timestamps.

TESTS: After the provider configuration fix, normal-environment full pytest finished with 828 passed and 1 skipped. Focused settings, lookalike, watch, RBAC and Pair C integration tests passed (143). Offline fixtures covered the blank setting, unsupported provider names, unsupported URLs, and the allowlisted provider.

SECURITY: Ruff passed. Bandit reported zero high, eight medium and five low on unchanged lines. pip-audit found no known vulnerabilities. Smoke and automated tests used synthetic evidence. The C1 change retains the existing automation scoring signature.

DEMO: Offline Edge at 1440 px displayed synthetic cached evidence with a provider configured and live CT bypassed. No console errors or horizontal document overflow were observed. The local screenshot is `.pytest_cache/c1-ct-provider-offline.png`. The earlier smoke also exercised Ignore and Monitoring.

RISKS: Authorized live acceptance is pending a team-approved test domain and CT provider approval. CT and DNS throttles and caches are process-local. CT results and DKIM selector checks are bounded samples. Website availability is unknown without passive activity evidence. A candidate missing from the previous scan can lose its carried-forward timestamps when rediscovered. The optional newly registered-domain feed is absent pending a suitable source.

VERIFIED: Synthetic migration from the baseline marks schema preserved existing dispositions and verified org isolation across two initializations. A mocked HTTP 429 verified that the CT cooldown honors Retry-After across allowlisted domains. Git diff whitespace and explicit staged-path review passed.

ISSUES: Live acceptance still needs Aslan's domain and provider approval. Pair C links belong under Brand protection pending final sidebar coordination. This branch leaves the shared sidebar and Pair A's Automation group untouched. The optional feed remains pending.

NEXT: Obtain approval and evidence for the live acceptance run. Wait for approval before C2.

=== END ===
