=== REPORT ===

TASK: C2 — Lookalike domains page, per-domain scheduling, candidate evidence and exports.

BRANCH: `selcan/C2-lookalike-page` is stacked on `sevinc/C1-lookalike-discovery` at `f96fc90`, which includes the baseline isolation fix `9541677`. A future C2 PR can target C1 until C1 lands.

DONE: Added a verified organizational-domain selector and kept Scan now behind `lookalike.manage`. Added Off, Daily and Weekly schedules, with scoped, claimed runs in the existing monitor loop. Built a responsive results table with search and column sorting, a DNS/CT/history drawer, and owned, known and ignored dispositions. CSV and PDF share the table's filter, sort and row projection. Added clear no-scan, no-match, pending, offline and unavailable states.

DECISIONS: An explicit lookalike schedule takes precedence over an existing posture watch's lookalike cadence. Daily and weekly runs are independent of posture polling. CSV retains domain-view access, PDF also requires report export, and both use a revision check so a concurrent update cannot silently change an export. The standalone page and the domain-detail tab share one controller and fragment.

FILES: `app/db.py`, `app/lookalike_view.py`, `app/main.py`, `app/monitor.py`, `app/pdf_report.py`, `app/static/failsafe.css`, `app/static/lookalike.js`, `app/templates/_lookalike_results.html`, `app/templates/domain_detail.html`, `app/templates/lookalike.html`, `tests/test_lookalike_ui.py`, `tests/test_lookalike_watch.py` and this report.

CHANGED TEST EXPECTATIONS: Updated fragment tests for the verified selector, new state copy, stored evidence and disposition details in the drawer. Added coverage for the same filtered and sorted rows in HTML, CSV and PDF, stale export rejection, authenticated schedule changes, role and org boundaries, and concurrent daily/weekly scheduling without a posture watch.

TESTS: The final normal-environment full pytest suite passed (828 passed, 1 skipped in 191.99 seconds). Focused C2, permissions, organization isolation, Automation and application settings checks passed (151). Application settings passed separately (7).

SECURITY: Ruff passed. Bandit reported zero high, eight medium and five low on unchanged lines. pip-audit found no known vulnerabilities. Server permission and CSRF checks guard writes, exports validate org ownership, and schedule changes and successful exports are audited. CSV neutralizes spreadsheet formula prefixes. Automation contract and C1 discovery logic remain unchanged.

DEMO: Offline Edge smoke passed at 1280, 1440 and 2560 px with synthetic evidence, `FAILSAFE_OFFLINE=1` and `FAILSAFE_MONITOR=0`. Verified scan state, cadence persistence, filtering, sorting, the evidence drawer, Ignore, and both export responses. No browser console errors or horizontal document overflow at any width. Inspected screenshots are in the ignored local `.pytest_cache` directory: `c2-lookalike-1280.png`, `c2-lookalike-1440.png`, `c2-lookalike-2560.png`, and `c2-lookalike-drawer-1440.png`.

RISKS: Shared sidebar renaming requires Pair A and Pair B coordination. C1 live acceptance still requires an authorized domain and approved CT provider. This page displays missing C1 evidence as unknown or unrecorded, including gaps in timestamps. The PDF uses the existing portable font conversion, which escapes characters outside its font encoding.

VERIFIED: Offline browser and screenshot checks passed. The explicit staged-path, whitespace and secrets review passed.

ISSUES: C1 live acceptance and shared-menu coordination remain pending.

NEXT: Await approval and agreed navigation before C3. Keep C2 stacked on C1 for review.

=== END ===
