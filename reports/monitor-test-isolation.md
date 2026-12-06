=== REPORT ===

DONE: Separate domain collection from persistence so a timed-out collector cannot start a database write. Exercise both monitor entry points and verify scheduler recovery with the real due-watch query.

FILES: app/monitor.py, tests/test_monitor.py, reports/monitor-test-isolation.md.

VERIFIED: Monitor module passed three times (26 each). Full pytest passed twice (820 passed, 1 skipped each). Both regression cases reproduced the late write against main. Application settings, RBAC and watch checks passed (40). Ruff and git diff --check passed. pip-audit found no known vulnerabilities. Bandit reported 8 medium, 5 low and 0 high, all on unchanged lines.

ISSUES: An executor thread can continue collecting after its deadline, and an already-started SQLite operation can complete after it. The confirmed root cause was a collector that finished late and then resolved the next test's database path while starting a new write.

NEXT: C1 branches from this local baseline fix.

=== END ===
