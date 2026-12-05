=== REPORT ===
DONE: T25 AI summaries: the AI analyst summarises the text findings of the attachment, sandbox, URL and sender-domain analysers in plain language, with up to three next steps (app/automation/summary.py)
DONE: case view "AI summary" button (POST /api/automation/cases/{id}/summary, automation.run, org-scoped, audited as automation.ai_summary) and a summary panel on the Attachment, URL, Sender domain and Attachment sandbox tabs; "AI summary: not checked" when the AI is off
DONE: same guard rails as the AI analyst: off by default, approved provider only, daily limit, timeout, findings fenced as untrusted data with a random marker a finding cannot close, strict JSON schema, every call audited by SHA-256 only; it explains only and never changes a score, verdict or action
FILES: app/automation/summary.py, app/main.py, app/templates/automation_cases.html, app/templates/automation_tool.html, tests/test_automation_summary.py, docs/AUTOMATION.md, reports/T25-aslan.md
VERIFIED: python -m pytest -q -> 745 passed (13 new); bandit -> 13 findings, all pre-existing; ruff on changed files -> all checks passed; tests/test_appsettings.py -> passed; tests use fake models only (valid answer, six malformed answers, provider down, daily limit, prompt injection in a finding, score and engine action unchanged, permission matrix, other organisation 404, missing CSRF 403, audit by hash only)
ISSUES: found and fixed during the work: both AI providers forced the analyst's verdict schema on every call, so a real model could never return a summary; providers now take the summary schema (tested against the real OllamaProvider and AnthropicProvider classes with captured requests). No real model was called (no Ollama or Claude key on this PC); the summary is computed on demand and not stored
NEXT: none for Pair B's plan; Phase 2 items stay open (background waiting for slow sandbox reports, Graph/Gmail intake)
=== END ===

Built by Aslan at the team's request (the task was assigned to Nuray in the task document; she had not started it).
