# T13 report

```
=== REPORT ===
DONE:
- app/automation/content.py: urgency, payment change, credential request, secrecy, brand impersonation, homoglyphs/invisible characters, hidden HTML text, language mismatch, prompt injection
- app/automation/ai.py: AI analyst service, Ollama (local) and Claude (optional anthropic SDK, needs org approval), off by default
- injection defence: nonce-delimited untrusted block, strict system prompt, no tools, strict JSON schema validation, uncited evidence dropped
- capped weight (+/-15), PII redaction, prompt/output SHA-256 in the audit log, 25 s timeout, per-org daily cap, 8000-char input cap
- Content analysis + AI tab, AI settings with validation
FILES: app/automation/content.py, app/automation/ai.py, app/main.py, app/templates/automation_tool.html, app/templates/_shell_open.html, .env.example, tests/test_automation_content_ai.py
VERIFIED: pytest tests/test_automation_content_ai.py -> 34 passed (prompt-injection fixture does not flip the outcome, malformed output rejected, AI off works); full suite -> 557 passed. python -m pytest -q -> 608 passed (full suite on the top branch); ruff check on changed files -> All checks passed; headless Chrome browser check of every Automation page -> loads, works, no console errors
ISSUES: no real model was called (fake providers in tests; no key/model on this machine). Gemini/DeepSeek not added: they plug into the same Provider protocol if the team needs them
NEXT: T14 playbook engine
=== END ===
```
