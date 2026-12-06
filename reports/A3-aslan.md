=== REPORT ===
TASK: v14 A3 node pack
BRANCH: aslan/A3-node-pack (built on aslan/A2-workflow-engine, PR #33; merge #33 first)
DONE: VirusTotal node (hash / URL / domain lookups only, never an upload; links without query string; own domains skipped; max 4 lookups, 10 s timeout)
DONE: dynamic analysis node via Hybrid Analysis (existing sandbox reports by SHA-256 only; files are never submitted; max 3 lookups, 15 s timeout)
DONE: IOC extract node (emails, domains, URLs, public IPs, SHA-256; deduplicated, defanged, with reputation from earlier nodes) for the A5 report
DONE: DeepSeek as an AI analyst provider (fixed endpoint, JSON mode, no tools, needs the env key and the organisation's approval; same injection defence and capped weight)
DONE: default workflow uses the new nodes with IF branches (has links, has attachments, VirusTotal flagged); every external call audited as automation.external_call (node, service, indicator type, result)
DECISIONS: Hybrid Analysis instead of ANY.RUN (hash lookup without submission works on its free API); file submission to any dynamic service stays off and is not built; non-analyser nodes are scored under their own type, so a failed VirusTotal or dynamic lookup counts as "not completed" (R5, never FP)
FILES: app/automation/virustotal.py, app/automation/hybrid_analysis.py, app/automation/ioc.py, app/automation/ai.py, app/automation/workflow.py, app/automation/workflows/default.json, app/main.py, app/templates/automation_playbooks.html, .env.example, docs/AUTOMATION.md, tests/test_automation_node_pack.py, reports/A3-aslan.md
CHANGED TEST EXPECTATIONS: none
TESTS: python -m pytest -q -> 809 passed (14 new, all offline with recorded/fake API answers: not checked without key or offline, lookups never upload, query string left out, own domains skipped, 429/401/500 -> not analysed, per-step limit, Hybrid Analysis found / no report / error, IOC dedupe/defang/private IPs, DeepSeek key + approval + fixed endpoint, injection cannot flip the verdict, flagged branch in the default workflow, no-key result equals the playbook, external calls audited without content or key); ruff check . -> all checks passed; bandit -> 13 findings, all pre-existing; pip-audit -> no known vulnerabilities; tests/test_appsettings.py -> passed
SECURITY: keys only from environment variables (never in DB, UI, logs or output); test keys from tests/appsettings.py; fixed HTTPS endpoints only (no user-supplied URL is fetched); no file uploads; offline mode disables every external node; AI cannot decide alone
DEMO: fresh demo (port 8777): the 9 demo messages give the same results; a case stores 16 steps (VirusTotal and dynamic analysis skipped or not checked without keys); Cases, Workflow map and Playbooks pages open with no console errors; DeepSeek appears in the AI provider list; 0 server errors
RISKS: real API answers may differ in detail from the recorded shapes (parsing failures become "not analysed", never safe); the VirusTotal free API limit (4/min) is easily reached on busy mailboxes; the QA script still reports the same 5 older expectation failures as on the A2 build (header/content/sender-domain tab wording, playbook status), not caused by A3
NEXT: A5 case reports (with Roman), then A6 Automation cleanup
=== END ===
