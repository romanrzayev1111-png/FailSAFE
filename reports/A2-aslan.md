=== REPORT ===
TASK: v14 A2 workflow engine
BRANCH: aslan/A2-workflow-engine
DONE: workflow = versioned JSON graph (nodes with type/config/position, edges with optional yes/no branch); node-type registry with register_node_type() for A3 (trigger, parse, header, content, url, attachment, sender_domain, ai, if, verdict)
DONE: validation with plain-language errors (one trigger, a verdict, known types, IF with one YES and one NO edge, no loops, every node reachable, no dead ends, settings ranges)
DONE: executor: topological order, parallel nodes, per-node timeout and retries, IF branches (the other side is skipped), every step stored when it starts and ends (automation_run_steps) for the live map
DONE: verdict TP / FP / REVIEW from the rules R1-R8; fail-closed (failed/timed-out node or unevaluable IF -> never FP; no verdict reached -> REVIEW); shadow mode unchanged
DONE: cases run through the workflow; per-organisation versions (automation_workflows); API GET/PUT/DELETE /api/automation/workflow and GET /api/automation/cases/{id}/steps with permissions, org scoping, audit
DECISIONS: until an organisation saves a workflow, the default workflow takes the playbook's thresholds, timeout and retries (the Playbooks page keeps working until A6); stored runs keep the old fields (nodes, steps, playbook_version = definition version) so the current Cases and Workflow map pages work until A4 replaces the map
FILES: app/automation/workflow.py, app/automation/workflows/default.json, app/db.py, app/main.py, tests/test_automation_workflow_engine.py, tests/test_automation_playbooks.py, tests/test_automation_workflow.py, docs/AUTOMATION.md, reports/A2-aslan.md
CHANGED TEST EXPECTATIONS: the engine's actor is now "engine (workflow default-workflow v1)" (was "engine (playbook default-triage v1)"); the workflow map lists analysers in graph order header, content, url, sender_domain, attachment, ai (was playbook order), and lists an analyser on a path not taken as skipped
TESTS: python -m pytest -q -> 795 passed (31 new: validation x14, default workflow on all 10 fixtures equals the playbook verdict and score with every step stored, IF yes/no, parallel nodes, timeout and failure never FP, unevaluable IF fails closed, no verdict -> REVIEW, conditions, API versions/steps/permissions/IDOR/CSRF/audit); ruff check . -> all checks passed; bandit -> 13 findings, all pre-existing; tests/test_appsettings.py -> passed
SECURITY: workflow edits need automation.manage, reads automation.view; every route org-scoped (another organisation's case -> 404, versions never shared); saves, resets and every run are audited; no secrets involved
DEMO: fresh demo (port 8777): all 9 demo messages get the documented results through the new engine; Cases page and Workflow map open with no console errors; 0 server errors; roles 24/24
RISKS: the map page still draws the old linear view (A4, Roman, draws the graph and the live steps); A3 node types (VirusTotal, dynamic analysis, IOC, DeepSeek) are not in the default workflow yet
NEXT: A3 node pack
=== END ===
