=== REPORT ===
TASK: B2 file upload component (v14 Pair B, Nuray)
BRANCH: nuray/B2-file-upload-ui (from main @ dc9b40e)
DONE: one shared upload control, Jinja macro upload_field() in app/templates/_upload.html: drop zone with an upload icon, "Drop files here or browse", accepted types and maximum size under it, list of chosen files with name, size and a Remove button
DONE: keyboard accessible: the real <input type="file"> stays in the tab order (visually hidden, not display:none), Tab then Enter or Space opens the file picker, the zone shows the focus ring, the label opens the picker on click, the browser's own "required" check still works, the file list is aria-live
DONE: styles in app/static/failsafe.css (.fs-upload-*): content centred, consistent padding, long file names truncated with an ellipsis, no horizontal overflow in the narrow side rail
DONE: app/static/fs-upload.js, plain JavaScript with no library or CDN, loaded once from _shell_close.html: drag and drop puts the files into the real input and fires "change", so clicking, keyboard and dropping behave the same; Remove rebuilds the input's file list; window.fsUpload.clear(id) empties the control after a successful upload
DONE: every raw file input in app/templates replaced: Hold queue "Add held mail" (hq-file), Automation Cases "Add mail" (ac-file), Senders RUA upload (rua-file-input, which also had its own drop zone); the control shows each page's real server limit (hold queue 1024 KB, cases 10 MB, RUA 10 MB) taken from the server constants
DECISIONS: the real input keeps each page's existing id, so the page scripts that read .files and build the FormData did not change; only "$(id).value = ''" became fsUpload.clear(id); server-side validation (types, sizes, counts, permissions) is unchanged
DECISIONS: Senders: the upload area now renders only for users with rua.upload, and the "Upload RUA report" / "Choose RUA files" handlers check that their buttons exist; before, a user without rua.upload saw a drop zone the server would refuse and got a JavaScript error from a missing button
DECISIONS: /static stays behind the login (app/auth.py not changed): only signed-in pages use the control, and failsafe.css is the only public static file
DECISIONS: left as is: the NiceGUI ui.upload in app/dashboard.py (an earlier NiceGUI view, not a Jinja template or raw input), the now unused .fs-drop rule in failsafe.css (shared file, harmless), the Credential leaks page (no file input; Raul removes the feature in B3); on Automation Cases (Pair A) only the upload control and its clear call changed
DECISIONS: the three changed pages load failsafe.css?v=12 so browsers fetch the new styles
FILES: new app/templates/_upload.html, app/static/fs-upload.js, tests/test_upload_component.py, reports/B2-nuray.md
FILES: changed app/static/failsafe.css (appended block), app/templates/_shell_close.html (one script tag), app/templates/hold_queue.html, app/templates/automation_cases.html, app/templates/senders.html, app/main.py (/senders passes max_rua_mb)
CHANGED TEST EXPECTATIONS: none
TESTS: python -m pytest -q -> 850 passed, 1 skipped (baseline on main 843 passed, 1 skipped; 7 new); existing hold queue, cases and RUA upload tests pass unchanged; ruff check . -> all checks passed; bandit -q -r app -x app/static -> Low 5 / Medium 8 / High 0, same as main; pip-audit -r requirements.txt -> no known vulnerabilities; tests/test_appsettings.py -> passed; node --check app/static/fs-upload.js -> OK
TESTS: new tests: macro structure and accessibility attributes, defaults and auto mode, escaping of macro arguments, script served to signed-in users only and contains no remote URL, component CSS present, guard that no template other than _upload.html contains type="file", page test over all 6 default roles (control shown exactly with holdqueue.manage / automation.run / rua.upload)
SECURITY: no route or permission changed; macro output auto-escaped (tested with script and img payloads); the upload control is only shown to roles the server would accept; static assets still require a session
DEMO: not run by the agent (see RISKS)
RISKS: screenshots at 1280 and 1440 px and the in-browser click-through (drag and drop, Remove, keyboard, console) were not done by the agent: launching a headless browser was not permitted in this session; to be done by hand on /hold-queue, /automation/cases and /senders before the PR
RISKS: the drag-and-drop, file-list and Remove behaviour has no automated test (no JavaScript test runner by project rule); covered by node --check and code review only
NEXT: B4 sidebar and naming cleanup (Nuray), after B1 lands; screenshots of each upload area for the PR
=== END ===
