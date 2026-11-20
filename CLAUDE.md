# Project: Email Authentication & Anti-Brand-Spoofing Audit Tool
24-hour hackathon. Solo developer. A working demo is the only goal.

## Git rules
- Commit as the repo owner. NEVER add "Co-Authored-By: Claude",
  "Generated with Claude Code", session links, or any attribution trailer
  to commit messages or PR descriptions. Plain messages only.
- Short imperative subject lines ("add spf lookup counter"). No body unless asked.
- Commit after every step that works. Never commit broken code.

## Stack - fixed, do not deviate
Python 3.11, FastAPI, uvicorn, dnspython, sqlite3 (stdlib), Jinja2,
Tailwind via CDN, Chart.js via CDN, defusedxml, pytest.

## Hard rules
- NEVER add: React, npm, any build step, Docker, SQLAlchemy, Alembic,
  Celery, Redis, auth/login, cloud deploy config.
- NEVER refactor a module that already works. Add, don't restructure.
- One file per concern (see tree below). Do not invent new modules unasked.
- Any function parsing untrusted input (DNS strings, RUA XML, uploaded files)
  must return a result object with an `error` field on failure - never raise
  to the caller.
- Parse RUA XML with defusedxml only. Never stdlib ElementTree on uploads.
- No