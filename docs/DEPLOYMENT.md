# Deploying FailSafe

FailSafe is one Python process (FastAPI + a background monitor) and one SQLite file. It has its own
login with per-organisation roles; on a server, still keep it behind a TLS reverse proxy.
Configuration is environment variables only; see [`.env.example`](../.env.example).

Three supported paths:

| Path | Use it for | Verified |
|---|---|---|
| A. Local offline demo | stage demos, reviewing the project without network access | yes, Windows (`scripts\demo.ps1`) and Linux (commands below, run inside the Docker image) |
| B. Docker | a reproducible run on any machine with Docker | yes, Docker 29.1.2: image built, offline and live modes requested over HTTP |
| C. Linux host with systemd | a long-running internal instance | unit file below is an example; not run on a real host |

## A. Local offline demo

Offline mode answers every DNS lookup from `fixtures/demo_cache.json` and
`fixtures/lookalike_cache.json`; nothing leaves the machine. The demo uses its own `demo.db`, rebuilt
on every run, so it never mixes with a real `failsafe.db`.

**Windows** (PowerShell, from the repository root, after the setup steps in the README):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1           # stops anything on :8765, seeds demo.db, serves :8765
powershell -ExecutionPolicy Bypass -File scripts\render_report.ps1  # optional, second window: report PDF into demo-out\
```

**Linux / macOS** (bash, from the repository root, with the virtual environment activated). These are
the same steps `demo.ps1` performs:

```bash
export FAILSAFE_OFFLINE=1 FAILSAFE_MONITOR_INTERVAL=10 FAILSAFE_DB_PATH=demo.db
rm -f demo.db demo.db-wal demo.db-shm                      # fresh demo state every run

python scripts/seed_drift.py innoway.az                    # seeded posture drift (labelled as demo data)

python - <<'EOF'                                           # stored lookalike check from the offline cache
from app import db
from app.dmarc import organizational_domain
from app.lookalike import scan
db.init_db()
r = scan("innoway.az")
assert not r.get("error"), r["error"]
db.save_lookalike_scan(organizational_domain("innoway.az"), r)
EOF

python - <<'EOF'                                           # portfolio: every other cached domain, via the app's batch scan
import asyncio
from app import db
from app.collector import offline_info
from app.main import batch_scan
have = {r["domain"] for r in db.portfolio()}
asyncio.run(batch_scan([d for d in offline_info()["domains"] if d not in have]))
EOF

uvicorn app.main:app --port 8765
```

Then open `http://127.0.0.1:8765/`. Pages: `/` (audit app), `/scan?domain=innoway.az`, `/senders`
(upload a sample from `fixtures/`), `/dashboard`, `/lookalike?domain=innoway.az`,
`/report?domain=innoway.az`. Stop with Ctrl+C.

## B. Docker

```bash
docker build -t failsafe .
docker run --rm -p 8765:8765 failsafe                      # offline demo (default), http://127.0.0.1:8765/
```

The image is `python:3.12-slim`, runs as an unprivileged user (uid 10001), stores the database in
`/data/failsafe.db` and has a health check on `/scan`. The default container is the offline demo with
an empty database (no seeded drift); scan a cached domain such as `innoway.az` to populate it.

**Live DNS** (queries public resolvers; keep the database in a named volume):

```bash
docker run -d --name failsafe -p 8765:8765 \
  -e FAILSAFE_OFFLINE= \
  -v failsafe-data:/data \
  --restart unless-stopped \
  failsafe
```

Other settings go in with `-e NAME=value` or `--env-file .env` (copy `.env.example`). The container
listens on all interfaces inside the container; publish it as `-p 127.0.0.1:8765:8765` if only the
host itself should reach it.

## C. Linux host with uvicorn and systemd

```bash
sudo useradd --system --home /opt/failsafe --shell /usr/sbin/nologin failsafe
sudo git clone https://github.com/URLeeo/FailSafe.git /opt/failsafe
cd /opt/failsafe
sudo python3.12 -m venv .venv
sudo .venv/bin/pip install -r requirements.txt
sudo cp .env.example .env            # set FAILSAFE_DB_PATH=/var/lib/failsafe/failsafe.db, leave FAILSAFE_OFFLINE empty
sudo mkdir -p /var/lib/failsafe
sudo chown -R failsafe:failsafe /opt/failsafe /var/lib/failsafe
```

`/etc/systemd/system/failsafe.service`:

```ini
[Unit]
Description=FailSafe email authentication audit
After=network-online.target
Wants=network-online.target

[Service]
User=failsafe
Group=failsafe
WorkingDirectory=/opt/failsafe
EnvironmentFile=/opt/failsafe/.env
ExecStart=/opt/failsafe/.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8765
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/lib/failsafe

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now failsafe
systemctl status failsafe
```

Run a single worker process (the default): the background monitor lives inside the web process, and
its SQLite claim lock already prevents two processes from running the same watch twice. Put a reverse
proxy (nginx, Caddy) with TLS in front if anyone other than you should reach it. Session cookies get
the `Secure` flag only when the request scheme is `https`, so uvicorn must trust the proxy's
`X-Forwarded-Proto`: it does this by default for a proxy on `127.0.0.1` (the systemd path above); for
a proxy on another address (Docker, a separate host) set `FORWARDED_ALLOW_IPS=<proxy IP>`. FailSafe refuses
write requests from another site: the browser's `Origin` must match the host the request was sent to, so the proxy
must pass the original host on (nginx: `proxy_set_header Host $host;` or `X-Forwarded-Host`; Caddy does it by
default). Otherwise saving anything fails with "cross-site request refused". Set
`FAILSAFE_SECRET_KEY` to a random 32+ character value kept outside the repository.

## Updating the offline caches

While online: `python scripts/cache_demo.py` and `python scripts/cache_lookalike.py` rewrite the files
in `fixtures/`. Commit them if the demo should use the new capture.
