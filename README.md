# FailSafe

Email authentication audit and anti-spoofing assessment.
Find out who can send email as your domain — and stop them.

## What it does

- Reads SPF, DKIM, DMARC, MX and MTA-STS records for a domain
- Returns a verdict: SPOOFABLE, PARTIALLY_PROTECTED, MONITORED_ONLY or ENFORCED
- Explains each finding with the actual DNS record as evidence and a one-line fix
- Parses DMARC aggregate (RUA) reports to inventory every sender using your domain
- Produces a prioritised roadmap from p=none to p=reject

## Run

    python -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    uvicorn app.main:app

Open `http://127.0.0.1:8000/` for the NiceGUI dashboard. The original scan,
sender inventory, and printable report pages are available at `/scan`, `/senders`,
and `/report?domain=example.com`.
The batch scan and saved domain portfolio are available at `/dashboard`.
Set `FAILSAFE_OFFLINE=1` to use the bundled DNS snapshot.

Scan and RUA history are scoped to the current browser session and stored in
`failsafe.db`. Set `FAILSAFE_DB_PATH` to use another SQLite file. The RUA tab
includes a sample report, and the roadmap tab exports a PDF for any successful scan.

The Red Team tab verifies a 15-minute `_failsafe` TXT challenge. The loopback SMTP
demo captures a built-in message with reserved `.example` addresses and shows the
modeled DMARC disposition. Toggle **Local demo bypass** to run that demo without a
published TXT record.

## CLI

    python -m app.collector example.com
    python -m app.verdict example.com
