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

## CLI

    python -m app.collector example.com
    python -m app.verdict example.com
