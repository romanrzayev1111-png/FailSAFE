# Alerts and periodic posture reports

An operator enables Telegram, generic webhooks, weekly reports or monthly reports per organisation.
All four are off by default. `integration.manage` controls settings and test messages.
`report.view` lists report files, and `report.export` is additionally required to download them.

The monitoring scheduler generates each most recent closed UTC week (Monday through Sunday)
or calendar month once. It uses stored organisation data. Retained report files include the
automation state at generation time for cases created during the interval. The sender section
compares the latest two retained inventory snapshots before the interval ended.
The separate report delivery switch sends newly generated PDFs through enabled channels.
Webhooks receive the file as base64. Telegram receives it as a document attachment.

Alerts cover verdict regressions, active lookalikes, breach notifications and phishing spikes.
A spike is at least five cases with a phishing run yesterday and at least twice the previous
day's count. The scheduler checks the past 24 hours of drift and breach notifications.
Delivery claims are unique per organisation, channel and event. Failed or interrupted deliveries
are audited and are not automatically retried, to avoid repeat sends after an uncertain outcome.

Live delivery requires `FAILSAFE_INTEGRATION_LIVE=1` and is disabled in offline mode. The operator
sets channel destinations outside the UI. For an organisation ID, substitute the numeric ID for
`ORG_ID` in `FAILSAFE_INTEGRATION_ORG_ID_TELEGRAM_TOKEN`, `FAILSAFE_INTEGRATION_ORG_ID_TELEGRAM_CHAT_ID`,
`FAILSAFE_INTEGRATION_ORG_ID_WEBHOOK_URL` and the optional `FAILSAFE_INTEGRATION_ORG_ID_WEBHOOK_TOKEN`.
Only HTTPS webhook hosts in the operator's comma-separated `FAILSAFE_WEBHOOK_ALLOWED_HOSTS` may
receive requests. Requests use a timeout and do not follow redirects. Leave live delivery disabled
in development and inject a mock transport to exercise delivery outcomes.
