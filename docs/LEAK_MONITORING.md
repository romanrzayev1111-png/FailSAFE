# Credential leak monitoring

The feature is disabled unless the operator sets `FAILSAFE_LEAK_MONITOR=1`. The current implementation
uses recorded synthetic data only. The sample import requires `leak.view` and `settings.manage`,
and the domain must be verified in the requesting organisation. The Credential leaks page and
notification lookup require `leak.view`. Import and read actions are audited.

## Data and retention

The database retains the verified domain, notice name, breach date, affected account count,
data class labels and receipt time. No account identifiers or credential values are accepted.
Notifications are visible for 90 days. The organisation's expired records are pruned on the
next enabled read or sample import. Duplicate notices for the same domain and breach date
are ignored. A revoked domain's notifications are hidden.

The T33 consumer can read `leak_monitor.notifications(org_id, since=...)` for organisation-scoped
notification metadata. Use the stored notification ID for delivery deduplication.

## Production provider and legal review

Provider selection, subscription and API requirements, proof-of-domain procedure, data processing
terms, and the provider's ability to deliver aggregate metadata without account identifiers are
pending verification. Before enabling a real provider, confirm the organisation's legal basis,
employee notice obligations, retention schedule, and rules for notification and access with the
responsible privacy and legal teams. No production provider is configured.
