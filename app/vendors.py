"""Known email-sending providers and the signatures that identify them.

A static table: no network calls, no lookups, works offline. It turns "167.89.123.18
UNAUTHORIZED" into "167.89.123.18 · SendGrid · UNAUTHORIZED", which someone can act on.

Honesty rules (enforced here, relied on by callers):
- Matching is exact or by an explicit wildcard pattern declared in the table. A "*" only
  ever stands for whole DNS labels (or the rest of one label when written inside it),
  and every pattern is anchored at both ends, so "evilsendgrid.net" or
  "sendgrid.net.attacker.example" never match SendGrid. Unrecognised stays unrecognised.
- A provider says who operates the sending server, not whether the mail is authorised.
  Buckets and verdicts are never changed here; this only adds a label.
- rDNS (PTR) names are set by whoever controls the IP and are not forward-confirmed in
  this tool, so an rDNS match is reported with matched_by="rdns" and must be shown as such.

Each entry's `source` says where the signature comes from so the table can be audited:
provider setup documentation (SPF include / DKIM selector instructions) or hostnames
seen in the Received / PTR data of real messages. Re-check entries against current
provider docs before relying on them for anything beyond labelling.
"""
from __future__ import annotations

import re
from functools import lru_cache

CATEGORIES = ("ESP", "marketing", "CRM", "transactional", "helpdesk", "infrastructure", "mailbox provider")

# key: name, category, spf (include domains), rdns (PTR patterns), dkim_selectors, dkim_domains (d= / return-path), source
PROVIDERS: dict[str, dict] = {
    "google": {
        "name": "Google Workspace", "category": "mailbox provider",
        "spf": ["_spf.google.com", "_netblocks.google.com", "_netblocks2.google.com", "_netblocks3.google.com"],
        "rdns": ["mail-*.google.com"],
        "dkim_selectors": ["google"], "dkim_domains": [],
        "source": "Google Workspace Admin Help 'Set up SPF' (include:_spf.google.com, which itself includes "
                  "_netblocks/_netblocks2/_netblocks3.google.com) and 'Set up DKIM' (default selector 'google'); "
                  "outbound PTRs look like mail-sor-f41.google.com",
    },
    "microsoft365": {
        "name": "Microsoft 365", "category": "mailbox provider",
        "spf": ["spf.protection.outlook.com"], "rdns": ["*.outbound.protection.outlook.com"],
        "dkim_selectors": ["selector1", "selector2"], "dkim_domains": [],
        "source": "Microsoft Learn 'Set up SPF' (include:spf.protection.outlook.com) and 'Use DKIM' "
                  "(selector1/selector2 CNAMEs); Exchange Online PTRs end in .outbound.protection.outlook.com",
    },
    "sendgrid": {
        "name": "SendGrid", "category": "ESP",
        "spf": ["sendgrid.net", "*.wl*.sendgrid.net"], "rdns": ["*.outbound-mail.sendgrid.net", "*.sendgrid.net"],
        "dkim_selectors": [], "dkim_domains": ["sendgrid.net", "*.sendgrid.net"],
        "source": "Twilio SendGrid docs 'SPF records' (include:sendgrid.net, u<id>.wl<n>.sendgrid.net); "
                  "outbound PTRs like o1.outbound-mail.sendgrid.net",
    },
    "mailchimp": {
        "name": "Mailchimp", "category": "marketing",
        "spf": ["servers.mcsv.net"], "rdns": ["*.mcsv.net", "*.rsgsv.net", "*.mcdlv.net"],
        "dkim_selectors": ["k1", "k2", "k3"], "dkim_domains": ["mcsv.net", "*.mcsv.net", "mcdlv.net", "*.mcdlv.net"],
        "source": "Mailchimp help 'Set up email domain authentication' (include:servers.mcsv.net, CNAMEs k1/k2/k3._domainkey); "
                  "sending hosts in mcsv.net / rsgsv.net / mcdlv.net",
    },
    "mandrill": {
        "name": "Mandrill (Mailchimp Transactional)", "category": "transactional",
        "spf": ["spf.mandrillapp.com"], "rdns": ["*.mandrillapp.com"],
        "dkim_selectors": ["mandrill"], "dkim_domains": ["mandrillapp.com", "*.mandrillapp.com"],
        "source": "Mailchimp Transactional docs 'Authentication and delivery' (include:spf.mandrillapp.com, selector mandrill)",
    },
    "mailgun": {
        "name": "Mailgun", "category": "transactional",
        "spf": ["mailgun.org"], "rdns": ["*.mailgun.net", "*.mailgun.org"],
        "dkim_selectors": [], "dkim_domains": ["mailgun.org", "*.mailgun.org"],
        "source": "Mailgun docs 'Domain verification' (include:mailgun.org); outbound hosts in mailgun.net",
    },
    "amazonses": {
        "name": "Amazon SES", "category": "transactional",
        "spf": ["amazonses.com"], "rdns": ["*.amazonses.com"],
        "dkim_selectors": [], "dkim_domains": ["amazonses.com", "*.amazonses.com"],
        "source": "Amazon SES developer guide 'Authenticating email with SPF' (include:amazonses.com); "
                  "default MAIL FROM and PTRs in amazonses.com (e.g. a8-12.smtp-out.amazonses.com)",
    },
    "salesforce": {
        "name": "Salesforce", "category": "CRM",
        "spf": ["_spf.salesforce.com"], "rdns": ["*.mta.salesforce.com"],
        "dkim_selectors": [], "dkim_domains": [],
        "source": "Salesforce Help 'Email Security Compliance' (include:_spf.salesforce.com); "
                  "outbound PTRs like smtp08-ia4-sp3.mta.salesforce.com",
    },
    "pardot": {
        "name": "Pardot (Salesforce Account Engagement)", "category": "marketing",
        "spf": ["aspmx.pardot.com"], "rdns": [],
        "dkim_selectors": [], "dkim_domains": [],
        "source": "Salesforce Help 'Account Engagement email authentication' (include:aspmx.pardot.com)",
    },
    "marketo": {
        "name": "Marketo (Adobe)", "category": "marketing",
        "spf": ["mktomail.com"], "rdns": ["*.mktomail.com"],
        "dkim_selectors": [], "dkim_domains": [],
        "source": "Adobe Marketo Engage docs 'Set up SPF and DKIM' (include:mktomail.com)",
    },
    "sfmc": {
        "name": "Salesforce Marketing Cloud", "category": "marketing",
        "spf": ["cust-spf.exacttarget.com"], "rdns": ["*.exacttarget.com"],
        "dkim_selectors": [], "dkim_domains": ["*.exacttarget.com"],
        "source": "Marketing Cloud help 'Sender Authentication Package' (include:cust-spf.exacttarget.com)",
    },
    "hubspot": {
        "name": "HubSpot", "category": "marketing",
        "spf": ["*.spf*.hubspotemail.net"], "rdns": ["*.hubspotemail.net"],
        "dkim_selectors": ["hs1-*", "hs2-*"], "dkim_domains": ["*.hubspotemail.net"],
        "source": "HubSpot KB 'Connect your email sending domain' (per-account include <id>.spf0<n>.hubspotemail.net, "
                  "DKIM CNAMEs hs1-<id>/hs2-<id>)",
    },
    "zoho": {
        "name": "Zoho Mail", "category": "mailbox provider",
        "spf": ["zoho.com", "zoho.eu", "zoho.in", "zohomail.com"], "rdns": ["*.zoho.com", "*.zohomail.com", "*.zoho.eu"],
        "dkim_selectors": ["zoho", "zmail"], "dkim_domains": [],
        "source": "Zoho Mail admin guide 'SPF configuration' (include:zoho.com / zoho.eu / zoho.in) and 'DKIM' (selector zoho/zmail)",
    },
    "yandex": {
        "name": "Yandex 360", "category": "mailbox provider",
        "spf": ["_spf.yandex.net", "_spf.mail.yandex.net"], "rdns": ["*.mail.yandex.net"],
        "dkim_selectors": [], "dkim_domains": [],
        "source": "Yandex 360 help 'SPF record' (include:_spf.yandex.net); outbound hosts in mail.yandex.net",
    },
    "fastmail": {
        "name": "Fastmail", "category": "mailbox provider",
        "spf": ["spf.messagingengine.com"], "rdns": ["*.messagingengine.com"],
        "dkim_selectors": ["fm1", "fm2", "fm3"], "dkim_domains": [],
        "source": "Fastmail help 'Custom domain DNS' (include:spf.messagingengine.com, CNAMEs fm1/fm2/fm3._domainkey)",
    },
    "icloud": {
        "name": "Apple iCloud Mail", "category": "mailbox provider",
        "spf": ["icloud.com"], "rdns": ["*.mail.icloud.com"],
        "dkim_selectors": ["sig1"], "dkim_domains": [],
        "source": "Apple support 'Custom email domain with iCloud Mail' (include:icloud.com, CNAME sig1._domainkey)",
    },
    "yahoo": {
        "name": "Yahoo Mail", "category": "mailbox provider",
        "spf": ["_spf.mail.yahoo.com"], "rdns": ["*.mail.yahoo.com"],
        "dkim_selectors": [], "dkim_domains": [],
        "source": "Yahoo sender documentation (include:_spf.mail.yahoo.com); outbound hosts in mail.yahoo.com",
    },
    "zendesk": {
        "name": "Zendesk", "category": "helpdesk",
        "spf": ["mail.zendesk.com"], "rdns": ["*.zdsys.com"],
        "dkim_selectors": ["zendesk1", "zendesk2"], "dkim_domains": [],
        "source": "Zendesk help 'Allowing Zendesk to send email on behalf of your domain' (include:mail.zendesk.com, "
                  "CNAMEs zendesk1/zendesk2._domainkey); outbound hosts in zdsys.com",
    },
    "freshdesk": {
        "name": "Freshdesk", "category": "helpdesk",
        "spf": ["email.freshdesk.com"], "rdns": [],
        "dkim_selectors": [], "dkim_domains": [],
        "source": "Freshdesk support 'SPF for custom mail servers' (include:email.freshdesk.com)",
    },
    "helpscout": {
        "name": "Help Scout", "category": "helpdesk",
        "spf": ["helpscoutemail.com"], "rdns": [],
        "dkim_selectors": [], "dkim_domains": [],
        "source": "Help Scout docs 'Authenticate with SPF' (include:helpscoutemail.com)",
    },
    "intercom": {
        "name": "Intercom", "category": "helpdesk",
        "spf": ["mail.intercom.io"], "rdns": [],
        "dkim_selectors": [], "dkim_domains": [],
        "source": "Intercom help 'Authenticate your domain' (include:mail.intercom.io)",
    },
    "klaviyo": {
        "name": "Klaviyo", "category": "marketing",
        "spf": ["_spf.klaviyo.com"], "rdns": [],
        "dkim_selectors": [], "dkim_domains": [],
        "source": "Klaviyo help 'Set up a dedicated sending domain' (include:_spf.klaviyo.com)",
    },
    "postmark": {
        "name": "Postmark", "category": "transactional",
        "spf": ["spf.mtasv.net"], "rdns": ["*.mtasv.net"],
        "dkim_selectors": [], "dkim_domains": ["mtasv.net", "*.mtasv.net"],
        "source": "Postmark docs 'SPF' (include:spf.mtasv.net); outbound hosts in mtasv.net",
    },
    "sparkpost": {
        "name": "SparkPost", "category": "ESP",
        "spf": ["sparkpostmail.com"], "rdns": ["*.sparkpostmail.com"],
        "dkim_selectors": [], "dkim_domains": ["sparkpostmail.com", "*.sparkpostmail.com"],
        "source": "SparkPost support 'SPF' (include:sparkpostmail.com); MTAs in sparkpostmail.com",
    },
    "brevo": {
        "name": "Brevo (Sendinblue)", "category": "marketing",
        "spf": ["spf.sendinblue.com", "spf.brevo.com"], "rdns": ["*.sendinblue.com", "*.brevo.com"],
        "dkim_selectors": ["brevo1", "brevo2"], "dkim_domains": [],
        "source": "Brevo help 'Authenticate your domain' (include:spf.sendinblue.com / spf.brevo.com, brevo1/brevo2 CNAMEs)",
    },
    "mailjet": {
        "name": "Mailjet", "category": "ESP",
        "spf": ["spf.mailjet.com"], "rdns": ["*.mailjet.com"],
        "dkim_selectors": ["mailjet"], "dkim_domains": [],
        "source": "Mailjet docs 'SPF and DKIM' (include:spf.mailjet.com, selector mailjet)",
    },
    "constantcontact": {
        "name": "Constant Contact", "category": "marketing",
        "spf": ["spf.constantcontact.com"], "rdns": ["*.constantcontact.com"],
        "dkim_selectors": [], "dkim_domains": [],
        "source": "Constant Contact KB 'SPF record' (include:spf.constantcontact.com)",
    },
    "campaignmonitor": {
        "name": "Campaign Monitor", "category": "marketing",
        "spf": ["_spf.createsend.com"], "rdns": ["*.createsend.com"],
        "dkim_selectors": [], "dkim_domains": [],
        "source": "Campaign Monitor help 'Authenticate your domain' (include:_spf.createsend.com)",
    },
    "activecampaign": {
        "name": "ActiveCampaign", "category": "marketing",
        "spf": ["emsd1.com"], "rdns": ["*.emsd1.com"],
        "dkim_selectors": [], "dkim_domains": [],
        "source": "ActiveCampaign help 'SPF, DKIM and DMARC' (include:emsd1.com)",
    },
    "customerio": {
        "name": "Customer.io", "category": "transactional",
        "spf": ["customeriomail.com"], "rdns": ["*.customeriomail.com"],
        "dkim_selectors": [], "dkim_domains": [],
        "source": "Customer.io docs 'Sending domain authentication' (include:customeriomail.com)",
    },
    "elasticemail": {
        "name": "Elastic Email", "category": "ESP",
        "spf": ["_spf.elasticemail.com"], "rdns": ["*.elasticemail.com"],
        "dkim_selectors": [], "dkim_domains": [],
        "source": "Elastic Email help 'Domain verification' (include:_spf.elasticemail.com)",
    },
    "mailerlite": {
        "name": "MailerLite", "category": "marketing",
        "spf": ["_spf.mlsend.com"], "rdns": ["*.mlsend.com"],
        "dkim_selectors": [], "dkim_domains": [],
        "source": "MailerLite help 'Authenticate your domain' (include:_spf.mlsend.com)",
    },
    "shopify": {
        "name": "Shopify", "category": "transactional",
        "spf": ["shops.shopify.com"], "rdns": [],
        "dkim_selectors": [], "dkim_domains": [],
        "source": "Shopify help 'Authenticating your sender email domain' (include:shops.shopify.com)",
    },
    "atlassian": {
        "name": "Atlassian", "category": "transactional",
        "spf": ["_spf.atlassian.net"], "rdns": [],
        "dkim_selectors": [], "dkim_domains": [],
        "source": "Atlassian support 'Configure custom email domain' (include:_spf.atlassian.net)",
    },
    "mimecast": {
        "name": "Mimecast", "category": "infrastructure",
        "spf": ["_netblocks.mimecast.com", "eu._netblocks.mimecast.com", "us._netblocks.mimecast.com",
                "uk._netblocks.mimecast.com", "za._netblocks.mimecast.com", "au._netblocks.mimecast.com"],
        "rdns": ["*.mimecast.com"],
        "dkim_selectors": [], "dkim_domains": [],
        "source": "Mimecast knowledge base 'SPF record' (include:<region>._netblocks.mimecast.com)",
    },
    "proofpoint": {
        "name": "Proofpoint", "category": "infrastructure",
        "spf": ["*.spf.pphosted.com"], "rdns": ["*.pphosted.com", "*.ppe-hosted.com"],
        "dkim_selectors": [], "dkim_domains": [],
        "source": "Proofpoint documentation (customer includes under spf.pphosted.com; MTAs in pphosted.com / ppe-hosted.com)",
    },
    "godaddy": {
        "name": "GoDaddy Email", "category": "mailbox provider",
        "spf": ["secureserver.net"], "rdns": ["*.secureserver.net"],
        "dkim_selectors": [], "dkim_domains": [],
        "source": "GoDaddy help 'Add an SPF record' (include:secureserver.net); outbound hosts in secureserver.net",
    },
}


# ---------------------------------------------------------------- matching

def _compile(pattern: str) -> re.Pattern:
    """'*.x.com' = one or more whole labels before x.com; 'mail-*.x.com' = 'mail-' plus the rest of that label."""
    parts = []
    for i, label in enumerate(pattern.lower().strip(".").split(".")):
        if label == "*" and i == 0:
            parts.append(r"(?:[a-z0-9_-]+\.)*[a-z0-9_-]+")
        else:
            parts.append(re.escape(label).replace(r"\*", r"[a-z0-9_-]*"))
    return re.compile("^" + r"\.".join(parts) + "$")


@lru_cache(maxsize=None)
def _index():
    idx = {"spf": [], "rdns": [], "dkim_selectors": [], "dkim_domains": []}
    for key, p in PROVIDERS.items():
        for kind in idx:
            for pattern in p[kind]:
                idx[kind].append((_compile(pattern), pattern, key))
    return idx


def _norm(name) -> str:
    return str(name or "").strip().rstrip(".").lower()


def _match(kind: str, value) -> tuple[str, str] | None:
    v = _norm(value)
    if not v:
        return None
    for rx, pattern, key in _index()[kind]:
        if rx.match(v):
            return key, pattern
    return None


def _result(key, matched_by, value, pattern) -> dict:
    p = PROVIDERS[key]
    return {"key": key, "name": p["name"], "category": p["category"], "matched_by": matched_by,
            "matched_value": _norm(value), "pattern": pattern}


def match_spf_include(domain) -> dict | None:
    hit = _match("spf", domain)
    return _result(hit[0], "spf_include", domain, hit[1]) if hit else None


def match_rdns(hostname) -> dict | None:
    hit = _match("rdns", hostname)
    return _result(hit[0], "rdns", hostname, hit[1]) if hit else None


def match_dkim(domain=None, selector=None) -> dict | None:
    hit = _match("dkim_domains", domain)
    if hit:
        return _result(hit[0], "dkim_domain", domain, hit[1])
    hit = _match("dkim_selectors", selector)
    return _result(hit[0], "dkim_selector", selector, hit[1]) if hit else None


def identify_sender(rdns=None, spf_domain=None, spf_result=None) -> dict | None:
    """Provider operating one RUA sender IP, or None.

    1. rDNS of the IP (who runs the server, as the IP owner publishes it).
    2. Otherwise the report's SPF domain, but only when SPF *passed* for this IP: then the
       provider's own SPF authorised that server. A failing SPF domain is just the envelope of
       a forwarded or forged message and says nothing about the server.
    DKIM is deliberately not used here: a forwarder relays a message someone else signed, so
    the signature names the original signer, not the operator of this IP."""
    hit = match_rdns(rdns)
    if hit:
        return hit
    if (spf_result or "").lower() == "pass":
        spf = _match("spf", spf_domain) or _match("dkim_domains", spf_domain)
        if spf:
            return _result(spf[0], "spf_domain", spf_domain, spf[1])
    return None


def dkim_selector_hint(selector) -> dict | None:
    """A distinctive selector name (e.g. selector1, google, k1) hints which provider's setup
    created the key. A hint, not proof: anyone can name a selector anything."""
    hit = _match("dkim_selectors", selector)
    return _result(hit[0], "dkim_selector", selector, hit[1]) if hit else None


# ---------------------------------------------------------------- SPF tree

def _subtree_lookups(node) -> int:
    return node.get("lookups", 0) + sum(_subtree_lookups(c) for c in node.get("children", []))


def spf_includes(spf) -> list[dict]:
    """Every include/redirect in the SPF tree, in record order, with its provider and the DNS
    lookups it costs (1 for the include itself plus everything beneath it)."""
    out: list[dict] = []
    if not isinstance(spf, dict) or not spf.get("found") or not spf.get("tree"):
        return out

    def walk(node, depth):
        for child in node.get("children", []):
            p = match_spf_include(child.get("domain"))
            out.append({"domain": child.get("domain"), "depth": depth, "lookups": 1 + _subtree_lookups(child),
                        "provider": p["name"] if p else None, "category": p["category"] if p else None,
                        "failed": False, "reason": None})
            walk(child, depth + 1)

    try:
        walk(spf["tree"], 0)
        for f in spf.get("failed_includes") or []:
            p = match_spf_include(f.get("domain"))
            out.append({"domain": f.get("domain"), "depth": None, "lookups": 1, "provider": p["name"] if p else None,
                        "category": p["category"] if p else None, "failed": True, "reason": f.get("reason")})
    except Exception:
        return out
    return out
