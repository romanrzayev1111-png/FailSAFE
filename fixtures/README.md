# Demo fixtures — SAMPLE DATA

**Every file in this folder is synthetic sample data made for the FailSafe demo.**
None of these reports was issued by Google, Microsoft or Yahoo. They only copy each
provider's file naming, compression and XML layout so the parser can be shown working
on the three common formats. Each XML file also says so in a comment at the top.

- `northwind.example` is a fictional domain (the `.example` TLD is reserved, RFC 2606).
- Every UNAUTHORIZED and UNKNOWN sender uses RFC 5737 documentation addresses
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). No real third party is
  labelled as a spoofer.
- The AUTHORIZED senders use real Google Workspace, SendGrid and Microsoft 365 outbound
  IPs, so reverse DNS resolves live during the demo.
- Report period: 2026-11-18 00:00:00 to 23:59:59 UTC. Published policy: `p=none`.

| File | Style | Format | Notes |
|---|---|---|---|
| `google.com!northwind.example!1794960000!1795046399.zip` | Google | `.zip` holding one `.xml` | plain `<feedback>`, `extra_contact_info` |
| `enterprise.protection.outlook.com!northwind.example!1794960000!1795046400.xml.gz` | Microsoft | `.xml.gz` | xsd/xsi namespace declarations, `<version>`, GUID report id, `envelope_to`, a `forwarded` reason |
| `yahoo.com!northwind.example!1794960000!1795046399.xml` | Yahoo | plain `.xml` | DMARCbis default namespace (`urn:ietf:params:xml:ns:dmarc-2.0`) to exercise namespace handling |

## What each report contains

| Bucket | Senders | Why |
|---|---|---|
| AUTHORIZED | Google Workspace, SendGrid (`em8123.northwind.example` bounce domain), Microsoft 365 | aligned SPF and DKIM pass |
| FORWARDER | one `198.51.100.x` host | SPF fails, the aligned `d=northwind.example` DKIM signature survives |
| UNAUTHORIZED | `203.0.113.77` (in all three reports), plus `192.0.2.145` or `198.51.100.200` | SPF and DKIM both fail, at 7 to 38 messages. `198.51.100.200` is the "shadow IT" case: SPF passes for its own `bulkblast.example` domain but isn't aligned |
| UNKNOWN | one sender | 1 to 3 failing messages, or DKIM passing only for a foreign `lists.partner.example` domain |

Upload one file, or all three together, at `/senders`.

## Hold queue demo messages (`holdqueue/`)

Three synthetic `.eml` files, each addressed to `northwind.example` and failing DMARC at the receiving
gateway, loaded by *Load demo messages* on the Hold queue page. All names are fictional `.example`
domains and all addresses are RFC 5737 documentation addresses. Each body starts with `SAMPLE DATA`.

| File | Case |
|---|---|
| `01_supplier_invoice.eml` | a supplier-looking sender domain with `p=reject`, SPF fail, no DKIM, an attached PDF stub |
| `02_partner_mailing_list.eml` | a real-looking partner message whose DKIM broke on a mailing list (the case a reviewer approves) |
| `03_own_domain_ceo.eml` | inbound mail using `northwind.example` itself in `From:`, sent from an unlisted IP |
