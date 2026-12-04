"""Permission-based RBAC definitions and separation-of-duties validation.

Application routes and services check permissions ONLY (never role names).
Roles are per-organisation mutable bundles of permissions seeded from DEFAULT_ROLES.
"""
from __future__ import annotations

import re

ALL_PERMISSIONS: tuple[str, ...] = (
    "domain.view",
    "domain.manage",
    "domain.verify",
    "scan.run",
    "quickcheck.run",
    "monitor.view",
    "monitor.manage",
    "event.ack",
    "rua.upload",
    "report.view",
    "report.export",
    "lookalike.manage",
    "leak.view",
    "integration.manage",
    "validation.run",
    "automation.view",
    "automation.run",
    "automation.manage",
    "triage.decide",
    "analysis.submit",
    "sandbox.submit",
    "holdqueue.view",
    "holdqueue.manage",
    "user.manage",
    "role.manage",
    "audit.view",
    "settings.manage",
)

ALL_PERMISSIONS_SET: frozenset[str] = frozenset(ALL_PERMISSIONS)

PERMISSION_GROUPS: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = (
    ("Domains & Scanning", (
        ("domain.view", "View verified organisation domains, posture, and senders"),
        ("domain.manage", "Add and remove organisation domains"),
        ("domain.verify", "Run DNS TXT ownership verification on domains"),
        ("scan.run", "Trigger manual and batch posture scans on verified domains"),
        ("quickcheck.run", "Run ephemeral passive DNS quick checks on external domains"),
    )),
    ("Monitoring & Drift", (
        ("monitor.view", "View scheduled watches, score history, and drift events"),
        ("monitor.manage", "Add, pause, resume, run, and delete scheduled watches"),
        ("event.ack", "Acknowledge posture drift events"),
    )),
    ("Senders, Lookalikes & Validation", (
        ("rua.upload", "Upload DMARC aggregate (RUA) XML/ZIP/GZ reports for verified domains"),
        ("lookalike.manage", "Run lookalike DNS checks and mark owned/known candidates"),
        ("leak.view", "View verified-domain breach notification summaries"),
        ("validation.run", "Run spoof simulations and loopback SMTP demonstrations"),
    )),
    ("Reports", (
        ("report.view", "View executive spoofing risk reports and roadmaps"),
        ("report.export", "Export downloadable A4 PDF audit reports"),
    )),
    ("Automation (SOAR)", (
        ("automation.view", "View automation cases, analyser results, playbooks and the workflow map"),
        ("automation.run", "Add mail to automation and run playbooks on cases"),
        ("automation.manage", "Configure playbooks, shadow mode, mail intake and the AI analyst"),
        ("triage.decide", "Decide a case: block, release to the original recipient, or send to review (overrides the engine)"),
        ("analysis.submit", "Submit an .eml, headers, file, URL or domain to a standalone analyser tab"),
        ("sandbox.submit", "Send attachments to the isolated sandbox, where they are run and watched (dynamic analysis)"),
    )),
    ("Reject hold queue", (
        ("holdqueue.view", "View inbound DMARC-fail mail held for review (headers and metadata)"),
        ("holdqueue.manage", "Add held mail, discard it, or approve it for release to its original recipient"),
    )),
    ("Administration & Audit", (
        ("user.manage", "Create, disable, reset passwords, and assign roles for org users"),
        ("role.manage", "Create, edit, and delete roles within held permissions"),
        ("audit.view", "View the organisation's append-only security audit log"),
        ("settings.manage", "Modify organisation profile and system settings"),
        ("integration.manage", "Configure organisation alerts and periodic posture reports"),
    )),
)

VIEW_PERMISSIONS: frozenset[str] = frozenset({
    "domain.view",
    "monitor.view",
    "report.view",
    "automation.view",
})

# Seeded per organisation on creation. Slug is only used for initial seeding & least-privilege default lookup;
# authorization checks strictly inspect the role's permission set.
DEFAULT_ROLES: tuple[dict, ...] = (
    {
        "slug": "org_owner",
        "name": "Org owner",
        "description": "Full administrative control over domains, users, roles, settings, and operations.",
        "is_system": True,
        "permissions": tuple(ALL_PERMISSIONS),
    },
    {
        "slug": "soc_admin",
        "name": "SOC admin",
        "description": "Manages users, roles, monitoring, drift triage, audit log, and report exports (no automation execution).",
        "is_system": True,
        "permissions": tuple(sorted(VIEW_PERMISSIONS | {
            "quickcheck.run",
            "user.manage",
            "role.manage",
            "audit.view",
            "monitor.manage",
            "event.ack",
            "report.export",
            "holdqueue.view",
            "holdqueue.manage",
        })),
    },
    {
        "slug": "security_engineer",
        "name": "Security engineer",
        "description": "Runs scans, spoof validation, RUA uploads, lookalike checks, monitoring, and automation.",
        "is_system": True,
        "permissions": tuple(sorted(VIEW_PERMISSIONS | {
            "scan.run",
            "quickcheck.run",
            "monitor.manage",
            "event.ack",
            "rua.upload",
            "report.export",
            "lookalike.manage",
            "validation.run",
            "automation.run",
            "automation.manage",
            "triage.decide",
            "analysis.submit",
            "sandbox.submit",
            "holdqueue.view",
        })),
    },
    {
        "slug": "soc_analyst",
        "name": "SOC analyst",
        "description": "Entry-level: investigates posture and senders, reviews the hold queue, acknowledges drift, "
                       "and exports reports. No administration, integrations or automation.",
        "is_system": True,
        "permissions": tuple(sorted((VIEW_PERMISSIONS - {"automation.view"}) | {
            "scan.run",
            "quickcheck.run",
            "event.ack",
            "report.export",
            "holdqueue.view",
        })),
    },
    {
        "slug": "sys_admin",
        "name": "System admin / Network admin",
        "description": "Manages DNS domain onboarding, TXT ownership verification, and posture scans.",
        "is_system": True,
        "permissions": (
            "domain.manage",
            "domain.verify",
            "domain.view",
            "monitor.view",
            "quickcheck.run",
            "report.view",
            "scan.run",
        ),
    },
    {
        "slug": "read_only",
        "name": "Read-only / Auditor",
        "description": "Read-only visibility across domains, monitoring, reports, planned automation, and audit logs.",
        "is_system": True,
        "permissions": tuple(sorted(VIEW_PERMISSIONS | {"audit.view", "holdqueue.view"})),
    },
)

# Permissions added after the first release. init_db() adds each one once to existing orgs' system roles
# whose DEFAULT_ROLES entry holds it (an admin can still remove it afterwards).
BACKFILL_PERMISSIONS: tuple[str, ...] = ("holdqueue.view", "holdqueue.manage", "triage.decide", "analysis.submit",
                                         "sandbox.submit", "leak.view", "integration.manage")

# (role slug, permission) taken out of a default role after the first release. init_db() removes each one
# once from existing orgs' system roles (an admin can grant it again afterwards).
REVOKE_DEFAULTS: tuple[tuple[str, str], ...] = (("soc_analyst", "automation.view"),)

# Planned sidebar pages and the permission each needs (the rest need domain.view).
PLANNED_PAGE_PERMISSIONS: dict[str, str] = {"automation": "automation.view", "integrations": "settings.manage"}

ROLE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 /._-]{1,47}$")


def slugify_role(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", (name or "").strip().lower()).strip("_")
    return s[:48] or "custom_role"


def validate_permissions(perms) -> tuple[tuple[str, ...] | None, str | None]:
    if not isinstance(perms, (list, tuple, set, frozenset)):
        return None, "permissions must be a list of permission strings"
    cleaned: set[str] = set()
    for p in perms:
        if not isinstance(p, str) or p.strip() not in ALL_PERMISSIONS_SET:
            return None, f"unknown permission: {p!r}"
        cleaned.add(p.strip())
    if not cleaned:
        return None, "at least one permission is required"
    return tuple(sorted(cleaned)), None


def check_grant_ceiling(actor_permissions: frozenset[str], target_permissions) -> str | None:
    """Separation of duties: nobody may grant or assign a permission they do not hold."""
    target_set = frozenset(target_permissions)
    missing = sorted(target_set - actor_permissions)
    if missing:
        return f"cannot grant or assign permissions you do not hold: {', '.join(missing)}"
    return None


def is_full_owner_permissions(perms) -> bool:
    return ALL_PERMISSIONS_SET.issubset(frozenset(perms))
