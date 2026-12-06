"""Local single-tenant authentication, CSRF, rate limiting, Origin checks, and security headers.

Stdlib crypto only (hashlib.scrypt with OWASP parameters N=2**17, r=8, p=1, dklen=32, maxmem=256 MiB).
Server-side sessions stored as HMAC-SHA256 hashes in SQLite (app/db.py). Pure ASGI AuthMiddleware
protects both HTTP routes and NiceGUI WebSocket / Socket.IO polling transports.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import time
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, quote, urlparse

from app import db
from app.collector import offline_mode

AUTH_COOKIE_NAME = "fs_auth"
LOGIN_CSRF_COOKIE_NAME = "fs_lcsrf"
INVITE_CSRF_COOKIE_NAME = "fs_icsrf"
INVITE_TTL_SECONDS = 24 * 3600

# OWASP scrypt parameters: 128 * 2**17 * 8 * 1 = 128 MiB working memory; maxmem=256 MiB.
SCRYPT_N = 2 ** 17
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SCRYPT_MAXMEM = 256 * 1024 * 1024

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256
USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$")
EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@"
    r"([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)$"
)

DEFAULT_SESSION_MAX_AGE = 8 * 3600
DEFAULT_LOGIN_MAX_ATTEMPTS = 5
DEFAULT_LOGIN_LOCKOUT_SECONDS = 900

# Per-process fallback used only if SQLite cannot persist auth_meta.secret_key.
_EPHEMERAL_KEY = secrets.token_bytes(32)
_DB_SECRET_CACHE: dict[tuple[str, int], bytes] = {}

PUBLIC_EXACT_PATHS = frozenset({"/login", "/static/failsafe.css"})
PUBLIC_PREFIXES = ("/static/brand/", "/static/vendor/fonts/", "/invite/")
MUST_CHANGE_ALLOWED_PATHS = frozenset({"/account", "/settings", "/account/password", "/logout"})
FORM_CSRF_PATHS = frozenset({"/login", "/logout", "/account/password", "/account/username"})
STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
ALLOWED_WS_HOSTS = frozenset({"127.0.0.1", "localhost"})


def _int_env(name: str, default: int, lo: int, hi: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(lo, min(int(raw), hi))
    except ValueError:
        return default


def secret_key() -> bytes:
    configured = os.environ.get("FAILSAFE_SECRET_KEY", "").strip()
    if configured:
        return configured.encode("utf-8")
    path = os.path.abspath(db.db_path())
    try:
        st = os.stat(path)
        cached = _DB_SECRET_CACHE.get((path, st.st_ctime_ns))
        if cached is not None:
            return cached
    except OSError:
        pass
    persisted = db.get_or_create_secret_key()
    if persisted:
        try:
            st = os.stat(path)
            _DB_SECRET_CACHE[(path, st.st_ctime_ns)] = persisted
        except OSError:
            pass
        return persisted
    return _EPHEMERAL_KEY


def session_max_age() -> int:
    return _int_env("FAILSAFE_SESSION_MAX_AGE", DEFAULT_SESSION_MAX_AGE, 300, 7 * 86400)


def login_max_attempts() -> int:
    return _int_env("FAILSAFE_LOGIN_MAX_ATTEMPTS", DEFAULT_LOGIN_MAX_ATTEMPTS, 1, 100)


def login_lockout_seconds() -> int:
    return _int_env("FAILSAFE_LOGIN_LOCKOUT_SECONDS", DEFAULT_LOGIN_LOCKOUT_SECONDS, 5, 86400)


# ---------------------------------------------------------------- password hashing (OWASP scrypt)

def _dummy_scrypt_hash() -> str:
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${bytes(16).hex()}${bytes(SCRYPT_DKLEN).hex()}"


def hash_password(raw: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(
        raw.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        maxmem=SCRYPT_MAXMEM,
        dklen=SCRYPT_DKLEN,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${dk.hex()}"


def verify_password(raw: str, stored: str | None) -> bool:
    if not isinstance(raw, str) or not isinstance(stored, str):
        return False
    parts = stored.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        salt = bytes.fromhex(parts[4])
        expected = bytes.fromhex(parts[5])
    except ValueError:
        return False
    if n < 2 or (n & (n - 1)) != 0 or r < 1 or p < 1 or not salt or not expected:
        return False
    try:
        actual = hashlib.scrypt(
            raw.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            maxmem=SCRYPT_MAXMEM,
            dklen=len(expected),
        )
    except ValueError:
        return False
    return hmac.compare_digest(actual, expected)


def authenticate_user(username: str, raw_secret: str) -> dict | None:
    """Verify credentials with constant-time dummy scrypt work when account is unknown or disabled."""
    clean = (username or "").strip()
    if not clean or not isinstance(raw_secret, str) or not raw_secret or len(raw_secret) > MAX_PASSWORD_LENGTH:
        verify_password("x", _dummy_scrypt_hash())
        return None
    user = db.get_user_by_username(clean)
    if not user or user.get("disabled"):
        verify_password(raw_secret, _dummy_scrypt_hash())
        return None
    if not verify_password(raw_secret, user["password_hash"]):
        return None
    return user


# ---------------------------------------------------------------- input validation

def validate_password_policy(new_val: str, confirm_val: str | None = None) -> str | None:
    if not isinstance(new_val, str) or len(new_val) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
    if len(new_val) > MAX_PASSWORD_LENGTH:
        return f"Password must be at most {MAX_PASSWORD_LENGTH} characters."
    if confirm_val is not None and not hmac.compare_digest(new_val, confirm_val):
        return "New password and confirmation do not match."
    return None


def validate_username(raw: str | None) -> tuple[str | None, str | None]:
    name = (raw or "").strip()
    if not USERNAME_RE.match(name):
        return None, "Username must be 3-32 characters (letters, digits, '.', '_', '-', starting with a letter or digit)."
    return name, None


def validate_org_email(org_id: int, raw_email: str | None) -> tuple[str | None, str | None]:
    """Validate email syntax and require its domain to be a non-seeded verified domain of `org_id`."""
    clean = (raw_email or "").strip().lower()
    if not clean or len(clean) > 160:
        return None, "Enter a valid email address (at most 160 characters)."
    m = EMAIL_RE.match(clean)
    if not m:
        return None, "Enter a valid email address."
    email_domain = m.group(1).lower()
    dom_row = db.get_org_domain(org_id, email_domain)
    if not dom_row or dom_row["status"] != "verified" or dom_row.get("seeded_demo"):
        return None, (
            f"Email domain '{email_domain}' is not a verified organisation domain. "
            "Add and verify the domain in this organisation first."
        )
    return clean, None


def make_invite_token() -> tuple[str, str, float]:
    """Generate a 24-hour single-use invite token; only its HMAC-SHA256 digest is stored."""
    raw_token = secrets.token_urlsafe(32)
    token_hash = hmac.new(secret_key(), b"invite:" + raw_token.encode("utf-8"), hashlib.sha256).hexdigest()
    return raw_token, token_hash, time.time() + INVITE_TTL_SECONDS


def lookup_invite_token(raw_token: str | None) -> dict | None:
    if not raw_token or not isinstance(raw_token, str) or len(raw_token) > 256:
        return None
    token_hash = hmac.new(secret_key(), b"invite:" + raw_token.strip().encode("utf-8"), hashlib.sha256).hexdigest()
    return db.get_user_by_invite_hash(token_hash, now=time.time())


def has_permission(request, permission: str) -> bool:
    """Authoritative permission check (checks permission strings ONLY, never role names)."""
    perms = getattr(request.state, "permissions", None) or frozenset()
    return permission in perms


def safe_next_url(raw: str | None) -> str:
    """Allow only local relative paths (prevents open redirects on /login?next=...)."""
    if not raw or not isinstance(raw, str):
        return "/"
    val = raw.strip()
    if not val.startswith("/") or val.startswith("//") or "\\" in val or "\r" in val or "\n" in val:
        return "/"
    parsed = urlparse(val)
    if parsed.scheme or parsed.netloc:
        return "/"
    if parsed.path in ("/login", "/logout"):
        return "/"
    return val


# ---------------------------------------------------------------- first-run & demo bootstrap

def ensure_initial_admin() -> dict:
    """On first start with an empty users table, generate a random admin password and print it ONCE to stdout."""
    db.init_db()
    if db.user_count() > 0:
        return {"created": False}
    generated = secrets.token_urlsafe(18)
    user = db.create_user("admin", hash_password(generated), must_change_password=True)
    if not user:
        return {"created": False, "error": "could not create initial admin user"}
    # Print directly to stdout once (never through logging handlers).
    bar = "=" * 68
    print(
        f"\n{bar}\n"
        f"  FailSafe first-run administrator account created\n"
        f"  Username : admin\n"
        f"  Password : {generated}\n"
        f"  Note     : Shown ONCE. You will be required to change it on login.\n"
        f"{bar}\n",
        flush=True,
    )
    return {"created": True, "username": "admin", "password": generated}


def seed_demo_user(username: str = "admin", raw_secret: str | None = None) -> tuple[str, str]:
    """Seed an offline demo account (fresh random password if none provided; never hardcoded)."""
    db.init_db()
    generated = raw_secret if raw_secret else secrets.token_urlsafe(12)
    existing = db.get_user_by_username(username)
    if existing:
        db.update_user_password(existing["id"], hash_password(generated), must_change_password=False)
        db.delete_user_sessions(existing["id"])
    else:
        db.create_user(username, hash_password(generated), must_change_password=False)
    return username, generated


def ensure_demo_user(
    username: str = "admin",
    raw_secret: str | None = None,
    *,
    reset: bool = False,
    fallback_dbs: tuple[str, ...] = (),
) -> tuple[str, str | None, bool]:
    """Ensure a persistent demo operator exists; returns (username, new_secret_or_none, preserved)."""
    db.init_db()
    db.clear_all_login_attempts()
    if raw_secret or reset:
        user, pw = seed_demo_user(username, raw_secret)
        return user, pw, False
    for src in fallback_dbs:
        if db.sync_auth_from(src):
            _DB_SECRET_CACHE.clear()
    existing = db.get_user_by_username(username) or db.first_user()
    if existing and not existing["must_change_password"]:
        return existing["username"], None, True
    user, pw = seed_demo_user(username, None)
    return user, pw, False


DEMO_ROLE_ACCOUNTS: tuple[tuple[str, str, str], ...] = (
    ("owner@demo.failsafe.example", "org_owner", "Demo Org Owner"),
    ("socadmin@demo.failsafe.example", "soc_admin", "Demo SOC Admin"),
    ("engineer@demo.failsafe.example", "security_engineer", "Demo Security Engineer"),
    ("analyst@demo.failsafe.example", "soc_analyst", "Demo SOC Analyst"),
    ("sysadmin@demo.failsafe.example", "sys_admin", "Demo System Admin"),
    ("auditor@demo.failsafe.example", "read_only", "Demo Auditor"),
)


def ensure_demo_orgs_and_users(
    raw_secret: str | None = None,
    *,
    reset: bool = False,
    fallback_dbs: tuple[str, ...] = (),
) -> dict:
    """Seed Demo Org (6 default role users) and isolated Contoso Sandbox Org while preserving saved credentials."""
    if not db.demo_mode():
        raise RuntimeError("Set FAILSAFE_DEMO_MODE=1 to seed demo organisations.")
    db.init_db()
    db.clear_all_login_attempts()
    if not raw_secret and not reset:
        for src in fallback_dbs:
            if db.sync_auth_from(src):
                _DB_SECRET_CACHE.clear()

    org1 = db.get_org(1)
    if not org1:
        org1 = db.create_org("Demo Org", "demo-org")
    elif org1["name"] == "Default Organisation":
        db.update_org_name(1, "Demo Org")
    org1_id = org1["id"] if org1 else 1
    db.ensure_default_roles(org1_id)

    # Verified org identity domain (seeded_demo=False so @demo.failsafe.example is valid for org users)
    db.upsert_verified_domain(org1_id, "demo.failsafe.example", seeded_demo=False)
    # Fictional RUA domain (seeded_demo=True)
    db.upsert_verified_domain(org1_id, "northwind.example", seeded_demo=True)

    roles_by_slug = {r["slug"]: r["id"] for r in db.list_roles(org1_id)}
    created_creds: list[tuple[str, str, str]] = []
    owner_preserved = False

    # 1. Primary owner account (links existing 'admin' user if already present so saved passwords keep working)
    owner_email, owner_slug, owner_display = DEMO_ROLE_ACCOUNTS[0]
    existing_owner = db.get_user_by_email(owner_email) or db.get_user_by_username("admin") or db.first_user()
    if existing_owner and not reset and not raw_secret and not existing_owner["must_change_password"]:
        if (existing_owner.get("email") or "").lower() != owner_email:
            db._execute(
                "UPDATE users SET email = ?, org_id = ?, role_id = ?, display_name = COALESCE(NULLIF(display_name, ''), ?) "
                "WHERE id = ?",
                (owner_email, org1_id, roles_by_slug["org_owner"], owner_display, existing_owner["id"]),
            )
        else:
            db.set_user_role(org1_id, existing_owner["id"], roles_by_slug["org_owner"])
        owner_preserved = True
    else:
        owner_pw = raw_secret if raw_secret else secrets.token_urlsafe(14)
        owner_hash = hash_password(owner_pw)
        if existing_owner:
            db._execute(
                "UPDATE users SET org_id = ?, email = ?, role_id = ?, display_name = ?, password_hash = ?, "
                "must_change_password = 0, disabled = 0 WHERE id = ?",
                (org1_id, owner_email, roles_by_slug["org_owner"], owner_display, owner_hash, existing_owner["id"]),
            )
            db.delete_user_sessions(existing_owner["id"])
        else:
            db.create_user(
                "admin",
                owner_hash,
                must_change_password=False,
                org_id=org1_id,
                email=owner_email,
                display_name=owner_display,
                role_id=roles_by_slug["org_owner"],
            )
        created_creds.append((owner_email, "Org owner", owner_pw))

    # 2. Remaining 5 default role accounts in Demo Org
    for email, rslug, disp in DEMO_ROLE_ACCOUNTS[1:]:
        u = db.get_user_by_email(email)
        rid = roles_by_slug[rslug]
        rname = next((r["name"] for r in db.list_roles(org1_id) if r["slug"] == rslug), rslug)
        if u and not reset and not u["must_change_password"]:
            db.set_user_role(org1_id, u["id"], rid)
            continue
        pw = secrets.token_urlsafe(14)
        pwh = hash_password(pw)
        if u:
            db.update_user_password(u["id"], pwh, must_change_password=False)
            db.set_user_role(org1_id, u["id"], rid)
            db.set_user_disabled(org1_id, u["id"], False)
            db.delete_user_sessions(u["id"])
        else:
            db.create_org_user(org1_id, email, disp, pwh, role_id=rid, must_change_password=False)
        created_creds.append((email, rname, pw))

    # 3. Secondary isolated organisation (Contoso Sandbox Org) for cross-org isolation testing
    sandbox = db.get_org_by_slug("sandbox-org") or db.create_org("Contoso Sandbox Org", "sandbox-org")
    if sandbox:
        sb_id = sandbox["id"]
        db.ensure_default_roles(sb_id)
        db.upsert_verified_domain(sb_id, "contoso-sandbox.example", seeded_demo=False)
        sb_owner_role = db.get_role_by_slug(sb_id, "org_owner")
        sb_email = "owner@contoso-sandbox.example"
        sb_user = db.get_user_by_email(sb_email)
        if not sb_user or reset:
            sb_pw = secrets.token_urlsafe(14)
            sb_hash = hash_password(sb_pw)
            if sb_user:
                db.update_user_password(sb_user["id"], sb_hash, must_change_password=False)
                db.delete_user_sessions(sb_user["id"])
            else:
                db.create_org_user(
                    sb_id, sb_email, "Sandbox Owner", sb_hash,
                    role_id=sb_owner_role["id"] if sb_owner_role else None,
                    must_change_password=False,
                )

    return {
        "owner_email": owner_email,
        "owner_preserved": owner_preserved,
        "created_credentials": created_creds,
    }


# ---------------------------------------------------------------- sessions & CSRF

def hash_session_token(raw_token: str) -> str:
    return hmac.new(secret_key(), raw_token.encode("utf-8"), hashlib.sha256).hexdigest()


def create_session(user_id: int) -> tuple[str, str, int]:
    now = time.time()
    max_age = session_max_age()
    raw_token = secrets.token_urlsafe(32)
    csrf_val = secrets.token_urlsafe(32)
    db.purge_expired_sessions(now=now)
    db.create_auth_session(hash_session_token(raw_token), user_id, csrf_val, now=now, expires_at=now + max_age)
    return raw_token, csrf_val, max_age


def lookup_session(raw_token: str | None) -> dict | None:
    if not raw_token or len(raw_token) > 256:
        return None
    return db.get_auth_session(hash_session_token(raw_token), now=time.time())


def rotate_session(old_raw_token: str | None, user_id: int, *, revoke_all: bool = False) -> tuple[str, str, int]:
    raw_token, csrf_val, max_age = create_session(user_id)
    new_hash = hash_session_token(raw_token)
    if revoke_all:
        db.delete_user_sessions(user_id, keep_token_hash=new_hash)
    elif old_raw_token:
        old_hash = hash_session_token(old_raw_token)
        if old_hash != new_hash:
            db.delete_auth_session(old_hash)
    return raw_token, csrf_val, max_age


def invalidate_session(raw_token: str | None) -> None:
    if raw_token:
        db.delete_auth_session(hash_session_token(raw_token))


def make_login_csrf() -> str:
    nonce = secrets.token_urlsafe(24)
    sig = hmac.new(secret_key(), b"login-csrf:" + nonce.encode("ascii"), hashlib.sha256).hexdigest()[:32]
    return f"{nonce}.{sig}"


def verify_login_csrf(cookie_val: str | None, submitted_val: str | None) -> bool:
    if not cookie_val or not submitted_val:
        return False
    if not hmac.compare_digest(cookie_val, submitted_val):
        return False
    parts = cookie_val.split(".", 1)
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return False
    expected_sig = hmac.new(secret_key(), b"login-csrf:" + parts[0].encode("ascii"), hashlib.sha256).hexdigest()[:32]
    return hmac.compare_digest(parts[1], expected_sig)


def verify_session_csrf(session: dict | None, submitted_val: str | None) -> bool:
    if not session or not submitted_val:
        return False
    return hmac.compare_digest(session["csrf_token"], submitted_val)


# ---------------------------------------------------------------- login rate limiting & lockout

def _attempt_keys(client_ip: str, username: str) -> tuple[str, ...]:
    ip = (client_ip or "unknown").strip()[:64]
    clean_user = (username or "").strip().lower()[:64]
    if clean_user:
        return (f"ip:{ip}", f"user:{ip}:{clean_user}")
    return (f"ip:{ip}",)


def check_login_lockout(client_ip: str, username: str) -> int:
    now = time.time()
    remaining = 0
    for key in _attempt_keys(client_ip, username):
        row = db.get_login_attempt(key)
        if row and row["locked_until"] > now:
            remaining = max(remaining, int(row["locked_until"] - now) + 1)
    return remaining


def record_login_failure(client_ip: str, username: str) -> int:
    now = time.time()
    window = login_lockout_seconds()
    max_attempts = login_max_attempts()
    locked_for = 0
    for key in _attempt_keys(client_ip, username):
        row = db.get_login_attempt(key)
        if row and (now - row["first_failed_at"]) <= window:
            failures = row["failures"] + 1
            first_failed = row["first_failed_at"]
        else:
            failures = 1
            first_failed = now
        locked_until = now + window if failures >= max_attempts else 0.0
        db.upsert_login_attempt(key, failures, first_failed, locked_until)
        if locked_until > now:
            locked_for = max(locked_for, int(locked_until - now) + 1)
    return locked_for


def clear_login_failures(client_ip: str, username: str) -> None:
    for key in _attempt_keys(client_ip, username):
        db.clear_login_attempt(key)


# ---------------------------------------------------------------- Origin validation (NiceGUI WS + polling)

def _extract_server_port(host_header: str, scope_server, scheme: str) -> int:
    default_port = 443 if scheme in ("https", "wss") else 80
    if host_header:
        host_clean = host_header.strip()
        if host_clean.startswith("["):
            bracket_end = host_clean.find("]")
            rest = host_clean[bracket_end + 1:] if bracket_end != -1 else ""
            if rest.startswith(":"):
                try:
                    return int(rest[1:])
                except ValueError:
                    return -1
        elif ":" in host_clean:
            try:
                return int(host_clean.rsplit(":", 1)[1])
            except ValueError:
                return -1
        if scope_server and len(scope_server) >= 2 and scope_server[1]:
            # Host header omits default port (80/443); match default port if server is on it.
            return default_port
        return default_port
    if scope_server and len(scope_server) >= 2 and scope_server[1]:
        return int(scope_server[1])
    return default_port


def is_valid_ws_origin(origin: str | None, host_header: str, scope_server, scheme: str, *, required: bool) -> bool:
    """Validate Origin for NiceGUI WebSocket upgrades and Socket.IO HTTP long-polling.

    Must be http(s)://127.0.0.1[:port] or http(s)://localhost[:port] matching the server port.
    """
    if not origin:
        return not required
    origin = origin.strip()
    if origin.lower() == "null":
        return False
    parsed = urlparse(origin)
    if parsed.scheme not in ("http", "https"):
        return False
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment or parsed.username or parsed.password:
        return False
    if (parsed.hostname or "").lower() not in ALLOWED_WS_HOSTS:
        return False
    try:
        origin_port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return False
    expected_port = _extract_server_port(host_header, scope_server, scheme)
    return expected_port > 0 and origin_port == expected_port


def is_same_origin_request(headers: dict) -> bool:
    """False for a state-changing request a browser sent from another site.

    Sec-Fetch-Site "cross-site" is refused. An Origin header must name this server's host (the Host header, or
    X-Forwarded-Host behind a proxy; a port, when the Host header has one, must match too). "null" is refused.
    Requests without Origin (scripts, curl) pass here and still need the CSRF token.
    """
    if (headers.get("sec-fetch-site") or "").strip().lower() == "cross-site":
        return False
    origin = (headers.get("origin") or "").strip()
    if not origin:
        return True
    if origin.lower() == "null":
        return False
    parsed = urlparse(origin)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    try:
        origin_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return False
    for raw in (headers.get("host"), (headers.get("x-forwarded-host") or "").split(",")[0]):
        raw = (raw or "").strip()
        if not raw:
            continue
        cand = urlparse("//" + raw)
        try:
            cand_port = cand.port
        except ValueError:
            continue
        if (cand.hostname or "").lower() == parsed.hostname.lower() and cand_port in (None, origin_port):
            return True
    return False


# ---------------------------------------------------------------- security headers

def build_csp(*, embed_lookalike: bool = False) -> str:
    script_src = "'self' 'unsafe-inline' 'unsafe-eval'"
    if not offline_mode():
        script_src += " https://cdn.jsdelivr.net"
    frame_ancestors = "'self'" if embed_lookalike else "'none'"
    return (
        f"default-src 'self'; "
        f"script-src {script_src}; "
        f"style-src 'self' 'unsafe-inline'; "
        f"img-src 'self' data: blob:; "
        f"font-src 'self' data:; "
        f"connect-src 'self' ws: wss:; "
        f"frame-src 'self'; "
        f"object-src 'none'; "
        f"base-uri 'self'; "
        f"form-action 'self'; "
        f"frame-ancestors {frame_ancestors}"
    )


def _is_cacheable_static(path: str) -> bool:
    if path.startswith("/static/"):
        return True
    if path.startswith("/_nicegui/") and "/static/" in path:
        return True
    return False


def _security_headers_for(path: str, query_string: bytes) -> list[tuple[bytes, bytes]]:
    is_embed = False
    if path == "/lookalike" and query_string:
        qs = parse_qs(query_string.decode("latin-1"))
        is_embed = qs.get("embed") == ["1"]
    headers = [
        (b"x-frame-options", b"SAMEORIGIN" if is_embed else b"DENY"),
        (b"content-security-policy", build_csp(embed_lookalike=is_embed).encode("ascii")),
        (b"x-content-type-options", b"nosniff"),
        (b"referrer-policy", b"same-origin"),
    ]
    if not _is_cacheable_static(path):
        headers.append((b"cache-control", b"no-store"))
        headers.append((b"pragma", b"no-cache"))
    return headers


# ---------------------------------------------------------------- pure ASGI middleware

def _parse_headers(scope) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in scope.get("headers") or ():
        key = k.decode("latin-1").lower()
        val = v.decode("latin-1")
        out[key] = f"{out[key]}; {val}" if key == "cookie" and key in out else val
    return out


def _get_cookie(headers: dict[str, str], name: str) -> str | None:
    raw = headers.get("cookie")
    if not raw:
        return None
    jar = SimpleCookie()
    try:
        jar.load(raw)
    except Exception:
        return None
    morsel = jar.get(name)
    return morsel.value if morsel else None


def _is_public_path(path: str) -> bool:
    return path in PUBLIC_EXACT_PATHS or any(path.startswith(p) for p in PUBLIC_PREFIXES)


def _wants_json(path: str, headers: dict[str, str]) -> bool:
    if path.startswith(("/api/", "/_nicegui/", "/_nicegui_ws/", "/static/")):
        return True
    accept = headers.get("accept", "")
    return "application/json" in accept and "text/html" not in accept


async def _send_json(send, status: int, payload: dict, extra_headers: list[tuple[bytes, bytes]]) -> None:
    body = json.dumps(payload).encode("utf-8")
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
        *extra_headers,
    ]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


async def _send_redirect(send, location: str, extra_headers: list[tuple[bytes, bytes]]) -> None:
    headers = [
        (b"location", location.encode("ascii")),
        (b"content-length", b"0"),
        *extra_headers,
    ]
    await send({"type": "http.response.start", "status": 303, "headers": headers})
    await send({"type": "http.response.body", "body": b""})


class AuthMiddleware:
    """Outermost ASGI middleware: enforces authentication, Origin checks, CSRF, and security headers."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        scope_type = scope.get("type")
        if scope_type == "websocket":
            await self._handle_websocket(scope, receive, send)
            return
        if scope_type != "http":
            await self.app(scope, receive, send)
            return
        await self._handle_http(scope, receive, send)

    async def _handle_websocket(self, scope, receive, send):
        headers = _parse_headers(scope)
        sec_fetch = headers.get("sec-fetch-site", "").strip().lower()
        if sec_fetch == "cross-site":
            await send({"type": "websocket.close", "code": 4403})
            return
        origin_ok = is_valid_ws_origin(
            headers.get("origin"),
            headers.get("host", ""),
            scope.get("server"),
            scope.get("scheme", "ws"),
            required=True,
        )
        if not origin_ok:
            await send({"type": "websocket.close", "code": 4403})
            return
        raw_token = _get_cookie(headers, AUTH_COOKIE_NAME)
        session = lookup_session(raw_token)
        if not session or session["must_change_password"]:
            await send({"type": "websocket.close", "code": 4401})
            return
        scope.setdefault("state", {})
        scope["state"]["auth_session"] = session
        scope["state"]["user"] = {
            "id": session["user_id"],
            "org_id": session["org_id"],
            "org_name": session["org_name"],
            "org_slug": session["org_slug"],
            "email": session["email"],
            "username": session["username"],
            "display_name": session["display_name"],
            "role_id": session["role_id"],
            "role_name": session["role_name"],
            "role_slug": session["role_slug"],
        }
        scope["state"]["permissions"] = session["permissions"]
        await self.app(scope, receive, send)

    async def _handle_http(self, scope, receive, send):
        path = scope.get("path", "/")
        method = (scope.get("method") or "GET").upper()
        query_bytes = scope.get("query_string") or b""
        headers = _parse_headers(scope)
        sec_headers = _security_headers_for(path, query_bytes)

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                existing = list(message.get("headers") or [])
                replace_keys = {k for k, _ in sec_headers}
                filtered = [(k, v) for k, v in existing if k.lower() not in replace_keys]
                filtered.extend(sec_headers)
                message = {**message, "headers": filtered}
            await send(message)

        scope.setdefault("state", {})
        raw_token = _get_cookie(headers, AUTH_COOKIE_NAME)
        session = lookup_session(raw_token)
        if session:
            scope["state"]["auth_session"] = session
            scope["state"]["user"] = {
                "id": session["user_id"],
                "org_id": session["org_id"],
                "org_name": session["org_name"],
                "org_slug": session["org_slug"],
                "email": session["email"],
                "username": session["username"],
                "display_name": session["display_name"],
                "role_id": session["role_id"],
                "role_name": session["role_name"],
                "role_slug": session["role_slug"],
                "must_change_password": session["must_change_password"],
                "last_login_at": session["last_login_at"],
            }
            scope["state"]["permissions"] = session["permissions"]
            scope["state"]["csrf_token"] = session["csrf_token"]
        else:
            scope["state"]["auth_session"] = None
            scope["state"]["user"] = None
            scope["state"]["permissions"] = frozenset()
            scope["state"]["csrf_token"] = None

        # 1. Public login page and its static CSS/brand assets only
        if _is_public_path(path):
            await self.app(scope, receive, send_with_headers)
            return

        # 2. NiceGUI Socket.IO HTTP long-polling transport (/_nicegui_ws/...):
        #    Require authenticated session AND valid loopback Origin; skip form/header CSRF check.
        if path.startswith("/_nicegui_ws/"):
            sec_fetch = headers.get("sec-fetch-site", "").strip().lower()
            if sec_fetch == "cross-site":
                await _send_json(send, 403, {"error": "invalid origin"}, sec_headers)
                return
            origin_ok = is_valid_ws_origin(
                headers.get("origin"),
                headers.get("host", ""),
                scope.get("server"),
                scope.get("scheme", "http"),
                required=(method in STATE_CHANGING_METHODS),
            )
            if not origin_ok:
                await _send_json(send, 403, {"error": "invalid origin"}, sec_headers)
                return
            if not session:
                await _send_json(send, 401, {"error": "authentication required"}, sec_headers)
                return
            if session["must_change_password"]:
                await _send_json(send, 403, {"error": "password change required"}, sec_headers)
                return
            await self.app(scope, receive, send_with_headers)
            return

        # 3. Require valid authenticated session on every non-public route
        if not session:
            if _wants_json(path, headers) or method != "GET":
                await _send_json(send, 401, {"error": "authentication required"}, sec_headers)
            else:
                target = path + (("?" + query_bytes.decode("latin-1")) if query_bytes else "")
                next_q = f"?next={quote(safe_next_url(target), safe='/?=&')}" if target and target != "/" else ""
                await _send_redirect(send, f"/login{next_q}", sec_headers)
            return

        # 4. Enforce Wazuh-style first-login password change before accessing the app
        if session["must_change_password"] and path not in MUST_CHANGE_ALLOWED_PATHS:
            if _wants_json(path, headers) or method != "GET":
                await _send_json(send, 403, {"error": "password change required"}, sec_headers)
            else:
                await _send_redirect(send, "/account?first_login=1", sec_headers)
            return

        # 5a. Cross-site writes are refused on every route (defence in depth next to the CSRF token): a browser that
        #     marks the request cross-site, or an Origin whose host is not this server's host.
        if method in STATE_CHANGING_METHODS and not is_same_origin_request(headers):
            await _send_json(send, 403, {"error": "cross-site request refused"}, sec_headers)
            return

        # 5. CSRF enforcement for all non-HTML-form state-changing routes (API, upload, lookalike fragment)
        #    HTML form routes (/logout, /account/password, /account/username) validate csrf_token in handler.
        if method in STATE_CHANGING_METHODS and path not in FORM_CSRF_PATHS:
            submitted = headers.get("x-csrf-token")
            if not verify_session_csrf(session, submitted):
                await _send_json(send, 403, {"error": "invalid or missing CSRF token"}, sec_headers)
                return

        await self.app(scope, receive, send_with_headers)
