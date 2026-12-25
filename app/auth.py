"""Session login (signed cookie) and per-role access control for the panel."""
import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from urllib.parse import urlparse

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse

from app.users import CONFIG_DIR, _write_private, get_user, load_users

SESSION_COOKIE = "vps_session"
SESSION_TTL = 12 * 3600
# Logged out after this long without the user doing anything (clicks, typing). The page
# reports activity through /api/auth/ping at most once a minute; background refreshes
# (statistics, status) do not count. GRACE covers that minute.
IDLE_TIMEOUT = 15 * 60
IDLE_GRACE = 90
SECRET_FILE = CONFIG_DIR / "secret"

MAX_FAILURES = 10
LOCKOUT_SECONDS = 300
_failures: dict = {}

PUBLIC = {("GET", "/login"), ("POST", "/api/auth/login"), ("GET", "/static/i18n.js"), ("GET", "/static/i18n-en.js")}

MAX_CLIENT_BODY = 513 * 1024 * 1024  # a 512 MB file plus the form around it

# What a non-admin ("user") account may call at all. Routers additionally
# check that the domain in the request is assigned to that user.
USER_ALLOWED = [
    ("GET", r"/"),
    ("GET", r"/api/auth/me"),
    ("POST", r"/api/auth/logout"),
    ("POST", r"/api/auth/ping"),
    ("POST", r"/api/auth/password"),
    ("POST", r"/api/auth/lang"),
    ("GET", r"/api/domains"),
    ("GET", r"/api/domains/contact"),
    ("POST", r"/api/domains/ssl"),
    ("DELETE", r"/api/domains/ssl/[^/]+"),
    ("POST", r"/api/domains/ftp"),
    ("GET", r"/api/domains/[^/]+/ftp"),
    ("GET", r"/api/domains/[^/]+/ftp/[^/]+/keys"),
    ("POST", r"/api/domains/[^/]+/ftp/[^/]+/keys"),
    ("POST", r"/api/domains/[^/]+/ftp/[^/]+/keys/(generate|remove)"),
    ("POST", r"/api/domains/[^/]+/ftp/[^/]+/key-only"),
    ("POST", r"/api/domains/apps/install"),
    ("GET", r"/api/sites/apps"),
    ("GET", r"/api/sites/[^/]+"),
    ("POST", r"/api/sites/[^/]+/install"),
    ("POST", r"/api/sites/[^/]+/remove-app"),
    ("GET", r"/api/sites/[^/]+/files(/read|/download)?"),
    ("POST", r"/api/sites/[^/]+/files/(write|create|mkdirs|rename|move|delete|upload|download-zip)"),
    ("GET", r"/api/appstore/adminer"),
    ("POST", r"/api/sites/[^/]+/usage/refresh"),
    ("GET", r"/api/dns/[^/]+"),
    ("POST", r"/api/dns"),
    ("GET", r"/api/email"),
    ("POST", r"/api/email"),
    ("POST", r"/api/databases/create"),
    ("GET", r"/api/databases/available"),
    ("GET", r"/api/sites/[^/]+/(databases|supabase)"),
    ("POST", r"/api/sites/[^/]+/databases/password"),
    ("POST", r"/api/sites/[^/]+/supabase/(install|control|publish|remove)"),
]
USER_ALLOWED_RE = [(m, re.compile(f"^{p}$")) for m, p in USER_ALLOWED]

# Until the initial password is changed, only these calls are allowed.
MUST_CHANGE_ALLOWED = {("GET", "/"), ("GET", "/api/auth/me"), ("POST", "/api/auth/password"), ("POST", "/api/auth/logout"), ("POST", "/api/auth/lang"), ("POST", "/api/auth/ping")}


def _secret() -> bytes:
    if not SECRET_FILE.exists():
        _write_private(SECRET_FILE, secrets.token_hex(32))
    return SECRET_FILE.read_text(encoding="utf-8").strip().encode()


def make_session(username: str, session_version: int, exp: int = 0) -> str:
    """exp: keep the original end when the session is only refreshed by activity."""
    now = int(time.time())
    payload = base64.urlsafe_b64encode(json.dumps(
        {"u": username, "v": session_version, "exp": exp or now + SESSION_TTL, "act": now}
    ).encode()).decode()
    sig = hmac.new(_secret(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def read_session(token: str):
    try:
        payload, sig = token.rsplit(".", 1)
        expected = hmac.new(_secret(), payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        data = json.loads(base64.urlsafe_b64decode(payload.encode()))
    except (ValueError, TypeError):
        return None
    now = time.time()
    if data.get("exp", 0) < now:
        return None
    if now - data.get("act", 0) > IDLE_TIMEOUT + IDLE_GRACE:
        return None  # nothing done for too long (or a token from before the idle timeout)
    user = get_user(data.get("u", ""))
    if not user or user.get("session_version", 1) != data.get("v"):
        return None  # deleted user, or password changed / sessions revoked
    user["_session_exp"] = int(data.get("exp", 0))
    return user


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def locked_out(ip: str) -> bool:
    count, since = _failures.get(ip, (0, 0.0))
    if count >= MAX_FAILURES and time.time() - since < LOCKOUT_SECONDS:
        return True
    if count >= MAX_FAILURES:
        _failures.pop(ip, None)
    return False


def register_failure(ip: str) -> None:
    count, since = _failures.get(ip, (0, time.time()))
    _failures[ip] = (count + 1, since if count else time.time())


def clear_failures(ip: str) -> None:
    _failures.pop(ip, None)


def _user_may_call(method: str, path: str) -> bool:
    return any(m == method and rx.match(path) for m, rx in USER_ALLOWED_RE)


class SessionAuthMiddleware(BaseHTTPMiddleware):
    def __init__(self, app):
        super().__init__(app)
        load_users()  # seed the admin account on first start
        _secret()

    async def dispatch(self, request: Request, call_next):
        method, path = request.method, request.url.path

        # CSRF guard for every state-changing request (the cookie is also SameSite=Strict).
        if method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin")
            if origin and urlparse(origin).netloc != request.headers.get("host", ""):
                return JSONResponse({"detail": "Niedozwolone źródło żądania (Origin)."}, status_code=403)

        if (method, path) in PUBLIC:
            return await call_next(request)

        user = read_session(request.cookies.get(SESSION_COOKIE, ""))
        if not user:
            if path.startswith("/api/"):
                return JSONResponse({"detail": "Wymagane logowanie"}, status_code=401)
            return RedirectResponse("/login", status_code=303)

        if user.get("must_change_password") and (method, path) not in MUST_CHANGE_ALLOWED:
            return JSONResponse({"detail": "Najpierw zmień hasło startowe."}, status_code=403)

        if user["role"] != "admin" and not _user_may_call(method, path):
            return JSONResponse({"detail": "Brak uprawnień (tylko administrator)"}, status_code=403)

        # An upload is written to the disk before its handler runs, so a client's is capped here.
        if user["role"] != "admin" and method == "POST":
            size = request.headers.get("content-length", "")
            if not size.isdigit():
                if request.headers.get("transfer-encoding"):
                    return JSONResponse({"detail": "Brak rozmiaru żądania"}, status_code=411)
            elif int(size) > MAX_CLIENT_BODY:
                return JSONResponse({"detail": "Plik większy niż 512 MB — wgraj go przez SFTP"}, status_code=413)

        request.state.user = user
        return await call_next(request)
