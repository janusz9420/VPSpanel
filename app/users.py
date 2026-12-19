"""Panel accounts: admins (full access) and users limited to assigned domains.

Stored in <PANEL_CONFIG_DIR>/users.json (root-only, 0600). Passwords are
PBKDF2-SHA256 hashes; no plaintext password is ever written or logged.
The admin password is set with `sudo vps-panel-passwd admin` (install.sh asks
for it). A legacy plaintext <PANEL_CONFIG_DIR>/credentials file from older
versions is migrated to a hash and deleted.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional

from fastapi import HTTPException, Request

CONFIG_DIR = Path(os.environ.get("PANEL_CONFIG_DIR", "/etc/vps-panel"))
USERS_FILE = CONFIG_DIR / "users.json"
CREDENTIALS_FILE = CONFIG_DIR / "credentials"
LOGIN_LOG_FILE = CONFIG_DIR / "logins.jsonl"
LOGIN_LOG_MAX = 5000

USERNAME_RE = re.compile(r"^[a-z][a-z0-9_]{2,23}$")
ROLES = ("admin", "user")
PBKDF2_ITERATIONS = 240_000

_lock = threading.Lock()


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, iterations, salt_b64, digest_b64 = stored.split("$")
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(salt_b64), int(iterations))
        return hmac.compare_digest(digest, base64.b64decode(digest_b64))
    except (ValueError, TypeError):
        return False


def validate_username(name: str) -> str:
    name = name.strip().lower()
    if not USERNAME_RE.match(name):
        raise ValueError("Login: 3-24 znaki, małe litery, cyfry i _, zaczyna się od litery")
    return name


def validate_new_password(password: str) -> str:
    if len(password) < 8:
        raise ValueError("Hasło musi mieć co najmniej 8 znaków")
    return password


def _new_user(password: str, role: str, domains: Optional[List[str]] = None, must_change: bool = True) -> dict:
    return {
        "password": hash_password(password),
        "role": role,
        "domains": domains or [],
        "session_version": 1,
        "must_change_password": must_change,
    }


def _seed(quiet: bool = False) -> Dict[str, dict]:
    if CREDENTIALS_FILE.exists():
        # legacy plaintext file from an older install: hash it, then delete it
        user, _, password = CREDENTIALS_FILE.read_text(encoding="utf-8").strip().partition(":")
        if user and password:
            users = {user: _new_user(password, "admin", must_change=True)}
            _write_private(USERS_FILE, json.dumps(users, indent=2))
            CREDENTIALS_FILE.unlink()
            if not quiet:
                print(f"[vps-panel] Przeniesiono hasło z {CREDENTIALS_FILE} do bazy kont (hash) i usunięto plik z jawnym hasłem.", flush=True)
            return users
    # Nobody knows this random password: the admin must set one from the console.
    users = {"admin": _new_user(secrets.token_urlsafe(32), "admin", must_change=True)}
    if not quiet:
        print("[vps-panel] Utworzono konto 'admin' bez znanego hasła. Ustaw je poleceniem: sudo vps-panel-passwd admin", flush=True)
    return users


def load_users(quiet: bool = False) -> Dict[str, dict]:
    with _lock:
        if not USERS_FILE.exists() or CREDENTIALS_FILE.exists():
            if USERS_FILE.exists():
                # Leftover plaintext file from an older version: the password in it
                # (also printed to the log back then) must be changed, then delete it.
                users = json.loads(USERS_FILE.read_text(encoding="utf-8"))
                name, _, leaked = CREDENTIALS_FILE.read_text(encoding="utf-8").strip().partition(":")
                if name in users and leaked and verify_password(leaked, users[name]["password"]):
                    users[name]["must_change_password"] = True
                    _write_private(USERS_FILE, json.dumps(users, indent=2))
                CREDENTIALS_FILE.unlink()
                return users
            users = _seed(quiet)
            _write_private(USERS_FILE, json.dumps(users, indent=2))
            return users
        return json.loads(USERS_FILE.read_text(encoding="utf-8"))


def save_users(users: Dict[str, dict]) -> None:
    with _lock:
        _write_private(USERS_FILE, json.dumps(users, indent=2))


def get_user(username: str) -> Optional[dict]:
    user = load_users().get(username)
    return {**user, "username": username} if user else None


def public_view(username: str, user: dict) -> dict:
    return {
        "username": username,
        "role": user["role"],
        "email": user.get("email", ""),
        "domains": sorted(user.get("domains", [])),
        "last_login": user.get("last_login", ""),
        "must_change_password": bool(user.get("must_change_password")),
        "last_login_ip": user.get("last_login_ip", ""),
        "lang": user.get("lang"),
    }


def remove_domain_everywhere(domain: str) -> None:
    users = load_users()
    changed = False
    for u in users.values():
        if domain in u.get("domains", []):
            u["domains"] = [d for d in u["domains"] if d != domain]
            changed = True
    if changed:
        save_users(users)


# ---------- login history ----------

_log_lock = threading.Lock()


def log_login(username: str, ip: str, ok: bool, reason: str, user_agent: str = "") -> None:
    entry = {
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "username": username[:64],
        "ip": ip,
        "ok": ok,
        "reason": reason,
        "user_agent": user_agent[:200],
    }
    with _log_lock:
        LOGIN_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        if not LOGIN_LOG_FILE.exists():
            os.close(os.open(str(LOGIN_LOG_FILE), os.O_WRONLY | os.O_CREAT, 0o600))
        with LOGIN_LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        lines = LOGIN_LOG_FILE.read_text(encoding="utf-8").splitlines()
        if len(lines) > LOGIN_LOG_MAX:
            _write_private(LOGIN_LOG_FILE, "\n".join(lines[-LOGIN_LOG_MAX // 2:]) + "\n")
    if ok:
        with _lock:
            users = json.loads(USERS_FILE.read_text(encoding="utf-8"))
            if username in users:
                users[username]["last_login"] = entry["time"]
                users[username]["last_login_ip"] = ip
                _write_private(USERS_FILE, json.dumps(users, indent=2))


def read_login_log(limit: int = 200, failed_only: bool = False, username: str = "") -> List[dict]:
    if not LOGIN_LOG_FILE.exists():
        return []
    out = []
    for line in reversed(LOGIN_LOG_FILE.read_text(encoding="utf-8").splitlines()):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if failed_only and e.get("ok"):
            continue
        if username and e.get("username") != username:
            continue
        out.append(e)
        if len(out) >= limit:
            break
    return out


# ---------- request helpers used by routers ----------

def current_user(request: Request) -> dict:
    return request.state.user


def is_admin(request: Request) -> bool:
    return current_user(request)["role"] == "admin"


def require_admin(request: Request) -> None:
    if not is_admin(request):
        raise HTTPException(status_code=403, detail="Tylko administrator może to zrobić")


def require_domain(request: Request, domain: str) -> None:
    user = current_user(request)
    if user["role"] != "admin" and domain not in user.get("domains", []):
        raise HTTPException(status_code=403, detail=f"Brak dostępu do domeny {domain}")


def allowed_domains(request: Request, domains: List[str]) -> List[str]:
    user = current_user(request)
    if user["role"] == "admin":
        return domains
    own = set(user.get("domains", []))
    return [d for d in domains if d in own]


def require_own_prefix(request: Request, *names: str) -> None:
    """Non-admins may only create DB/system names prefixed with '<login>_'."""
    user = current_user(request)
    if user["role"] == "admin":
        return
    prefix = f"{user['username']}_"
    for n in names:
        if not n.startswith(prefix):
            raise HTTPException(status_code=400, detail=f"Nazwa musi zaczynać się od '{prefix}' (np. {prefix}{n})")
