"""MongoDB with passwords ("authorization: enabled") and the panel's own admin login.

Every Mongo call of the panel goes through run_js(): mongosh without a default
connection (--nodb) that connects to 127.0.0.1 itself. The login and password reach
mongosh only in environment variables (readable by root alone), never on the command
line, which every user of the server can list.

The panel's admin login is kept in /etc/vps-panel/mongo-admin.json (0600). secure()
creates it, turns passwords on in /etc/mongod.conf and restarts MongoDB, rolling the
config back if MongoDB does not come up. adopt() stores the login of an admin made by
hand, for servers where passwords were turned on without the panel.
"""
import json
import re
import secrets
import shutil
import time
from pathlib import Path
from typing import Optional

from app.system import CommandResult, cmd_error, run_cmd
from app.users import CONFIG_DIR, _write_private

CRED_FILE = CONFIG_DIR / "mongo-admin.json"
MONGOD_CONF = Path("/etc/mongod.conf")
PANEL_USER = "vps_panel_admin"
SYSTEM_DBS = ("admin", "local", "config")
NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def credentials() -> Optional[dict]:
    try:
        c = json.loads(CRED_FILE.read_text(encoding="utf-8"))
        return c if c.get("user") and c.get("password") else None
    except (OSError, ValueError):
        return None


def _conf() -> str:
    try:
        return MONGOD_CONF.read_text(encoding="utf-8")
    except OSError:
        return ""


def port() -> int:
    m = re.search(r"^\s*port:\s*(\d+)", _conf(), re.M)
    return int(m.group(1)) if m else 27017


def bind_ip() -> str:
    m = re.search(r"^\s*bindIp:\s*(\S+)", _conf(), re.M)
    return m.group(1).strip("'\"") if m else "127.0.0.1"


def auth_enabled(text: Optional[str] = None) -> bool:
    """True when the top-level "security:" section of mongod.conf has "authorization: enabled"."""
    text = _conf() if text is None else text
    in_security = False
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            in_security = line.split("#", 1)[0].strip() == "security:"
            continue
        key, _, val = line.split("#", 1)[0].strip().partition(":")
        if in_security and key == "authorization":
            return val.strip().strip("'\"") == "enabled"
    return False


def installed() -> bool:
    return bool(shutil.which("mongosh"))


def run_js(js: str, db: str = "admin", creds: Optional[dict] = None, use_saved: bool = True,
           extra_env: Optional[dict] = None, timeout: int = 60) -> CommandResult:
    """Run JavaScript in mongosh against database `db` (connected as the panel's admin if known)."""
    if not NAME_RE.match(db):
        raise ValueError("Nieprawidłowa nazwa bazy")
    c = creds if creds is not None else (credentials() if use_saved else None)
    env = dict(extra_env or {})
    if c:
        env.update(PANEL_MONGO_USER=c["user"], PANEL_MONGO_PW=c["password"])
    prefix = (
        "const __u = process.env.PANEL_MONGO_USER;"
        f"db = connect('mongodb://' + (__u ? encodeURIComponent(__u) + ':' + encodeURIComponent(process.env.PANEL_MONGO_PW) + '@' : '')"
        f" + '127.0.0.1:{port()}/{db}' + (__u ? '?authSource=admin' : ''));"
    )
    return run_cmd(["mongosh", "--nodb", "--quiet", "--eval", prefix + js], timeout=timeout, env=env)


def _needs_login(res: CommandResult) -> bool:
    t = (res.stderr + res.stdout).lower()
    return "requires authentication" in t or "unauthorized" in t or "authentication failed" in t


def error_text(res: CommandResult, label: str) -> str:
    if _needs_login(res) and not credentials():
        return ("MongoDB ma włączone hasła, a panel nie zna konta administratora — "
                "Bazy danych → MongoDB → „Podaj dane administratora”.")
    return cmd_error(res, label)


def status() -> dict:
    out = {"installed": installed(), "auth_enabled": auth_enabled(), "has_credentials": bool(credentials()),
           "bind_ip": bind_ip(), "running": False, "databases": [], "error": ""}
    if not out["installed"]:
        return out
    out["running"] = run_cmd(["systemctl", "is-active", "mongod"]).stdout.strip() == "active"
    if not out["running"]:
        return out
    js = ("const r = db.adminCommand('listDatabases').databases.map(d => d.name)"
          f".filter(n => !{json.dumps(list(SYSTEM_DBS))}.includes(n))"
          ".map(n => { const u = db.getSiblingDB(n).getUsers(); return {name: n, users: (u.users || u).length}; });"
          "print(JSON.stringify(r));")
    res = run_js(js)
    if res.ok:
        try:
            out["databases"] = json.loads(res.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            pass
    else:
        out["error"] = error_text(res, "MongoDB")
    return out


def _wait_up(creds: Optional[dict], tries: int = 20) -> bool:
    for _ in range(tries):
        if run_js("print(db.adminCommand({ping: 1}).ok)", creds=creds, use_saved=False, timeout=15).ok:
            return True
        time.sleep(1)
    return False


def _with_auth(text: str, on: bool) -> str:
    if on:
        if re.search(r"^security:\s*$", text, re.M):
            if re.search(r"^[ \t]+authorization:.*$", text, re.M):
                return re.sub(r"^([ \t]+)authorization:.*$", r"\1authorization: enabled", text, count=1, flags=re.M)
            return re.sub(r"^security:\s*$", "security:\n  authorization: enabled", text, count=1, flags=re.M)
        return (text if text.endswith("\n") or not text else text + "\n") + "\nsecurity:\n  authorization: enabled\n"
    return re.sub(r"^([ \t]+)authorization:.*$", r"\1authorization: disabled", text, flags=re.M)


def _restart(old_conf: str, creds: Optional[dict]) -> None:
    run_cmd(["systemctl", "restart", "mongod"], timeout=120)
    if not _wait_up(creds):
        MONGOD_CONF.write_text(old_conf, encoding="utf-8")
        run_cmd(["systemctl", "restart", "mongod"], timeout=120)
        raise RuntimeError("MongoDB nie wstał po zmianie — przywrócono poprzednie ustawienia")


def secure() -> dict:
    """Make the panel's admin, turn passwords on, restart MongoDB."""
    if not installed():
        raise RuntimeError("MongoDB nie jest zainstalowany")
    if auth_enabled():
        if credentials():
            return {"note": "Hasła w MongoDB są już włączone."}
        raise ValueError("Hasła w MongoDB są już włączone, ale panel nie zna konta administratora — "
                         "podaj je w „Podaj dane administratora”.")
    pw = secrets.token_urlsafe(24)
    js = (f"const a = db.getSiblingDB('admin');"
          f"if (a.getUser('{PANEL_USER}')) a.updateUser('{PANEL_USER}', {{pwd: process.env.NEW_PW}});"
          f"else a.createUser({{user: '{PANEL_USER}', pwd: process.env.NEW_PW, roles: ['root']}});")
    res = run_js(js, use_saved=False, extra_env={"NEW_PW": pw})
    if not res.ok:
        raise RuntimeError(cmd_error(res, "Tworzenie konta administratora MongoDB"))
    creds = {"user": PANEL_USER, "password": pw}
    _write_private(CRED_FILE, json.dumps(creds))
    old = _conf()
    MONGOD_CONF.write_text(_with_auth(old, True), encoding="utf-8")
    _restart(old, creds)
    if run_js("print(db.adminCommand('listDatabases').ok)", use_saved=False, timeout=15).ok:
        return {"note": "Uwaga: MongoDB dalej wpuszcza bez hasła — sprawdź /etc/mongod.conf."}
    return {"note": "MongoDB wymaga teraz loginu i hasła."}


def disable_auth() -> dict:
    """Back to no passwords (e.g. an app stopped working). The panel's admin stays."""
    old = _conf()
    if not auth_enabled(old):
        return {"note": "Hasła w MongoDB są już wyłączone."}
    MONGOD_CONF.write_text(_with_auth(old, False), encoding="utf-8")
    _restart(old, credentials())
    return {"note": "Hasła w MongoDB są wyłączone — każdy program na serwerze ma znowu pełny dostęp."}


def adopt(user: str, password: str) -> None:
    """Remember an admin login made by hand; it must be able to list all databases."""
    if not NAME_RE.match(user or "") or not password or any(c in password for c in "\r\n\x00"):
        raise ValueError("Podaj login i hasło administratora MongoDB")
    c = {"user": user, "password": password}
    res = run_js("print(db.adminCommand('listDatabases').ok)", creds=c, timeout=20)
    if not res.ok:
        raise ValueError("Nie udało się zalogować tym kontem (albo nie ma ono uprawnień administratora): "
                         + (res.stderr or res.stdout)[:200])
    _write_private(CRED_FILE, json.dumps(c))
