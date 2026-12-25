"""Redis: a password on its main ("default") account, which otherwise lets every program
on the server read and change everything, the clients' data included.

Every Redis call of the panel goes through cli(): commands on standard input, the password
in REDISCLI_AUTH, so neither is in the process list. The password lives in redis.conf
(Redis writes it there itself), which also makes the panel follow a password set by hand;
adopt() stores one that is not there (e.g. set with an ACL file).

Turning it on or off works on the running Redis, without a restart and without data loss.
"""
import json
import re
import secrets
from pathlib import Path
from typing import List, Optional

from app.system import CommandResult, cmd_error, run_cmd
from app.users import CONFIG_DIR, _write_private

CRED_FILE = CONFIG_DIR / "redis-admin.json"
REDIS_CONF = Path("/etc/redis/redis.conf")
ERROR_RE = re.compile(r"^(?:\(error\) )?(?:ERR|NOAUTH|NOPERM|WRONGPASS|DENIED|MISCONF|OOM|LOADING|READONLY)\b.*$", re.M)


def quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def password() -> str:
    """Of the main account; "" when the panel knows none."""
    try:
        return json.loads(CRED_FILE.read_text(encoding="utf-8"))["password"]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    try:
        found = re.findall(r"^[ \t]*requirepass[ \t]+(.+?)[ \t]*$", REDIS_CONF.read_text(encoding="utf-8", errors="replace"), re.M | re.I)
    except OSError:
        return ""
    if not found:
        return ""
    v = found[-1]
    if len(v) > 1 and v[0] == v[-1] == '"':
        return re.sub(r"\\(.)", r"\1", v[1:-1])
    return v.strip("'")


def cli(commands: str, pw: Optional[str] = None) -> CommandResult:
    """Run commands (one per line) as the main account. redis-cli reports a refused command
    only in its output, so that is turned into a failure here."""
    pw = password() if pw is None else pw
    res = run_cmd(["redis-cli"], timeout=30, input_text=commands.rstrip("\n") + "\n", env={"REDISCLI_AUTH": pw} if pw else None)
    bad = ERROR_RE.search(res.stdout) if res.ok else None
    if bad:
        text = bad.group(0)
        if "NOAUTH" in text or "WRONGPASS" in text:
            text = "Redis ma hasło, którego panel nie zna — Bazy danych → Hasło w Redisie → „Podaj hasło”."
        return CommandResult(False, res.stdout, text, 1)
    return res


def persist(pw: Optional[str] = None) -> CommandResult:
    """Write the running settings and accounts down, or a restart would forget them."""
    res = cli("CONFIG REWRITE", pw)
    aclfile = cli("CONFIG GET aclfile", pw)
    lines = aclfile.stdout.splitlines()
    if aclfile.ok and len(lines) > 1 and lines[1].strip():
        saved = cli("ACL SAVE", pw)
        return saved if res.ok else res
    return res


def account(username: str, pw: str) -> CommandResult:
    """Only its own keys and channels ("<user>:..."), no admin or dangerous commands (CONFIG,
    FLUSHALL, DEBUG, KEYS…): an account must not read other clients' data or write files."""
    res = cli(f"ACL SETUSER {username} reset on >{quote(pw)} ~{username}:* &{username}:* +@all -@admin -@dangerous")
    return persist() if res.ok else res


def _open(acl_list: str) -> bool:
    """Does the main account get in without a password?"""
    m = re.search(r"^user default (.*)$", acl_list, re.M)
    flags = m.group(1).split() if m else []
    return "on" in flags and "nopass" in flags


def _programs() -> dict:
    """Local client port -> the program using it."""
    r = run_cmd(["ss", "-Htnp", "state", "established", "dport", "=", ":6379"])
    out = {}
    for line in r.stdout.splitlines() if r.ok else []:
        port = re.search(r":(\d+)\s+\S+:6379\b", line)
        prog = re.search(r'\(\("([^"]+)",pid=(\d+)', line)
        if port and prog:
            out[port.group(1)] = f"{prog.group(1)} (PID {prog.group(2)})"
    return out


def _clients() -> List[dict]:
    res = cli("CLIENT LIST")
    if not res.ok:
        return []
    programs, seen = _programs(), {}
    for line in res.stdout.splitlines():
        f = dict(p.split("=", 1) for p in line.split() if "=" in p)
        if not f.get("addr") or f.get("cmd", "").startswith("client"):  # the panel's own question
            continue
        host, _, port = f["addr"].rpartition(":")
        who = programs.get(port) or f.get("name") or ("gniazdo lokalne" if host.startswith("/") else host)
        key = (who, f.get("user", "default"))
        seen[key] = seen.get(key, 0) + 1
    return [{"program": k[0], "user": k[1], "count": n} for k, n in sorted(seen.items())]


def status(with_password: bool = False) -> dict:
    out = {"installed": run_cmd(["redis-cli", "--version"]).ok, "running": False, "secured": False, "known": True,
           "clients": [], "keys": 0, "refused": 0, "error": ""}
    if not out["installed"]:
        return out
    out["running"] = run_cmd(["systemctl", "is-active", "redis-server"]).stdout.strip() == "active"
    if not out["running"]:
        return out
    acl = cli("ACL LIST")
    if not acl.ok:
        denied = "NOAUTH" in acl.stdout or "WRONGPASS" in acl.stdout
        out.update(secured=denied, known=not denied, error="" if denied else cmd_error(acl, "Redis"))
        return out
    out["secured"] = not _open(acl.stdout)
    out["clients"] = _clients()
    info = cli("INFO").stdout
    out["keys"] = sum(int(n) for n in re.findall(r"^db\d+:keys=(\d+)", info, re.M))
    refused = re.search(r"^errorstat_NOAUTH:count=(\d+)", info, re.M)
    out["refused"] = int(refused.group(1)) if refused else 0
    if with_password and out["secured"]:
        out["password"] = password()
    return out


def secure() -> dict:
    acl = cli("ACL LIST")
    if not acl.ok:
        raise RuntimeError(cmd_error(acl, "Redis"))
    if not _open(acl.stdout):
        return {"note": "Redis ma już hasło."}
    pw = secrets.token_hex(32)
    res = cli(f"CONFIG SET requirepass {quote(pw)}")
    if not res.ok:
        raise RuntimeError(cmd_error(res, "Ustawianie hasła Redisa"))
    saved = persist(pw)
    if not saved.ok:
        cli('CONFIG SET requirepass ""', pw)
        persist("")
        raise RuntimeError("Redis nie może zapisać hasła w swojej konfiguracji — cofnięto zmianę. " + cmd_error(saved))
    CRED_FILE.unlink(missing_ok=True)  # an old one would hide the new password
    if password() != pw:  # another config file than /etc/redis/redis.conf
        _write_private(CRED_FILE, json.dumps({"password": pw}))
    # programs that are already connected would keep their access until they reconnect
    cli("CLIENT KILL USER default", pw)
    check = cli("ACL LIST", pw)
    if not check.ok or _open(check.stdout):
        return {"note": "Uwaga: Redis dalej wpuszcza bez hasła — sprawdź /etc/redis/redis.conf."}
    return {"note": "Redis wymaga teraz hasła."}


def disable() -> dict:
    """Back to no password (e.g. an app stopped working)."""
    pw = password()
    res = cli('CONFIG SET requirepass ""', pw)
    if not res.ok:
        raise RuntimeError(cmd_error(res, "Redis"))
    saved = persist("")
    CRED_FILE.unlink(missing_ok=True)
    if not saved.ok:
        raise RuntimeError("Hasło jest wyłączone tylko do restartu Redisa — nie udało się zapisać konfiguracji. " + cmd_error(saved))
    return {"note": "Redis nie wymaga hasła — każdy program na serwerze ma znowu pełny dostęp."}


def adopt(pw: str) -> None:
    """Remember a password set by hand; it must open the main account."""
    if not pw or any(c in pw for c in "\r\n\x00"):
        raise ValueError("Podaj hasło Redisa")
    if not cli("ACL LIST", pw).ok:
        raise ValueError("Redis nie przyjął tego hasła (albo konto nie ma pełnych uprawnień)")
    _write_private(CRED_FILE, json.dumps({"password": pw}))
