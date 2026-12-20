import os
import re
import subprocess
from dataclasses import dataclass
from typing import List, Optional


DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")
SLUG_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9-]{0,30}[a-zA-Z0-9]?$")
NAME_RE = re.compile(r"^[a-zA-Z0-9_]{1,32}$")
SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]+@(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")


@dataclass
class CommandResult:
    ok: bool
    stdout: str
    stderr: str
    returncode: int


def validate_domain(domain: str) -> str:
    domain = domain.strip().lower()
    if not (DOMAIN_RE.match(domain) or SLUG_RE.match(domain)):
        raise ValueError(f"Invalid domain or site name: {domain}")
    return domain


def validate_identifier(name: str) -> str:
    name = name.strip()
    if not NAME_RE.match(name):
        raise ValueError(f"Invalid identifier (alphanumeric/underscore, max 32): {name}")
    return name


def validate_email(email: str) -> str:
    email = email.strip().lower()
    if not EMAIL_RE.match(email):
        raise ValueError(f"Invalid email address: {email}")
    return email


def validate_safe_name(name: str) -> str:
    """File/stack/package-like name: no slashes, spaces or leading dash."""
    name = name.strip()
    if not SAFE_NAME_RE.match(name) or ".." in name:
        raise ValueError(f"Invalid name (letters, digits, . _ -; max 64): {name}")
    return name


def apt_would_remove(text: str) -> list:
    """Packages apt wanted to remove, from its "will be REMOVED" list (English or Polish)."""
    out, grab = [], False
    for line in text.splitlines():
        if re.search(r"will be REMOVED:|zostaną USUNIĘTE:", line):
            grab = True
            continue
        if grab:
            if line.startswith("  "):
                out += line.split()
            else:
                break
    return out


def cmd_error(res: "CommandResult", label: str = "") -> str:
    """Full, readable error text for a failed command (stderr + stdout + exit code)."""
    both = f"{res.stderr}\n{res.stdout}"
    if any(m in both for m in ("remove is disabled", "need to be removed", "usuwanie jest wyłączone", "muszą zostać usunięte")):
        pkgs = apt_would_remove(both)
        what = ", ".join(pkgs) if pkgs else "innych pakietów"
        head = f"{label}: " if label else ""
        return (f"{head}Przerwano: instalacja wymagałaby usunięcia {what}. Panel nigdy nie usuwa pakietów przy instalacji — "
                f"to zwykle znaczy, że na serwerze jest inny program, który z tym koliduje (np. inny panel albo inny serwer FTP).")
    parts = [p for p in (res.stderr, res.stdout) if p]
    body = "\n".join(parts) or "brak komunikatu"
    if len(body) > 4000:
        body = "…" + body[-4000:]
    head = f"{label}: " if label else ""
    return f"{head}{body}\n(kod wyjścia: {res.returncode})"


# Commands run in English: the panel reads their output (apt, ufw, systemctl...), and on a
# server set to Polish that output is translated. C.UTF-8 keeps non-ASCII file names intact.
_CMD_ENV = {k: v for k, v in os.environ.items() if k not in ("LANGUAGE", "LC_MESSAGES")}
_CMD_ENV.update(LC_ALL="C.UTF-8", LANG="C.UTF-8")


def run_cmd(cmd: List[str], timeout: int = 120, input_text: Optional[str] = None, env: Optional[dict] = None) -> CommandResult:
    """Run a system command safely without shell=True. env: extra variables (e.g. a password that must
    not appear in the command line, which every user of the server can see)."""
    try:
        proc = subprocess.run(
            cmd,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={**_CMD_ENV, **env} if env else _CMD_ENV,
        )
        return CommandResult(
            ok=proc.returncode == 0,
            stdout=proc.stdout.strip(),
            stderr=proc.stderr.strip(),
            returncode=proc.returncode,
        )
    except FileNotFoundError:
        return CommandResult(
            ok=False,
            stdout="",
            stderr=f"Command not found: {cmd[0]} (are you running on Linux with required packages?)",
            returncode=127,
        )
    except subprocess.TimeoutExpired:
        return CommandResult(
            ok=False,
            stdout="",
            stderr=f"Command timed out after {timeout}s",
            returncode=124,
        )
