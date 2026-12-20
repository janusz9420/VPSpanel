"""Server's own "technical" domain for clients who have no domain yet.

With a wildcard DNS record (*.klienci.example.pl -> server IP) every
<name>.klienci.example.pl reaches this server, so the panel can hand out
free addresses like kowalski.klienci.example.pl; certbot still issues a
normal certificate for each of them.
"""
import json
import re
import secrets
import socket
from typing import List, Optional

from app.system import run_cmd, validate_domain
from app.users import CONFIG_DIR, _write_private

SETTINGS_FILE = CONFIG_DIR / "hosting.json"
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
POLISH = str.maketrans("ąćęłńóśźż", "acelnoszz")


def load() -> dict:
    try:
        return json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def base_domain() -> str:
    return load().get("base_domain", "")


def set_base_domain(value: str) -> str:
    value = value.strip().lower().strip(".")
    if value:
        value = validate_domain(value)
        if value.count(".") < 1:
            raise ValueError("Podaj pełną domenę, np. klienci.mojafirma.pl")
    data = load()
    data["base_domain"] = value
    _write_private(SETTINGS_FILE, json.dumps(data, indent=2))
    return value


def slug(text: str) -> str:
    """'Piekarnia Kowalski' or 'jan.kowalski@gmail.com' -> 'piekarnia-kowalski' / 'jan-kowalski'."""
    text = text.strip().lower().split("@")[0].translate(POLISH)
    text = re.sub(r"[^a-z0-9]+", "-", text).strip("-")
    return text[:40].strip("-")


def make_domain(label: str) -> str:
    base = base_domain()
    if not base:
        raise ValueError("Najpierw ustaw domenę serwera w Ustawieniach (np. klienci.mojafirma.pl)")
    label = label.strip().lower()
    if label.endswith("." + base):
        label = label[: -len(base) - 1]
    if not LABEL_RE.match(label):
        raise ValueError("Nazwa może mieć tylko małe litery, cyfry i myślniki (bez kropek, max 63 znaki)")
    return f"{label}.{base}"


# no 0/o, 1/l/i: the ID is read out and typed by people
ID_FIRST = "abcdefghjkmnpqrstuvwxyz"
ID_REST = "abcdefghjkmnpqrstuvwxyz23456789"


def new_account_id(taken_domains, taken_users=()) -> str:
    """Random account ID like 'k7m2xq': used as the client's address label and panel login.
    Random rather than a counter, so nobody can walk through other clients' sites by number."""
    base = base_domain()
    for _ in range(1000):
        name = secrets.choice(ID_FIRST) + "".join(secrets.choice(ID_REST) for _ in range(5))
        if f"{name}.{base}" not in taken_domains and name not in taken_users:
            return name
    raise RuntimeError("Nie udało się wylosować wolnego identyfikatora")


def _local_ips() -> List[str]:
    r = run_cmd(["hostname", "-I"])
    return r.stdout.split() if r.ok else []


def check_dns(base: Optional[str] = None) -> dict:
    """Resolve a random name under the base domain: it only resolves when the wildcard record exists."""
    base = base or base_domain()
    if not base:
        return {"ok": False, "message": "Domena serwera nie jest ustawiona."}
    probe = f"test-{secrets.token_hex(4)}.{base}"
    try:
        ips = sorted({a[4][0] for a in socket.getaddrinfo(probe, None)})
    except OSError:
        return {"ok": False, "probe": probe, "resolved": [],
                "message": f"Brakuje rekordu *.{base} w DNS. U dostawcy domeny dodaj rekord typu A: "
                           f"subdomena „*”{'' if base.count('.') == 1 else ' (dla ' + base.split('.', 1)[0] + ': „*.' + base.split('.', 1)[0] + '”)'}, "
                           f"wartość — publiczny adres IP serwera. Zapis domeny działa; po kilku–kilkunastu minutach kliknij „Sprawdź DNS”."}
    local = _local_ips()
    match = [ip for ip in ips if ip in local]
    if match:
        return {"ok": True, "probe": probe, "resolved": ips, "message": f"Działa: *.{base} wskazuje na ten serwer ({', '.join(match)})."}
    return {"ok": None, "probe": probe, "resolved": ips, "local": local,
            "message": f"*.{base} wskazuje na {', '.join(ips)}. Upewnij się, że to publiczny adres tego serwera "
                       f"(adresy na kartach sieciowych: {', '.join(local) or 'nieznane'})."}
