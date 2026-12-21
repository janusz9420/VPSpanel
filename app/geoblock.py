"""Country filter: only addresses from the chosen countries (Poland by default) may open new
connections to the server; everything else is dropped.

- Address lists come from the regional internet registries' public "delegated" statistics
  (RIPE NCC first, as it covers Poland and Europe; the other four only when a chosen
  country is not there). They are loaded into ipsets (hash:net, IPv4 and IPv6) and
  refreshed weekly by the panel, swapping in the new set so there is no gap.
- A marked block in /etc/ufw/before.rules and before6.rules sends incoming traffic through
  the chain vps-panel-geo: loopback, replies to the server's own connections, the local
  network, the exceptions (addresses the admin adds) and the chosen countries pass; ports
  open to the whole world pass; the rest is dropped.
- A systemd unit restores the sets at boot before UFW starts.
- Enabling is refused when the admin's own address would be cut off (unless it is added
  as an exception), and when UFW is not active.

Docker publishes container ports past UFW, so the filter does not cover them.
"""
import ipaddress
import json
import re
import threading
import time
import urllib.request
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from app.system import cmd_error, run_cmd
from app.users import CONFIG_DIR, _write_private

SETTINGS = CONFIG_DIR / "geoblock.json"
SETS_FILE = CONFIG_DIR / "geoblock.ipset"
UNIT_NAME = "vps-panel-geo.service"
UNIT = Path("/etc/systemd/system") / UNIT_NAME
BEFORE = Path("/etc/ufw/before.rules")
BEFORE6 = Path("/etc/ufw/before6.rules")
ANCHOR = "# End required lines"
BEGIN = "# --- vps-panel geo: begin (managed by the panel) ---"
END = "# --- vps-panel geo: end ---"
CHAIN = "vps-panel-geo"
SET4, SET6 = "vps-geo4", "vps-geo6"
LAN4 = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10")
LAN6 = ("fe80::/10", "fc00::/7")
REGISTRIES = [  # RIPE first: Poland and Europe
    "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
    "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
    "https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest",
    "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
    "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
]
REFRESH_DAYS = 7
CC_RE = re.compile(r"^[A-Z]{2}$")
PORT_RE = re.compile(r"^\d{1,5}(:\d{1,5})?$")

# offered in the panel (others can be typed as two-letter codes)
COUNTRIES = {
    "PL": "Polska", "DE": "Niemcy", "CZ": "Czechy", "SK": "Słowacja", "LT": "Litwa", "UA": "Ukraina",
    "GB": "Wielka Brytania", "IE": "Irlandia", "NL": "Holandia", "BE": "Belgia", "FR": "Francja", "AT": "Austria",
    "CH": "Szwajcaria", "IT": "Włochy", "ES": "Hiszpania", "PT": "Portugalia", "SE": "Szwecja", "NO": "Norwegia",
    "DK": "Dania", "FI": "Finlandia", "HU": "Węgry", "RO": "Rumunia", "HR": "Chorwacja", "GR": "Grecja",
    "US": "USA", "CA": "Kanada",
}

_lock = threading.Lock()
_started = False


# ---------------------------------------------------------------- settings

def load() -> dict:
    d = {}
    try:
        d = json.loads(SETTINGS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    return {"enabled": bool(d.get("enabled")), "countries": d.get("countries") or ["PL"],
            "exceptions": d.get("exceptions") or [], "world_ports": d.get("world_ports", ["80"]),
            "updated": d.get("updated", 0), "counts": d.get("counts", {})}


def _save(s: dict) -> None:
    _write_private(SETTINGS, json.dumps(s, indent=2))


def clean_countries(codes: Iterable[str]) -> List[str]:
    out = sorted({c.strip().upper() for c in codes if c and c.strip()})
    bad = [c for c in out if not CC_RE.match(c)]
    if bad:
        raise ValueError("Kod kraju to dwie litery, np. PL, DE: " + ", ".join(bad))
    if not out:
        raise ValueError("Zaznacz co najmniej jeden kraj")
    return out


def clean_exceptions(items: Iterable[str]) -> List[str]:
    out = []
    for raw in items:
        raw = raw.strip()
        if not raw:
            continue
        try:
            out.append(str(ipaddress.ip_network(raw, strict=False)))
        except ValueError:
            raise ValueError(f"To nie jest adres IP ani sieć: {raw}")
    return sorted(set(out))


def clean_ports(items: Iterable[str]) -> List[str]:
    out = []
    for raw in items:
        raw = raw.strip().replace("-", ":")
        if not raw:
            continue
        if not PORT_RE.match(raw) or not all(1 <= int(p) <= 65535 for p in raw.split(":")):
            raise ValueError(f"Nieprawidłowy port: {raw} (np. 80 albo 8000-8100)")
        out.append(raw)
    out = sorted(set(out), key=lambda p: int(p.split(":")[0]))
    if sum(2 if ":" in p else 1 for p in out) > 15:
        raise ValueError("Za dużo portów otwartych dla świata (maks. 15, zakres liczy się jako 2)")
    return out


# ---------------------------------------------------------------- address lists

def parse_delegated(text: str, countries: set) -> Tuple[List[str], List[str]]:
    """registry|cc|type|start|value|date|status — IPv4 value is a count, IPv6 a prefix length."""
    v4, v6 = [], []
    for line in text.splitlines():
        p = line.split("|")
        if len(p) < 7 or p[1] not in countries or p[6] not in ("allocated", "assigned"):
            continue
        try:
            if p[2] == "ipv4":
                first = ipaddress.IPv4Address(p[3])
                last = first + int(p[4]) - 1
                v4.extend(ipaddress.summarize_address_range(first, last))
            elif p[2] == "ipv6":
                v6.append(ipaddress.IPv6Network(f"{p[3]}/{int(p[4])}"))
        except (ValueError, ipaddress.AddressValueError):
            continue
    return ([str(n) for n in ipaddress.collapse_addresses(v4)], [str(n) for n in ipaddress.collapse_addresses(v6)])


def _fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "vps-panel-geoblock"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("ascii", errors="replace")


def fetch_lists(countries: List[str]) -> Tuple[List[str], List[str], Dict[str, int]]:
    want, v4, v6, counts, errors = set(countries), [], [], {}, []
    missing = set(want)
    for url in REGISTRIES:
        if not missing:
            break
        try:
            text = _fetch(url)
        except Exception as e:  # noqa: BLE001
            errors.append(f"{url.split('/')[2]}: {e}")
            continue
        for cc in list(missing):
            a, b = parse_delegated(text, {cc})
            if a or b:
                v4 += a
                v6 += b
                counts[cc] = len(a) + len(b)
                missing.discard(cc)
    if missing:
        raise RuntimeError("Nie udało się pobrać listy adresów dla: " + ", ".join(sorted(missing))
                           + (" (" + "; ".join(errors) + ")" if errors else " — sprawdź kod kraju"))
    return v4, v6, counts


def _restore_text(v4: List[str], v6: List[str], suffix: str = "") -> str:
    lines = [f"create {SET4}{suffix} hash:net family inet hashsize 4096 maxelem 1000000 -exist",
             f"create {SET6}{suffix} hash:net family inet6 hashsize 4096 maxelem 1000000 -exist",
             f"flush {SET4}{suffix}", f"flush {SET6}{suffix}"]
    lines += [f"add {SET4}{suffix} {n} -exist" for n in v4]
    lines += [f"add {SET6}{suffix} {n} -exist" for n in v6]
    return "\n".join(lines) + "\n"


def load_sets(v4: List[str], v6: List[str]) -> None:
    """Fill temporary sets, then swap them in (no moment without a list)."""
    res = run_cmd(["ipset", "restore"], input_text=_restore_text(v4, v6, "-new"), timeout=120)
    if not res.ok:
        raise RuntimeError(cmd_error(res, "ipset"))
    for name in (SET4, SET6):
        run_cmd(["ipset", "create", name, "hash:net", "family", "inet6" if name == SET6 else "inet",
                 "hashsize", "4096", "maxelem", "1000000", "-exist"])
        r = run_cmd(["ipset", "swap", f"{name}-new", name])
        if not r.ok:
            raise RuntimeError(cmd_error(r, "ipset swap"))
        run_cmd(["ipset", "destroy", f"{name}-new"])
    _write_private(SETS_FILE, _restore_text(v4, v6))


def build_lists(s: dict) -> Tuple[List[str], List[str], Dict[str, int]]:
    v4, v6, counts = fetch_lists(s["countries"])
    for e in s["exceptions"]:  # exceptions go into the same sets
        (v6 if ":" in e else v4).append(e)
    return v4, v6, counts


# ---------------------------------------------------------------- UFW rules

def _block(v6: bool, world_ports: List[str]) -> str:
    lan = LAN6 if v6 else LAN4
    lines = [BEGIN, f":{CHAIN} - [0:0]", f"-A ufw{'6' if v6 else ''}-before-input -j {CHAIN}",
             f"-A {CHAIN} -i lo -j RETURN",
             f"-A {CHAIN} -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN"]
    lines += [f"-A {CHAIN} -s {n} -j RETURN" for n in lan]
    if v6:
        lines.append(f"-A {CHAIN} -p ipv6-icmp -j RETURN")  # neighbour discovery etc.
    lines.append(f"-A {CHAIN} -m set --match-set {SET6 if v6 else SET4} src -j RETURN")
    if world_ports:
        ports = ",".join(world_ports)
        lines.append(f"-A {CHAIN} -p tcp -m multiport --dports {ports} -j RETURN")
        lines.append(f"-A {CHAIN} -p udp -m multiport --dports {ports} -j RETURN")
    lines += [f"-A {CHAIN} -j DROP", END]
    return "\n".join(lines) + "\n"


def strip_block(text: str) -> str:
    if BEGIN in text and END in text:
        a, b = text.index(BEGIN), text.index(END) + len(END)
        rest = text[b:]
        return text[:a] + (rest[1:] if rest.startswith("\n") else rest)  # exactly what insert_block added
    return text


def insert_block(text: str, block: str) -> str:
    text = strip_block(text)
    if ANCHOR not in text:
        raise RuntimeError("Nie znaleziono w pliku reguł UFW linii „# End required lines”")
    i = text.index(ANCHOR)
    j = text.index("\n", i) + 1
    return text[:j] + block + text[j:]


def _unit_text() -> str:
    return f"""[Unit]
Description=vps-panel country filter: address lists
Before=ufw.service network-pre.target
Wants=network-pre.target
DefaultDependencies=no
After=local-fs.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/sbin/ipset restore -exist -file {SETS_FILE}

[Install]
WantedBy=multi-user.target
"""


def _ufw_active() -> bool:
    return "Status: active" in run_cmd(["ufw", "status"]).stdout


def _write_rules(world_ports: Optional[List[str]]) -> None:
    """world_ports=None removes the blocks. Reloads UFW; puts the old files back if that fails."""
    old = {p: p.read_text(encoding="utf-8") for p in (BEFORE, BEFORE6) if p.exists()}
    try:
        for p, text in old.items():
            new = strip_block(text) if world_ports is None else insert_block(text, _block(p == BEFORE6, world_ports))
            p.write_text(new, encoding="utf-8")
        res = run_cmd(["ufw", "reload"], timeout=60)
        if not res.ok:
            raise RuntimeError(cmd_error(res, "ufw reload"))
    except Exception:
        for p, text in old.items():
            p.write_text(text, encoding="utf-8")
        run_cmd(["ufw", "reload"], timeout=60)
        raise


# ---------------------------------------------------------------- admin's own address

def allowed(ip: str, s: dict, v4: List[str], v6: List[str]) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True  # unknown: nothing to check
    if a.is_loopback or a.is_private or a.is_link_local:
        return True
    nets = v6 if a.version == 6 else v4
    return any(a in ipaddress.ip_network(n) for n in nets)


# ---------------------------------------------------------------- public API

def apply(enabled: bool, countries: List[str], exceptions: List[str], world_ports: List[str],
          admin_ip: str = "", add_my_ip: bool = False) -> dict:
    s = load()
    s.update(countries=clean_countries(countries), exceptions=clean_exceptions(exceptions),
             world_ports=clean_ports(world_ports))
    with _lock:
        if not enabled:
            if s["enabled"] or BEFORE.exists() and BEGIN in BEFORE.read_text(encoding="utf-8"):
                _write_rules(None)
            for name in (SET4, SET6):
                run_cmd(["ipset", "destroy", name])
            if UNIT.exists():
                run_cmd(["systemctl", "disable", UNIT_NAME])
                UNIT.unlink(missing_ok=True)
                run_cmd(["systemctl", "daemon-reload"])
            s["enabled"] = False
            _save(s)
            return status()
        if not _ufw_active():
            raise RuntimeError("Zapora UFW jest wyłączona — włącz ją najpierw (karta „Zapora” niżej).")
        if run_cmd(["ipset", "--version"]).returncode == 127:
            r = run_cmd(["apt-get", "install", "-y", "--no-remove", "ipset"], timeout=300)
            if not r.ok:
                raise RuntimeError(cmd_error(r, "Instalacja ipset"))
        if add_my_ip and admin_ip:
            s["exceptions"] = clean_exceptions(s["exceptions"] + [admin_ip])
        v4, v6, counts = build_lists(s)
        if admin_ip and not allowed(admin_ip, s, v4, v6):
            raise ValueError(f"Twój obecny adres {admin_ip} nie jest z zaznaczonych krajów — po włączeniu filtra "
                             "straciłbyś dostęp do panelu. Zaznacz „Dodaj mój adres do wyjątków” albo dodaj jego kraj.")
        load_sets(v4, v6)
        UNIT.write_text(_unit_text(), encoding="utf-8")
        run_cmd(["systemctl", "daemon-reload"])
        run_cmd(["systemctl", "enable", UNIT_NAME])
        _write_rules(s["world_ports"])
        if not run_cmd(["iptables", "-S", CHAIN]).ok:
            _write_rules(None)
            raise RuntimeError("Reguły filtra nie zostały załadowane przez UFW — filtr wyłączony.")
        s.update(enabled=True, updated=int(time.time()), counts=counts)
        _save(s)
    return status()


def refresh() -> dict:
    s = load()
    if not s["enabled"]:
        raise ValueError("Filtr krajów jest wyłączony")
    with _lock:
        v4, v6, counts = build_lists(s)
        load_sets(v4, v6)
        s.update(updated=int(time.time()), counts=counts)
        _save(s)
    return status()


def _dropped() -> int:
    total = 0
    for tool in ("iptables", "ip6tables"):
        for line in run_cmd([tool, "-nvxL", CHAIN]).stdout.splitlines():
            p = line.split()
            if len(p) >= 3 and p[2] == "DROP" and p[0].isdigit():
                total += int(p[0])
    return total


def status() -> dict:
    s = load()
    active = s["enabled"] and run_cmd(["iptables", "-S", CHAIN]).ok
    return {**s, "active": active, "dropped": _dropped() if active else 0,
            "known_countries": COUNTRIES, "ufw_active": _ufw_active()}


def start_refresher() -> None:
    """Weekly list refresh, so new Polish address blocks are let in."""
    global _started
    if _started:
        return
    _started = True

    def loop():
        while True:
            time.sleep(3600)
            try:
                s = load()
                if s["enabled"] and time.time() - s.get("updated", 0) > REFRESH_DAYS * 86400:
                    refresh()
            except Exception as e:  # noqa: BLE001
                print(f"[vps-panel] country filter refresh error: {e}", flush=True)

    threading.Thread(target=loop, name="geo-refresh", daemon=True).start()
