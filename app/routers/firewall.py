"""UFW rules and listening ports as structured data, with safe actions."""
import ipaddress
import re
from typing import List, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.system import cmd_error, run_cmd
from app.users import require_admin

router = APIRouter(prefix="/api/firewall", tags=["firewall"])

PROTECTED_PORTS = {22, 8080}  # SSH and the panel itself
RULE_RE = re.compile(
    r"^\[\s*(?P<num>\d+)\]\s+(?P<to>.+?)\s{2,}(?P<action>ALLOW|DENY|REJECT|LIMIT)(?: (?P<dir>IN|OUT|FWD))?\s{2,}(?P<frm>.+?)\s*(?:#\s*(?P<comment>.*))?$"
)
PROC_RE = re.compile(r'\("(?P<name>[^"]+)",pid=(?P<pid>\d+)')
COMMENT_RE = re.compile(r"^[\w .,:/()+-]{0,60}$", re.UNICODE)


def _ufw_installed() -> bool:
    return run_cmd(["ufw", "--version"]).returncode != 127


def parse_rules(text: str) -> List[dict]:
    rules = []
    for line in text.splitlines():
        m = RULE_RE.match(line.rstrip())
        if not m:
            continue
        to = m.group("to").strip()
        frm = m.group("frm").strip()
        v6 = "(v6)" in to or "(v6)" in frm
        to_clean = to.replace(" (v6)", "")
        port_m = re.match(r"^([\d,:]+)(?:/(tcp|udp))?$", to_clean)
        port_list = []
        if port_m:
            for part in port_m.group(1).split(","):
                lo, _, hi = part.partition(":")
                if lo.isdigit():
                    port_list.append([int(lo), int(hi) if hi.isdigit() else int(lo)])
        rules.append({
            "num": int(m.group("num")),
            "to": to_clean,
            "port": port_list[0][0] if port_list else None,
            "ports": port_list,
            "protocol": (port_m.group(2) or "any") if port_m else "",
            "action": m.group("action"),
            "direction": m.group("dir") or "IN",
            "from": frm.replace(" (v6)", ""),
            "v6": v6,
            "comment": (m.group("comment") or "").strip(),
        })
    return rules


def parse_ports(text: str) -> List[dict]:
    ports = []
    seen = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] not in ("tcp", "udp"):
            continue
        proto, local = parts[0], parts[4]
        addr, _, port = local.rpartition(":")
        if not port.isdigit():
            continue
        addr = addr.strip("[]").split("%", 1)[0]
        proc = PROC_RE.search(line)
        key = (proto, int(port), addr)
        if key in seen:
            continue
        seen.add(key)
        local_only = addr in ("127.0.0.1", "::1", "localhost") or addr.startswith("127.")
        ports.append({
            "protocol": proto,
            "port": int(port),
            "address": addr or "*",
            "public": not local_only,
            "process": proc.group("name") if proc else "",
            "pid": int(proc.group("pid")) if proc else None,
        })
    # merge IPv4/IPv6 duplicates of the same socket into one row
    merged = {}
    for p in sorted(ports, key=lambda x: (x["port"], x["protocol"])):
        k = (p["protocol"], p["port"], p["public"], p["process"])
        if k in merged:
            merged[k]["address"] += f", {p['address']}"
        else:
            merged[k] = dict(p)
    return list(merged.values())


def blocked_networks() -> List[ipaddress._BaseNetwork]:
    """Sources blocked by a UFW deny/reject rule, plus addresses banned by the scanner blocking."""
    nets = []
    for r in parse_rules(run_cmd(["ufw", "status", "numbered"]).stdout or ""):
        if r["action"] in ("DENY", "REJECT") and r["direction"] == "IN" and r["from"] not in ("Anywhere", ""):
            try:
                nets.append(ipaddress.ip_network(r["from"], strict=False))
            except ValueError:
                continue
    try:
        from app import scanblock
        if scanblock.enabled():
            nets += [ipaddress.ip_network(b["ip"], strict=False) for b in scanblock.banned()]
    except Exception:  # noqa: BLE001 — Fail2ban missing or not running
        pass
    return nets


def which_blocked(ips) -> List[str]:
    nets = blocked_networks()
    out = []
    for ip in set(ips):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if any(a.version == n.version and a in n for n in nets):
            out.append(ip)
    return sorted(out)


def _status() -> dict:
    res = run_cmd(["ufw", "status", "verbose"])
    text = res.stdout or ""
    active = "Status: active" in text
    default = re.search(r"Default: (\w+) \(incoming\), (\w+) \(outgoing\)", text)
    logging = re.search(r"Logging: (\w+)", text)
    return {
        "installed": res.returncode != 127,
        "active": active,
        "default_incoming": default.group(1) if default else "",
        "default_outgoing": default.group(2) if default else "",
        "logging": logging.group(1) if logging else "",
        "error": "" if res.ok else cmd_error(res),
    }


def _port_state(port: int, proto: str, rules: List[dict]) -> str:
    for r in rules:
        covered = any(lo <= port <= hi for lo, hi in r.get("ports", []))
        if covered and r["protocol"] in (proto, "any") and r["from"] == "Anywhere" and not r["v6"]:
            return r["action"]
    return ""


@router.get("")
def overview(request: Request):
    require_admin(request)
    status = _status()
    rules_res = run_cmd(["ufw", "status", "numbered"])
    rules = parse_rules(rules_res.stdout or "")
    ss = run_cmd(["ss", "-tulpnH"])
    ports = parse_ports(ss.stdout or "")
    for p in ports:
        p["ufw"] = _port_state(p["port"], p["protocol"], rules)
    return {"status": status, "rules": rules, "ports": ports, "ports_error": "" if ss.ok else cmd_error(ss, "ss")}


class RuleCreate(BaseModel):
    action: str = "allow"        # allow | deny | reject | limit
    port: Optional[int] = None   # None = all ports (only with from_ip)
    protocol: str = "tcp"        # tcp | udp | any
    from_ip: str = ""            # "" = anywhere; IP or CIDR
    comment: str = ""


def _check_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_network(value.strip(), strict=False)) if "/" in value else str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Niepoprawny adres IP lub sieć: {value}")


@router.post("/rules")
def add_rule(payload: RuleCreate, request: Request):
    require_admin(request)
    action = payload.action.lower()
    if action not in ("allow", "deny", "reject", "limit"):
        raise HTTPException(status_code=400, detail="Akcja: allow, deny, reject lub limit")
    proto = payload.protocol.lower()
    if proto not in ("tcp", "udp", "any"):
        raise HTTPException(status_code=400, detail="Protokół: tcp, udp lub any")
    if payload.port is not None and not (1 <= payload.port <= 65535):
        raise HTTPException(status_code=400, detail="Port musi być w zakresie 1-65535")
    if payload.port is None and not payload.from_ip.strip():
        raise HTTPException(status_code=400, detail="Podaj port albo adres IP")
    if not COMMENT_RE.match(payload.comment):
        raise HTTPException(status_code=400, detail="Komentarz: max 60 znaków, bez cudzysłowów")

    cmd = ["ufw"]
    if action in ("deny", "reject") and payload.from_ip.strip():
        cmd += ["insert", "1"]  # blocks must win over earlier allow rules
    cmd.append(action)
    if payload.from_ip.strip():
        cmd += ["from", _check_ip(payload.from_ip)]
        cmd += ["to", "any"]
        if payload.port is not None:
            cmd += ["port", str(payload.port)]
            if proto != "any":
                cmd += ["proto", proto]
    else:
        cmd.append(f"{payload.port}/{proto}" if proto != "any" else str(payload.port))
    if payload.comment.strip():
        cmd += ["comment", payload.comment.strip()]

    if action in ("deny", "reject") and not payload.from_ip.strip() and payload.port in PROTECTED_PORTS:
        raise HTTPException(status_code=400, detail=f"Zablokowanie portu {payload.port} dla wszystkich odetnie Ci dostęp (SSH / panel). Odmówiono.")

    res = run_cmd(cmd)
    if not res.ok or "ERROR" in res.stdout:
        # 'insert 1' fails on an empty rule list — retry as a normal rule
        if "insert" in cmd and "Invalid position" in (res.stderr + res.stdout):
            res = run_cmd([c for c in cmd if c not in ("insert", "1")])
        if not res.ok or "ERROR" in res.stdout:
            raise HTTPException(status_code=500, detail=cmd_error(res, "ufw"))
    return {"status": "added", "command": " ".join(cmd), "output": res.stdout}


@router.delete("/rules/{num}")
def delete_rule(num: int, request: Request, force: bool = False):
    require_admin(request)
    rules = parse_rules(run_cmd(["ufw", "status", "numbered"]).stdout or "")
    rule = next((r for r in rules if r["num"] == num), None)
    if not rule:
        raise HTTPException(status_code=404, detail=f"Nie ma reguły nr {num} (lista mogła się zmienić — odśwież)")
    if rule["action"] in ("ALLOW", "LIMIT") and not force:
        for port in sorted(PROTECTED_PORTS):
            if _port_state(port, "tcp", [rule]) and not _port_state(port, "tcp", [r for r in rules if r is not rule and r["action"] in ("ALLOW", "LIMIT")]):
                raise HTTPException(status_code=409, detail=f"To ostatnia reguła otwierająca port {port} ({'SSH' if port == 22 else 'panel'}). Usunięcie może odciąć Ci dostęp.")
    res = run_cmd(["ufw", "--force", "delete", str(num)])
    if not res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(res, "ufw delete"))
    return {"status": "deleted", "rule": rule}


class BlockIp(BaseModel):
    ip: str
    comment: str = ""


@router.post("/block-ip")
def block_ip(payload: BlockIp, request: Request):
    require_admin(request)
    ip = _check_ip(payload.ip)
    client = request.client.host if request.client else ""
    try:
        if client and ipaddress.ip_address(client) in ipaddress.ip_network(ip, strict=False):
            raise HTTPException(status_code=400, detail=f"To Twój własny adres ({client}) — zablokowanie odetnie Ci dostęp.")
    except ValueError:
        pass
    comment = payload.comment.strip() or "zablokowane z panelu"
    if not COMMENT_RE.match(comment):
        comment = "zablokowane z panelu"
    res = run_cmd(["ufw", "insert", "1", "deny", "from", ip, "to", "any", "comment", comment])
    if not res.ok and "Invalid position" in (res.stderr + res.stdout):
        res = run_cmd(["ufw", "deny", "from", ip, "to", "any", "comment", comment])
    if not res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(res, "ufw"))
    note = "" if _status()["active"] else "Uwaga: UFW jest wyłączony — reguła zacznie działać po jego włączeniu."
    return {"status": "blocked", "ip": ip, "note": note}


class Toggle(BaseModel):
    enable: bool


class ScanBlock(BaseModel):
    enabled: bool


@router.get("/scan-block")
def scan_block_status(request: Request):
    require_admin(request)
    from app import scanblock
    return scanblock.status()


@router.post("/scan-block")
def scan_block_set(payload: ScanBlock, request: Request):
    """Automatic blocking of web scanners (Fail2ban jails on the sites' access log)."""
    require_admin(request)
    from app import scanblock
    me = request.client.host if request.client else ""
    try:
        notes = scanblock.enable([me]) if payload.enabled else (scanblock.disable() or ["Blokowanie skanerów wyłączone"])
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))
    return {**scanblock.status(), "notes": notes}


class Unban(BaseModel):
    ip: str


@router.post("/scan-block/unban")
def scan_block_unban(payload: Unban, request: Request):
    require_admin(request)
    from app import scanblock
    try:
        scanblock.unban(payload.ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="To nie jest adres IP")
    return scanblock.status()


@router.post("/toggle")
def toggle(payload: Toggle, request: Request):
    require_admin(request)
    if payload.enable:
        # make sure we never lock ourselves out
        for port in sorted(PROTECTED_PORTS):
            run_cmd(["ufw", "allow", f"{port}/tcp", "comment", "SSH" if port == 22 else "VPS Panel"])
        res = run_cmd(["ufw", "--force", "enable"])
    else:
        res = run_cmd(["ufw", "disable"])
    if not res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(res, "ufw"))
    return {"status": "enabled" if payload.enable else "disabled", "output": res.stdout}


class Logging(BaseModel):
    on: bool


@router.post("/logging")
def set_logging(payload: Logging, request: Request):
    require_admin(request)
    res = run_cmd(["ufw", "logging", "on" if payload.on else "off"])
    if not res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(res, "ufw"))
    return {"status": "ok", "logging": payload.on}


# ---------- internet bandwidth limit (admin only)

class BandwidthLimit(BaseModel):
    up_mbit: int = 0
    down_mbit: int = 0


@router.get("/bandwidth")
def bandwidth_status(request: Request):
    require_admin(request)
    from app import bandwidth
    return bandwidth.status()


@router.post("/bandwidth")
def bandwidth_set(payload: BandwidthLimit, request: Request):
    require_admin(request)
    from app import bandwidth
    try:
        return bandwidth.apply(payload.up_mbit, payload.down_mbit)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))


# ---------- country filter (admin only)

class GeoBlock(BaseModel):
    enabled: bool
    countries: List[str] = ["PL"]
    exceptions: List[str] = []
    world_ports: List[str] = ["80"]
    add_my_ip: bool = False


def _admin_ip(request: Request) -> str:
    """The admin's real address; behind the local nginx proxy it comes in X-Forwarded-For
    (trusted only when the connection itself is from this machine)."""
    host = request.client.host if request.client else ""
    if host in ("127.0.0.1", "::1"):
        fwd = request.headers.get("x-forwarded-for", "").split(",")[-1].strip()
        if fwd:
            return fwd
    return host


@router.get("/geo")
def geo_status(request: Request):
    require_admin(request)
    from app import geoblock
    return {**geoblock.status(), "my_ip": _admin_ip(request)}


@router.post("/geo")
def geo_set(payload: GeoBlock, request: Request):
    require_admin(request)
    from app import geoblock
    try:
        out = geoblock.apply(payload.enabled, payload.countries, payload.exceptions, payload.world_ports,
                             admin_ip=_admin_ip(request), add_my_ip=payload.add_my_ip)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))
    return {**out, "my_ip": _admin_ip(request)}


@router.post("/geo/refresh")
def geo_refresh(request: Request):
    require_admin(request)
    from app import geoblock
    try:
        return {**geoblock.refresh(), "my_ip": _admin_ip(request)}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))
