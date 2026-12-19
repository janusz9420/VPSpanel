import os
import re
import shutil
import socket
from datetime import datetime
from pathlib import Path
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app import autoupdate, osinfo
from app.system import cmd_error, run_cmd, validate_safe_name

router = APIRouter(prefix="/api/server", tags=["server"])

MANAGED_SERVICES = ["nginx", "mysql", "mariadb", "postgresql", "redis-server", "mongod", "postfix", "bind9", "docker", "ssh", "cron", "ufw"]
SERVICE_ACTIONS = ("start", "stop", "restart", "reload", "enable", "disable")
CRON_SCHEDULE_RE = re.compile(r"^(@(reboot|yearly|annually|monthly|weekly|daily|midnight|hourly)|([0-9*/,\-]+\s+){4}[0-9*/,\-A-Za-z]+)$")
APT_PKG_RE = re.compile(r"^[a-z0-9][a-z0-9.+\-]{0,99}$")


class ServiceAction(BaseModel):
    service: str
    action: str = "restart"


class FirewallRule(BaseModel):
    port: int
    protocol: str = "tcp"


class CronCreate(BaseModel):
    schedule: str
    command: str


class BackupCreate(BaseModel):
    source_path: str
    name: str


@router.get("/services")
def list_services():
    result = {}
    for svc in MANAGED_SERVICES:
        active = run_cmd(["systemctl", "is-active", svc]).stdout or "unknown"
        enabled = run_cmd(["systemctl", "is-enabled", svc]).stdout or "not-found"
        result[svc] = {"active": active, "enabled": enabled, "installed": enabled != "not-found"}
    return {"services": result}


@router.post("/services")
def control_service(payload: ServiceAction):
    if payload.service not in MANAGED_SERVICES:
        raise HTTPException(status_code=400, detail="Unsupported service")
    if payload.action not in SERVICE_ACTIONS:
        raise HTTPException(status_code=400, detail="Unsupported action")
    res = run_cmd(["systemctl", payload.action, payload.service])
    if not res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(res))
    return {"status": "ok", "service": payload.service, "action": payload.action}


@router.get("/firewall")
def get_firewall_and_ports():
    ufw = run_cmd(["ufw", "status", "numbered"])
    ports = run_cmd(["ss", "-tulpn"])
    return {
        "ufw": ufw.stdout if ufw.ok else (ufw.stderr or "UFW nieaktywny / brak"),
        "listening": ports.stdout if ports.ok else (ports.stderr or "Brak danych o portach"),
    }


@router.post("/firewall/allow")
def allow_port(payload: FirewallRule):
    if not (1 <= payload.port <= 65535):
        raise HTTPException(status_code=400, detail="Invalid port")
    proto = payload.protocol.lower()
    if proto not in ("tcp", "udp"):
        raise HTTPException(status_code=400, detail="Protocol must be tcp or udp")
    res = run_cmd(["ufw", "allow", f"{payload.port}/{proto}"])
    if not res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(res))
    return {"status": "allowed", "port": payload.port, "protocol": proto}


@router.post("/cron")
def add_cron(payload: CronCreate):
    schedule = " ".join(payload.schedule.split())
    command = payload.command.strip()
    if not CRON_SCHEDULE_RE.match(schedule):
        raise HTTPException(status_code=400, detail="Niepoprawny harmonogram cron (np. '0 3 * * *' lub '@daily')")
    if not command or "\n" in command or "\r" in command:
        raise HTTPException(status_code=400, detail="Komenda nie może być pusta ani zawierać nowych linii")
    line = f"{schedule} {command}"
    current = run_cmd(["crontab", "-l"])
    existing = current.stdout + "\n" if current.ok and current.stdout else ""
    res = run_cmd(["crontab", "-"], input_text=existing + line + "\n")
    if not res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(res))
    return {"status": "added", "cron": line}


@router.post("/backups")
def create_backup(payload: BackupCreate):
    try:
        name = validate_safe_name(payload.name)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    source = Path(payload.source_path.strip())
    if not source.is_absolute() or not source.exists():
        raise HTTPException(status_code=400, detail=f"Ścieżka źródłowa nie istnieje: {source}")
    out_dir = Path("/var/backups/linux-panel")
    out_dir.mkdir(parents=True, exist_ok=True)
    archive = str(out_dir / f"{name}.tar.gz")
    res = run_cmd(["tar", "-czf", archive, "--", str(source)], timeout=900)
    if not res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(res))
    return {"status": "created", "archive": archive}


@router.get("/logs")
def get_logs(source: str = "nginx_error", lines: int = 50):
    log_map = {
        "nginx_error": "/var/log/nginx/error.log",
        "nginx_access": "/var/log/nginx/access.log",
        "syslog": "/var/log/syslog",
        "mail": "/var/log/mail.log",
    }
    if source not in log_map:
        raise HTTPException(status_code=400, detail="Unsupported log source")
    lines = max(1, min(lines, 5000))
    p = Path(log_map[source])
    if not p.exists():
        return {"source": source, "content": f"Brak pliku logów: {p}"}
    content = "\n".join(p.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:])
    return {"source": source, "content": content}


@router.get("/stats")
def get_stats():
    hostname = socket.gethostname()
    cpu_count = os.cpu_count() or 1
    try:
        load1, _, _ = os.getloadavg()
        cpu_pct = min(100, round((load1 / cpu_count) * 100))
        load_str = f"{load1:.2f}"
    except (OSError, AttributeError):
        cpu_pct = 0
        load_str = "0.00"

    ram_total_gb, ram_used_gb, ram_pct = 0.0, 0.0, 0
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        info = {}
        for line in meminfo.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) >= 2:
                info[parts[0].rstrip(":")] = int(parts[1])
        total_kb = info.get("MemTotal", 0)
        avail_kb = info.get("MemAvailable", info.get("MemFree", 0))
        if total_kb:
            used_kb = max(0, total_kb - avail_kb)
            ram_total_gb = round(total_kb / 1024 / 1024, 1)
            ram_used_gb = round(used_kb / 1024 / 1024, 1)
            ram_pct = round((used_kb / total_kb) * 100)

    disk = shutil.disk_usage("/")
    disk_total_gb = round(disk.total / (1024 ** 3), 1)
    disk_used_gb = round(disk.used / (1024 ** 3), 1)
    disk_pct = round((disk.used / disk.total) * 100) if disk.total else 0

    return {
        "hostname": hostname,
        "cpu_count": cpu_count,
        "cpu_percent": cpu_pct,
        "ram_used_gb": ram_used_gb,
        "ram_total_gb": ram_total_gb,
        "ram_percent": ram_pct,
        "disk_used_gb": disk_used_gb,
        "disk_total_gb": disk_total_gb,
        "disk_percent": disk_pct,
        "load_avg": load_str,
    }


@router.get("/updates")
def check_updates():
    tools = {
        "nginx": {"cmd": ["nginx", "-v"], "pkg": "nginx"},
        "php": {"cmd": ["php", "-v"], "pkg": "php"},
        "nodejs": {"cmd": ["node", "-v"], "pkg": "nodejs"},
        "mysql": {"cmd": ["mysql", "--version"], "pkg": "mysql-server"},
        "mariadb": {"cmd": ["mariadb", "--version"], "pkg": "mariadb-server"},
        "postgresql": {"cmd": ["psql", "--version"], "pkg": "postgresql"},
        "mongodb": {"cmd": ["mongod", "--version"], "pkg": "mongodb-org"},
        "redis": {"cmd": ["redis-server", "--version"], "pkg": "redis-server"},
        "docker": {"cmd": ["docker", "--version"], "pkg": "docker.io"},
    }

    run_cmd(["apt-get", "update", "-qq"], timeout=60)
    up_res = run_cmd(["apt", "list", "--upgradable"])
    upgradable_map = {}
    for line in (up_res.stdout or "").splitlines():
        if "/" in line and "Listing..." not in line:
            pkg_name = line.split("/", 1)[0].strip()
            parts = line.split()
            new_ver = parts[1] if len(parts) > 1 else "nowa wersja"
            upgradable_map[pkg_name] = new_ver

    panel_commits = 0
    if Path("/opt/vps-panel/.git").exists():
        run_cmd(["git", "-C", "/opt/vps-panel", "fetch", "origin"], timeout=30)
        cnt_res = run_cmd(["git", "-C", "/opt/vps-panel", "rev-list", "HEAD..origin/main", "--count"])
        if cnt_res.ok and cnt_res.stdout.isdigit():
            panel_commits = int(cnt_res.stdout)

    components = {}
    for name, meta in tools.items():
        res = run_cmd(meta["cmd"])
        out = (res.stdout or res.stderr).splitlines()[0] if (res.stdout or res.stderr) else "Nie zainstalowano"
        installed = res.returncode != 127
        latest = upgradable_map.get(meta["pkg"])
        components[name] = {
            "version": out if installed else "Nie zainstalowano",
            "installed": installed,
            "has_update": bool(installed and latest),
            "latest": latest or "",
            "pkg": meta["pkg"],
        }

    return {
        "components": components,
        "panel_updates": panel_commits,
        "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


class UpgradeRequest(BaseModel):
    package: str = "all"


@router.post("/updates/upgrade")
def run_upgrade(payload: UpgradeRequest):
    run_cmd(["apt-get", "update", "-y"])
    if payload.package == "all":
        res = run_cmd(["apt-get", "upgrade", "-y"], timeout=300)
    else:
        pkg = payload.package.strip()
        if not APT_PKG_RE.match(pkg):
            raise HTTPException(status_code=400, detail=f"Niepoprawna nazwa pakietu: {pkg}")
        res = run_cmd(["apt-get", "install", "--only-upgrade", "-y", "--no-remove", pkg], timeout=300)
    if not res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(res))
    return {"status": "updated", "package": payload.package}


@router.get("/os")
def os_info(refresh: bool = False):
    return osinfo.info(refresh=refresh)


class OsAutoUpdates(BaseModel):
    enabled: bool
    scope: str = "security"
    reboot: bool = False
    reboot_time: str = "04:30"


@router.post("/os/auto-updates")
def os_auto_updates(payload: OsAutoUpdates):
    if payload.scope not in ("security", "all"):
        raise HTTPException(status_code=400, detail="Zakres: security lub all")
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", payload.reboot_time):
        raise HTTPException(status_code=400, detail="Godzina restartu w formacie GG:MM")
    try:
        return osinfo.set_auto_updates(payload.enabled, payload.scope, payload.reboot, payload.reboot_time)
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=f"Nie udało się zainstalować unattended-upgrades: {e}")


@router.post("/os/upgrade")
def os_upgrade():
    if not osinfo.start_upgrade():
        raise HTTPException(status_code=409, detail="Aktualizacja systemu już trwa")
    return {"status": "started"}


@router.post("/reboot")
def reboot_server():
    res = run_cmd(["systemctl", "--no-block", "reboot"])
    if not res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(res, "Restart serwera"))
    return {"status": "rebooting"}


class AutoUpdateSettings(BaseModel):
    enabled: bool
    hour: int


@router.get("/autoupdate")
def get_autoupdate():
    return {"settings": autoupdate.load_settings(), "status": autoupdate.load_status(), "available": autoupdate.available()}


@router.post("/autoupdate")
def set_autoupdate(payload: AutoUpdateSettings):
    if not 0 <= payload.hour <= 23:
        raise HTTPException(status_code=400, detail="Godzina: 0-23")
    return {"settings": autoupdate.save_settings(payload.enabled, payload.hour)}


@router.post("/autoupdate/run")
def run_autoupdate_now():
    r = autoupdate.run_now()
    if not r["ok"]:
        raise HTTPException(status_code=500, detail=f"Nie udało się uruchomić aktualizacji: {r['message']}")
    return {"status": "started"}


@router.post("/panel-update")
def update_panel_from_git():
    steps = [
        ("pobieranie z GitHuba", ["git", "-C", "/opt/vps-panel", "fetch", "-q", "origin"]),
        ("podmiana plików", ["git", "-C", "/opt/vps-panel", "reset", "-q", "--hard", "origin/main"]),
        ("instalacja zależności", ["/opt/vps-panel/.venv/bin/pip", "install", "-q", "-r", "/opt/vps-panel/requirements.txt"]),
    ]
    for label, cmd in steps:
        res = run_cmd(cmd, timeout=300)
        if not res.ok:
            raise HTTPException(status_code=500, detail=cmd_error(res, f"Błąd ({label})"))
    # Restart in the background: a blocking restart would kill this very
    # request half-way and report a bogus error to the browser.
    run_cmd(["systemctl", "restart", "--no-block", "vps-panel"])
    return {"status": "panel_updated"}


MYSQL_SYSTEM_DBS = {"information_schema", "mysql", "performance_schema", "sys"}


def _mysql_databases() -> list:
    if not shutil.which("mysql"):
        return []
    r = run_cmd(["mysql", "-N", "-B", "-e", "SHOW DATABASES"], timeout=15)
    return [d for d in r.stdout.split() if d not in MYSQL_SYSTEM_DBS] if r.ok else []


def _pg_databases() -> list:
    if not shutil.which("psql"):
        return []
    r = run_cmd(["sudo", "-u", "postgres", "psql", "-At", "-c",
                 "SELECT datname FROM pg_database WHERE NOT datistemplate AND datname <> 'postgres'"], timeout=15)
    return r.stdout.split() if r.ok else []


def _ftp_accounts() -> int:
    """Accounts the panel creates for FTP: regular users (uid >= 1000) with the nologin shell."""
    try:
        lines = Path("/etc/passwd").read_text(encoding="utf-8").splitlines()
    except OSError:
        return 0
    n = 0
    for line in lines:
        parts = line.split(":")
        if len(parts) >= 7 and parts[2].isdigit() and 1000 <= int(parts[2]) < 65534 and parts[6].endswith("nologin"):
            n += 1
    return n


@router.get("/summary")
def get_summary():
    """Counters for the overview page: sites, users, databases, mailboxes and so on."""
    from app import backups as backups_core, siteapps
    from app.routers import appstore, domains, email
    from app.users import load_users

    sites = domains.site_names()
    users = list(load_users().values())
    mailboxes = []
    if email.VIRTUAL_MAILBOX_FILE.exists():
        mailboxes = [l.split()[0] for l in email.VIRTUAL_MAILBOX_FILE.read_text(encoding="utf-8").splitlines()
                     if l.strip() and not l.strip().startswith("#")]
    le = Path("/etc/letsencrypt/live")
    certs = [p for p in le.iterdir() if p.is_dir()] if le.exists() else []
    site_recs = siteapps.load_sites()
    apps = {}
    for rec in site_recs.values():
        if rec.get("app_name"):
            apps[rec["app_name"]] = apps.get(rec["app_name"], 0) + 1
    my, pg = _mysql_databases(), _pg_databases()
    containers = None
    if shutil.which("docker"):
        r = run_cmd(["docker", "ps", "-q"], timeout=10)
        containers = len(r.stdout.split()) if r.ok else None
    jobs = backups_core.load_jobs()
    components = [c["name"] for cid, c in appstore.COMPONENTS.items() if appstore.is_installed(cid)]
    return {
        "sites": len(sites),
        "sites_ssl": len(certs),
        "sites_with_app": sum(apps.values()),
        "apps": apps,
        "users": len(users),
        "admins": sum(1 for u in users if u.get("role") == "admin"),
        "clients": sum(1 for u in users if u.get("role") != "admin"),
        "databases": len(my) + len(pg),
        "databases_mysql": len(my),
        "databases_pg": len(pg),
        "mailboxes": len(mailboxes),
        "ftp_accounts": _ftp_accounts(),
        "containers": containers,
        "backup_jobs": len(jobs),
        "backup_jobs_active": sum(1 for j in jobs if j.get("enabled")),
        "components": components,
    }
