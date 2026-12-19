"""One-click installers for common server components (admin only).

Each component knows how to detect itself (a dpkg package or a binary) and how
to install itself. Long installs run in a background thread; the UI polls
GET /api/appstore for the status.
"""
import shutil
import threading
from pathlib import Path
from typing import Dict

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.system import cmd_error, run_cmd
from app.users import require_admin

router = APIRouter(prefix="/api/appstore", tags=["appstore"])

PANEL_CERT_DIR = Path("/opt/vps-panel/certs")
ADMINER_DIR = Path("/var/www/adminer")
ADMINER_PORT = 8081

MONGO_SCRIPT = r"""
set -e
. /etc/os-release
apt-get install -y --no-remove gnupg curl
curl -fsSL https://www.mongodb.org/static/pgp/server-8.0.asc | gpg --dearmor --yes -o /usr/share/keyrings/mongodb-server-8.0.gpg
LIST=/etc/apt/sources.list.d/mongodb-org-8.0.list
use_repo() {  # $1 = release codename the MongoDB packages are built for
  if [ "$ID" = "debian" ]; then
    echo "deb [signed-by=/usr/share/keyrings/mongodb-server-8.0.gpg] https://repo.mongodb.org/apt/debian $1/mongodb-org/8.0 main" > "$LIST"
  else
    echo "deb [arch=amd64,arm64 signed-by=/usr/share/keyrings/mongodb-server-8.0.gpg] https://repo.mongodb.org/apt/ubuntu $1/mongodb-org/8.0 multiverse" > "$LIST"
  fi
  apt-get update -qq || true
  LC_ALL=C apt-cache policy mongodb-org | grep -q 'Candidate: [0-9]'
}
# MongoDB publishes packages for a new distribution release only some time after it
# comes out; until then the packages for the previous release work on it.
if [ "$ID" = "debian" ]; then FALLBACK="bookworm"; else FALLBACK="noble"; fi
if use_repo "$VERSION_CODENAME"; then
  echo "MongoDB: repozytorium dla $VERSION_CODENAME"
elif [ "$VERSION_CODENAME" != "$FALLBACK" ] && use_repo "$FALLBACK"; then
  echo "MongoDB: brak paczek dla $VERSION_CODENAME, użyto paczek dla $FALLBACK"
else
  rm -f "$LIST"; apt-get update -qq || true
  echo "MongoDB 8.0 nie ma paczek dla $PRETTY_NAME" >&2; exit 1
fi
apt-get install -y --no-remove mongodb-org
systemctl enable --now mongod
"""

NODE_SCRIPT = "set -e; curl -fsSL https://deb.nodesource.com/setup_20.x | bash -; apt-get install -y --no-remove nodejs; npm install -g pm2"

# Docker from the official repository (works on Debian and every Ubuntu); "docker compose"
# comes from the plugin package, the distro package or, as a last resort, the release binary
DOCKER_SCRIPT = r"""
set -e
if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com -o /tmp/get-docker.sh
  sh /tmp/get-docker.sh
  rm -f /tmp/get-docker.sh
fi
systemctl enable --now docker
if ! docker compose version >/dev/null 2>&1; then
  apt-get update
  apt-get install -y --no-remove docker-compose-plugin || apt-get install -y --no-remove docker-compose-v2 || {
    arch=$(uname -m)
    mkdir -p /usr/local/lib/docker/cli-plugins
    curl -fsSL "https://github.com/docker/compose/releases/latest/download/docker-compose-linux-$arch" -o /usr/local/lib/docker/cli-plugins/docker-compose
    chmod +x /usr/local/lib/docker/cli-plugins/docker-compose
  }
fi
docker compose version
"""

COMPONENTS: Dict[str, dict] = {
    # databases & cache
    "mysql": {"name": "MySQL", "group": "db", "desc": "Najpopularniejsza baza SQL (WordPress, Laravel)", "pkg": "mysql-server", "service": "mysql", "conflicts": ["mariadb"]},
    "mariadb": {"name": "MariaDB", "group": "db", "desc": "Darmowy zamiennik MySQL — zalecany na nowe serwery", "pkg": "mariadb-server", "service": "mariadb", "conflicts": ["mysql"]},
    "postgresql": {"name": "PostgreSQL", "group": "db", "desc": "Zaawansowana baza SQL", "pkg": "postgresql", "service": "postgresql"},
    "mongodb": {"name": "MongoDB 8.0", "group": "db", "desc": "Dokumentowa baza NoSQL (oficjalne repozytorium)", "detect": "mongod", "script": MONGO_SCRIPT},
    "redis": {"name": "Redis", "group": "db", "desc": "Szybki cache i kolejki w pamięci", "pkg": "redis-server", "service": "redis-server"},
    "memcached": {"name": "Memcached", "group": "db", "desc": "Prosty cache w pamięci (wtyczki WordPress)", "pkg": "memcached", "service": "memcached", "extra": ["php-memcached"]},
    "adminer": {"name": "Adminer", "group": "db", "desc": f"Zarządzanie bazami w przeglądarce — port {ADMINER_PORT}", "special": "adminer"},
    # runtimes & tools
    "nodejs": {"name": "Node.js 20 LTS + PM2", "group": "dev", "desc": "Aplikacje Node / Next.js", "detect": "node", "script": NODE_SCRIPT},
    "php": {"name": "PHP-FPM + rozszerzenia", "group": "dev", "desc": "PHP z mysql, curl, gd, mbstring, xml, zip, intl", "pkg": "php-fpm",
            "extra": ["php-mysql", "php-pgsql", "php-curl", "php-gd", "php-mbstring", "php-xml", "php-zip", "php-intl", "php-bcmath"]},
    "composer": {"name": "Composer", "group": "dev", "desc": "Menedżer pakietów PHP (potrzebny do Laravela)", "pkg": "composer", "extra": ["php-cli", "unzip"]},
    "python": {"name": "Python 3 + pip + venv", "group": "dev", "desc": "Aplikacje w Pythonie (Django, Flask)", "pkg": "python3-venv", "extra": ["python3-pip"]},
    "git": {"name": "Git", "group": "dev", "desc": "Pobieranie i wdrażanie kodu z repozytoriów", "pkg": "git"},
    # server & security
    "vsftpd": {"name": "Serwer FTP (vsftpd)", "group": "server", "desc": "Potrzebny, żeby konta FTP z panelu działały", "pkg": "vsftpd", "extra": ["acl"], "service": "vsftpd", "special": "vsftpd"},
    "docker": {"name": "Docker + Compose", "group": "server", "desc": "Kontenery — potrzebne do automatyzacji n8n, Supabase i własnych stosów", "detect_cmd": ["docker", "compose", "version"], "service": "docker", "script": DOCKER_SCRIPT},
    "fail2ban": {"name": "Fail2ban", "group": "server", "desc": "Automatycznie banuje IP atakujące SSH", "pkg": "fail2ban", "service": "fail2ban", "special": "fail2ban"},
    "certbot": {"name": "Certbot (Let's Encrypt)", "group": "server", "desc": "Darmowe certyfikaty SSL dla stron", "pkg": "certbot", "extra": ["python3-certbot-nginx"]},
}

# Other FTP servers: installing vsftpd would make apt remove them (and whatever depends on them,
# e.g. CloudPanel depends on proftpd).
OTHER_FTP_SERVERS = ["proftpd-core", "proftpd-basic", "pure-ftpd", "pure-ftpd-common"]


def _dpkg_installed(pkg: str) -> bool:
    res = run_cmd(["dpkg-query", "-W", "-f=${Status}", pkg])
    return res.ok and "install ok installed" in res.stdout


# Which apt packages belong to a component, for update checks ("name*" = prefix).
# Components installed from a downloaded file (Adminer) have none.
UPDATE_PKGS = {
    "mongodb": ["mongodb-org*", "mongodb-mongosh*"],
    "nodejs": ["nodejs"],
    "php": ["php*"],
    "docker": ["docker-ce*", "docker.io", "containerd.io", "docker-compose*", "docker-buildx-plugin"],
    "postgresql": ["postgresql*", "libpq5"],
    "mysql": ["mysql-*"],
    "mariadb": ["mariadb-*", "galera-*"],
    "certbot": ["certbot", "python3-certbot*", "python3-acme"],
    "python": ["python3", "python3-venv", "python3-pip", "python3.*"],
}


def _pkg_patterns(cid: str) -> list:
    c = COMPONENTS[cid]
    if cid in UPDATE_PKGS:
        return UPDATE_PKGS[cid]
    return [p for p in [c.get("pkg"), *c.get("extra", [])] if p]


def _matches(name: str, patterns: list) -> bool:
    return any(name.startswith(p[:-1]) if p.endswith("*") else name == p for p in patterns)


def _version(cid: str) -> str:
    pats = _pkg_patterns(cid)
    main = next((p for p in pats if not p.endswith("*")), None) or COMPONENTS[cid].get("pkg")
    if cid == "docker":
        main = "docker-ce" if _dpkg_installed("docker-ce") else "docker.io"
    if cid == "mongodb":
        main = "mongodb-org-server"
    if cid == "php":
        r = run_cmd(["php", "-r", "echo PHP_VERSION;"])
        return r.stdout if r.ok else ""
    if not main:
        return ""
    r = run_cmd(["dpkg-query", "-W", "-f=${Version}", main])
    return r.stdout if r.ok else ""


_jobs: Dict[str, dict] = {}
_lock = threading.Lock()


def is_installed(cid: str) -> bool:
    c = COMPONENTS[cid]
    if c.get("special") == "adminer":
        return (ADMINER_DIR / "index.php").exists()
    if "detect_cmd" in c:
        return shutil.which(c["detect_cmd"][0]) is not None and run_cmd(c["detect_cmd"]).ok
    if "detect" in c:
        return shutil.which(c["detect"]) is not None
    res = run_cmd(["dpkg-query", "-W", "-f=${Status}", c["pkg"]])
    return res.ok and "install ok installed" in res.stdout


def _apt(pkgs) -> None:
    res = run_cmd(["apt-get", "update"], timeout=300)
    if not res.ok:
        raise RuntimeError(cmd_error(res, "apt-get update"))
    res = run_cmd(["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "--no-remove", *pkgs], timeout=1200)
    if not res.ok:
        raise RuntimeError(cmd_error(res, "apt-get install " + " ".join(pkgs)))


def _ufw_allow(rule: str, comment: str) -> None:
    st = run_cmd(["ufw", "status"])
    if st.ok and "Status: active" in st.stdout:
        run_cmd(["ufw", "allow", rule, "comment", comment])


def _php_sock() -> str:
    socks = sorted(Path("/run/php").glob("php*-fpm.sock"))
    return str(socks[-1]) if socks else "/run/php/php-fpm.sock"


def _setup_vsftpd() -> list:
    conf = Path("/etc/vsftpd.conf")
    wanted = {
        "listen": "YES", "listen_ipv6": "NO", "anonymous_enable": "NO", "local_enable": "YES",
        "write_enable": "YES", "local_umask": "022", "chroot_local_user": "YES", "allow_writeable_chroot": "YES",
        "pasv_enable": "YES", "pasv_min_port": "40000", "pasv_max_port": "40100", "user_config_dir": "/etc/vsftpd/user_conf",
    }
    lines = [ln for ln in conf.read_text(encoding="utf-8").splitlines() if ln.split("=", 1)[0].strip() not in wanted] if conf.exists() else []
    conf.write_text("\n".join(lines + [f"{k}={v}" for k, v in wanted.items()]) + "\n", encoding="utf-8")
    Path("/etc/vsftpd/user_conf").mkdir(parents=True, exist_ok=True)
    # panel FTP accounts use /usr/sbin/nologin as shell; vsftpd's PAM requires it in /etc/shells
    shells = Path("/etc/shells")
    if shells.exists() and "/usr/sbin/nologin" not in shells.read_text(encoding="utf-8").split():
        with shells.open("a", encoding="utf-8") as f:
            f.write("/usr/sbin/nologin\n")
    run_cmd(["systemctl", "restart", "vsftpd"])
    _ufw_allow("21/tcp", "FTP")
    _ufw_allow("40000:40100/tcp", "FTP pasywny")
    return ["FTP: port 21 + porty pasywne 40000-40100 (otwarte w zaporze, jeśli jest włączona)"]


def _setup_fail2ban() -> list:
    jail = Path("/etc/fail2ban/jail.d/vps-panel.local")
    jail.parent.mkdir(parents=True, exist_ok=True)
    jail.write_text("[sshd]\nenabled = true\nmaxretry = 5\nfindtime = 10m\nbantime = 1h\n", encoding="utf-8")
    run_cmd(["systemctl", "enable", "--now", "fail2ban"])
    run_cmd(["systemctl", "restart", "fail2ban"])
    return ["Fail2ban: 5 błędnych logowań SSH w 10 min = ban na 1 godzinę"]


def _setup_adminer() -> list:
    if not Path("/run/php").exists() or not list(Path("/run/php").glob("php*-fpm.sock")):
        _apt(["php-fpm", "php-mysql", "php-pgsql"])
    ADMINER_DIR.mkdir(parents=True, exist_ok=True)
    res = run_cmd(["curl", "-fsSL", "-o", str(ADMINER_DIR / "index.php"), "https://www.adminer.org/latest.php"], timeout=120)
    if not res.ok:
        raise RuntimeError(cmd_error(res, "Pobieranie Adminera"))
    cert, key = PANEL_CERT_DIR / "cert.pem", PANEL_CERT_DIR / "key.pem"
    site = Path("/etc/nginx/sites-available/vps-panel-adminer")
    site.write_text(f"""server {{
    listen {ADMINER_PORT} ssl;
    server_name _;
    ssl_certificate {cert};
    ssl_certificate_key {key};
    root {ADMINER_DIR};
    index index.php;
    location / {{ try_files $uri /index.php?$args; }}
    location ~ \\.php$ {{
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:{_php_sock()};
    }}
}}
""", encoding="utf-8")
    link = Path("/etc/nginx/sites-enabled/vps-panel-adminer")
    if not link.exists():
        link.symlink_to(site)
    test = run_cmd(["nginx", "-t"])
    if not test.ok:
        raise RuntimeError(cmd_error(test, "nginx -t"))
    run_cmd(["systemctl", "reload", "nginx"])
    _ufw_allow(f"{ADMINER_PORT}/tcp", "Adminer")
    return [f"Adminer: https://<adres-serwera>:{ADMINER_PORT} — logujesz się użytkownikiem i hasłem bazy danych"]


def install(cid: str) -> list:
    c = COMPONENTS[cid]
    for other in c.get("conflicts", []):
        if is_installed(other):
            raise RuntimeError(f"Nie można zainstalować {c['name']}, bo zainstalowany jest {COMPONENTS[other]['name']}. "
                               "Te dwie bazy nie mogą działać na jednym serwerze.")
    if cid == "vsftpd":
        other = next((p for p in OTHER_FTP_SERVERS if _dpkg_installed(p)), None)
        if other:
            raise RuntimeError(f"Na serwerze działa już inny serwer FTP ({other}) — np. z CloudPanel albo innego panelu. "
                               "vsftpd by go zastąpił i usunął razem z programami, które go potrzebują, więc panel go nie instaluje. "
                               "Konta FTP zakładaj w tamtym programie.")
    notes = []
    if "script" in c:
        res = run_cmd(["bash", "-c", c["script"]], timeout=1200)
        if not res.ok:
            raise RuntimeError(cmd_error(res, f"Instalacja {c['name']}"))
    elif "pkg" in c:
        _apt([c["pkg"], *c.get("extra", [])])
    if c.get("service") and c.get("special") not in ("fail2ban",):
        run_cmd(["systemctl", "enable", "--now", c["service"]])
    special = c.get("special")
    if special == "vsftpd":
        notes += _setup_vsftpd()
    elif special == "fail2ban":
        notes += _setup_fail2ban()
    elif special == "adminer":
        notes += _setup_adminer()
    return notes


def _run(cid: str) -> None:
    try:
        notes = install(cid)
        state = {"state": "done", "error": "", "notes": notes}
    except Exception as e:  # noqa: BLE001 — shown to the admin in full
        state = {"state": "error", "error": str(e), "notes": []}
    with _lock:
        _jobs[cid] = state


class InstallIn(BaseModel):
    id: str


@router.get("")
def catalog(request: Request):
    require_admin(request)
    from app import osinfo
    pending = osinfo.pending_updates().get("packages", [])
    out = []
    for cid, c in COMPONENTS.items():
        job = _jobs.get(cid, {})
        installed = is_installed(cid)
        pats = _pkg_patterns(cid)
        updates = [p for p in pending if _matches(p["name"], pats)] if installed and pats else []
        out.append({
            "id": cid, "name": c["name"], "group": c["group"], "desc": c["desc"],
            "installed": installed,
            "version": _version(cid) if installed else "",
            "updates": updates,
            "job": job.get("state", ""), "error": job.get("error", ""), "notes": job.get("notes", []),
            "conflicts": [COMPONENTS[o]["name"] for o in c.get("conflicts", [])],
        })
    return {"components": out}


def _run_upgrade(cid: str, pkgs: list) -> None:
    try:
        res = run_cmd(["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "--only-upgrade", "-y", "--no-remove",
                       "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", *pkgs], timeout=1800)
        if not res.ok:
            raise RuntimeError(cmd_error(res, f"Aktualizacja {COMPONENTS[cid]['name']}"))
        svc = COMPONENTS[cid].get("service")
        if svc:
            run_cmd(["systemctl", "try-restart", svc])
        state = {"state": "done", "error": "", "notes": [f"Zaktualizowano: {', '.join(pkgs)}"]}
    except Exception as e:  # noqa: BLE001
        state = {"state": "error", "error": str(e), "notes": []}
    with _lock:
        _jobs[cid] = state


@router.post("/upgrade")
def start_upgrade(payload: InstallIn, request: Request):
    require_admin(request)
    cid = payload.id
    if cid not in COMPONENTS:
        raise HTTPException(status_code=400, detail=f"Nieznany komponent: {cid}")
    from app import osinfo
    pats = _pkg_patterns(cid)
    pkgs = [p["name"] for p in osinfo.pending_updates().get("packages", []) if pats and _matches(p["name"], pats)]
    if not pkgs:
        raise HTTPException(status_code=409, detail="Brak aktualizacji dla tego komponentu")
    with _lock:
        if _jobs.get(cid, {}).get("state") == "running":
            raise HTTPException(status_code=409, detail="Instalacja już trwa")
        _jobs[cid] = {"state": "running"}
    threading.Thread(target=_run_upgrade, args=(cid, pkgs), name=f"upgrade-{cid}", daemon=True).start()
    return {"status": "started", "packages": pkgs}


@router.get("/adminer")
def adminer_status(request: Request):
    require_admin(request)
    return {"installed": is_installed("adminer"), "port": ADMINER_PORT}


@router.post("/install")
def start_install(payload: InstallIn, request: Request):
    require_admin(request)
    cid = payload.id
    if cid not in COMPONENTS:
        raise HTTPException(status_code=400, detail=f"Nieznany komponent: {cid}")
    with _lock:
        if _jobs.get(cid, {}).get("state") == "running":
            raise HTTPException(status_code=409, detail="Instalacja już trwa")
        for other in COMPONENTS[cid].get("conflicts", []):
            if is_installed(other) or _jobs.get(other, {}).get("state") == "running":
                raise HTTPException(status_code=409, detail=f"Nie można zainstalować {COMPONENTS[cid]['name']} — na serwerze jest już {COMPONENTS[other]['name']}. Te dwie bazy się wykluczają.")
        _jobs[cid] = {"state": "running"}
    threading.Thread(target=_run, args=(cid,), name=f"install-{cid}", daemon=True).start()
    return {"status": "started"}
