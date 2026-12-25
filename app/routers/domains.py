import re
import shutil
from pathlib import Path
from typing import List
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.system import cmd_error, run_cmd, validate_domain, validate_email, validate_identifier
from app.users import allowed_domains, remove_domain_everywhere, require_admin, require_domain, require_own_prefix

router = APIRouter(prefix="/api/domains", tags=["domains"])

NGINX_AVAILABLE = Path("/etc/nginx/sites-available")
NGINX_ENABLED = Path("/etc/nginx/sites-enabled")
SAFE_PATH_RE = re.compile(r"^/[A-Za-z0-9._/\-]*$")


class DomainCreate(BaseModel):
    domain: str
    root_path: str = ""
    runtime: str = "static"  # static, php, nodejs
    node_port: int = 3000


class SSLRequest(BaseModel):
    domain: str
    email: str = ""


def allow_web_access(root: str) -> None:
    """Let nginx (www-data) reach a site folder under /home. Debian 13 creates home folders
    with mode 700, so nginx could not get in and answered 404. The folders above the site get
    o+x (pass through only, their contents still cannot be listed); the site folder gets o+rx."""
    p = Path(root)
    if not p.is_absolute() or len(p.parts) < 4 or p.parts[1] != "home" or not p.is_dir():
        return
    run_cmd(["chmod", "o+rx", str(p)])
    for parent in p.parents:
        if parent in (Path("/home"), Path("/")):
            break
        run_cmd(["chmod", "o+x", str(parent)])


def fix_web_access_all() -> None:
    """For sites created before allow_web_access existed: run at panel start."""
    import re as _re
    for name in site_names():
        try:
            m = _re.search(r"^\s*root\s+([^;]+);", (NGINX_AVAILABLE / name).read_text(encoding="utf-8"), _re.M)
        except OSError:
            continue
        if m:
            allow_web_access(m.group(1).strip())


def site_names() -> list:
    """Websites the panel manages: nginx site files named like a domain. Skips the panel's
    own helper sites (vps-panel-*, e.g. Adminer), 'default' and other programs' *.conf files."""
    if not NGINX_AVAILABLE.exists():
        return []
    out = []
    for p in NGINX_AVAILABLE.iterdir():
        if not p.is_file() or p.name == "default" or p.name.startswith("vps-panel-") or p.name.endswith(".conf"):
            continue
        try:
            validate_domain(p.name)
        except ValueError:
            continue
        out.append(p.name)
    return sorted(out)


@router.get("")
def list_domains(request: Request):
    if not NGINX_AVAILABLE.exists():
        return {"domains": [], "note": "Nginx sites-available directory not found (Linux only)."}
    domains = site_names()
    return {"domains": sorted(allowed_domains(request, domains))}


@router.get("/contact")
def account_contact(request: Request, domain: str = ""):
    """Where the data of a new SFTP account / database goes by default."""
    from app import accounts
    try:
        return accounts.contact(request, validate_domain(domain) if domain else "")
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


HOME_DIR = Path("/home")
PASSWD_FILE = Path("/etc/passwd")
LETSENCRYPT_LIVE = Path("/etc/letsencrypt/live")
MAIL_VHOSTS = Path("/var/mail/vhosts")


def _site_user_of(domain: str) -> str:
    return domain.replace(".", "_").replace("-", "_")[:24]


def _user_exists(name: str) -> bool:
    passwd = PASSWD_FILE
    return passwd.exists() and any(line.split(":", 1)[0] == name
                                   for line in passwd.read_text(encoding="utf-8", errors="replace").splitlines())


def _safe_site_dir(path: Path, domain: str) -> bool:
    """Only a folder that belongs to this site: named after the domain, deep enough, not a system folder."""
    from app.siteapps import SYSTEM_DIRS
    return (path.is_absolute() and len(path.parts) >= 4 and str(path) not in SYSTEM_DIRS
            and domain in path.name and ".." not in path.parts)


def purge_domain(domain: str) -> List[str]:
    """Remove everything the panel made for a site. Returns what was done, for the admin."""
    from app import quotas, sftp, siteapps
    notes: List[str] = []
    site = siteapps.load_sites().get(domain) or {}
    root = siteapps.site_root(NGINX_AVAILABLE, domain) or (Path(site["root"]) if site.get("root") else None)
    site_user = _site_user_of(domain)
    other_roots = [r for d in site_names() if d != domain for r in [siteapps.site_root(NGINX_AVAILABLE, d)] if r]

    # the app: container with its volumes, cron job, data folder, database
    if site.get("compose_file") and Path(site["compose_file"]).exists():
        r = run_cmd(["docker", "compose", "-f", site["compose_file"], "down", "--volumes"], timeout=300)
        notes.append("Zatrzymano i usunięto kontener aplikacji" if r.ok else "Nie udało się usunąć kontenera: " + cmd_error(r)[:200])
    if site.get("cron_file"):
        Path(site["cron_file"]).unlink(missing_ok=True)
    data = Path(site["data_dir"]) if site.get("data_dir") else None
    if data and _safe_site_dir(data, domain) and data.exists():
        shutil.rmtree(data, ignore_errors=True)
        notes.append(f"Usunięto folder danych {data}")
    if site.get("db"):
        notes.append(siteapps._drop_db(site["db"]))
    from app import supabase
    notes += supabase.remove(supabase.Stack(domain))
    # databases created in "Bazy danych" for this site
    from app.routers import databases
    for db in databases.forget_domain(domain):
        if db["engine"] in ("mysql", "mariadb", "postgresql"):
            notes.append(siteapps._drop_db(db))
        else:
            notes.append(f"Baza {db['name']} ({db['engine']}) nie jest usuwana automatycznie — usuń ją ręcznie")

    # SFTP/FTP accounts of this site
    from app import sshkeys
    for acc in _ftp_accounts(domain):
        try:
            sftp.disable(acc["username"])
        except Exception:  # noqa: BLE001
            pass
        sshkeys.forget(acc["username"])
        quotas.set_ftp_block(acc["username"], False)
        run_cmd(["pkill", "-u", acc["username"]])
        r = run_cmd(["userdel", acc["username"]])
        notes.append(f"Usunięto konto SFTP {acc['username']}" if r.ok else f"Nie udało się usunąć konta {acc['username']}: {cmd_error(r)[:150]}")

    # SFTP folders left by accounts that are already gone
    if sftp.SFTP_ROOT.is_dir():
        for jail in sftp.SFTP_ROOT.iterdir():
            if (jail / domain).exists() and not _user_exists(jail.name):
                sftp.disable(jail.name)
                notes.append(f"Usunięto folder SFTP po koncie {jail.name}")

    # nginx, certificate
    (NGINX_ENABLED / domain).unlink(missing_ok=True)
    (NGINX_AVAILABLE / domain).unlink(missing_ok=True)
    run_cmd(["systemctl", "reload", "nginx"])
    if (LETSENCRYPT_LIVE / domain).exists():
        r = run_cmd(["certbot", "delete", "--cert-name", domain, "--non-interactive"], timeout=120)
        notes.append("Usunięto certyfikat SSL" if r.ok else "Nie udało się usunąć certyfikatu: " + cmd_error(r)[:150])

    # files: the site's own system user with its whole home, or else just the site folder
    home = HOME_DIR / site_user
    shared = any(str(r).startswith(str(home) + "/") for r in other_roots)
    if _user_exists(site_user) and home.is_dir() and not shared:
        run_cmd(["pkill", "-u", site_user])
        r = run_cmd(["userdel", "-r", site_user], timeout=300)
        if home.exists():
            shutil.rmtree(home, ignore_errors=True)
        notes.append(f"Usunięto pliki strony i użytkownika systemowego {site_user}"
                     if not home.exists() else f"Nie udało się usunąć {home}: {cmd_error(r)[:150]}")
    folders = [root] if root else []
    if HOME_DIR.is_dir():  # also any leftover /home/<user>/htdocs/<domain> of an older deletion
        folders += [d for d in HOME_DIR.glob(f"*/htdocs/{domain}") if d != root]
    for folder in folders:
        if folder.exists() and _safe_site_dir(folder, domain) and not any(r == folder for r in other_roots):
            shutil.rmtree(folder, ignore_errors=True)
            notes.append(f"Usunięto folder strony {folder}")

    # mailboxes and DNS zone kept by the panel
    from app.routers.email import VIRTUAL_MAILBOX_FILE
    if VIRTUAL_MAILBOX_FILE.exists():
        lines = VIRTUAL_MAILBOX_FILE.read_text(encoding="utf-8").splitlines()
        keep = [ln for ln in lines if not (ln.strip() and ln.split()[0].lower().endswith("@" + domain))]
        if len(keep) != len(lines):
            VIRTUAL_MAILBOX_FILE.write_text("\n".join(keep) + ("\n" if keep else ""), encoding="utf-8")
            run_cmd(["postmap", str(VIRTUAL_MAILBOX_FILE)])
            run_cmd(["systemctl", "reload", "postfix"])
            notes.append(f"Usunięto skrzynki pocztowe @{domain} ({len(lines) - len(keep)})")
    maildir = MAIL_VHOSTS / domain
    if maildir.is_dir():
        shutil.rmtree(maildir, ignore_errors=True)
    from app.routers.dns import BIND_ZONES_DIR
    zone = BIND_ZONES_DIR / f"db.{domain}"
    if zone.exists():
        zone.unlink()
        run_cmd(["systemctl", "reload", "bind9"])
        notes.append("Usunięto strefę DNS z serwera")

    remove_domain_everywhere(domain)
    siteapps.remove_site(domain)
    return [n for n in notes if n]


def find_leftovers() -> List[dict]:
    """What is left of sites that are no longer in the panel (deleted before the panel
    cleaned up everything): SFTP accounts, site folders, app records, databases."""
    from app import sftp, siteapps
    from app.routers import databases
    known = set(site_names())
    found: dict = {}

    def add(domain: str, item: str) -> None:
        try:
            domain = validate_domain(domain)
        except ValueError:
            return
        if domain not in known:
            found.setdefault(domain, []).append(item)

    if PASSWD_FILE.exists():
        for line in PASSWD_FILE.read_text(encoding="utf-8", errors="replace").splitlines():
            p = line.split(":")
            if len(p) >= 7 and p[6] == "/usr/sbin/nologin" and "/htdocs/" in p[5]:
                add(Path(p[5]).name, f"Konto SFTP {p[0]}")
    if HOME_DIR.is_dir():
        for htdocs in HOME_DIR.glob("*/htdocs"):
            for d in htdocs.iterdir() if htdocs.is_dir() else []:
                if d.is_dir():
                    add(d.name, f"Folder strony {d}")
    for domain, rec in siteapps.load_sites().items():
        add(domain, "Wpis aplikacji " + (rec.get("app") or "") + (f" (baza {rec['db'].get('name')})" if rec.get("db") else ""))
    for db in databases.load_registry().values():
        add(db.get("domain", ""), f"Baza {db.get('name')} ({db.get('engine')})")
    if sftp.SFTP_ROOT.is_dir():
        for jail in sftp.SFTP_ROOT.iterdir():
            for target in (jail.iterdir() if jail.is_dir() else []):
                add(target.name, f"Folder SFTP {target}")
    return [{"domain": d, "items": sorted(set(items))} for d, items in sorted(found.items())]


@router.get("/leftovers/list")
def leftovers(request: Request):
    require_admin(request)
    return {"leftovers": find_leftovers()}


class LeftoverClean(BaseModel):
    domain: str


@router.post("/leftovers/clean")
def clean_leftovers(payload: LeftoverClean, request: Request):
    require_admin(request)
    try:
        domain = validate_domain(payload.domain)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if domain in site_names():
        raise HTTPException(status_code=400, detail=f"{domain} jest wciąż stroną w panelu — usuń ją zwykłym „Usuń”")
    if not any(x["domain"] == domain for x in find_leftovers()):
        raise HTTPException(status_code=404, detail=f"Brak pozostałości po {domain}")
    return {"status": "cleaned", "domain": domain, "notes": purge_domain(domain)}


@router.delete("/{domain}")
def delete_domain(domain: str, request: Request):
    """Delete the site completely: files, app, database, SFTP accounts, certificate, mailboxes.
    Backups stay."""
    require_admin(request)
    try:
        domain = validate_domain(domain)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    from app import supabase
    if supabase.job(supabase.Stack(domain))["state"] == "running":
        raise HTTPException(status_code=409, detail="Na tej stronie trwa instalacja Supabase — poczekaj, aż się skończy")
    notes = purge_domain(domain)
    return {"status": "deleted", "domain": domain, "notes": notes}


@router.post("")
def add_domain(payload: DomainCreate):
    try:
        domain = validate_domain(payload.domain)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    if payload.runtime not in ("static", "php", "nodejs"):
        raise HTTPException(status_code=400, detail="runtime must be static, php or nodejs")
    if not (1 <= payload.node_port <= 65535):
        raise HTTPException(status_code=400, detail="Invalid node_port")
    custom_root = payload.root_path.strip()
    if custom_root and (not SAFE_PATH_RE.match(custom_root) or ".." in custom_root):
        raise HTTPException(status_code=400, detail="root_path must be an absolute path (letters, digits, . _ - /)")

    site_user = domain.replace(".", "_").replace("-", "_")[:24]
    run_cmd(["useradd", "-m", "-s", "/bin/bash", site_user])

    if payload.runtime == "php" and not Path("/run/php/php-fpm.sock").exists():
        run_cmd(["apt-get", "install", "-y", "--no-remove", "php-fpm", "php-mysql"], timeout=300)

    root = custom_root or f"/home/{site_user}/htdocs/{domain}"
    Path(root).mkdir(parents=True, exist_ok=True)

    allow_web_access(root)
    index_file = Path(root) / "index.html"
    if not index_file.exists():
        index_file.write_text(f"<h1>{domain} is live!</h1>\n", encoding="utf-8")

    if payload.runtime == "nodejs":
        location_block = f"""    location / {{
        proxy_pass http://127.0.0.1:{payload.node_port};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection 'upgrade';
        proxy_set_header Host $host;
        proxy_cache_bypass $http_upgrade;
    }}"""
    elif payload.runtime == "php":
        location_block = """    location / {
        try_files $uri $uri/ /index.php?$args;
    }

    location ~ \\.php$ {
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:/run/php/php-fpm.sock;
    }"""
    else:
        location_block = """    location / {
        try_files $uri $uri/ =404;
    }"""

    is_real_domain = "." in domain
    listen_port = 80 if is_real_domain else (8100 + (abs(hash(domain)) % 800))
    server_name_line = f"{domain} www.{domain}" if is_real_domain else "_"

    config = f"""server {{
    listen {listen_port};
    server_name {server_name_line};
    root {root};
    index index.html index.htm index.php;

{location_block}
}}
"""
    NGINX_AVAILABLE.mkdir(parents=True, exist_ok=True)
    NGINX_ENABLED.mkdir(parents=True, exist_ok=True)

    conf_path = NGINX_AVAILABLE / domain
    conf_path.write_text(config, encoding="utf-8")

    enabled_path = NGINX_ENABLED / domain
    if not enabled_path.exists():
        enabled_path.symlink_to(conf_path)

    res = run_cmd(["nginx", "-t"])
    if not res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(res, "Test konfiguracji nginx nie przeszedł"))

    reload_res = run_cmd(["systemctl", "reload", "nginx"])
    if is_real_domain:
        ssl_res = run_cmd([
            "certbot", "--nginx",
            "-d", domain,
            "--non-interactive",
            "--agree-tos",
            "-m", f"admin@{domain}",
        ])
        ssl_status = "issued" if ssl_res.ok else "pending (check DNS)"
    else:
        run_cmd(["ufw", "allow", f"{listen_port}/tcp"])
        ssl_status = f"brak domeny (port {listen_port})"
    return {
        "status": "created",
        "domain": domain,
        "user": site_user,
        "root": root,
        "runtime": payload.runtime,
        "port": listen_port,
        "reloaded": reload_res.ok,
        "ssl": ssl_status,
    }


class AppInstallRequest(BaseModel):
    domain: str
    app: str  # wordpress, joomla, laravel, nextjs


class AutoSetupRequest(BaseModel):
    domain: str
    preset: str = "wordpress"  # wordpress, nodejs, static


@router.post("/auto-setup")
def auto_setup(payload: AutoSetupRequest, request: Request):
    """Fully automated 1-click setup: hosting + SSL + app."""
    require_admin(request)
    try:
        domain = validate_domain(payload.domain)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    preset = payload.preset.strip().lower()
    if preset in ("nodejs", "nextjs"):
        runtime = "nodejs"
    elif preset in ("wordpress", "joomla", "laravel", "php"):
        runtime = "php"
    else:
        runtime = "static"

    res = add_domain(DomainCreate(domain=domain, runtime=runtime))

    from app import siteapps
    if preset in siteapps.APPS:
        root = siteapps.site_root(NGINX_AVAILABLE, domain)
        if root:
            siteapps.start(preset, domain, root, "")
    elif preset in ("laravel", "nextjs"):
        install_app(AppInstallRequest(domain=domain, app=preset), request)
    elif preset == "nodejs":
        install_nodejs()

    return {"status": "ready", "domain": domain, "preset": preset, "ssl": res.get("ssl")}


@router.post("/apps/install")
def install_app(payload: AppInstallRequest, request: Request):
    try:
        domain = validate_domain(payload.domain)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    require_domain(request, domain)

    app_name = payload.app.strip().lower()
    from app import siteapps
    if app_name in siteapps.APPS:
        from app.routers.sites import SiteAppInstall, install_app as site_install
        return site_install(domain, SiteAppInstall(app=app_name), request)
    site_user = domain.replace(".", "_").replace("-", "_")[:24]
    target_dir = Path(f"/home/{site_user}/htdocs/{domain}")
    target_dir.mkdir(parents=True, exist_ok=True)

    if app_name == "wordpress":
        cmd = f"curl -sL https://wordpress.org/latest.tar.gz | tar -xz --strip-components=1 -C {target_dir}"
    elif app_name == "joomla":
        cmd = f"curl -sL https://downloads.joomla.org/cms/joomla5/5-1-0/Joomla_5-1-0-Stable-Full_Package.tar.gz | tar -xz -C {target_dir}"
    elif app_name == "laravel":
        cmd = f"composer create-project --prefer-dist laravel/laravel {target_dir}"
    elif app_name == "nextjs":
        cmd = f"npx --yes create-next-app@latest {target_dir} --ts --tailwind --eslint --app --no-src-dir --import-alias '@/*' --use-npm"
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported app: {app_name}")

    res = run_cmd(["bash", "-c", cmd], timeout=300)
    if not res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(res))
    return {"status": "installed", "app": app_name, "domain": domain, "path": str(target_dir)}


class FTPCreate(BaseModel):
    domain: str
    username: str
    password: str
    send_mail: bool = False
    mail_to: str = ""  # admin only; a client's data goes to their own address


def create_ftp_user(domain: str, username: str, password: str, home_dir: str = "") -> str:
    """Create a system FTP account locked to the site folder. Returns the folder."""
    if run_cmd(["id", "-u", username]).ok:
        # Never reset the password of an existing system account (e.g. root).
        raise FileExistsError(f"Użytkownik systemowy {username} już istnieje")
    if not home_dir:
        site_user = domain.replace(".", "_").replace("-", "_")[:24]
        home_dir = f"/home/{site_user}/htdocs/{domain}"
    Path(home_dir).mkdir(parents=True, exist_ok=True)
    res = run_cmd(["useradd", "-d", home_dir, "-s", "/usr/sbin/nologin", username])
    if not res.ok:
        raise RuntimeError(cmd_error(res, "Tworzenie konta FTP"))
    pw_res = run_cmd(["chpasswd"], input_text=f"{username}:{password}\n")
    if not pw_res.ok:
        raise RuntimeError(cmd_error(pw_res, "Ustawianie hasła FTP"))
    # give the FTP account write access to the site folder (ACL keeps other accounts working)
    acl = run_cmd(["setfacl", "-R", "-m", f"u:{username}:rwX", "-m", f"d:u:{username}:rwX", home_dir])
    if not acl.ok:
        run_cmd(["chown", "-R", f"{username}:{username}", home_dir])
    # the same login works over SFTP (port 22); FTP keeps working if this part fails
    from app import sftp
    try:
        sftp.enable(username, home_dir)
    except Exception:  # noqa: BLE001 — the account list shows SFTP as off, with a button to retry
        pass
    return home_dir


def _ftp_accounts(domain: str) -> list:
    accounts = []
    passwd = PASSWD_FILE
    if passwd.exists():
        for line in passwd.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(":")
            if len(parts) >= 7:
                uname, _, _, _, _, home, shell = parts[:7]
                if shell == "/usr/sbin/nologin" and (home.endswith(f"/{domain}") or f"/htdocs/{domain}" in home):
                    accounts.append({"username": uname, "home": home})
    return accounts


def _ftp_account(domain: str, username: str) -> dict:
    acc = next((a for a in _ftp_accounts(domain) if a["username"] == username), None)
    if not acc:
        raise HTTPException(status_code=404, detail=f"{username} nie jest kontem FTP strony {domain}")
    return acc


@router.get("/{domain}/ftp")
def list_ftp_accounts(domain: str, request: Request):
    try:
        domain = validate_domain(domain)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    require_domain(request, domain)
    from app import sftp
    from app import sshaccess
    accounts = [dict(a, sftp=sftp.enabled(a["username"])) for a in _ftp_accounts(domain)]
    return {"domain": domain, "accounts": accounts, "sftp_port": sshaccess.public_port()}


@router.post("/{domain}/ftp/{username}/sftp")
def enable_sftp(domain: str, username: str, request: Request):
    require_admin(request)
    try:
        domain = validate_domain(domain)
        username = validate_identifier(username)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    acc = _ftp_account(domain, username)
    from app import sftp
    try:
        note = sftp.enable(username, acc["home"])
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))
    return {"status": "enabled", "note": note}


@router.delete("/{domain}/ftp/{username}")
def delete_ftp_account(domain: str, username: str, request: Request):
    try:
        domain = validate_domain(domain)
        username = validate_identifier(username)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    require_domain(request, domain)
    _ftp_account(domain, username)  # only this site's FTP accounts, never other system users
    from app import sftp, sshkeys
    sftp.disable(username)
    sshkeys.forget(username)
    res = run_cmd(["userdel", username])
    if not res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(res, "Usuwanie konta FTP"))
    return {"status": "deleted", "username": username}


# ---------- SSH keys of an SFTP account (the client of the site manages them)

class KeyAdd(BaseModel):
    public_key: str


class KeyGenerate(BaseModel):
    passphrase: str = ""


class KeyRemove(BaseModel):
    fingerprint: str


class KeyOnly(BaseModel):
    enabled: bool


def _key_account(domain: str, username: str, request: Request) -> str:
    try:
        domain = validate_domain(domain)
        username = validate_identifier(username)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    require_domain(request, domain)
    _ftp_account(domain, username)  # only this site's SFTP accounts, never root or other system users
    return username


@router.get("/{domain}/ftp/{username}/keys")
def ftp_keys(domain: str, username: str, request: Request):
    username = _key_account(domain, username, request)
    from app import sftp, sshaccess, sshkeys
    out = {"username": username, "keys": sshkeys.list_keys(username), "key_only": sshkeys.key_only(username),
           "sftp": sftp.enabled(username), "port": sshaccess.public_port()}
    if request.state.user.get("role") == "admin":  # the admin also gets the local-network command
        out.update(local_ips=sshaccess.local_ips(), local_port=sshaccess.sshd_port())
    return out


@router.post("/{domain}/ftp/{username}/keys")
def ftp_key_add(domain: str, username: str, payload: KeyAdd, request: Request):
    username = _key_account(domain, username, request)
    from app import sftp, sshkeys
    try:
        sftp.ensure_sshd()
        return {"key": sshkeys.add_key(username, payload.public_key)}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{domain}/ftp/{username}/keys/generate")
def ftp_key_generate(domain: str, username: str, payload: KeyGenerate, request: Request):
    """New key pair: the public half is added, the private half comes back once and is not kept."""
    username = _key_account(domain, username, request)
    from app import sftp, sshkeys
    try:
        sftp.ensure_sshd()
        out = sshkeys.generate(username, f"{username}@{domain}", payload.passphrase)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))
    out["filename"] = f"{username}_{domain.replace('.', '-')}_ed25519"  # no dots: Windows reads them as an extension
    return out


@router.post("/{domain}/ftp/{username}/keys/remove")
def ftp_key_remove(domain: str, username: str, payload: KeyRemove, request: Request):
    username = _key_account(domain, username, request)
    from app import sshkeys
    try:
        sshkeys.remove_key(username, payload.fingerprint)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True}


@router.post("/{domain}/ftp/{username}/key-only")
def ftp_key_only(domain: str, username: str, payload: KeyOnly, request: Request):
    username = _key_account(domain, username, request)
    from app import sshkeys
    try:
        return {"ok": True, "note": sshkeys.set_key_only(username, payload.enabled)}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/ftp")
def create_ftp_account(payload: FTPCreate, request: Request):
    try:
        domain = validate_domain(payload.domain)
        username = validate_identifier(payload.username)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    require_domain(request, domain)
    require_own_prefix(request, username)
    if not payload.password or any(c in payload.password for c in ":\r\n"):
        raise HTTPException(status_code=400, detail="Hasło nie może być puste ani zawierać ':' lub nowych linii")
    from app import accounts, sftp, sshaccess
    to = accounts.recipient(request, domain, payload.mail_to) if payload.send_mail else ""
    try:
        home_dir = create_ftp_user(domain, username, payload.password)
    except FileExistsError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))
    out = {"status": "created", "username": username, "domain": domain, "home": home_dir, "sftp": sftp.enabled(username),
           "host": domain, "port": sshaccess.public_port()}
    if to:
        out.update(accounts.send(request, "account_sftp", to, {
            "domena": domain, "ftp_serwer": domain, "ftp_port": str(out["port"]), "ftp_login": username, "ftp_haslo": payload.password}))
    return out


@router.post("/nodejs/install")
def install_nodejs():
    res = run_cmd(["bash", "-c", "curl -fsSL https://deb.nodesource.com/setup_20.x | bash - && apt-get install -y --no-remove nodejs && npm install -g pm2"], timeout=300)
    if not res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(res))
    return {"status": "installed", "runtime": "nodejs 20 LTS + pm2"}


@router.get("/ssl")
def list_ssl():
    res = run_cmd(["certbot", "certificates"])
    return {"output": res.stdout if res.ok else (res.stderr or "Brak certyfikatów lub certbot nie jest zainstalowany.")}


@router.post("/ssl/renew")
def renew_ssl():
    res = run_cmd(["certbot", "renew", "--non-interactive"])
    if not res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(res, "certbot"))
    return {"status": "renewed", "output": res.stdout}


@router.delete("/ssl/{domain}")
def delete_ssl(domain: str, request: Request):
    try:
        domain = validate_domain(domain)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    require_domain(request, domain)
    res = run_cmd(["certbot", "delete", "--cert-name", domain, "--non-interactive"])
    if not res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(res, "certbot"))
    return {"status": "deleted", "domain": domain}


@router.post("/ssl")
def issue_ssl(payload: SSLRequest, request: Request):
    try:
        domain = validate_domain(payload.domain)
        email = validate_email(payload.email) if payload.email.strip() else f"admin@{domain}"
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    require_domain(request, domain)

    res = run_cmd([
        "certbot", "--nginx",
        "-d", domain,
        "--non-interactive",
        "--agree-tos",
        "-m", email,
    ])
    if not res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(res, "certbot"))
    return {"status": "ssl_issued", "domain": domain, "output": res.stdout}
