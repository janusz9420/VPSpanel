"""One-click website applications (WordPress, shops, CMS) and per-site disk usage.

An install: checks the site folder, makes sure PHP extensions and a MySQL/MariaDB
server exist, creates a database + user with a generated password, downloads the
newest release, writes its config where possible, fixes ownership and remembers
the result in <PANEL_CONFIG_DIR>/sites.json (0600, it holds the DB password).
"""
import json
import re
import secrets
import shutil
import string
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from app.system import cmd_error, run_cmd
from app.users import CONFIG_DIR, _write_private

SITES_FILE = CONFIG_DIR / "sites.json"
PHP_PACKAGES = ["php-fpm", "php-mysql", "php-curl", "php-gd", "php-mbstring", "php-xml", "php-zip", "php-intl", "php-bcmath", "unzip", "curl"]

APPS: Dict[str, dict] = {
    "wordpress": {"name": "WordPress", "kind": "Strona / blog", "desc": "Najpopularniejszy system stron. Polska wersja, baza i wp-config ustawiane automatycznie."},
    "woocommerce": {"name": "WooCommerce", "kind": "Sklep", "desc": "Sklep na WordPressie — WordPress + wtyczka WooCommerce."},
    "prestashop": {"name": "PrestaShop", "kind": "Sklep", "desc": "Popularny sklep internetowy, dużo modułów i polskich integracji."},
    "opencart": {"name": "OpenCart", "kind": "Sklep", "desc": "Lekki, prosty sklep internetowy."},
    "moodle": {"name": "Moodle", "kind": "E-learning", "desc": "Platforma kursów online: lekcje, testy, oceny, uczniowie. Pliki kursów trzymane poza folderem strony."},
    "n8n": {"name": "n8n", "kind": "Automatyzacje", "db": False, "desc": "Automatyzacje bez programowania (jak Zapier / Make): łączy maile, arkusze, sklepy, CRM i AI w przepływy. Działa w Dockerze — panel go doinstaluje."},
    "nextcloud": {"name": "Nextcloud", "kind": "Chmura na pliki", "desc": "Własny „Dysk Google”: pliki, zdjęcia, kalendarz i kontakty, aplikacje na telefon i komputer. Pliki trzymane poza folderem strony."},
    "mediawiki": {"name": "MediaWiki", "kind": "Baza wiedzy", "desc": "Silnik Wikipedii — firmowa baza wiedzy, instrukcje, dokumentacja. Instalowana po polsku, z gotowym kontem administratora."},
    "matomo": {"name": "Matomo", "kind": "Statystyki", "desc": "Statystyki odwiedzin stron (jak Google Analytics), dane zostają na Twoim serwerze. Kod śledzący wklejasz na inne strony."},
    "joomla": {"name": "Joomla", "kind": "Strona / CMS", "desc": "System stron z rozbudowanym panelem i rozszerzeniami."},
}

_jobs: Dict[str, dict] = {}
_lock = threading.Lock()
_du_cache: Dict[tuple, tuple] = {}


# ---------- storage ----------
def load_sites() -> dict:
    if not SITES_FILE.exists():
        return {}
    return json.loads(SITES_FILE.read_text(encoding="utf-8"))


_sites_lock = threading.Lock()


def _save_site(domain: str, record: dict) -> None:
    """Merge `record` into the stored data of the site."""
    with _sites_lock:
        sites = load_sites()
        sites.setdefault(domain, {}).update(record)
        _write_private(SITES_FILE, json.dumps(sites, indent=2, ensure_ascii=False))


update_site = _save_site


def remove_site(domain: str) -> None:
    with _sites_lock:
        sites = load_sites()
        if sites.pop(domain, None) is not None:
            _write_private(SITES_FILE, json.dumps(sites, indent=2, ensure_ascii=False))


# ---------- helpers ----------
def site_root(nginx_available: Path, domain: str) -> Optional[Path]:
    conf = nginx_available / domain
    if not conf.exists():
        return None
    m = re.search(r"^\s*root\s+([^;]+);", conf.read_text(encoding="utf-8"), re.M)
    return Path(m.group(1).strip()) if m else None


def site_is_php(nginx_available: Path, domain: str) -> bool:
    conf = nginx_available / domain
    return conf.exists() and "fastcgi_pass" in conf.read_text(encoding="utf-8")


def gen_password(n: int = 20) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(n))


def _dir_size(path: Path) -> int:
    if not path.exists():
        return 0
    res = run_cmd(["du", "-sb", str(path)], timeout=120)
    if res.ok and res.stdout:
        try:
            return int(res.stdout.split()[0])
        except ValueError:
            pass
    total = 0
    for p in path.rglob("*"):
        try:
            if p.is_file() and not p.is_symlink():
                total += p.stat().st_size
        except OSError:
            pass
    return total


def _pg_sizes(names: List[str]) -> Dict[str, int]:
    out = {}
    for n in names:
        r = run_cmd(["sudo", "-u", "postgres", "psql", "-tAc", f"SELECT pg_database_size('{n.replace(chr(39), '')}')"])
        if r.ok and r.stdout.strip().isdigit():
            out[n] = int(r.stdout.strip())
    return out


def _db_sizes(names: List[str]) -> Dict[str, int]:
    if not names or not shutil.which("mysql"):
        return {}
    in_list = ",".join("'" + n.replace("'", "") + "'" for n in names)
    res = run_cmd(["mysql", "-N", "-B", "-e",
                   f"SELECT table_schema, COALESCE(SUM(data_length+index_length),0) FROM information_schema.tables WHERE table_schema IN ({in_list}) GROUP BY table_schema"])
    out = {}
    if res.ok:
        for line in res.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) == 2 and parts[1].isdigit():
                out[parts[0]] = int(parts[1])
    return out


def site_dir(nginx_available: Path, domain: str, rec: Optional[dict] = None) -> Optional[Path]:
    """The site's own folder. Apps like Moodle point nginx at a subfolder (public/), so the
    folder recorded at install time wins over the nginx root."""
    rec = rec if rec is not None else load_sites().get(domain, {})
    if rec and rec.get("root"):
        return Path(rec["root"])
    return site_root(nginx_available, domain)


def data_dirs(domain: str, rec: Optional[dict]) -> List[str]:
    """Folders outside the site's own that count towards its space: the app's data, its Supabase."""
    from app import supabase
    out = [rec["data_dir"]] if rec and rec.get("data_dir") else []
    stack = supabase.Stack(domain).dir
    return out + ([str(stack)] if stack.is_dir() else [])


def usage(domain: str, root: Optional[Path], db_names: List[str], extra_dirs: Optional[List[str]] = None) -> dict:
    """Disk usage of a site; cached for 2 minutes because du can be slow.
    The key includes the extra data folders, so a result measured before an app
    added its data folder is never served afterwards."""
    key = (domain, tuple(sorted(str(d) for d in (extra_dirs or []))), tuple(sorted(db_names)))
    cached = _du_cache.get(key)
    if cached and time.time() - cached[0] < 120:
        return cached[1]
    files = (_dir_size(root) if root else 0) + sum(_dir_size(Path(d)) for d in (extra_dirs or []))
    mail = _dir_size(Path(f"/var/mail/vhosts/{domain}"))
    dbs = _db_sizes([n for n in db_names if not n.startswith("pg:")])
    dbs.update(_pg_sizes([n[3:] for n in db_names if n.startswith("pg:")]))
    data = {"files": files, "mail": mail, "databases": sum(dbs.values()), "db_detail": dbs,
            "total": files + mail + sum(dbs.values()), "measured_at": datetime.now().strftime("%H:%M:%S")}
    _du_cache[key] = (time.time(), data)
    return data


def add_usage(domain: str, size: int) -> None:
    """Count an uploaded file in the cached result, so a folder of many files is held to the
    space limit without measuring the whole site after each one."""
    for key, (_, data) in list(_du_cache.items()):
        if key[0] == domain:
            data["files"] += size
            data["total"] += size


def forget_usage(domain: str) -> None:
    for key in [k for k in list(_du_cache) if k[0] == domain]:
        _du_cache.pop(key, None)


def _ensure_php() -> None:
    missing = []
    for pkg in PHP_PACKAGES:
        r = run_cmd(["dpkg-query", "-W", "-f=${Status}", pkg])
        if not (r.ok and "install ok installed" in r.stdout):
            missing.append(pkg)
    if missing:
        run_cmd(["apt-get", "update"], timeout=300)
        r = run_cmd(["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "--no-remove", *missing], timeout=1200)
        if not r.ok:
            raise RuntimeError(cmd_error(r, "Instalacja PHP i rozszerzeń"))
        for sock_srv in sorted(Path("/lib/systemd/system").glob("php*-fpm.service")):
            run_cmd(["systemctl", "restart", sock_srv.stem])


def _ensure_mysql(notes: list) -> None:
    if shutil.which("mysql"):
        return
    from app.routers import appstore  # local import: avoids a cycle at startup
    notes += appstore.install("mariadb")
    notes.append("Zainstalowano MariaDB (na serwerze nie było bazy MySQL/MariaDB).")


def _db_base(domain: str, prefix: str) -> str:
    base = re.sub(r"[^a-z0-9]", "_", domain.lower().split(".")[0])[:12] or "site"
    login = prefix.rstrip("_")
    if login and (login.startswith(base) or base.startswith(login)):
        return login[:24]  # the login was made from the domain name — don't repeat it
    return f"{prefix}{base}"[:24]


def _ensure_postgres(notes: list) -> None:
    if shutil.which("psql"):
        return
    from app.routers import appstore
    notes += appstore.install("postgresql")
    notes.append("Zainstalowano PostgreSQL.")


def create_pg_db(domain: str, prefix: str) -> dict:
    name = f"{_db_base(domain, prefix)}_db"
    exists = run_cmd(["sudo", "-u", "postgres", "psql", "-tAc", f"SELECT 1 FROM pg_database WHERE datname='{name}'"])
    if exists.ok and exists.stdout.strip() == "1":
        name = f"{name}_{secrets.token_hex(2)}"
    user, password = name[:32], gen_password()
    r = run_cmd(["sudo", "-u", "postgres", "psql", "-v", "ON_ERROR_STOP=1", "-c", f"CREATE USER {user} WITH PASSWORD '{password}';"])
    if not r.ok:
        raise RuntimeError(cmd_error(r, "Tworzenie użytkownika PostgreSQL"))
    r = run_cmd(["sudo", "-u", "postgres", "psql", "-v", "ON_ERROR_STOP=1", "-c", f"CREATE DATABASE {name} OWNER {user};"])
    if not r.ok:
        raise RuntimeError(cmd_error(r, "Tworzenie bazy PostgreSQL"))
    return {"engine": "postgresql", "host": "localhost", "name": name, "user": user, "password": password}


def _create_db(domain: str, prefix: str, app: str) -> dict:
    base = _db_base(domain, prefix)
    name = f"{base}_{app[:3]}"
    exists = run_cmd(["mysql", "-N", "-B", "-e", f"SHOW DATABASES LIKE '{name}'"])
    if exists.ok and exists.stdout.strip():
        name = f"{name}_{secrets.token_hex(2)}"
    user, password = name[:32], gen_password()
    sql = (f"CREATE DATABASE `{name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci; "
           f"CREATE USER '{user}'@'localhost' IDENTIFIED BY '{password}'; "
           f"GRANT ALL PRIVILEGES ON `{name}`.* TO '{user}'@'localhost'; FLUSH PRIVILEGES;")
    r = run_cmd(["mysql", "-e", sql])
    if not r.ok:
        raise RuntimeError(cmd_error(r, "Tworzenie bazy danych"))
    return {"engine": "mysql", "host": "localhost", "name": name, "user": user, "password": password}


def _download(url: str, dest: Path) -> None:
    r = run_cmd(["curl", "-fsSL", "--retry", "2", "-o", str(dest), url], timeout=900)
    if not r.ok:
        raise RuntimeError(cmd_error(r, f"Pobieranie {url}"))


def _github_asset(repo: str, pattern: str) -> str:
    r = run_cmd(["curl", "-fsSL", "-H", "Accept: application/vnd.github+json", f"https://api.github.com/repos/{repo}/releases/latest"], timeout=60)
    if not r.ok:
        raise RuntimeError(cmd_error(r, f"Sprawdzanie najnowszej wersji {repo}"))
    rel = json.loads(r.stdout)
    rx = re.compile(pattern)
    for a in rel.get("assets", []):
        if rx.search(a.get("name", "")):
            return a["browser_download_url"]
    raise RuntimeError(f"Nie znaleziono paczki instalacyjnej w wydaniu {rel.get('tag_name', '?')} ({repo})")


def _move_contents(src: Path, dst: Path) -> None:
    for item in src.iterdir():
        target = dst / item.name
        if target.exists():
            if target.is_dir():
                shutil.rmtree(target)
            else:
                target.unlink()
        shutil.move(str(item), str(target))


def _wp_config(root: Path, db: dict) -> None:
    sample = (root / "wp-config-sample.php").read_text(encoding="utf-8")
    cfg = (sample.replace("database_name_here", db["name"])
           .replace("username_here", db["user"])
           .replace("password_here", db["password"]))
    salt_chars = string.ascii_letters + string.digits + "!#$%&()*+,-.:;<=>?@[]^_{|}~"
    cfg = re.sub(r"'put your unique phrase here'",
                 lambda _: "'" + "".join(secrets.choice(salt_chars) for _ in range(64)) + "'", cfg)
    cfg = cfg.replace("/* That's all, stop editing!", "define( 'FS_METHOD', 'direct' );\n\n/* That's all, stop editing!", 1)
    (root / "wp-config.php").write_text(cfg, encoding="utf-8")


def _site_files(root: Path) -> List[str]:
    placeholders = {"index.html"}
    return [p.name for p in root.iterdir() if p.name not in placeholders] if root.exists() else []


def _unpack_app(app: str, root: Path, notes: List[str]) -> None:
    with tempfile.TemporaryDirectory(prefix="vps-panel-app-") as tmpd:
        tmp = Path(tmpd)
        unpacked = tmp / "x"
        unpacked.mkdir()
        if app in ("wordpress", "woocommerce"):
            _download("https://pl.wordpress.org/latest-pl_PL.tar.gz", tmp / "wp.tar.gz")
            r = run_cmd(["tar", "-xzf", str(tmp / "wp.tar.gz"), "--strip-components=1", "-C", str(unpacked)], timeout=300)
            if not r.ok:
                raise RuntimeError(cmd_error(r, "Rozpakowywanie WordPressa"))
            if app == "woocommerce":
                _download("https://downloads.wordpress.org/plugin/woocommerce.latest-stable.zip", tmp / "woo.zip")
                r = run_cmd(["unzip", "-q", "-o", str(tmp / "woo.zip"), "-d", str(unpacked / "wp-content" / "plugins")], timeout=300)
                if not r.ok:
                    raise RuntimeError(cmd_error(r, "Rozpakowywanie WooCommerce"))
                notes.append("Po kreatorze WordPressa włącz wtyczkę WooCommerce: Wtyczki → WooCommerce → Włącz.")
        elif app == "matomo":
            from app import moreapps
            moreapps.unpack_matomo(tmp, unpacked, _download, _move_contents)
            notes.append("W kreatorze Matomo dodasz pierwszą stronę do śledzenia; potem wklej wygenerowany kod śledzący na tę stronę.")
        elif app == "joomla":
            _download(_github_asset("joomla/joomla-cms", r"Full_Package\.tar\.gz$"), tmp / "j.tar.gz")
            r = run_cmd(["tar", "-xzf", str(tmp / "j.tar.gz"), "-C", str(unpacked)], timeout=300)
            if not r.ok:
                raise RuntimeError(cmd_error(r, "Rozpakowywanie Joomli"))
        elif app == "prestashop":
            _download(_github_asset("PrestaShop/PrestaShop", r"^prestashop_[\d.]+\.zip$"), tmp / "ps.zip")
            r = run_cmd(["unzip", "-q", "-o", str(tmp / "ps.zip"), "-d", str(unpacked)], timeout=600)
            if not r.ok:
                raise RuntimeError(cmd_error(r, "Rozpakowywanie PrestaShop"))
            notes.append("PrestaShop przy pierwszym wejściu sam rozpakuje resztę plików (ok. minuty), potem uruchomi kreator.")
        elif app == "opencart":
            _download(_github_asset("opencart/opencart", r"^opencart-[\d.]+.*\.zip$"), tmp / "oc.zip")
            raw = tmp / "oc"
            r = run_cmd(["unzip", "-q", "-o", str(tmp / "oc.zip"), "-d", str(raw)], timeout=600)
            if not r.ok:
                raise RuntimeError(cmd_error(r, "Rozpakowywanie OpenCart"))
            upload = next(raw.rglob("upload"), None)
            if not upload or not upload.is_dir():
                raise RuntimeError("Nieoczekiwany układ paczki OpenCart (brak folderu upload)")
            _move_contents(upload, unpacked)
            for cfg in (unpacked / "config-dist.php", unpacked / "admin" / "config-dist.php"):
                if cfg.exists():
                    cfg.rename(cfg.with_name("config.php"))
            notes.append("Po instalacji kreator OpenCart poprosi o usunięcie folderu install — zrób to w Menedżerze plików.")
        else:
            raise RuntimeError(f"Nieznana aplikacja: {app}")

        root.mkdir(parents=True, exist_ok=True)
        (root / "index.html").unlink(missing_ok=True)
        _move_contents(unpacked, root)


# ---------- install ----------
def install(app: str, domain: str, root: Path, prefix: str, admin_email: str = "") -> dict:
    notes: List[str] = []
    app_admin = None
    leftovers = _site_files(root)
    if leftovers:
        raise RuntimeError(f"Folder strony {root} nie jest pusty ({len(leftovers)} plików/folderów, np. {', '.join(leftovers[:3])}). "
                           "Usuń jego zawartość w Menedżerze plików albo wybierz inną domenę.")
    if APPS[app].get("db", True):
        _ensure_php()
        _ensure_mysql(notes)
        db = _create_db(domain, prefix, app)
    else:
        db = None

    if app == "n8n":
        from app import moreapps
        from app.routers import domains
        app_admin = moreapps.install_n8n(domain, root, notes, domains.NGINX_AVAILABLE / domain)
    elif app in ("nextcloud", "mediawiki"):
        from app import moreapps
        from app.routers import appstore, domains
        installer = moreapps.install_nextcloud if app == "nextcloud" else moreapps.install_mediawiki
        app_admin = installer(domain, root, db, admin_email, notes, domains.NGINX_AVAILABLE / domain, appstore._php_sock())
    elif app == "moodle":
        from app import moodle
        from app.routers import appstore, domains
        app_admin = moodle.install(domain, root, db, admin_email or f"admin@{domain}", notes,
                                   domains.NGINX_AVAILABLE / domain, appstore._php_sock())
    else:
        _unpack_app(app, root, notes)
        if app == "matomo":
            from app import moreapps
            from app.routers import appstore, domains
            moreapps.secure_matomo(domains.NGINX_AVAILABLE / domain, appstore._php_sock())

    if app in ("wordpress", "woocommerce"):
        _wp_config(root, db)
        wizard = "Otwórz stronę i dokończ kreator: tytuł strony oraz login i hasło administratora WordPressa."
    elif app == "n8n":
        wizard = "n8n działa. Otwórz stronę i od razu utwórz konto właściciela (e-mail i hasło) — kto pierwszy wejdzie, ten zostaje administratorem."
    elif app == "nextcloud":
        wizard = "Nextcloud jest gotowy. Zaloguj się jako administrator danymi poniżej i dodaj konta użytkowników."
    elif app == "mediawiki":
        wizard = f"MediaWiki {app_admin.get('version', '')} jest gotowa. Zaloguj się jako administrator danymi poniżej."
    elif app == "moodle":
        wizard = f"Moodle {app_admin.get('version', '')} jest gotowy. Zaloguj się jako administrator danymi poniżej i dodaj pierwszy kurs."
    else:
        wizard = "Otwórz stronę i przejdź kreator instalacji — w kroku z bazą danych wpisz dane z tej karty."

    r = run_cmd(["chown", "-R", "www-data:www-data", str(root)], timeout=900)
    if not r.ok:
        notes.append("Nie udało się ustawić właściciela plików: " + cmd_error(r)[:200])
    forget_usage(domain)
    record = {
        "app": app, "app_name": APPS[app]["name"], "installed_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "root": str(root), "db": db, "wizard": wizard, "notes": notes,
    }
    if app_admin:
        for extra in ("data_dir", "cron_file", "version", "compose_file", "port"):
            if extra in app_admin:
                record[extra] = app_admin.pop(extra)
        if not app_admin.get("password"):
            app_admin.pop("password", None)
        record["app_admin"] = app_admin
    _save_site(domain, record)
    forget_usage(domain)  # again: a status poll during the install may have cached usage without the data folder
    return record


APP_FIELDS = ("app", "app_name", "installed_at", "db", "wizard", "notes", "app_admin",
              "data_dir", "cron_file", "version", "compose_file", "port")
SYSTEM_DIRS = {"/", "/var", "/var/www", "/home", "/opt", "/opt/stacks", "/srv", "/etc", "/usr", "/root", "/tmp"}
NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")


def _drop_db(db: dict) -> str:
    name, user = db.get("name", ""), db.get("user", "")
    if not NAME_RE.match(name) or (user and not NAME_RE.match(user)):
        return f"Pominięto bazę {name}: nietypowa nazwa"
    if db.get("engine") == "postgresql":
        r = run_cmd(["sudo", "-u", "postgres", "psql", "-v", "ON_ERROR_STOP=1", "-c", f"DROP DATABASE IF EXISTS {name};"])
        if r.ok and user:
            r = run_cmd(["sudo", "-u", "postgres", "psql", "-v", "ON_ERROR_STOP=1", "-c", f"DROP USER IF EXISTS {user};"])
    else:
        sql = f"DROP DATABASE IF EXISTS `{name}`;" + (f" DROP USER IF EXISTS '{user}'@'localhost';" if user else "")
        r = run_cmd(["mysql", "-e", sql])
    return f"Usunięto bazę {name}" if r.ok else "Nie udało się usunąć bazy: " + cmd_error(r)[:300]


def remove_app(domain: str, nginx_available: Path) -> List[str]:
    """Take the app off a site: stop its container and cron job, delete its files, data
    folder and database, and turn the site back into an empty PHP site. The domain,
    its certificate, FTP account and limits stay."""
    rec = load_sites().get(domain) or {}
    if not rec.get("app"):
        raise RuntimeError("Na tej stronie nie ma aplikacji z panelu")
    notes: List[str] = []
    root = Path(rec.get("root") or "")
    if rec.get("compose_file") and Path(rec["compose_file"]).exists():
        r = run_cmd(["docker", "compose", "-f", rec["compose_file"], "down", "--volumes"], timeout=300)
        notes.append("Zatrzymano kontener" if r.ok else "Nie udało się zatrzymać kontenera: " + cmd_error(r)[:200])
    if rec.get("cron_file"):
        Path(rec["cron_file"]).unlink(missing_ok=True)
    data = Path(rec["data_dir"]) if rec.get("data_dir") else None
    # only the app's own folder: named after the domain, next to the site folder or in /opt/stacks
    if data and data.is_absolute() and domain in data.name and str(data) not in SYSTEM_DIRS \
            and (data.parent == root.parent or data.parent == Path("/opt/stacks")):
        shutil.rmtree(data, ignore_errors=True)
        notes.append(f"Usunięto folder danych {data}")
    if root.is_absolute() and len(root.parts) >= 3 and str(root) not in SYSTEM_DIRS and root.is_dir():
        for child in root.iterdir():
            if child.is_dir() and not child.is_symlink():
                shutil.rmtree(child, ignore_errors=True)
            else:
                child.unlink(missing_ok=True)
        notes.append(f"Wyczyszczono folder strony {root}")
    if rec.get("db"):
        notes.append(_drop_db(rec["db"]))
    if root.is_absolute() and len(root.parts) >= 3:
        # n8n, Nextcloud, Moodle... have their own nginx setup: back to a plain PHP site
        from app.routers import domains
        try:
            domains.add_domain(domains.DomainCreate(domain=domain, runtime="php", root_path=str(root)))
        except Exception as e:  # noqa: BLE001
            notes.append(f"Nie udało się odtworzyć konfiguracji nginx: {getattr(e, 'detail', e)}")
    with _sites_lock:
        sites = load_sites()
        site = sites.get(domain, {})
        for k in APP_FIELDS:
            site.pop(k, None)
        if site:
            sites[domain] = site
        else:
            sites.pop(domain, None)
        _write_private(SITES_FILE, json.dumps(sites, indent=2, ensure_ascii=False))
    with _lock:
        _jobs.pop(domain, None)
    forget_usage(domain)
    return notes


def _run(app: str, domain: str, root: Path, prefix: str, admin_email: str = "") -> None:
    try:
        rec = install(app, domain, root, prefix, admin_email)
        state = {"state": "done", "app": app, "error": "", "record": rec}
    except Exception as e:  # noqa: BLE001 — shown to the user in full
        state = {"state": "error", "app": app, "error": str(e)}
    with _lock:
        _jobs[domain] = state


def start(app: str, domain: str, root: Path, prefix: str, admin_email: str = "") -> bool:
    with _lock:
        if _jobs.get(domain, {}).get("state") == "running":
            return False
        _jobs[domain] = {"state": "running", "app": app, "started": datetime.now().strftime("%H:%M:%S")}
    threading.Thread(target=_run, args=(app, domain, root, prefix, admin_email), name=f"siteapp-{domain}", daemon=True).start()
    return True


def job(domain: str) -> dict:
    return dict(_jobs.get(domain, {}))
