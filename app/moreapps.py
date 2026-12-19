"""Installers for Matomo, MediaWiki and Nextcloud (used by siteapps).

Shared helper: swap the generic PHP location blocks that add_domain writes for
the app's own nginx rules (and point root elsewhere when needed).
"""
import re
import secrets
import string
from pathlib import Path
from typing import List, Optional, Tuple

from app.system import cmd_error, run_cmd

GENERIC_PHP_BLOCKS = re.compile(
    r"    location / \{\n\s*try_files \$uri \$uri/ /index\.php\?\$args;\n\s*\}\n\n"
    r"\s*location ~ \\\.php\$ \{\n\s*include snippets/fastcgi-php\.conf;\n\s*fastcgi_pass [^;]+;\n\s*\}")


def swap_nginx_rules(nginx_conf: Path, rules: str, app_name: str, root: Optional[Path] = None) -> None:
    text = nginx_conf.read_text(encoding="utf-8")
    if root is not None:
        text = re.sub(r"^(\s*)root\s+[^;]+;", lambda m: f"{m.group(1)}root {root};", text, flags=re.M)
    new, n = GENERIC_PHP_BLOCKS.subn(lambda _: rules, text, count=1)
    if not n:
        raise RuntimeError(f"Nie udało się przerobić konfiguracji nginx tej strony pod {app_name} (nietypowy plik konfiguracji)")
    nginx_conf.write_text(new, encoding="utf-8")
    t = run_cmd(["nginx", "-t"])
    if not t.ok:
        nginx_conf.write_text(text, encoding="utf-8")
        raise RuntimeError(cmd_error(t, f"Konfiguracja nginx dla {app_name}"))
    run_cmd(["systemctl", "reload", "nginx"])


def _password(n: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits
    while True:
        p = "".join(secrets.choice(alphabet) for _ in range(n))
        if any(c.isdigit() for c in p) and any(c.isupper() for c in p) and any(c.islower() for c in p):
            return p


def _sh(cmd: str, label: str, timeout: int = 1800) -> str:
    r = run_cmd(["bash", "-c", cmd], timeout=timeout)
    if not r.ok:
        raise RuntimeError(cmd_error(r, label))
    return r.stdout


def _php_version() -> Tuple[int, int]:
    r = run_cmd(["php", "-r", "echo PHP_MAJOR_VERSION.'.'.PHP_MINOR_VERSION;"])
    m = re.match(r"(\d+)\.(\d+)", r.stdout or "")
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def _scheme(nginx_conf: Path) -> str:
    return "https" if "ssl_certificate" in nginx_conf.read_text(encoding="utf-8") else "http"


# ---------- Matomo (web installer, like Joomla) ----------
MATOMO_RULES = """    location / {
        try_files $uri $uri/ =404;
    }

    location ~ ^/(index|matomo|piwik|js/index|plugins/HeatmapSessionRecording/configs)\\.php$ {
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:%(sock)s;
        fastcgi_read_timeout 300s;
    }

    location ~* ^.+\\.php$ {
        deny all;
        return 403;
    }

    location ~ ^/(config|tmp|core|lang|vendor)/ {
        deny all;
        return 403;
    }

    location ~ /\\.ht {
        deny all;
    }"""


def unpack_matomo(tmp: Path, unpacked: Path, download, move_contents) -> None:
    download("https://builds.matomo.org/matomo-latest.zip", tmp / "matomo.zip")
    raw = tmp / "m"
    r = run_cmd(["unzip", "-q", "-o", str(tmp / "matomo.zip"), "-d", str(raw)], timeout=600)
    if not r.ok:
        raise RuntimeError(cmd_error(r, "Rozpakowywanie Matomo"))
    src = raw / "matomo"
    if not src.is_dir():
        raise RuntimeError("Nieoczekiwany układ paczki Matomo (brak folderu matomo)")
    move_contents(src, unpacked)


def secure_matomo(nginx_conf: Path, php_sock: str) -> None:
    swap_nginx_rules(nginx_conf, MATOMO_RULES % {"sock": php_sock}, "Matomo")


# ---------- MediaWiki (CLI installer) ----------
def pick_mediawiki(tags_output: str) -> Optional[str]:
    versions = []
    for line in tags_output.splitlines():
        m = re.search(r"refs/tags/(\d+)\.(\d+)\.(\d+)$", line.strip())
        if m:
            versions.append(tuple(int(x) for x in m.groups()))
    return "%d.%d.%d" % max(versions) if versions else None


def install_mediawiki(domain: str, root: Path, db: dict, admin_email: str, notes: List[str], nginx_conf: Path, php_sock: str) -> dict:
    from app.routers import appstore
    appstore._apt(["php-intl", "php-mbstring", "php-xml", "php-mysql", "php-gd", "php-curl", "php-apcu", "git"])
    tags = run_cmd(["git", "ls-remote", "--tags", "https://github.com/wikimedia/mediawiki", "1.*"], timeout=120)
    if not tags.ok:
        raise RuntimeError(cmd_error(tags, "Sprawdzanie wersji MediaWiki"))
    version = pick_mediawiki(tags.stdout)
    if not version:
        raise RuntimeError("Nie znaleziono stabilnej wersji MediaWiki")
    major = ".".join(version.split(".")[:2])
    root.mkdir(parents=True, exist_ok=True)
    (root / "index.html").unlink(missing_ok=True)
    _sh(f"curl -fsSL https://releases.wikimedia.org/mediawiki/{major}/mediawiki-{version}.tar.gz | tar -xz --strip-components=1 -C '{root}'",
        f"Pobieranie MediaWiki {version}", timeout=1800)

    admin_pass = _password(16)
    server = f"{_scheme(nginx_conf)}://{domain}"
    runner = ["maintenance/run.php", "install"] if (root / "maintenance" / "run.php").exists() else ["maintenance/install.php"]
    r = run_cmd(["php", *[str(root / runner[0])], *runner[1:],
                 "--dbtype=mysql", "--dbserver=localhost", f"--dbname={db['name']}", f"--dbuser={db['user']}",
                 f"--dbpass={db['password']}", f"--server={server}", "--scriptpath=", "--lang=pl",
                 f"--pass={admin_pass}", f"--confpath={root}", f"Wiki {domain}", "Admin"], timeout=1800)
    if not r.ok:
        raise RuntimeError(cmd_error(r, "Instalacja MediaWiki (install.php)"))
    if admin_email:
        ls = root / "LocalSettings.php"
        if ls.exists():
            ls.write_text(ls.read_text(encoding="utf-8") + f'\n$wgEmergencyContact = "{admin_email}";\n$wgPasswordSender = "{admin_email}";\n', encoding="utf-8")

    rules = f"""    location / {{
        try_files $uri $uri/ /index.php?$args;
    }}

    location ~ \\.php$ {{
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:{php_sock};
    }}

    location ~ ^/(cache|includes|maintenance|languages|serialized|tests|vendor|mw-config)/ {{
        deny all;
        return 403;
    }}

    location = /LocalSettings.php {{
        deny all;
    }}

    location ^~ /images/ {{
        location ~ \\.php$ {{ deny all; }}
    }}"""
    swap_nginx_rules(nginx_conf, rules, "MediaWiki")
    notes.append("Nowe konta na wiki może zakładać każdy odwiedzający. Żeby to wyłączyć, dopisz w LocalSettings.php: $wgGroupPermissions['*']['createaccount'] = false;")
    return {"url": f"{server}/index.php?title=Specjalna:Zaloguj", "user": "Admin", "password": admin_pass, "version": version}


# ---------- Nextcloud (CLI installer, data outside the web root) ----------
def install_nextcloud(domain: str, root: Path, db: dict, admin_email: str, notes: List[str], nginx_conf: Path, php_sock: str) -> dict:
    from app.routers import appstore
    appstore._apt(["php-zip", "php-xml", "php-mbstring", "php-gd", "php-curl", "php-intl", "php-bcmath", "php-gmp",
                   "php-mysql", "php-apcu", "php-imagick", "bzip2"])
    php = _php_version()
    if php < (8, 1):
        raise RuntimeError(f"Nextcloud wymaga PHP 8.1 lub nowszego, a na serwerze jest PHP {php[0]}.{php[1]}.")
    archive = "latest.tar.bz2" if php >= (8, 2) else "latest-31.tar.bz2"
    if php < (8, 2):
        notes.append(f"Zainstalowano Nextcloud 31, bo serwer ma PHP {php[0]}.{php[1]} — nowsze wersje wymagają PHP 8.2.")
    for confd in list(Path("/etc/php").glob("*/fpm/conf.d")) + list(Path("/etc/php").glob("*/cli/conf.d")):
        (confd / "99-vps-panel-nextcloud.ini").write_text(
            "memory_limit = 512M\nupload_max_filesize = 512M\npost_max_size = 512M\nopcache.interned_strings_buffer = 16\napc.enable_cli = 1\n",
            encoding="utf-8")
    for svc in sorted(Path("/lib/systemd/system").glob("php*-fpm.service")):
        run_cmd(["systemctl", "restart", svc.stem])

    root.mkdir(parents=True, exist_ok=True)
    (root / "index.html").unlink(missing_ok=True)
    _sh(f"curl -fsSL https://download.nextcloud.com/server/releases/{archive} | tar -xj --strip-components=1 -C '{root}'",
        "Pobieranie Nextcloud", timeout=1800)
    data_dir = root.parent / f"nextcloud-data-{domain}"
    data_dir.mkdir(parents=True, exist_ok=True)
    run_cmd(["chown", "-R", "www-data:www-data", str(root), str(data_dir)], timeout=900)
    run_cmd(["chmod", "0770", str(data_dir)])

    admin_pass = _password(20)
    occ = ["sudo", "-u", "www-data", "php", str(root / "occ")]
    r = run_cmd([*occ, "maintenance:install", "--database=mysql", "--database-host=localhost",
                 f"--database-name={db['name']}", f"--database-user={db['user']}", f"--database-pass={db['password']}",
                 "--admin-user=admin", f"--admin-pass={admin_pass}", f"--data-dir={data_dir}"], timeout=1800)
    if not r.ok:
        raise RuntimeError(cmd_error(r, "Instalacja Nextcloud (occ maintenance:install)"))
    url = f"{_scheme(nginx_conf)}://{domain}"
    for args in (["config:system:set", "trusted_domains", "1", f"--value={domain}"],
                 ["config:system:set", "overwrite.cli.url", f"--value={url}"],
                 ["config:system:set", "default_language", "--value=pl"],
                 ["config:system:set", "default_locale", "--value=pl_PL"],
                 ["config:system:set", "default_phone_region", "--value=PL"],
                 ["config:system:set", "memcache.local", "--value=\\OC\\Memcache\\APCu"],
                 ["background:cron"]):
        run_cmd([*occ, *args], timeout=120)
    if admin_email:
        run_cmd([*occ, "user:setting", "admin", "settings", "email", admin_email], timeout=60)

    rules = f"""    client_max_body_size 512M;
    fastcgi_buffers 64 4K;

    location = /.well-known/carddav {{ return 301 /remote.php/dav/; }}
    location = /.well-known/caldav  {{ return 301 /remote.php/dav/; }}
    location ^~ /.well-known {{ return 301 /index.php$request_uri; }}

    location ~ ^/(?:build|tests|config|lib|3rdparty|templates|data)(?:$|/) {{ return 404; }}
    location ~ ^/(?:\\.|autotest|occ|issue|indie|db_|console) {{ return 404; }}

    location ~ \\.php(?:$|/) {{
        rewrite ^/(?!index|remote|public|cron|core\\/ajax\\/update|status|ocs\\/v[12]|updater\\/.+|ocs-provider\\/.+|.+\\/richdocumentscode(_arm64)?\\/proxy) /index.php$request_uri;
        fastcgi_split_path_info ^(.+?\\.php)(/.*)$;
        set $path_info $fastcgi_path_info;
        try_files $fastcgi_script_name =404;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_param PATH_INFO $path_info;
        fastcgi_param HTTPS {'on' if url.startswith('https') else 'off'};
        fastcgi_param modHeadersAvailable true;
        fastcgi_param front_controller_active true;
        fastcgi_pass unix:{php_sock};
        fastcgi_intercept_errors on;
        fastcgi_request_buffering off;
        fastcgi_read_timeout 600s;
    }}

    location ~ \\.(?:css|js|mjs|svg|gif|ico|jpg|png|webp|wasm|tflite|map|ogg|flac)$ {{
        try_files $uri /index.php$request_uri;
        expires 6M;
        access_log off;
    }}

    location ~ \\.woff2?$ {{
        try_files $uri /index.php$request_uri;
        expires 7d;
    }}

    location /remote {{ return 301 /remote.php$request_uri; }}

    location / {{
        try_files $uri $uri/ /index.php$request_uri;
    }}"""
    swap_nginx_rules(nginx_conf, rules, "Nextcloud")

    cron_file = Path("/etc/cron.d") / ("vps-panel-nextcloud-" + re.sub(r"[^a-z0-9]", "_", domain))
    cron_file.write_text(f"*/5 * * * * www-data /usr/bin/php -f {root}/cron.php >/dev/null 2>&1\n", encoding="utf-8")
    notes.append("Pliki użytkowników Nextcloud są trzymane poza folderem strony i wliczają się do limitu dysku.")
    notes.append("Aplikacje na telefon i komputer: nextcloud.com/install — przy logowaniu podaj adres strony.")
    return {"url": url, "user": "admin", "password": admin_pass, "data_dir": str(data_dir), "cron_file": str(cron_file)}


# ---------- n8n (automations, Docker container behind nginx) ----------
N8N_BASE_PORT = 5678
STACKS_DIR = Path("/opt/stacks")  # same place as the stacks deployed in the Docker tab


def _free_port(start: int) -> int:
    import socket as _s
    used = set()
    r = run_cmd(["ss", "-ltnH"])
    for line in (r.stdout or "").splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[3].rsplit(":", 1)[-1].isdigit():
            used.add(int(parts[3].rsplit(":", 1)[-1]))
    port = start
    while port in used:
        port += 1
    return port


def n8n_compose(domain: str, port: int, scheme: str, key: str) -> str:
    secure = "true" if scheme == "https" else "false"
    return f"""# managed by VPS Panel — n8n for {domain}
services:
  n8n:
    image: docker.n8n.io/n8nio/n8n:latest
    restart: unless-stopped
    ports:
      - "127.0.0.1:{port}:5678"
    environment:
      - N8N_HOST={domain}
      - N8N_PORT=5678
      - N8N_PROTOCOL={scheme}
      - N8N_PROXY_HOPS=1
      - WEBHOOK_URL={scheme}://{domain}/
      - N8N_EDITOR_BASE_URL={scheme}://{domain}/
      - N8N_SECURE_COOKIE={secure}
      - N8N_ENCRYPTION_KEY={key}
      - N8N_DEFAULT_LOCALE=pl
      - GENERIC_TIMEZONE=Europe/Warsaw
      - TZ=Europe/Warsaw
      - N8N_DIAGNOSTICS_ENABLED=false
      - N8N_RUNNERS_ENABLED=true
    volumes:
      - ./data:/home/node/.n8n
"""


def install_n8n(domain: str, root: Path, notes: List[str], nginx_conf: Path) -> dict:
    from app.routers import appstore
    if not appstore.is_installed("docker"):
        notes += appstore.install("docker")
        notes.append("Zainstalowano Docker + Compose.")
    stack = STACKS_DIR / f"n8n-{domain}"
    (stack / "data").mkdir(parents=True, exist_ok=True)
    run_cmd(["chown", "-R", "1000:1000", str(stack / "data")])  # the container runs as user "node" (uid 1000)
    port = _free_port(N8N_BASE_PORT)
    scheme = _scheme(nginx_conf)
    compose = stack / "docker-compose.yml"
    compose.write_text(n8n_compose(domain, port, scheme, secrets.token_hex(24)), encoding="utf-8")
    r = run_cmd(["docker", "compose", "-f", str(compose), "up", "-d"], timeout=1800)
    if not r.ok:
        raise RuntimeError(cmd_error(r, "Uruchamianie n8n (docker compose up)"))
    ok = run_cmd(["bash", "-c", f"for i in $(seq 1 60); do curl -fs http://127.0.0.1:{port}/healthz >/dev/null && exit 0; sleep 2; done; exit 1"], timeout=200)
    if not ok.ok:
        notes.append(f"n8n jeszcze się uruchamia — jeśli strona nie działa za kilka minut, sprawdź: docker compose -f {compose} logs")

    rules = f"""    client_max_body_size 64M;

    location / {{
        proxy_pass http://127.0.0.1:{port};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_buffering off;
        proxy_read_timeout 3600s;
    }}"""
    swap_nginx_rules(nginx_conf, rules, "n8n")
    for leftover in root.iterdir() if root.exists() else []:
        if leftover.name == "index.html":
            leftover.unlink()
    notes.append("Ważne: wejdź na stronę od razu i utwórz konto właściciela — pierwsza osoba, która otworzy n8n, zostaje jego administratorem.")
    notes.append("n8n działa w Dockerze, tylko lokalnie (port nie jest otwarty na świat), ruch przechodzi przez nginx z SSL.")
    return {"url": f"{scheme}://{domain}/", "user": "(tworzysz przy pierwszym wejściu)", "password": "",
            "data_dir": str(stack), "compose_file": str(compose), "port": port}
