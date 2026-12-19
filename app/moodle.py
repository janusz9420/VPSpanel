"""Moodle installer (used by siteapps).

Moodle keeps uploaded course files in a separate data folder that must not be
reachable from the web, needs a CLI install, max_input_vars >= 5000, a cron job
every minute and nginx rules for "slash arguments" (/file.php/1/x.pdf).
Since Moodle 5.1 the web root is the public/ subfolder.
"""
import re
import secrets
import string
from pathlib import Path
from typing import List, Optional, Tuple

from app.system import cmd_error, run_cmd

REPO = "https://github.com/moodle/moodle"


def _php_version() -> Tuple[int, int]:
    r = run_cmd(["php", "-r", "echo PHP_MAJOR_VERSION.'.'.PHP_MINOR_VERSION;"])
    m = re.match(r"(\d+)\.(\d+)", r.stdout or "")
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def pick_version(tags_output: str, php: Tuple[int, int]) -> Optional[str]:
    """Newest stable tag (vX.Y.Z) that runs on this PHP: Moodle 5.x needs PHP 8.2+, 4.5 LTS runs on 8.1."""
    versions = []
    for line in tags_output.splitlines():
        m = re.search(r"refs/tags/v(\d+)\.(\d+)\.(\d+)$", line.strip())
        if m:
            versions.append(tuple(int(x) for x in m.groups()))
    if php < (8, 2):
        versions = [v for v in versions if v[:2] <= (4, 5)]
    if php < (8, 1):
        return None
    return "v%d.%d.%d" % max(versions) if versions else None


def _admin_password() -> str:
    # Moodle's default policy: 8+ chars, upper, lower, digit and a symbol
    chars = [secrets.choice(string.ascii_uppercase), secrets.choice(string.ascii_lowercase),
             secrets.choice(string.digits), secrets.choice("#%*-_")]
    chars += [secrets.choice(string.ascii_letters + string.digits) for _ in range(12)]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def nginx_config(conf_text: str, web_root: Path, php_sock: str, router: bool) -> str:
    text = re.sub(r"^(\s*)root\s+[^;]+;", lambda m: f"{m.group(1)}root {web_root};", conf_text, flags=re.M)
    fallback = "/r.php" if router else "=404"
    rules = f"""    location / {{
        try_files $uri $uri/ {fallback};
    }}

    location ~ [^/]\\.php(/|$) {{
        fastcgi_split_path_info ^(.+\\.php)(/.+)$;
        include snippets/fastcgi-php.conf;
        fastcgi_param PATH_INFO $fastcgi_path_info;
        fastcgi_pass unix:{php_sock};
        fastcgi_read_timeout 600s;
    }}

    location ~ (/vendor/|/node_modules/|composer\\.json|/readme|/README|readme\\.txt|/upgrade\\.txt|db/install\\.xml|/fixtures/|/behat/|phpunit\\.xml|\\.lock|environment\\.xml) {{
        deny all;
        return 404;
    }}"""
    text = re.sub(r"    location / \{\n\s*try_files \$uri \$uri/ /index\.php\?\$args;\n\s*\}\n\n\s*location ~ \\\.php\$ \{\n\s*include snippets/fastcgi-php\.conf;\n\s*fastcgi_pass [^;]+;\n\s*\}",
                  lambda _: rules, text, count=1)
    if "fastcgi_split_path_info" not in text:
        raise RuntimeError("Nie udało się przerobić konfiguracji nginx tej strony pod Moodle (nietypowy plik konfiguracji)")
    return text


def _php_settings() -> None:
    """Moodle refuses to install with max_input_vars below 5000."""
    for confd in list(Path("/etc/php").glob("*/fpm/conf.d")) + list(Path("/etc/php").glob("*/cli/conf.d")):
        (confd / "99-vps-panel-moodle.ini").write_text("max_input_vars = 5000\n", encoding="utf-8")
    for svc in sorted(Path("/lib/systemd/system").glob("php*-fpm.service")):
        run_cmd(["systemctl", "restart", svc.stem])


def install(domain: str, root: Path, db: dict, admin_email: str, notes: List[str], nginx_conf: Path, php_sock: str) -> dict:
    from app.routers import appstore  # local import: avoids an import cycle

    appstore._apt(["php-soap", "php-xml", "php-intl", "php-gd", "php-zip", "php-curl", "php-mbstring", "php-mysql", "git"])
    _php_settings()

    php = _php_version()
    tags = run_cmd(["git", "ls-remote", "--tags", REPO, "v*"], timeout=120)
    if not tags.ok:
        raise RuntimeError(cmd_error(tags, "Sprawdzanie wersji Moodle"))
    version = pick_version(tags.stdout, php)
    if not version:
        raise RuntimeError(f"Moodle wymaga PHP 8.1 lub nowszego, a na serwerze jest PHP {php[0]}.{php[1]}.")
    if php < (8, 2):
        notes.append(f"Zainstalowano Moodle {version[1:]} (LTS), bo serwer ma PHP {php[0]}.{php[1]} — nowsze wersje wymagają PHP 8.2.")

    root.mkdir(parents=True, exist_ok=True)
    (root / "index.html").unlink(missing_ok=True)
    r = run_cmd(["bash", "-c", f"curl -fsSL {REPO}/archive/refs/tags/{version}.tar.gz | tar -xz --strip-components=1 -C '{root}'"], timeout=1800)
    if not r.ok:
        raise RuntimeError(cmd_error(r, f"Pobieranie Moodle {version}"))

    # the data folder lives next to the site folder, never inside the web root
    data_dir = root.parent / f"moodledata-{domain}"
    data_dir.mkdir(parents=True, exist_ok=True)
    run_cmd(["chown", "-R", "www-data:www-data", str(root), str(data_dir)], timeout=900)
    run_cmd(["chmod", "0770", str(data_dir)])

    ssl = "ssl_certificate" in nginx_conf.read_text(encoding="utf-8")
    wwwroot = f"{'https' if ssl else 'http'}://{domain}"
    mysql_ver = run_cmd(["mysql", "--version"]).stdout
    dbtype = "mariadb" if "MariaDB" in mysql_ver else "mysqli"
    admin_pass = _admin_password()
    r = run_cmd(["sudo", "-u", "www-data", "php", str(root / "admin" / "cli" / "install.php"),
                 "--non-interactive", "--agree-license", "--lang=en",
                 f"--wwwroot={wwwroot}", f"--dataroot={data_dir}", f"--dbtype={dbtype}", "--dbhost=localhost",
                 f"--dbname={db['name']}", f"--dbuser={db['user']}", f"--dbpass={db['password']}",
                 f"--fullname=Platforma kursów {domain}", f"--shortname={domain.split('.')[0][:20]}",
                 "--adminuser=admin", f"--adminpass={admin_pass}", f"--adminemail={admin_email}"],
                timeout=3600)
    if not r.ok:
        raise RuntimeError(cmd_error(r, "Instalacja Moodle (admin/cli/install.php)"))

    public = root / "public"
    web_root = public if (public / "index.php").exists() else root
    nginx_conf.write_text(nginx_config(nginx_conf.read_text(encoding="utf-8"), web_root, php_sock,
                                       router=(web_root / "r.php").exists()), encoding="utf-8")
    t = run_cmd(["nginx", "-t"])
    if not t.ok:
        raise RuntimeError(cmd_error(t, "Konfiguracja nginx dla Moodle"))
    run_cmd(["systemctl", "reload", "nginx"])

    cron_file = Path("/etc/cron.d") / ("vps-panel-moodle-" + re.sub(r"[^a-z0-9]", "_", domain))
    cron_file.write_text(f"* * * * * www-data /usr/bin/php {root}/admin/cli/cron.php >/dev/null 2>&1\n", encoding="utf-8")
    notes.append("Zadanie cron Moodle uruchamia się co minutę (wysyłka powiadomień, kopie kursów, czyszczenie).")
    notes.append("Język polski: zaloguj się jako admin → Site administration → Language → Language packs → Polski → Install.")
    return {"url": f"{wwwroot}/login/index.php", "user": "admin", "password": admin_pass,
            "data_dir": str(data_dir), "cron_file": str(cron_file), "version": version[1:]}
