"""Magento Open Source installer (used by siteapps).

Magento needs much more than the other apps: 4 GB RAM, OpenSearch, Composer,
a command-line setup and an nginx config whose root is the pub/ folder.
Code comes from Mage-OS (repo.mage-os.org): the community distribution of
Magento Open Source that installs with Composer without Adobe access keys.
"""
import re
import secrets
import string
from pathlib import Path
from typing import List

from app.system import cmd_error, run_cmd

MIN_RAM_KB = 3_500_000
REPO = "https://repo.mage-os.org/"
PROJECT = "mage-os/project-community-edition"


def _ram_kb() -> int:
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1])
    except OSError:
        pass
    return 0


def check_requirements() -> None:
    ram = _ram_kb()
    if ram and ram < MIN_RAM_KB:
        raise RuntimeError(f"Magento potrzebuje co najmniej 4 GB RAM, a ten serwer ma {ram // 1024} MB. "
                           "Wybierz lżejszy sklep (WooCommerce, PrestaShop, OpenCart) albo powiększ serwer.")


def _admin_password() -> str:
    # Magento requires letters and digits, at least 7 characters
    alphabet = string.ascii_letters + string.digits
    while True:
        p = "".join(secrets.choice(alphabet) for _ in range(16))
        if any(c.isdigit() for c in p) and any(c.isalpha() for c in p):
            return p


def _sh(cmd: str, label: str, timeout: int = 1800, cwd: str = "") -> str:
    full = f"cd '{cwd}' && {cmd}" if cwd else cmd
    r = run_cmd(["bash", "-c", full], timeout=timeout)
    if not r.ok:
        raise RuntimeError(cmd_error(r, label))
    return r.stdout


def nginx_config(conf_text: str, root: Path, php_sock: str) -> str:
    """Point the site at <root>/pub and replace the PHP location blocks with Magento's rules."""
    text = re.sub(r"^(\s*)root\s+[^;]+;", lambda m: f"{m.group(1)}root {root}/pub;", conf_text, flags=re.M)
    magento_rules = f"""    location / {{
        try_files $uri $uri/ /index.php$is_args$args;
    }}

    location /static/ {{
        expires max;
        location ~ ^/static/version\\d*/ {{
            rewrite ^/static/version\\d*/(.*)$ /static/$1 last;
        }}
        if (!-f $request_filename) {{
            rewrite ^/static/?(.*)$ /static.php?resource=$1 last;
        }}
    }}

    location /media/ {{
        try_files $uri $uri/ /get.php$is_args$args;
    }}

    location ~ ^/(index|get|static|errors/report|errors/404|errors/503|health_check)\\.php$ {{
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:{php_sock};
        fastcgi_buffers 16 16k;
        fastcgi_buffer_size 32k;
        fastcgi_read_timeout 600s;
    }}

    location ~* (\\.php$|\\.phtml$|\\.htaccess$|\\.git) {{
        deny all;
    }}"""
    text = re.sub(r"    location / \{\n\s*try_files \$uri \$uri/ /index\.php\?\$args;\n\s*\}\n\n\s*location ~ \\\.php\$ \{\n\s*include snippets/fastcgi-php\.conf;\n\s*fastcgi_pass [^;]+;\n\s*\}",
                  lambda _: magento_rules, text, count=1)
    if "static.php" not in text:
        raise RuntimeError("Nie udało się przerobić konfiguracji nginx tej strony pod Magento (nietypowy plik konfiguracji)")
    return text


def install(domain: str, root: Path, db: dict, admin_email: str, notes: List[str], nginx_conf: Path, php_sock: str) -> dict:
    from app.routers import appstore  # local import: avoids an import cycle

    check_requirements()
    for comp in ("composer", "opensearch"):
        if not appstore.is_installed(comp):
            notes += appstore.install(comp)
            notes.append(f"Zainstalowano {appstore.COMPONENTS[comp]['name']}.")
    appstore._apt(["php-soap", "php-xml", "php-bcmath", "php-intl", "php-gd", "php-zip", "php-curl", "php-mbstring", "php-mysql"])

    root.mkdir(parents=True, exist_ok=True)
    (root / "index.html").unlink(missing_ok=True)
    env = "COMPOSER_ALLOW_SUPERUSER=1 COMPOSER_HOME=/root/.config/composer COMPOSER_MEMORY_LIMIT=-1"
    _sh(f"{env} composer create-project --no-interaction --no-progress --repository-url={REPO} {PROJECT} .",
        "Pobieranie Magento (composer)", timeout=3600, cwd=str(root))

    admin_user = "admin"
    admin_pass = _admin_password()
    backend = "admin_" + secrets.token_hex(3)
    ssl = "ssl_certificate" in nginx_conf.read_text(encoding="utf-8")
    base_url = f"{'https' if ssl else 'http'}://{domain}/"
    args = [
        f"--base-url={base_url}", "--db-host=localhost", f"--db-name={db['name']}", f"--db-user={db['user']}",
        f"--db-password={db['password']}", "--admin-firstname=Admin", "--admin-lastname=Sklep",
        f"--admin-email={admin_email}", f"--admin-user={admin_user}", f"--admin-password={admin_pass}",
        "--language=pl_PL", "--currency=PLN", "--timezone=Europe/Warsaw", "--use-rewrites=1",
        "--search-engine=opensearch", "--opensearch-host=127.0.0.1", "--opensearch-port=9200",
        f"--backend-frontname={backend}",
    ]
    if ssl:
        args += ["--use-secure=1", f"--base-url-secure={base_url}", "--use-secure-admin=1"]
    r = run_cmd(["php", "-d", "memory_limit=-1", str(root / "bin" / "magento"), "setup:install", *args], timeout=3600)
    if not r.ok:
        raise RuntimeError(cmd_error(r, "Instalacja Magento (setup:install)"))
    # without outgoing mail configured, admin 2FA would lock the owner out of the admin panel
    run_cmd(["php", str(root / "bin" / "magento"), "module:disable", "Magento_AdminAdobeImsTwoFactorAuth", "Magento_TwoFactorAuth"], timeout=600)
    run_cmd(["php", "-d", "memory_limit=-1", str(root / "bin" / "magento"), "setup:di:compile"], timeout=3600)
    run_cmd(["php", str(root / "bin" / "magento"), "cache:flush"], timeout=600)

    nginx_conf.write_text(nginx_config(nginx_conf.read_text(encoding="utf-8"), root, php_sock), encoding="utf-8")
    t = run_cmd(["nginx", "-t"])
    if not t.ok:
        raise RuntimeError(cmd_error(t, "Konfiguracja nginx dla Magento"))
    run_cmd(["systemctl", "reload", "nginx"])

    run_cmd(["chown", "-R", "www-data:www-data", str(root)], timeout=600)
    cron = run_cmd(["sudo", "-u", "www-data", "php", str(root / "bin" / "magento"), "cron:install"], timeout=120)
    if not cron.ok:
        notes.append("Nie udało się dodać zadań cron Magento: " + cmd_error(cron)[:200])
    notes.append("Magento działa w trybie developerskim. Przed startem sprzedaży uruchom: bin/magento deploy:mode:set production (jako www-data).")
    return {"url": base_url + backend, "user": admin_user, "password": admin_pass}
