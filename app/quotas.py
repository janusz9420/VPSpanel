"""Soft limits: every few minutes measure each site with limits and react.

- 90 % of a limit  -> warning e-mail to the site owner (and alert recipients)
- over the limit   -> e-mail + FTP uploads blocked (vsftpd per-user write_enable=NO)
- back under limit -> FTP unblocked
Databases are never blocked (that would break the site) — only warned about.
State lives in sites.json under "quota".
"""
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

from app import mailer, siteapps
from app.system import run_cmd
from app.users import load_users

CHECK_SECONDS = 600
WARN_AT = 0.9
VSFTPD_CONF = Path("/etc/vsftpd.conf")
VSFTPD_USER_DIR = Path("/etc/vsftpd/user_conf")
_started = False
_lock = threading.Lock()


def _fmt(b: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    v, i = float(b), 0
    while v >= 1024 and i < len(units) - 1:
        v, i = v / 1024, i + 1
    return f"{v:.1f} {units[i]}" if i else f"{int(v)} B"


def _ensure_user_conf_dir() -> None:
    VSFTPD_USER_DIR.mkdir(parents=True, exist_ok=True)
    if VSFTPD_CONF.exists():
        text = VSFTPD_CONF.read_text(encoding="utf-8")
        if "user_config_dir=" not in text:
            VSFTPD_CONF.write_text(text.rstrip("\n") + f"\nuser_config_dir={VSFTPD_USER_DIR}\n", encoding="utf-8")
            run_cmd(["systemctl", "restart", "vsftpd"])


def set_ftp_block(ftp_user: str, blocked: bool) -> None:
    if not ftp_user:
        return
    f = VSFTPD_USER_DIR / ftp_user
    if blocked:
        _ensure_user_conf_dir()
        f.write_text("write_enable=NO\n", encoding="utf-8")
    else:
        f.unlink(missing_ok=True)
    from app import sftp
    try:
        sftp.set_readonly(ftp_user, blocked)
    except Exception:  # noqa: BLE001 — the FTP block above still applies
        pass


def _level(used: int, limit_mb: int) -> tuple:
    if not limit_mb:
        return "ok", 0
    pct = used / (limit_mb * 1024 * 1024)
    return ("over" if pct > 1 else "warn" if pct >= WARN_AT else "ok"), round(pct * 100)


def _notify(domain: str, site: dict, kind_key: str, kind_label: str, level: str, used: int, limit_mb: int, pct: int, effect: str) -> str:
    owner = load_users().get(site.get("owner", ""), {})
    to = [owner["email"]] if owner.get("email") else []
    try:
        from app import monitoring
        to += [r for r in monitoring.load_alerts().get("recipients", []) if r not in to]
    except Exception:  # noqa: BLE001
        pass
    if not to:
        return "brak adresu e-mail"
    key = "limit_exceeded" if level == "over" else "limit_warning"
    values = {"domena": domain, "rodzaj": kind_label, "zajete": _fmt(used), "limit": _fmt(limit_mb * 1024 * 1024),
              "procent": str(pct), "skutek": effect}
    subject, body = mailer.render_template(key, values)
    try:
        mailer.send(to, subject, body)
        return "wysłano: " + ", ".join(to)
    except Exception as e:  # noqa: BLE001
        return f"błąd wysyłki: {type(e).__name__}: {e}"


def check_site(domain: str, site: dict, notify: bool = True) -> Optional[dict]:
    from app.routers import domains
    limits = site.get("limits") or {}
    if not limits:
        return None
    root = siteapps.site_dir(domains.NGINX_AVAILABLE, domain, site)
    db = site.get("db") or {}
    db_names = [("pg:" if db.get("engine") == "postgresql" else "") + db["name"]] if db.get("name") else []
    siteapps.forget_usage(domain)
    u = siteapps.usage(domain, root, db_names, [site["data_dir"]] if site.get("data_dir") else None)
    quota = dict(site.get("quota") or {})
    result = {"checked_at": datetime.now().strftime("%Y-%m-%d %H:%M")}
    checks = [("disk", "pliki strony i poczta", u["files"] + u["mail"], limits.get("disk_mb", 0)),
              ("db", "baza danych", u["databases"], limits.get("db_mb", 0))]
    for key, label, used, limit_mb in checks:
        level, pct = _level(used, limit_mb)
        prev = quota.get(f"{key}_state", "ok")
        result[f"{key}_state"], result[f"{key}_pct"] = level, pct
        if key == "disk":
            blocked = level == "over"
            if blocked != bool(quota.get("ftp_blocked")):
                set_ftp_block(site.get("ftp_user", ""), blocked)
            result["ftp_blocked"] = blocked
        if notify and level != "ok" and level != prev:
            effect = ("Wgrywanie plików przez SFTP/FTP zostało zablokowane do czasu zwolnienia miejsca."
                      if key == "disk" else "Baza działa dalej, ale prosimy o pilne zmniejszenie jej rozmiaru lub zwiększenie limitu.")
            result[f"{key}_notified"] = _notify(domain, site, key, label, level, used, limit_mb, pct, effect)
        else:
            result[f"{key}_notified"] = quota.get(f"{key}_notified", "")
    siteapps.update_site(domain, {"quota": result})
    return result


def check_all() -> None:
    with _lock:
        for domain, site in siteapps.load_sites().items():
            try:
                check_site(domain, site)
            except Exception as e:  # noqa: BLE001
                print(f"[vps-panel] limit check {domain}: {e}", flush=True)


def start_checker() -> None:
    global _started
    if _started:
        return
    _started = True

    def loop():
        time.sleep(60)
        while True:
            check_all()
            time.sleep(CHECK_SECONDS)

    threading.Thread(target=loop, name="quota-checker", daemon=True).start()
