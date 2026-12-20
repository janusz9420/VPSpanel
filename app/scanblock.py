"""Automatic blocking of web scanners with Fail2ban.

Two jails read the nginx access log of the sites (the panel's own traffic has its own log):
- vps-panel-scan: requests for files a scanner looks for (.env, .git, phpMyAdmin, ...)
  that ended in an error: 3 in 10 minutes = banned for a day;
- vps-panel-404: very many "not found" answers: 40 in 5 minutes = banned for an hour.
The administrators' own addresses are never banned.
"""
import ipaddress
import re
from pathlib import Path
from typing import List

from app.system import cmd_error, run_cmd

FAIL2BAN_DIR = Path("/etc/fail2ban")
JAIL_FILE = FAIL2BAN_DIR / "jail.d" / "vps-panel-scan.local"
SCAN_FILTER = FAIL2BAN_DIR / "filter.d" / "vps-panel-scan.conf"
NOTFOUND_FILTER = FAIL2BAN_DIR / "filter.d" / "vps-panel-404.conf"
ACCESS_LOG = "/var/log/nginx/access.log"
JAILS = ("vps-panel-scan", "vps-panel-404")

# what scanners look for; an error answer means the site does not have it
SCAN_PATHS = (r"\.env", r"\.git/", r"\.svn/", r"\.aws/", r"\.ssh/", r"\.DS_Store", r"wp-config", r"phpmyadmin", r"/pma/",
              r"/cgi-bin/", r"/boaform", r"/HNAP1", r"\(X\(A\)\)", r"/vendor/phpunit", r"/actuator", r"/server-status",
              r"\.sql\b", r"\.bak\b", r"/owa/", r"/autodiscover", r"xmlrpc\.php", r"wp-login\.php", r"/config\.json",
              r"/\.well-known/security\.txt\.php", r"/shell", r"/setup\.cgi", r"/admin\.php")

# fail2ban cuts the date out of the line, hence the empty []
SCAN_FILTER_TEXT = f"""# managed by VPS Panel — requests for files scanners look for, answered with an error
[Definition]
failregex = ^<HOST> \\S+ \\S+ \\[\\] "[A-Z]+ [^"]*(?:{'|'.join(SCAN_PATHS)})[^"]*" (?:4\\d\\d|5\\d\\d)
ignoreregex =
"""
NOTFOUND_FILTER_TEXT = """# managed by VPS Panel — many "not found" answers to one address
[Definition]
failregex = ^<HOST> \\S+ \\S+ \\[\\] "[A-Z]+ [^"]*" 404
ignoreregex =
"""


def _jail_text(ignore: List[str]) -> str:
    ignoreip = " ".join(["127.0.0.1/8", "::1"] + sorted(set(ignore)))
    common = f"enabled = true\nport = http,https\nlogpath = {ACCESS_LOG}\nbackend = auto\nignoreip = {ignoreip}\n"
    return ("# managed by VPS Panel (Firewall → Automatyczne blokowanie skanerów)\n"
            f"[vps-panel-scan]\n{common}filter = vps-panel-scan\nmaxretry = 3\nfindtime = 10m\nbantime = 1d\n\n"
            f"[vps-panel-404]\n{common}filter = vps-panel-404\nmaxretry = 40\nfindtime = 5m\nbantime = 1h\n")


def installed() -> bool:
    return run_cmd(["which", "fail2ban-client"]).ok


def enabled() -> bool:
    return JAIL_FILE.exists()


def _ignore_list(extra: List[str] = ()) -> List[str]:
    from app.monitoring import own_ips
    out = []
    for ip in own_ips(extra):
        try:
            out.append(str(ipaddress.ip_address(ip)))
        except ValueError:
            continue
    return out


def banned() -> List[dict]:
    out = []
    for jail in JAILS:
        r = run_cmd(["fail2ban-client", "status", jail])
        m = re.search(r"Banned IP list:\s*(.*)", r.stdout) if r.ok else None
        for ip in (m.group(1).split() if m else []):
            out.append({"ip": ip, "jail": jail})
    return out


def status() -> dict:
    inst = installed()
    on = enabled()
    running = inst and run_cmd(["systemctl", "is-active", "fail2ban"]).stdout.strip() == "active"
    return {"installed": inst, "enabled": on, "running": running, "banned": banned() if on and running else [],
            "rules": [{"jail": "vps-panel-scan", "text": "3 próby znalezienia plików, których szukają skanery (.env, .git, phpMyAdmin…), w 10 min → blokada na 1 dzień"},
                      {"jail": "vps-panel-404", "text": "40 odpowiedzi „nie znaleziono” (404) w 5 min → blokada na 1 godzinę"}]}


def enable(extra_ignore: List[str] = ()) -> List[str]:
    notes = []
    if not installed():
        r = run_cmd(["apt-get", "install", "-y", "--no-remove", "fail2ban"], timeout=600)
        if not r.ok:
            raise RuntimeError(cmd_error(r, "Instalacja Fail2ban"))
        notes.append("Zainstalowano Fail2ban")
    for f, text in ((SCAN_FILTER, SCAN_FILTER_TEXT), (NOTFOUND_FILTER, NOTFOUND_FILTER_TEXT)):
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text, encoding="utf-8")
    JAIL_FILE.parent.mkdir(parents=True, exist_ok=True)
    JAIL_FILE.write_text(_jail_text(_ignore_list(list(extra_ignore))), encoding="utf-8")
    test = run_cmd(["fail2ban-client", "-t"])
    if not test.ok:
        JAIL_FILE.unlink(missing_ok=True)
        raise RuntimeError(cmd_error(test, "Konfiguracja Fail2ban"))
    run_cmd(["systemctl", "enable", "--now", "fail2ban"])
    r = run_cmd(["fail2ban-client", "reload"])
    if not r.ok:
        run_cmd(["systemctl", "restart", "fail2ban"])
    notes.append("Blokowanie skanerów włączone")
    return notes


def disable() -> None:
    JAIL_FILE.unlink(missing_ok=True)
    if installed():
        if not run_cmd(["fail2ban-client", "reload"]).ok:
            run_cmd(["systemctl", "restart", "fail2ban"])


def unban(ip: str) -> None:
    ip = str(ipaddress.ip_address(ip.strip()))
    for jail in JAILS:
        run_cmd(["fail2ban-client", "set", jail, "unbanip", ip])


def refresh_ignore(extra: List[str] = ()) -> None:
    """Keep the admins' current addresses on the never-ban list (run at start and on admin login)."""
    if not enabled():
        return
    text = _jail_text(_ignore_list(list(extra)))
    if JAIL_FILE.read_text(encoding="utf-8") != text:
        JAIL_FILE.write_text(text, encoding="utf-8")
        run_cmd(["fail2ban-client", "reload"])
