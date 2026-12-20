"""Log sources, traffic/attack statistics and e-mail alerts."""
import glob
import json
import os
import re
import smtplib
import ssl
import threading
import time
from collections import Counter
from datetime import datetime, timedelta
from email.message import EmailMessage
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

from app.system import run_cmd
from app.users import CONFIG_DIR, LOGIN_LOG_FILE, _write_private

# ---------------------------------------------------------------- log sources

LOG_SOURCES: Dict[str, dict] = {
    "nginx_access": {"label": "Nginx — ruch (access.log)", "group": "WWW", "path": "/var/log/nginx/access.log"},
    "nginx_error": {"label": "Nginx — błędy (error.log)", "group": "WWW", "path": "/var/log/nginx/error.log"},
    "nginx_panel": {"label": "Nginx — ruch do panelu (proxy)", "group": "WWW", "path": "/var/log/nginx/vps-panel-proxy.log"},
    "php_fpm": {"label": "PHP-FPM", "group": "WWW", "glob": "/var/log/php*-fpm.log"},
    "letsencrypt": {"label": "Certbot / Let's Encrypt", "group": "WWW", "path": "/var/log/letsencrypt/letsencrypt.log"},
    "auth": {"label": "Logowania SSH / sudo (auth.log)", "group": "Bezpieczeństwo", "path": "/var/log/auth.log", "journal": ["-u", "ssh", "-u", "sshd"]},
    "ufw": {"label": "Firewall UFW (blokady)", "group": "Bezpieczeństwo", "path": "/var/log/ufw.log"},
    "fail2ban": {"label": "Fail2ban", "group": "Bezpieczeństwo", "path": "/var/log/fail2ban.log"},
    "panel_logins": {"label": "Logowania do panelu", "group": "Bezpieczeństwo", "special": "panel_logins"},
    "syslog": {"label": "System (syslog)", "group": "System", "path": "/var/log/syslog", "journal": []},
    "kern": {"label": "Jądro (kern.log)", "group": "System", "path": "/var/log/kern.log", "journal": ["-k"]},
    "panel": {"label": "Usługa VPS Panel", "group": "System", "journal": ["-u", "vps-panel"]},
    "mysql": {"label": "MySQL / MariaDB", "group": "Bazy i poczta", "path": "/var/log/mysql/error.log", "journal": ["-u", "mysql", "-u", "mariadb"]},
    "postgresql": {"label": "PostgreSQL", "group": "Bazy i poczta", "glob": "/var/log/postgresql/postgresql-*.log"},
    "mail": {"label": "Poczta (mail.log)", "group": "Bazy i poczta", "path": "/var/log/mail.log", "journal": ["-u", "postfix"]},
    "docker": {"label": "Docker", "group": "Bazy i poczta", "journal": ["-u", "docker"]},
}

PANEL_PROXY_LOG = "/var/log/nginx/vps-panel-proxy.log"
NGINX_SITES = Path("/etc/nginx/sites-available")
_PANEL_PROXY_RE = re.compile(r"proxy_pass\s+https?://(?:127\.0\.0\.1|localhost|\[::1\]):8080\b")


def separate_panel_log() -> List[str]:
    """nginx sites that put the panel under a domain (proxy to :8080) get their own access log,
    so the panel's own clicks don't count as site traffic or trigger attack alerts."""
    changed = []
    if not NGINX_SITES.is_dir():
        return changed
    backups = {}
    for f in NGINX_SITES.iterdir():
        if not f.is_file():
            continue
        try:
            text = f.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if not _PANEL_PROXY_RE.search(text) or "access_log" in text:
            continue
        new = re.sub(r"^([ \t]*)server_name\s[^;]*;[ \t]*$",
                     lambda m: f"{m.group(0)}\n{m.group(1)}access_log {PANEL_PROXY_LOG};", text, flags=re.M)
        if new != text:
            backups[f] = text
            f.write_text(new, encoding="utf-8")
            changed.append(f.name)
    if changed:
        if run_cmd(["nginx", "-t"]).ok:
            run_cmd(["systemctl", "reload", "nginx"])
        else:  # leave nginx exactly as it was
            for f, text in backups.items():
                f.write_text(text, encoding="utf-8")
            changed = []
    return changed


def own_ips(extra: Iterable[str] = ()) -> Set[str]:
    """Addresses the administrators log in from (their own, not attackers): last login of every
    admin plus successful admin logins in the last 30 days."""
    from app.users import load_users
    users = load_users(quiet=True)
    admins = {name for name, u in users.items() if u.get("role") == "admin"}
    ips = {u.get("last_login_ip", "") for name, u in users.items() if name in admins}
    since = datetime.now() - timedelta(days=30)
    if LOGIN_LOG_FILE.exists():
        for raw in tail_lines(LOGIN_LOG_FILE, 5000):
            try:
                e = json.loads(raw)
                if e.get("ok") and e.get("username") in admins and datetime.strptime(e["time"], "%Y-%m-%d %H:%M:%S") >= since:
                    ips.add(e.get("ip", ""))
            except (ValueError, KeyError):
                continue
    ips.update(extra)
    return {ip for ip in ips if ip and ip not in ("127.0.0.1", "::1", "testclient")}


TAIL_BYTES = 30 * 1024 * 1024  # never read more than the last 30 MB of a log


def _source_path(meta: dict) -> Optional[Path]:
    if "path" in meta and Path(meta["path"]).exists():
        return Path(meta["path"])
    if "glob" in meta:
        files = sorted(glob.glob(meta["glob"]), key=os.path.getmtime)
        if files:
            return Path(files[-1])
    return None


def tail_lines(path: Path, max_lines: int, max_bytes: int = TAIL_BYTES) -> List[str]:
    """Last lines of a (possibly huge) file without reading all of it."""
    size = path.stat().st_size
    with path.open("rb") as f:
        chunk = 64 * 1024
        data = b""
        pos = size
        while pos > 0 and data.count(b"\n") <= max_lines and size - pos < max_bytes:
            step = min(chunk, pos)
            pos -= step
            f.seek(pos)
            data = f.read(step) + data
    lines = data.decode("utf-8", errors="replace").splitlines()
    if pos > 0 and lines:
        lines = lines[1:]  # first line is probably cut
    return lines[-max_lines:]


def _journal(args: List[str], lines: int) -> Optional[List[str]]:
    res = run_cmd(["journalctl", "--no-pager", "-o", "short-iso", "-n", str(lines), *args], timeout=30)
    if not res.ok or not res.stdout or res.stdout.startswith("-- No entries"):
        return None
    return res.stdout.splitlines()


def _panel_login_lines(lines: int) -> List[str]:
    if not LOGIN_LOG_FILE.exists():
        return []
    out = []
    for raw in tail_lines(LOGIN_LOG_FILE, lines):
        try:
            e = json.loads(raw)
        except ValueError:
            continue
        status = "OK  " if e.get("ok") else "FAIL"
        out.append(f"{e.get('time')} {status} user={e.get('username')} ip={e.get('ip')} — {e.get('reason')}")
    return out


def list_sources() -> List[dict]:
    result = []
    for key, meta in LOG_SOURCES.items():
        path = _source_path(meta)
        available = bool(path) or "journal" in meta or meta.get("special") == "panel_logins"
        result.append({
            "key": key,
            "label": meta["label"],
            "group": meta["group"],
            "path": str(path) if path else ("journalctl " + " ".join(meta["journal"]) if "journal" in meta else ""),
            "size": path.stat().st_size if path else None,
            "available": available,
        })
    return result


def read_log(source: str, lines: int = 200, search: str = "", level: str = "") -> dict:
    meta = LOG_SOURCES.get(source)
    if not meta:
        raise ValueError(f"Nieznane źródło logów: {source}")
    lines = max(10, min(lines, 5000))
    # read more than requested when filtering, so the filter still finds enough
    fetch = lines * 10 if (search or level) else lines

    path = _source_path(meta)
    origin = ""
    if meta.get("special") == "panel_logins":
        content, origin = _panel_login_lines(fetch), str(LOGIN_LOG_FILE)
    elif path:
        content, origin = tail_lines(path, fetch), str(path)
    elif "journal" in meta:
        content = _journal(meta["journal"], fetch)
        origin = "journalctl " + " ".join(meta["journal"])
        if content is None:
            return {"source": source, "origin": origin, "lines": [], "note": "Brak wpisów w dzienniku systemd dla tego źródła."}
    else:
        return {"source": source, "origin": meta.get("path", ""), "lines": [], "note": f"Brak pliku logów: {meta.get('path') or meta.get('glob')}"}

    if search:
        needle = search.lower()
        content = [l for l in content if needle in l.lower()]
    if level == "error":
        content = [l for l in content if re.search(r"error|crit|alert|emerg|fail|denied|fatal|\[UFW BLOCK\]| 5\d\d ", l, re.I)]
    elif level == "warn":
        content = [l for l in content if re.search(r"warn|error|crit|alert|emerg|fail|denied|fatal", l, re.I)]
    return {"source": source, "origin": origin, "lines": content[-lines:]}


# ---------------------------------------------------------------- parsing

NGINX_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+|-)? ?(?P<path>[^" ]*)[^"]*" (?P<status>\d{3}) (?P<bytes>\d+|-)'
    r'(?: "[^"]*" "(?P<ua>[^"]*)")?'
)
SYSLOG_ISO_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})")
SYSLOG_BSD_RE = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})")
SSH_FAIL_RE = re.compile(r"(?:Failed password for (?:invalid user )?(?P<user>\S+)|Invalid user (?P<user2>\S+)) from (?P<ip>[0-9a-fA-F.:]+)")
SSH_OK_RE = re.compile(r"Accepted \S+ for (?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+)")
UFW_RE = re.compile(r"\[UFW BLOCK\].*?SRC=(?P<ip>\S+).*?DPT=(?P<port>\d+)")
SCAN_PATH_RE = re.compile(r"wp-login|xmlrpc|\.env|\.git|phpmyadmin|/admin|\.php\b|/cgi-bin|/boaform|/HNAP1", re.I)


def _parse_nginx_time(s: str) -> Optional[datetime]:
    try:
        return datetime.strptime(s, "%d/%b/%Y:%H:%M:%S %z").astimezone().replace(tzinfo=None)
    except ValueError:
        return None


def _parse_syslog_time(line: str, now: datetime) -> Optional[datetime]:
    m = SYSLOG_ISO_RE.match(line)
    if m:
        try:
            return datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            return None
    m = SYSLOG_BSD_RE.match(line)
    if m:
        try:
            t = datetime.strptime(f"{now.year} {m.group(1)}", "%Y %b %d %H:%M:%S")
        except ValueError:
            return None
        return t.replace(year=now.year - 1) if t > now + timedelta(days=1) else t
    return None


def _lines_for(source: str, max_lines: int = 200_000) -> Iterable[str]:
    meta = LOG_SOURCES[source]
    path = _source_path(meta)
    if path:
        return tail_lines(path, max_lines)
    if "journal" in meta:
        return _journal(meta["journal"], min(max_lines, 50_000)) or []
    return []


def _top(counter: Counter, n: int = 10) -> List[dict]:
    return [{"key": k, "count": c} for k, c in counter.most_common(n)]


STATS_RESET_FILE = CONFIG_DIR / "stats-reset.json"


def stats_reset_at() -> Optional[datetime]:
    try:
        return datetime.strptime(json.loads(STATS_RESET_FILE.read_text(encoding="utf-8"))["at"], "%Y-%m-%d %H:%M:%S")
    except (OSError, ValueError, KeyError, TypeError):
        return None


def reset_stats(clear: bool = False) -> None:
    """Start counting statistics from now. The logs themselves are left untouched."""
    if clear:
        STATS_RESET_FILE.unlink(missing_ok=True)
    else:
        _write_private(STATS_RESET_FILE, json.dumps({"at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}))


def compute_stats(hours: int = 24, use_reset: bool = True) -> dict:
    hours = max(1, min(hours, 24 * 30))
    now = datetime.now()
    since = now - timedelta(hours=hours)
    reset = stats_reset_at() if use_reset else None
    start = max(since, reset) if reset else since  # entries before "Wyczyść statystyki" are not counted
    bucket_hours = 1 if hours <= 48 else 24
    n_buckets = hours // bucket_hours

    def bucket(t: datetime) -> int:
        return min(n_buckets - 1, max(0, int((t - since).total_seconds() // (bucket_hours * 3600))))

    # --- nginx
    per_bucket = [0] * n_buckets
    errors_bucket = [0] * n_buckets
    statuses, ips, paths, not_found, scanners, uas = Counter(), Counter(), Counter(), Counter(), Counter(), Counter()
    total = bytes_sent = 0
    for line in _lines_for("nginx_access"):
        m = NGINX_RE.match(line)
        if not m:
            continue
        t = _parse_nginx_time(m.group("time"))
        if not t or t < start:
            continue
        total += 1
        status = int(m.group("status"))
        statuses[f"{status // 100}xx"] += 1
        ips[m.group("ip")] += 1
        path = (m.group("path") or "-").split("?", 1)[0][:120]
        paths[path] += 1
        if status == 404:
            not_found[path] += 1
        if status >= 400:
            errors_bucket[bucket(t)] += 1
            if SCAN_PATH_RE.search(path):
                scanners[m.group("ip")] += 1
        if m.group("bytes") and m.group("bytes") != "-":
            bytes_sent += int(m.group("bytes"))
        if m.group("ua"):
            uas[m.group("ua")[:80]] += 1
        per_bucket[bucket(t)] += 1

    nginx_errors = 0
    for line in _lines_for("nginx_error", 20_000):
        try:
            if datetime.strptime(line[:19], "%Y/%m/%d %H:%M:%S") >= start:
                nginx_errors += 1
        except ValueError:
            continue

    # --- ssh
    ssh_fail_ips, ssh_fail_users, ssh_ok = Counter(), Counter(), []
    for line in _lines_for("auth", 100_000):
        t = _parse_syslog_time(line, now)
        if not t or t < start:
            continue
        m = SSH_FAIL_RE.search(line)
        if m:
            ssh_fail_ips[m.group("ip")] += 1
            ssh_fail_users[m.group("user") or m.group("user2")] += 1
            continue
        m = SSH_OK_RE.search(line)
        if m:
            ssh_ok.append({"time": t.strftime("%Y-%m-%d %H:%M:%S"), "user": m.group("user"), "ip": m.group("ip")})

    # --- ufw
    ufw_ips, ufw_ports = Counter(), Counter()
    for line in _lines_for("ufw", 100_000):
        t = _parse_syslog_time(line, now)
        if not t or t < start:
            continue
        m = UFW_RE.search(line)
        if m:
            ufw_ips[m.group("ip")] += 1
            ufw_ports[m.group("port")] += 1

    # --- panel logins
    panel_fail_ips, panel_ok = Counter(), 0
    if LOGIN_LOG_FILE.exists():
        for raw in tail_lines(LOGIN_LOG_FILE, 20_000):
            try:
                e = json.loads(raw)
                t = datetime.strptime(e["time"], "%Y-%m-%d %H:%M:%S")
            except (ValueError, KeyError):
                continue
            if t < start:
                continue
            if e.get("ok"):
                panel_ok += 1
            else:
                panel_fail_ips[e.get("ip", "?")] += 1

    labels = [(since + timedelta(hours=i * bucket_hours)).strftime("%d.%m %H:00" if bucket_hours == 1 else "%d.%m") for i in range(n_buckets)]
    return {
        "hours": hours,
        "reset_at": reset.strftime("%Y-%m-%d %H:%M:%S") if reset and reset > since else "",
        "generated_at": now.strftime("%Y-%m-%d %H:%M:%S"),
        "http": {
            "total": total,
            "unique_ips": len(ips),
            "bytes": bytes_sent,
            "statuses": {k: statuses.get(k, 0) for k in ("2xx", "3xx", "4xx", "5xx")},
            "timeline": {"labels": labels, "requests": per_bucket, "errors": errors_bucket, "bucket_hours": bucket_hours},
            "top_ips": _top(ips),
            "top_paths": _top(paths),
            "top_404": _top(not_found),
            "scanners": _top(scanners),
            "top_user_agents": _top(uas, 5),
            "nginx_errors": nginx_errors,
        },
        "ssh": {"failed": sum(ssh_fail_ips.values()), "top_ips": _top(ssh_fail_ips), "top_users": _top(ssh_fail_users), "successful": ssh_ok[-10:]},
        "firewall": {"blocked": sum(ufw_ips.values()), "top_ips": _top(ufw_ips), "top_ports": _top(ufw_ports)},
        "panel": {"failed": sum(panel_fail_ips.values()), "successful": panel_ok, "top_ips": _top(panel_fail_ips)},
    }


# ---------------------------------------------------------------- alerts

ALERTS_FILE = CONFIG_DIR / "alerts.json"
ALERT_HISTORY_FILE = CONFIG_DIR / "alerts_history.jsonl"

DEFAULT_ALERTS = {
    "enabled": False,
    "recipients": [],
    "smtp": {"host": "localhost", "port": 25, "security": "none", "username": "", "password": "", "sender": ""},
    "check_minutes": 5,
    "window_minutes": 15,
    "cooldown_minutes": 60,
    "rules": {
        "panel_failed": {"enabled": True, "threshold": 5, "label": "Nieudane logowania do panelu"},
        "ssh_failed": {"enabled": True, "threshold": 20, "label": "Nieudane logowania SSH"},
        "http_5xx": {"enabled": True, "threshold": 50, "label": "Błędy serwera WWW (5xx)"},
        "http_scan": {"enabled": True, "threshold": 30, "label": "Skanowanie strony (wp-login, .env, phpmyadmin…)"},
        "http_flood": {"enabled": False, "threshold": 3000, "label": "Bardzo dużo żądań z jednego IP"},
        "ufw_blocked": {"enabled": False, "threshold": 500, "label": "Blokady firewalla UFW"},
    },
}

_alert_lock = threading.Lock()
_last_sent: Dict[str, float] = {}


def load_alerts() -> dict:
    cfg = json.loads(json.dumps(DEFAULT_ALERTS))
    if ALERTS_FILE.exists():
        saved = json.loads(ALERTS_FILE.read_text(encoding="utf-8"))
        for k, v in saved.items():
            if k == "smtp":
                cfg["smtp"].update(v)
            elif k == "rules":
                for rk, rv in v.items():
                    if rk in cfg["rules"]:
                        cfg["rules"][rk].update({x: rv[x] for x in ("enabled", "threshold") if x in rv})
            else:
                cfg[k] = v
    return cfg


def public_alerts(cfg: dict) -> dict:
    out = json.loads(json.dumps(cfg))
    out["smtp"]["has_password"] = bool(cfg["smtp"].get("password"))
    out["smtp"]["password"] = ""
    return out


def save_alerts(cfg: dict) -> None:
    _write_private(ALERTS_FILE, json.dumps(cfg, indent=2, ensure_ascii=False))


def send_email(cfg: dict, subject: str, body: str) -> None:
    """Send an alert to the configured recipients using the panel-wide SMTP settings."""
    from app import mailer
    if not cfg.get("recipients"):
        raise ValueError("Brak adresów odbiorców")
    mailer.send(cfg["recipients"], subject, body)


def _record_alert(entry: dict) -> None:
    ALERT_HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
    if not ALERT_HISTORY_FILE.exists():
        os.close(os.open(str(ALERT_HISTORY_FILE), os.O_WRONLY | os.O_CREAT, 0o600))
    with ALERT_HISTORY_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def alert_history(limit: int = 100) -> List[dict]:
    if not ALERT_HISTORY_FILE.exists():
        return []
    out = []
    for raw in reversed(tail_lines(ALERT_HISTORY_FILE, limit)):
        try:
            out.append(json.loads(raw))
        except ValueError:
            pass
    return out


def detect(cfg: dict) -> List[Tuple[str, str]]:
    """Return (rule, description) for every rule over its threshold in the window."""
    window_h = max(1, cfg.get("window_minutes", 15)) / 60
    stats = _compute_minutes(window_h)
    rules = cfg["rules"]
    found = []

    def over(rule: str, value: int, detail: str):
        r = rules.get(rule, {})
        if r.get("enabled") and value >= int(r.get("threshold", 0)):
            found.append((rule, f"{r['label']}: {value} (próg {r['threshold']}) w ostatnich {cfg['window_minutes']} min.\n{detail}"))

    def ips(top):
        return "\n".join(f"  {x['key']}: {x['count']}" for x in top[:5]) or "  —"

    over("panel_failed", stats["panel"]["failed"], "Adresy IP:\n" + ips(stats["panel"]["top_ips"]))
    over("ssh_failed", stats["ssh"]["failed"], "Adresy IP:\n" + ips(stats["ssh"]["top_ips"]) + "\nLoginy:\n" + ips(stats["ssh"]["top_users"]))
    over("http_5xx", stats["http"]["statuses"]["5xx"], "Najczęstsze ścieżki:\n" + ips(stats["http"]["top_paths"]))
    mine = own_ips()  # the admins' own traffic is not an attack
    scanners = [x for x in stats["http"]["scanners"] if x["key"] not in mine]
    over("http_scan", sum(x["count"] for x in scanners), "Skanujące IP:\n" + ips(scanners))
    others = [x for x in stats["http"]["top_ips"] if x["key"] not in mine]
    over("http_flood", others[0]["count"] if others else 0, "Adresy IP:\n" + ips(others))
    over("ufw_blocked", stats["firewall"]["blocked"], "Adresy IP:\n" + ips(stats["firewall"]["top_ips"]))
    return found


def _compute_minutes(window_hours: float) -> dict:
    # Re-use compute_stats with a fake "now - window" by patching datetime arithmetic:
    # simplest correct approach is to compute for 1h and re-filter by minutes.
    stats = compute_stats(1, use_reset=False) if window_hours <= 1 else compute_stats(int(window_hours + 0.999), use_reset=False)
    if window_hours >= 1:
        return stats
    # Narrow down using the hourly-less data we have: recompute the counters that
    # matter for alerts from raw lines within the window.
    since = datetime.now() - timedelta(hours=window_hours)
    now = datetime.now()
    panel_fail = Counter()
    if LOGIN_LOG_FILE.exists():
        for raw in tail_lines(LOGIN_LOG_FILE, 5000):
            try:
                e = json.loads(raw)
                if not e.get("ok") and datetime.strptime(e["time"], "%Y-%m-%d %H:%M:%S") >= since:
                    panel_fail[e.get("ip", "?")] += 1
            except (ValueError, KeyError):
                continue
    stats["panel"] = {"failed": sum(panel_fail.values()), "successful": 0, "top_ips": _top(panel_fail)}
    ssh = Counter(); ssh_users = Counter()
    for line in _lines_for("auth", 20_000):
        t = _parse_syslog_time(line, now)
        m = SSH_FAIL_RE.search(line) if t and t >= since else None
        if m:
            ssh[m.group("ip")] += 1
            ssh_users[m.group("user") or m.group("user2")] += 1
    stats["ssh"].update({"failed": sum(ssh.values()), "top_ips": _top(ssh), "top_users": _top(ssh_users)})
    s5, scan, ips_c, paths = 0, Counter(), Counter(), Counter()
    for line in _lines_for("nginx_access", 100_000):
        m = NGINX_RE.match(line)
        t = _parse_nginx_time(m.group("time")) if m else None
        if not t or t < since:
            continue
        status, path = int(m.group("status")), (m.group("path") or "-").split("?", 1)[0][:120]
        ips_c[m.group("ip")] += 1
        if status >= 500:
            s5 += 1
            paths[path] += 1
        if status >= 400 and SCAN_PATH_RE.search(path):
            scan[m.group("ip")] += 1
    stats["http"]["statuses"]["5xx"] = s5
    stats["http"]["scanners"] = _top(scan)
    stats["http"]["top_ips"] = _top(ips_c)
    stats["http"]["top_paths"] = _top(paths)
    ufw = Counter()
    for line in _lines_for("ufw", 20_000):
        t = _parse_syslog_time(line, now)
        m = UFW_RE.search(line) if t and t >= since else None
        if m:
            ufw[m.group("ip")] += 1
    stats["firewall"] = {"blocked": sum(ufw.values()), "top_ips": _top(ufw), "top_ports": []}
    return stats


def run_alert_check(force_send: bool = False) -> List[dict]:
    with _alert_lock:
        cfg = load_alerts()
        if not cfg.get("enabled") and not force_send:
            return []
        sent = []
        host = os.uname().nodename if hasattr(os, "uname") else "serwer"
        for rule, text in detect(cfg):
            last = _last_sent.get(rule, 0)
            if time.time() - last < cfg.get("cooldown_minutes", 60) * 60:
                continue
            entry = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "rule": rule, "text": text, "sent": False, "error": ""}
            try:
                send_email(cfg, f"[VPS Panel] Alarm na {host}: {cfg['rules'][rule]['label']}", f"Serwer: {host}\nCzas: {entry['time']}\n\n{text}\n\n— VPS Panel")
                entry["sent"] = True
            except Exception as e:  # noqa: BLE001 — any SMTP/socket error is reported, never crashes the checker
                entry["error"] = f"{type(e).__name__}: {e}"
            _last_sent[rule] = time.time()
            _record_alert(entry)
            sent.append(entry)
        return sent


_checker_started = False


def start_alert_checker() -> None:
    global _checker_started
    if _checker_started:
        return
    _checker_started = True

    def loop():
        while True:
            try:
                interval = max(1, int(load_alerts().get("check_minutes", 5)))
                run_alert_check()
            except Exception as e:  # noqa: BLE001
                print(f"[vps-panel] alert checker error: {e}", flush=True)
                interval = 5
            time.sleep(interval * 60)

    threading.Thread(target=loop, name="alert-checker", daemon=True).start()
