"""Security scan of the server: quick checks of the usual holes, plus an optional full audit with Lynis.

Every check returns findings: {"id", "level": critical|warning|ok, "title", "detail", "fix"}.
Nothing here changes the server; the "fix" text says what to do.
"""
import json
import re
import threading
import time
from pathlib import Path
from typing import Dict, List

from app.system import cmd_error, run_cmd
from app.users import CONFIG_DIR, _write_private

PASSWD = Path("/etc/passwd")
SHADOW = Path("/etc/shadow")
REBOOT_FLAG = Path("/var/run/reboot-required")
PHP_DIR = Path("/etc/php")
NGINX_CONF = Path("/etc/nginx/nginx.conf")
LYNIS_REPORT = Path("/var/log/lynis-report.dat")
LYNIS_FILE = CONFIG_DIR / "lynis-last.json"

# services that should never be reachable from the internet
RISKY_PORTS = {3306: "MySQL / MariaDB", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 11211: "Memcached",
               9200: "Elasticsearch / OpenSearch", 2375: "Docker API (bez szyfrowania)", 5984: "CouchDB"}


def _f(fid: str, level: str, title: str, detail: str = "", fix: str = "") -> dict:
    return {"id": fid, "level": level, "title": title, "detail": detail, "fix": fix}


# ---------------------------------------------------------------- checks

def check_updates() -> List[dict]:
    from app import osinfo
    out = []
    try:
        up = osinfo.pending_updates()
    except Exception:  # noqa: BLE001
        up = {"available": False}
    if up.get("available"):
        sec, total = up.get("security", 0), len(up.get("packages", []))
        if sec:
            out.append(_f("updates", "critical", f"Poprawki bezpieczeństwa czekające na instalację: {sec}",
                          f"Razem oczekujących aktualizacji: {total}. Poprawki bezpieczeństwa łatają znane, publicznie opisane dziury.",
                          "Ustawienia → System operacyjny → „Zainstaluj aktualizacje”."))
        elif total:
            out.append(_f("updates", "warning", f"Aktualizacje czekające na instalację: {total}", "Żadna nie jest oznaczona jako poprawka bezpieczeństwa.",
                          "Ustawienia → System operacyjny → „Zainstaluj aktualizacje”."))
        else:
            out.append(_f("updates", "ok", "System jest aktualny"))
        try:
            auto = osinfo.auto_updates_state()
            if not auto.get("enabled"):
                out.append(_f("auto_updates", "warning", "Automatyczne aktualizacje bezpieczeństwa są wyłączone",
                              "Nowe poprawki będą czekać, aż ktoś je zainstaluje ręcznie.",
                              "Ustawienia → System operacyjny → włącz automatyczne aktualizacje (co najmniej „tylko bezpieczeństwo”)."))
            else:
                out.append(_f("auto_updates", "ok", "Automatyczne aktualizacje są włączone"))
        except Exception:  # noqa: BLE001
            pass
    if REBOOT_FLAG.exists():
        out.append(_f("reboot", "warning", "Serwer wymaga restartu",
                      "Część aktualizacji (np. jądro) zacznie działać dopiero po restarcie — do tego czasu działa stara, dziurawa wersja.",
                      "Ustawienia → System operacyjny → „Uruchom ponownie”, w spokojnej porze."))
    return out


def _sshd_settings() -> Dict[str, str]:
    r = run_cmd(["sshd", "-T"])
    if not r.ok:
        r = run_cmd(["/usr/sbin/sshd", "-T"])
    out = {}
    for line in r.stdout.splitlines():
        k, _, v = line.partition(" ")
        out.setdefault(k.lower(), v.strip().lower())
    return out


def check_ssh() -> List[dict]:
    s = _sshd_settings()
    if not s:
        return []
    out = []
    root, pwd = s.get("permitrootlogin", ""), s.get("passwordauthentication", "")
    if root == "yes" and pwd == "yes":
        out.append(_f("ssh_root_password", "critical", "Root może logować się przez SSH hasłem",
                      "Boty bez przerwy zgadują hasło roota — jedno trafienie to przejęty serwer.",
                      "Zaloguj się kluczem SSH, potem w /etc/ssh/sshd_config ustaw: PermitRootLogin prohibit-password i zrestartuj SSH (systemctl restart ssh)."))
    elif root == "yes":
        out.append(_f("ssh_root", "warning", "Root może logować się przez SSH",
                      "Hasła są wyłączone, więc tylko kluczem — to dużo bezpieczniej, ale lepiej logować się zwykłym kontem i używać sudo.",
                      "W /etc/ssh/sshd_config: PermitRootLogin prohibit-password (albo no)."))
    else:
        out.append(_f("ssh_root", "ok", "Root nie może logować się przez SSH hasłem"))
    if pwd == "yes":
        out.append(_f("ssh_password", "warning", "SSH przyjmuje logowanie hasłem dla wszystkich kont",
                      "Konta SFTP z panelu i tak mają hasło osobno; zwykłe konta i administratorzy powinni logować się kluczem.",
                      "Ustawienia → Logowanie do serwera kluczem SSH: dodaj klucz roota i sprawdź logowanie nim, potem kliknij „Wyłącz logowanie hasłem przez SSH”. Konta SFTP z panelu dalej działają tak, jak im ustawiono."))
    else:
        out.append(_f("ssh_password", "ok", "SSH: logowanie hasłem wyłączone (poza kontami SFTP z panelu)"))
    if s.get("permitemptypasswords") == "yes":
        out.append(_f("ssh_empty", "critical", "SSH pozwala logować się bez hasła", "", "W /etc/ssh/sshd_config: PermitEmptyPasswords no."))
    return out


def check_firewall() -> List[dict]:
    from app.routers import firewall as fw
    st = fw._status()
    if not st["installed"]:
        return [_f("ufw", "critical", "Brak zapory (UFW nie jest zainstalowany)",
                   "Każda usługa nasłuchująca na serwerze jest dostępna z internetu.", "Instalator → UFW, potem zakładka Firewall → „Włącz”.")]
    if not st["active"]:
        return [_f("ufw", "critical", "Zapora jest wyłączona", "Każda usługa nasłuchująca na serwerze jest dostępna z internetu.",
                   "Zakładka Firewall → „Włącz” (panel sam zostawi otwarte SSH i panel).")]
    if st["default_incoming"].lower() == "allow":
        return [_f("ufw", "critical", "Zapora domyślnie przepuszcza cały ruch przychodzący", "",
                   "W terminalu: sudo ufw default deny incoming")]
    return [_f("ufw", "ok", "Zapora jest włączona i domyślnie blokuje ruch przychodzący")]


def check_ports() -> List[dict]:
    from app.routers import firewall as fw
    st = fw._status()
    rules = fw.parse_rules(run_cmd(["ufw", "status", "numbered"]).stdout or "")
    ports = fw.parse_ports(run_cmd(["ss", "-tulpnH"]).stdout or "")
    out = []
    for p in ports:
        name = RISKY_PORTS.get(p["port"])
        if not name or not p["public"]:
            continue
        open_ = not st["active"] or st["default_incoming"].lower() == "allow" or fw._port_state(p["port"], p["protocol"], rules) == "ALLOW"
        if open_:
            out.append(_f(f"port_{p['port']}", "critical", f"{name} (port {p['port']}) jest dostępny z internetu",
                          "Bazy danych i pamięci podręczne to częsty cel ataków — wystarczy słabe hasło albo brak hasła.",
                          f"Zablokuj port {p['port']} w zakładce Firewall i ustaw usługę tak, żeby słuchała tylko na 127.0.0.1."))
        else:
            out.append(_f(f"port_{p['port']}", "warning", f"{name} (port {p['port']}) słucha na wszystkich adresach",
                          "Zapora go teraz blokuje, ale jeden błąd w regułach i będzie widoczny w internecie.",
                          "Ustaw usługę tak, żeby słuchała tylko na 127.0.0.1 (bind-address / bind)."))
    r = run_cmd(["docker", "ps", "--format", "{{.Names}}\t{{.Ports}}"])
    if r.ok:
        exposed = [line.split("\t")[0] for line in r.stdout.splitlines() if "0.0.0.0:" in line or "[::]:" in line]
        if exposed:
            out.append(_f("docker_ports", "warning", f"Kontenery Docker z portami otwartymi na świat: {', '.join(exposed[:5])}",
                          "Docker omija reguły UFW — te porty są dostępne z internetu nawet przy włączonej zaporze.",
                          "W pliku compose zamień „8080:80” na „127.0.0.1:8080:80” i wystaw usługę przez nginx z SSL."))
    if not out:
        out.append(_f("ports", "ok", "Bazy danych i usługi wewnętrzne nie są wystawione do internetu"))
    return out


def check_fail2ban() -> List[dict]:
    from app import scanblock
    if not scanblock.installed():
        return [_f("fail2ban", "warning", "Fail2ban nie jest zainstalowany",
                   "Nikt nie blokuje adresów, które zgadują hasła do SSH i skanują strony.",
                   "Zakładka Firewall → „Automatyczne blokowanie skanerów” → włącz (panel zainstaluje Fail2ban).")]
    out = []
    if run_cmd(["systemctl", "is-active", "fail2ban"]).stdout.strip() != "active":
        out.append(_f("fail2ban", "warning", "Fail2ban jest zainstalowany, ale nie działa", "", "W terminalu: sudo systemctl enable --now fail2ban"))
    if not scanblock.enabled():
        out.append(_f("scanblock", "warning", "Automatyczne blokowanie skanerów jest wyłączone", "",
                      "Zakładka Firewall → „Automatyczne blokowanie skanerów” → „Włącz”."))
    return out or [_f("fail2ban", "ok", "Fail2ban działa i blokuje skanery")]


def check_accounts() -> List[dict]:
    out = []
    try:
        uid0 = [l.split(":")[0] for l in PASSWD.read_text(encoding="utf-8", errors="replace").splitlines()
                if l.count(":") >= 6 and l.split(":")[2] == "0" and l.split(":")[0] != "root"]
    except OSError:
        uid0 = []
    if uid0:
        out.append(_f("uid0", "critical", f"Konta z prawami roota poza rootem: {', '.join(uid0)}",
                      "Często tak wygląda furtka zostawiona przez włamywacza.", "Sprawdź, skąd się wzięły; jeśli nie wiesz — usuń (userdel)."))
    try:
        empty = [l.split(":")[0] for l in SHADOW.read_text(encoding="utf-8", errors="replace").splitlines()
                 if l.count(":") >= 2 and l.split(":")[1] == ""]
        if empty:
            out.append(_f("empty_pw", "critical", f"Konta bez hasła: {', '.join(empty[:10])}", "Na takie konto można wejść bez hasła.",
                          "Ustaw hasło (passwd NAZWA) albo zablokuj konto (passwd -l NAZWA)."))
        if SHADOW.stat().st_mode & 0o004:
            out.append(_f("shadow_perm", "critical", "Plik z hasłami systemu (/etc/shadow) jest czytelny dla wszystkich", "",
                          "W terminalu: sudo chmod 640 /etc/shadow"))
    except OSError:
        pass
    return out or [_f("accounts", "ok", "Konta systemowe wyglądają poprawnie")]


def check_certificates() -> List[dict]:
    r = run_cmd(["certbot", "certificates"], timeout=60)
    if not r.ok:
        return []
    out = []
    for block in r.stdout.split("Certificate Name:")[1:]:
        name = block.split()[0]
        if "INVALID" in block or "EXPIRED" in block:
            out.append(_f(f"cert_{name}", "critical", f"Certyfikat SSL dla {name} wygasł",
                          "Przeglądarki pokazują odwiedzającym ostrzeżenie o niebezpiecznej stronie.",
                          f"Strony i Domeny → {name} → SSL → wystaw ponownie (albo w terminalu: sudo certbot renew)."))
            continue
        m = re.search(r"VALID: (\d+) day", block)
        if m and int(m.group(1)) <= 10:
            out.append(_f(f"cert_{name}", "warning", f"Certyfikat SSL dla {name} wygasa za {m.group(1)} dni",
                          "Certbot powinien go odnowić sam — skoro jeszcze tego nie zrobił, coś blokuje odnowienie.",
                          "W terminalu: sudo certbot renew --dry-run (pokaże przyczynę)."))
    return out or [_f("certs", "ok", "Certyfikaty SSL są ważne")]


def check_sites() -> List[dict]:
    from app import siteapps
    from app.routers import domains
    out = []
    for d in domains.site_names():
        root = siteapps.site_root(domains.NGINX_AVAILABLE, d)
        if not root or not root.is_dir():
            continue
        conf = (domains.NGINX_AVAILABLE / d).read_text(encoding="utf-8", errors="replace")
        hidden_denied = re.search(r"location\s+~\s+/\\\.", conf) is not None
        leaks = [n for n in (".env", ".git", ".env.local", "wp-config.php.bak", "backup.sql", "dump.sql") if (root / n).exists()]
        if leaks and not hidden_denied:
            out.append(_f(f"leak_{d}", "critical", f"{d}: w folderze publicznym leżą {', '.join(leaks)}",
                          "Takie pliki mogą być do pobrania z internetu, a zwykle zawierają hasła do bazy.",
                          f"Przenieś je poza folder strony ({root}) albo usuń."))
        writable, n = 0, 0
        for f in root.rglob("*"):
            n += 1
            if n > 20000:
                break
            try:
                if f.is_file() and not f.is_symlink() and f.stat().st_mode & 0o002:
                    writable += 1
            except OSError:
                continue
        if writable:
            out.append(_f(f"writable_{d}", "warning", f"{d}: pliki, które może zmieniać każdy użytkownik serwera: {writable}",
                          "Uprawnienia „777” ułatwiają podmianę plików strony po włamaniu do innej strony.",
                          f"W terminalu: sudo find {root} -type f -perm -o+w -exec chmod o-w {{}} +"))
    return out or [_f("sites", "ok", "Pliki stron: nie znaleziono haseł w folderach publicznych ani plików 777")]


def check_web() -> List[dict]:
    out = []
    for ini in sorted(PHP_DIR.glob("*/fpm/php.ini")):
        try:
            text = ini.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if re.search(r"^\s*display_errors\s*=\s*On", text, re.M | re.I):
            out.append(_f("php_errors", "warning", f"PHP pokazuje błędy odwiedzającym ({ini.parent.parent.name})",
                          "Komunikaty błędów zdradzają ścieżki, nazwy baz i wersje — gotowa mapa dla atakującego.",
                          f"W {ini}: display_errors = Off, potem restart PHP-FPM."))
        if re.search(r"^\s*expose_php\s*=\s*On", text, re.M | re.I):
            out.append(_f("php_expose", "warning", f"PHP ogłasza swoją wersję w nagłówkach ({ini.parent.parent.name})",
                          "Ułatwia dobranie gotowego ataku na daną wersję.", f"W {ini}: expose_php = Off, potem restart PHP-FPM."))
    try:
        conf = NGINX_CONF.read_text(encoding="utf-8", errors="replace")
        if not re.search(r"^\s*server_tokens\s+off", conf, re.M):
            out.append(_f("nginx_tokens", "warning", "nginx ogłasza swoją wersję", "Ułatwia dobranie gotowego ataku na daną wersję.",
                          "W /etc/nginx/nginx.conf w sekcji http: server_tokens off; potem nginx -t && systemctl reload nginx."))
    except OSError:
        pass
    return out or [_f("web", "ok", "nginx i PHP nie zdradzają wersji ani błędów")]


def check_mongo() -> List[dict]:
    from app import mongo
    if not mongo.installed() or not Path("/etc/mongod.conf").exists():
        return []
    if mongo.auth_enabled():
        return [_f("mongo_auth", "ok", "MongoDB wymaga loginu i hasła")]
    return [_f("mongo_auth", "critical", "MongoDB wpuszcza bez hasła",
               "Każdy program na serwerze — także włamanie na którąkolwiek stronę — może czytać i kasować wszystkie bazy Mongo.",
               "Bazy danych → MongoDB → „Zabezpiecz MongoDB” (najpierw daj aplikacjom własne konta).")]


CHECKS = [("Aktualizacje", check_updates), ("SSH", check_ssh), ("Zapora", check_firewall), ("Otwarte porty", check_ports),
          ("Fail2ban", check_fail2ban), ("MongoDB", check_mongo), ("Konta", check_accounts), ("Certyfikaty SSL", check_certificates),
          ("Pliki stron", check_sites), ("Serwer WWW i PHP", check_web)]


def quick_scan() -> dict:
    findings = []
    for group, fn in CHECKS:
        try:
            for f in fn():
                findings.append({**f, "group": group})
        except Exception as e:  # noqa: BLE001 — one broken check must not hide the others
            findings.append({**_f(f"err_{group}", "warning", f"Nie udało się sprawdzić: {group}", str(e)[:200]), "group": group})
    order = {"critical": 0, "warning": 1, "ok": 2}
    findings.sort(key=lambda f: order.get(f["level"], 3))
    counts = {k: sum(f["level"] == k for f in findings) for k in order}
    return {"time": time.strftime("%Y-%m-%d %H:%M"), "findings": findings, "counts": counts}


# ---------------------------------------------------------------- Lynis (full audit, optional)

_lynis = {"state": "idle", "error": ""}
_lynis_lock = threading.Lock()


def parse_lynis(text: str) -> dict:
    index, warnings, suggestions = None, [], []
    for line in text.splitlines():
        if line.startswith("hardening_index="):
            try:
                index = int(line.split("=", 1)[1])
            except ValueError:
                pass
        elif line.startswith(("warning[]=", "suggestion[]=")):
            parts = line.split("=", 1)[1].split("|")
            item = {"id": parts[0], "text": parts[1] if len(parts) > 1 else "",
                    "detail": parts[2] if len(parts) > 2 and parts[2] not in ("-", "") else ""}
            (warnings if line.startswith("warning") else suggestions).append(item)
    return {"hardening_index": index, "warnings": warnings, "suggestions": suggestions}


def lynis_status() -> dict:
    with _lynis_lock:
        st = dict(_lynis)
    try:
        st["last"] = json.loads(LYNIS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        st["last"] = None
    return st


def _run_lynis() -> None:
    try:
        if not run_cmd(["which", "lynis"]).ok:
            r = run_cmd(["apt-get", "install", "-y", "--no-remove", "lynis"], timeout=600)
            if not r.ok:
                raise RuntimeError(cmd_error(r, "Instalacja Lynis"))
        r = run_cmd(["lynis", "audit", "system", "--quick", "--no-colors", "--cronjob"], timeout=1200)
        if not LYNIS_REPORT.exists():
            raise RuntimeError(cmd_error(r, "Lynis") if not r.ok else "Lynis nie zapisał raportu")
        result = parse_lynis(LYNIS_REPORT.read_text(encoding="utf-8", errors="replace"))
        result["time"] = time.strftime("%Y-%m-%d %H:%M")
        _write_private(LYNIS_FILE, json.dumps(result, ensure_ascii=False))
        with _lynis_lock:
            _lynis.update(state="done", error="")
    except Exception as e:  # noqa: BLE001
        with _lynis_lock:
            _lynis.update(state="error", error=str(e)[:500])


def start_lynis() -> bool:
    with _lynis_lock:
        if _lynis["state"] == "running":
            return False
        _lynis.update(state="running", error="")
    threading.Thread(target=_run_lynis, daemon=True).start()
    return True
