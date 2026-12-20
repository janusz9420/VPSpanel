"""Quick site wizard: domain + client account + database + FTP + app + limits,
with the access data sent by e-mail to the client.

Generated passwords are never returned to the admin through the API. They are
kept in memory only until the welcome e-mail is sent, so a failed send can be
retried ("Wyślij ponownie") without showing them.
"""
import shutil
import threading
from datetime import datetime
from typing import Dict, List, Optional

from app import mailer, siteapps
from app.users import _new_user, load_users, save_users

_jobs: Dict[str, dict] = {}
_pending: Dict[str, dict] = {}  # domain -> {"to": [...], "values": {...}} until the e-mail is sent
_lock = threading.Lock()

DB_ENGINES = {"mysql": "MySQL", "postgresql": "PostgreSQL", "mongodb": "MongoDB", "none": "brak"}


def get_db_engines() -> Dict[str, str]:
    mysql_label = "MariaDB" if shutil.which("mariadbd") or shutil.which("mariadb") else "MySQL"
    return {
        "mysql": mysql_label,
        "postgresql": "PostgreSQL",
        "mongodb": "MongoDB",
        "none": "brak",
    }
APP_LABELS = {"static": "Pusta strona HTML", "php": "Czyste PHP", **{k: v["name"] for k, v in siteapps.APPS.items()}}


def fmt_mb(mb: int) -> str:
    return f"{mb / 1024:.1f} GB".replace(".0 GB", " GB") if mb >= 1024 else f"{mb} MB"


def job(domain: str) -> dict:
    j = dict(_jobs.get(domain, {}))
    j["can_resend"] = domain in _pending
    return j


def _step(domain: str, label: str, state: str = "running", detail: str = "") -> None:
    with _lock:
        steps = _jobs[domain]["steps"]
        if steps and steps[-1]["label"] == label:
            steps[-1].update(state=state, detail=detail)
        else:
            steps.append({"label": label, "state": state, "detail": detail})


def send_welcome(domain: str, to: Optional[List[str]] = None) -> None:
    p = _pending.get(domain)
    if not p:
        raise RuntimeError("Dane dostępowe zostały już wysłane i usunięte z pamięci panelu. Zresetuj hasła, aby wysłać nowe.")
    recipients = to or p["to"]
    subject, body = mailer.render_template("welcome", p["values"])
    mailer.send(recipients, subject, body, attachments=p.get("files") or [])
    with _lock:
        _pending.pop(domain, None)  # forget the passwords as soon as they are delivered
        if domain in _jobs:
            _jobs[domain].update(mail_sent=True, mail_error="", mail_to=recipients)


def run(cfg: dict) -> None:
    from app.routers import appstore, domains  # local import: avoids cycles at startup

    domain, username = cfg["domain"], cfg["username"]
    values = {k: "—" for k in mailer.TEMPLATES["welcome"]["placeholders"]}
    values.update(domena=domain, adres_strony=f"https://{domain}", adres_panelu=cfg["panel_url"],
                  aplikacja=APP_LABELS.get(cfg["app"], cfg["app"]), limit_dysku=fmt_mb(cfg["disk_mb"]),
                  limit_bazy=fmt_mb(cfg["db_mb"]) if cfg["db_engine"] != "none" else "—")
    record = {"owner": username, "limits": {"disk_mb": cfg["disk_mb"], "db_mb": cfg["db_mb"]},
              "created_at": datetime.now().strftime("%Y-%m-%d %H:%M"), "created_by": cfg["admin"]}
    files: list = []  # (filename, bytes) attached to the welcome e-mail
    try:
        runtime = "static" if cfg["app"] == "static" else "php"
        _step(domain, "Tworzenie domeny i konfiguracji nginx")
        res = domains.add_domain(domains.DomainCreate(domain=domain, runtime=runtime))
        root = siteapps.site_root(domains.NGINX_AVAILABLE, domain)
        _step(domain, "Tworzenie domeny i konfiguracji nginx", "done",
              "SSL wystawiony" if res.get("ssl") == "issued" else "SSL: wystaw później (sprawdź DNS)")
        siteapps.update_site(domain, record)

        _step(domain, "Konto w panelu")
        users = load_users()
        if cfg["new_user"]:
            panel_pass = siteapps.gen_password(16)
            users[username] = _new_user(panel_pass, "user", [domain], must_change=True)
            users[username]["email"] = cfg["email"]
            values.update(login_panelu=username, haslo_panelu=panel_pass)
        else:
            u = users[username]
            u["domains"] = sorted(set(u.get("domains", [])) | {domain})
            values.update(login_panelu=username, haslo_panelu="(Twoje dotychczasowe hasło)")
        save_users(users)
        _step(domain, "Konto w panelu", "done", ("nowe konto: " if cfg["new_user"] else "dodano domenę do konta: ") + username)

        notes: List[str] = []
        if cfg["app"] in siteapps.APPS:
            step_name = f"Instalacja {APP_LABELS[cfg['app']]}" + (" i bazy danych" if siteapps.APPS[cfg["app"]].get("db", True) else "")
            _step(domain, step_name)
            rec = siteapps.install(cfg["app"], domain, root, f"{username}_", cfg["email"])
            db = rec["db"]
            if not rec.get("app_admin") or not rec["app_admin"].get("password"):
                values.update(aplikacja_admin_adres="konto administratora ustawisz przy pierwszym wejściu na stronę",
                              aplikacja_admin_login="—", aplikacja_admin_haslo="—")
            else:
                values.update(aplikacja_admin_adres=rec["app_admin"]["url"], aplikacja_admin_login=rec["app_admin"]["user"],
                              aplikacja_admin_haslo=rec["app_admin"]["password"])
            _step(domain, step_name, "done", f"baza {db['name']}" if db else "gotowe")
        elif cfg["db_engine"] != "none":
            _step(domain, "Tworzenie bazy danych")
            if cfg["db_engine"] == "postgresql":
                siteapps._ensure_postgres(notes)
                db = siteapps.create_pg_db(domain, f"{username}_")
            elif cfg["db_engine"] == "mongodb":
                from app.routers import databases as db_router
                db_name = f"{username}_db"[:32]
                db_user = f"{username}_u"[:32]
                db_pass = siteapps.gen_password(16)
                db_router.create_database(db_router.DatabaseCreate(
                    engine="mongodb", db_name=db_name, username=db_user, password=db_pass
                ))
                db = {"engine": "mongodb", "host": "localhost", "name": db_name, "user": db_user, "password": db_pass}
            else:
                siteapps._ensure_mysql(notes)
                db = siteapps._create_db(domain, f"{username}_", "db")
            siteapps.update_site(domain, {"db": db})
            _step(domain, "Tworzenie bazy danych", "done", db["name"])
        else:
            db = None
        if db:
            values.update(baza_silnik=DB_ENGINES[db.get("engine", "mysql")], baza_serwer=db["host"],
                          baza_nazwa=db["name"], baza_uzytkownik=db["user"], baza_haslo=db["password"])

        if cfg["ftp"]:
            # SFTP (port 22) is the default way in; plain FTP works too if vsftpd is installed
            _step(domain, "Konto SFTP")
            slug = domain.replace(".", "_").replace("-", "_")[:16]
            ftp_user = f"{username}_ftp"[:32] if cfg["new_user"] else f"{username}_{slug}"[:32]
            ftp_pass = siteapps.gen_password(16)
            domains.create_ftp_user(domain, ftp_user, ftp_pass, str(root))
            siteapps.update_site(domain, {"ftp_user": ftp_user})
            values.update(ftp_serwer=cfg["server_host"], ftp_login=ftp_user, ftp_haslo=ftp_pass)
            from app import sftp
            if sftp.enabled(ftp_user):
                _step(domain, "Konto SFTP", "done", ftp_user)
                if cfg.get("ftp_key", True):
                    # a key instead of the password: the private half goes only to the client, attached to the
                    # welcome e-mail (kept in memory until it is sent, like the passwords); password login off
                    _step(domain, "Klucz SSH do SFTP (logowanie hasłem wyłączone)")
                    from app import sshkeys
                    label = "Klucz SSH do SFTP (logowanie hasłem wyłączone)"
                    try:
                        gen = sshkeys.generate(ftp_user, f"{ftp_user}@{domain}")
                    except (RuntimeError, ValueError) as e:  # the password keeps working
                        gen = None
                        _step(domain, label, "error", f"{e} — konto loguje się hasłem; klucz dodasz w oknie „Klucze SSH” konta")
                    if gen:
                        keyfile = f"{ftp_user}_{domain.replace('.', '-')}_ed25519"
                        files.append((keyfile, gen["private_key"].encode()))
                        values.update(ftp_klucz=f"plik {keyfile} w załączniku", ftp_klucz_jak=mailer.KEY_HOWTO)
                        try:
                            sshkeys.set_key_only(ftp_user, True)
                            values.update(ftp_haslo="wyłączone — logujesz się kluczem SSH")
                            _step(domain, label, "done", gen["key"].get("fingerprint", ""))
                        except (RuntimeError, ValueError) as e:  # key sent, the password stays on
                            _step(domain, label, "error", f"klucz utworzony, ale hasła nie udało się wyłączyć: {e} — "
                                  "wyłączysz je w oknie „Klucze SSH” konta")
            else:  # the account and FTP work; SFTP can be switched on later from the site page
                _step(domain, "Konto SFTP", "error",
                      f"{ftp_user}: konto utworzone, ale SFTP się nie włączyło — na stronie domeny kliknij „Włącz SFTP”, żeby zobaczyć powód")

        siteapps.forget_usage(domain)
        with _lock:
            _pending[domain] = {"to": [cfg["email"]], "values": values, "files": files}
            _jobs[domain].update(state="done", notes=notes)
    except Exception as e:  # noqa: BLE001 — every failure is shown in full
        with _lock:
            steps = _jobs[domain]["steps"]
            if steps and steps[-1]["state"] == "running":
                steps[-1]["state"] = "error"
            _jobs[domain].update(state="error", error=str(getattr(e, "detail", "") or e))
        return

    _step(domain, f"Wysyłka danych dostępowych na {cfg['email']}")
    try:
        send_welcome(domain)
        _step(domain, f"Wysyłka danych dostępowych na {cfg['email']}", "done")
    except Exception as e:  # noqa: BLE001
        msg = mailer.describe_error(e) if not isinstance(e, RuntimeError) else str(e)
        with _lock:
            _jobs[domain].update(mail_sent=False, mail_error=msg)
        _step(domain, f"Wysyłka danych dostępowych na {cfg['email']}", "error", "")


def start(cfg: dict) -> bool:
    domain = cfg["domain"]
    with _lock:
        if _jobs.get(domain, {}).get("state") == "running":
            return False
        _jobs[domain] = {"state": "running", "steps": [], "error": "", "mail_sent": False, "mail_error": "",
                         "mail_to": [cfg["email"]], "username": cfg["username"], "new_user": cfg["new_user"],
                         "started": datetime.now().strftime("%H:%M:%S")}
    threading.Thread(target=run, args=(cfg,), name=f"provision-{domain}", daemon=True).start()
    return True


def disk_free() -> dict:
    try:
        du = shutil.disk_usage("/")
        return {"free": du.free, "total": du.total}
    except OSError:
        return {}
