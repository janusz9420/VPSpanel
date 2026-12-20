"""Outgoing e-mail: one SMTP configuration for the whole panel plus editable templates.

Stored in <PANEL_CONFIG_DIR>/mail.json (0600, holds the SMTP password). On first
use the SMTP settings are taken over from the older alerts.json.
"""
import json
import os
import re
import smtplib
import ssl
from email.message import EmailMessage
from typing import Dict, List

from app.users import CONFIG_DIR, _write_private

MAIL_FILE = CONFIG_DIR / "mail.json"
DEFAULT_SMTP = {"host": "localhost", "port": 25, "security": "none", "username": "", "password": "", "sender": ""}

TEMPLATES: Dict[str, dict] = {
    "welcome": {
        "label": "Dane dostępowe nowej strony",
        "subject": "Twoja strona {{domena}} jest gotowa",
        "body": """Dzień dobry,

Twoja strona {{domena}} została utworzona. Poniżej są dane dostępowe — zachowaj je w bezpiecznym miejscu.

PANEL ZARZĄDZANIA
Adres: {{adres_panelu}}
Login: {{login_panelu}}
Hasło: {{haslo_panelu}}
(przy pierwszym logowaniu panel poprosi o ustawienie własnego hasła)

STRONA
Adres: {{adres_strony}}
Aplikacja: {{aplikacja}}
Panel administracyjny aplikacji: {{aplikacja_admin_adres}}
Login: {{aplikacja_admin_login}}
Hasło: {{aplikacja_admin_haslo}}

BAZA DANYCH
Silnik: {{baza_silnik}}
Serwer: {{baza_serwer}}
Nazwa bazy: {{baza_nazwa}}
Użytkownik: {{baza_uzytkownik}}
Hasło: {{baza_haslo}}

PLIKI STRONY (SFTP)
Serwer: {{ftp_serwer}}, port 22, protokół SFTP (np. w FileZilli)
Login: {{ftp_login}}
Hasło: {{ftp_haslo}}

LIMITY
Miejsce na pliki: {{limit_dysku}}
Miejsce na bazę danych: {{limit_bazy}}

Pozdrawiamy""",
        "placeholders": {
            "domena": "Nazwa domeny", "adres_strony": "Adres strony (https://…)", "aplikacja": "Zainstalowana aplikacja",
            "aplikacja_admin_adres": "Panel administracyjny aplikacji (np. Moodle)", "aplikacja_admin_login": "Login do panelu aplikacji",
            "aplikacja_admin_haslo": "Hasło do panelu aplikacji",
            "adres_panelu": "Adres panelu", "login_panelu": "Login do panelu", "haslo_panelu": "Hasło do panelu",
            "baza_silnik": "Silnik bazy", "baza_serwer": "Serwer bazy", "baza_nazwa": "Nazwa bazy",
            "baza_uzytkownik": "Użytkownik bazy", "baza_haslo": "Hasło bazy",
            "ftp_serwer": "Serwer SFTP", "ftp_login": "Login SFTP", "ftp_haslo": "Hasło SFTP",
            "limit_dysku": "Limit miejsca na pliki", "limit_bazy": "Limit bazy danych",
        },
        "sample": {
            "domena": "mojsklep.pl", "adres_strony": "https://mojsklep.pl", "aplikacja": "WooCommerce",
            "aplikacja_admin_adres": "https://mojsklep.pl/admin_3f9a1c", "aplikacja_admin_login": "admin", "aplikacja_admin_haslo": "Tq7Bn2Kd9Wm4Lx8Z",
            "adres_panelu": "https://203.0.113.10:8080", "login_panelu": "mojsklep", "haslo_panelu": "Xk3pL9qWm2Rt7vB4",
            "baza_silnik": "MySQL / MariaDB", "baza_serwer": "localhost", "baza_nazwa": "mojsklep_woo",
            "baza_uzytkownik": "mojsklep_woo", "baza_haslo": "a8Fh2kLq9Zx4Wp7N", "ftp_serwer": "203.0.113.10",
            "ftp_login": "mojsklep_ftp", "ftp_haslo": "Qm5Tz8Lp2Vc6Hx9R", "limit_dysku": "5 GB", "limit_bazy": "1 GB",
        },
    },
    "limit_warning": {
        "label": "Ostrzeżenie: kończy się miejsce",
        "subject": "{{domena}}: wykorzystano {{procent}}% miejsca ({{rodzaj}})",
        "body": """Dzień dobry,

strona {{domena}} wykorzystuje {{zajete}} z {{limit}} ({{procent}}%) przydzielonego miejsca na: {{rodzaj}}.

Po przekroczeniu limitu wgrywanie nowych plików zostanie zablokowane. Usuń niepotrzebne pliki lub skontaktuj się z administratorem w sprawie zwiększenia limitu.

Pozdrawiamy""",
        "placeholders": {"domena": "Nazwa domeny", "rodzaj": "pliki strony / baza danych", "zajete": "Zajęte miejsce", "limit": "Limit", "procent": "Procent wykorzystania"},
        "sample": {"domena": "mojsklep.pl", "rodzaj": "pliki strony", "zajete": "4.6 GB", "limit": "5 GB", "procent": "92"},
    },
    "limit_exceeded": {
        "label": "Limit przekroczony",
        "subject": "{{domena}}: przekroczono limit miejsca ({{rodzaj}})",
        "body": """Dzień dobry,

strona {{domena}} przekroczyła przydzielony limit: {{zajete}} z {{limit}} ({{procent}}%) na: {{rodzaj}}.

{{skutek}}

Usuń niepotrzebne dane lub skontaktuj się z administratorem w sprawie zwiększenia limitu.

Pozdrawiamy""",
        "placeholders": {"domena": "Nazwa domeny", "rodzaj": "pliki strony / baza danych", "zajete": "Zajęte miejsce", "limit": "Limit", "procent": "Procent wykorzystania", "skutek": "Co zostało zablokowane"},
        "sample": {"domena": "mojsklep.pl", "rodzaj": "pliki strony", "zajete": "5.3 GB", "limit": "5 GB", "procent": "106",
                   "skutek": "Wgrywanie plików przez SFTP/FTP zostało zablokowane do czasu zwolnienia miejsca."},
    },
}


def _load_raw() -> dict:
    if MAIL_FILE.exists():
        return json.loads(MAIL_FILE.read_text(encoding="utf-8"))
    data = {"smtp": dict(DEFAULT_SMTP), "templates": {}}
    alerts = CONFIG_DIR / "alerts.json"
    if alerts.exists():  # take over SMTP settings saved by an older version
        try:
            data["smtp"].update(json.loads(alerts.read_text(encoding="utf-8")).get("smtp", {}))
        except (ValueError, OSError):
            pass
    return data


def load_smtp() -> dict:
    smtp = dict(DEFAULT_SMTP)
    smtp.update(_load_raw().get("smtp", {}))
    return smtp


def save_smtp(smtp: dict) -> None:
    data = _load_raw()
    data["smtp"] = smtp
    _write_private(MAIL_FILE, json.dumps(data, indent=2, ensure_ascii=False))


def public_smtp() -> dict:
    s = load_smtp()
    return {**s, "password": "", "has_password": bool(s.get("password"))}


def get_template(key: str) -> dict:
    base = TEMPLATES[key]
    saved = _load_raw().get("templates", {}).get(key, {})
    return {"subject": saved.get("subject", base["subject"]), "body": saved.get("body", base["body"]),
            "customized": bool(saved)}


def save_template(key: str, subject: str, body: str) -> None:
    data = _load_raw()
    data.setdefault("templates", {})[key] = {"subject": subject, "body": body}
    _write_private(MAIL_FILE, json.dumps(data, indent=2, ensure_ascii=False))


def reset_template(key: str) -> None:
    data = _load_raw()
    data.setdefault("templates", {}).pop(key, None)
    _write_private(MAIL_FILE, json.dumps(data, indent=2, ensure_ascii=False))


def render(text: str, values: Dict[str, str]) -> str:
    return re.sub(r"\{\{\s*([a-z_]+)\s*\}\}", lambda m: str(values.get(m.group(1), m.group(0))), text)


def render_template(key: str, values: Dict[str, str]) -> tuple:
    t = get_template(key)
    return render(t["subject"], values), render(t["body"], values)


def send(to: List[str], subject: str, body: str) -> None:
    if not to:
        raise ValueError("Brak adresu odbiorcy")
    smtp = load_smtp()
    msg = EmailMessage()
    msg["Subject"] = subject
    host_name = os.uname().nodename if hasattr(os, "uname") else "localhost"
    msg["From"] = smtp.get("sender") or smtp.get("username") or f"vps-panel@{host_name}"
    msg["To"] = ", ".join(to)
    msg.set_content(body)
    host, port, security = smtp.get("host") or "localhost", int(smtp.get("port") or 25), smtp.get("security", "none")
    if security == "ssl":
        server = smtplib.SMTP_SSL(host, port, timeout=20, context=ssl.create_default_context())
    else:
        server = smtplib.SMTP(host, port, timeout=20)
    try:
        if security == "starttls":
            server.starttls(context=ssl.create_default_context())
        if smtp.get("username"):
            server.login(smtp["username"], smtp.get("password", ""))
        server.send_message(msg)
    finally:
        try:
            server.quit()
        except smtplib.SMTPException:
            pass


def _hint(e: Exception, port: int, security: str) -> str:
    """What most likely went wrong, in words the admin can act on."""
    text = f"{type(e).__name__} {e}".lower()
    if isinstance(e, smtplib.SMTPAuthenticationError) or "authentication" in text or "535" in text:
        return ("Serwer odrzucił login lub hasło. Login to zwykle pełny adres skrzynki; "
                "w Gmailu potrzebne jest hasło aplikacji, a skrzynka musi już istnieć u dostawcy.")
    if (security == "starttls" and port == 465) or (security == "ssl" and port == 587) \
            or "wrong_version_number" in text or "wrong version number" in text or "unexpected eof" in text:
        return "Szyfrowanie nie pasuje do portu: port 465 = SSL/TLS, port 587 = STARTTLS."
    if isinstance(e, smtplib.SMTPSenderRefused) or "553" in text:
        return "Serwer nie pozwala wysyłać z tego adresu nadawcy — ustaw nadawcę na adres skrzynki, którą się logujesz."
    if isinstance(e, smtplib.SMTPRecipientsRefused):
        return "Serwer odrzucił adres odbiorcy — sprawdź, czy jest wpisany poprawnie."
    if "certificate" in text:
        return "Certyfikat serwera poczty się nie zgadza — sprawdź, czy adres serwera jest dokładnie taki, jak podaje dostawca."
    if isinstance(e, (TimeoutError, ConnectionRefusedError)) or "timed out" in text or "refused" in text:
        return (f"Brak połączenia z serwerem na porcie {port}. Sprawdź adres serwera i port; "
                "jeśli to port 25, operator najpewniej go blokuje — użyj 587 albo 465.")
    if "name or service not known" in text or "getaddrinfo" in text or "nodename" in text:
        return "Nie ma takiego serwera poczty — sprawdź pisownię adresu serwera."
    return ""


def describe_error(e: Exception) -> str:
    s = load_smtp()
    port, security = int(s.get("port") or 25), s.get("security", "none")
    hint = _hint(e, port, security)
    return (f"Nie udało się wysłać e-maila przez {s.get('host')}:{port}" + (f"\n{hint}" if hint else "")
            + f"\n{type(e).__name__}: {e}")
