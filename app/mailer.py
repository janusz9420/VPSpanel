"""Outgoing e-mail: one SMTP configuration for the whole panel plus editable templates.

Stored in <PANEL_CONFIG_DIR>/mail.json (0600, holds the SMTP password). On first
use the SMTP settings are taken over from the older alerts.json.
"""
import base64
import html
import json
import os
import re
import smtplib
import ssl
from email.message import EmailMessage
from pathlib import Path
from typing import Dict, List, Optional

from app.users import CONFIG_DIR, _write_private

MAIL_FILE = CONFIG_DIR / "mail.json"
DEFAULT_SMTP = {"host": "localhost", "port": 25, "security": "none", "username": "", "password": "", "sender": ""}

KEY_HOWTO = ("FileZilla: Menedżer stron → protokół SFTP → Typ logowania „Plik z kluczem” → wskaż plik z załącznika. "
             "Terminal: sftp -i ścieżka/do/pliku login@serwer (inny port: dodaj -P numer).")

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
Panel aplikacji: {{aplikacja_admin_adres}}
Login: {{aplikacja_admin_login}}
Hasło: {{aplikacja_admin_haslo}}

BAZA DANYCH
Silnik: {{baza_silnik}}
Serwer: {{baza_serwer}}
Nazwa bazy: {{baza_nazwa}}
Użytkownik: {{baza_uzytkownik}}
Hasło: {{baza_haslo}}

PLIKI STRONY (SFTP)
Serwer: {{ftp_serwer}}, port {{ftp_port}}, protokół SFTP (np. w FileZilli)
Login: {{ftp_login}}
Hasło: {{ftp_haslo}}
Klucz SSH: {{ftp_klucz}}
Jak użyć klucza: {{ftp_klucz_jak}}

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
            "ftp_serwer": "Serwer SFTP", "ftp_port": "Port SFTP", "ftp_login": "Login SFTP", "ftp_haslo": "Hasło SFTP",
            "ftp_klucz": "Klucz SSH do SFTP (plik w załączniku)", "ftp_klucz_jak": "Jak połączyć się kluczem",
            "limit_dysku": "Limit miejsca na pliki", "limit_bazy": "Limit bazy danych",
        },
        "sample": {
            "domena": "mojsklep.pl", "adres_strony": "https://mojsklep.pl", "aplikacja": "WooCommerce",
            "aplikacja_admin_adres": "https://mojsklep.pl/admin_3f9a1c", "aplikacja_admin_login": "admin", "aplikacja_admin_haslo": "Tq7Bn2Kd9Wm4Lx8Z",
            "adres_panelu": "https://203.0.113.10:8080", "login_panelu": "mojsklep", "haslo_panelu": "Xk3pL9qWm2Rt7vB4",
            "baza_silnik": "MySQL / MariaDB", "baza_serwer": "localhost", "baza_nazwa": "mojsklep_woo",
            "baza_uzytkownik": "mojsklep_woo", "baza_haslo": "a8Fh2kLq9Zx4Wp7N", "ftp_serwer": "203.0.113.10", "ftp_port": "22",
            "ftp_login": "mojsklep_ftp", "ftp_haslo": "wyłączone — logujesz się kluczem SSH",
            "ftp_klucz": "plik mojsklep_ftp_mojsklep-pl_ed25519 w załączniku", "ftp_klucz_jak": KEY_HOWTO, "limit_dysku": "5 GB", "limit_bazy": "1 GB",
        },
    },
    "account_sftp": {
        "label": "Dane nowego konta SFTP",
        "subject": "{{domena}}: dane konta SFTP",
        "body": """Dzień dobry,

utworzono konto SFTP do plików strony {{domena}}.

KONTO SFTP
Serwer: {{ftp_serwer}}
Port: {{ftp_port}}
Protokół: SFTP (np. w FileZilli)
Login: {{ftp_login}}
Hasło: {{ftp_haslo}}

Pozdrawiamy""",
        "placeholders": {"domena": "Nazwa domeny", "ftp_serwer": "Serwer SFTP", "ftp_port": "Port SFTP",
                         "ftp_login": "Login SFTP", "ftp_haslo": "Hasło SFTP"},
        "sample": {"domena": "mojsklep.pl", "ftp_serwer": "mojsklep.pl", "ftp_port": "22",
                   "ftp_login": "mojsklep_sftp_k7m2", "ftp_haslo": "Qm5Tz8Lp2Vc6Hx9R"},
    },
    "account_db": {
        "label": "Dane nowej bazy danych",
        "subject": "Dane nowej bazy danych: {{baza_nazwa}}",
        "body": """Dzień dobry,

utworzono nową bazę danych. Poniżej są dane do połączenia ze strony lub aplikacji.

BAZA DANYCH
Strona: {{domena}}
Silnik: {{baza_silnik}}
Serwer: {{baza_serwer}}
Port: {{baza_port}}
Nazwa bazy: {{baza_nazwa}}
Użytkownik: {{baza_uzytkownik}}
Hasło: {{baza_haslo}}

Pozdrawiamy""",
        "placeholders": {"domena": "Nazwa domeny", "baza_silnik": "Silnik bazy", "baza_serwer": "Serwer bazy", "baza_port": "Port bazy",
                         "baza_nazwa": "Nazwa bazy", "baza_uzytkownik": "Użytkownik bazy", "baza_haslo": "Hasło bazy"},
        "sample": {"domena": "mojsklep.pl", "baza_silnik": "MySQL", "baza_serwer": "localhost", "baza_port": "3306",
                   "baza_nazwa": "mojsklep_db_k7m2", "baza_uzytkownik": "mojsklep_db_k7m2", "baza_haslo": "a8Fh2kLq9Zx4Wp7N"},
    },
    "account_supabase": {
        "label": "Dane Supabase dla strony",
        "subject": "{{domena}}: Supabase jest gotowy",
        "body": """Dzień dobry,

Supabase dla strony {{domena}} jest zainstalowany.

PANEL STUDIO
Adres: {{supabase_adres}}
Login: {{supabase_login}}
Hasło: {{supabase_haslo}}

DANE DO APLIKACJI
Adres API: {{supabase_adres}}
Klucz anon: {{supabase_anon}}

BAZA POSTGRES (tylko dla aplikacji na tym serwerze)
Serwer: {{baza_serwer}}
Port: {{baza_port}}
Nazwa bazy: {{baza_nazwa}}
Użytkownik: {{baza_uzytkownik}}
Hasło: {{baza_haslo}}

Tajny klucz service_role jest w panelu, na stronie domeny w zakładce Bazy danych.

Pozdrawiamy""",
        "placeholders": {"domena": "Nazwa domeny", "supabase_adres": "Adres Supabase", "supabase_login": "Login do Studio",
                         "supabase_haslo": "Hasło do Studio", "supabase_anon": "Klucz anon", "baza_serwer": "Serwer bazy",
                         "baza_port": "Port bazy", "baza_nazwa": "Nazwa bazy", "baza_uzytkownik": "Użytkownik bazy", "baza_haslo": "Hasło bazy"},
        "sample": {"domena": "mojsklep.pl", "supabase_adres": "https://supabase.mojsklep.pl", "supabase_login": "supabase",
                   "supabase_haslo": "S4f0c2a9b7e1d", "supabase_anon": "eyJhbGciOiJIUzI1NiJ9.przyklad", "baza_serwer": "127.0.0.1",
                   "baza_port": "55432", "baza_nazwa": "postgres", "baza_uzytkownik": "postgres.mojsklep", "baza_haslo": "a8Fh2kLq9Zx4Wp7N"},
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
    from app import sshaccess
    values = {"ftp_port": str(sshaccess.public_port()), **values}
    body = t["body"]
    if "ftp_port" not in body:  # a template saved before {{ftp_port}} existed
        body = body.replace("port 22,", "port {{ftp_port}},")
    if "ftp_klucz" not in body and values.get("ftp_klucz", "—") != "—":  # saved before SFTP keys: add the key lines
        body = body.replace("{{ftp_haslo}}\n", "{{ftp_haslo}}\nKlucz SSH: {{ftp_klucz}}\nJak użyć klucza: {{ftp_klucz_jak}}\n", 1)
    return render(t["subject"], values), render(body, values)


# ---------- graphic (HTML) version of a message ----------
# Built from the plain-text template, so editing the template in Settings changes both:
# a line in CAPITALS starts a section (a card), "Label: value" lines become rows,
# rows whose value is "—" (not used for this site) are left out.
_SECTION_ICONS = [("PANEL", "🖥️"), ("PLIK", "📁"), ("SFTP", "📁"), ("FTP", "📁"), ("STRON", "🌐"), ("BAZ", "🗄️"),
                  ("LIMIT", "📊"), ("POCZT", "✉️"), ("APLIKAC", "🧩")]
_SECRET_LABELS = ("hasło", "haslo", "password", "login", "użytkownik", "nazwa bazy")
_URL_RE = re.compile(r"(https?://[^\s<>\"]+)")
LOGO_FILE = Path(__file__).parent / "static" / "mail-logo.png"  # the panel's logo; mail apps don't show SVG
LOGO_CID = "vps-panel-logo"
_FONT = "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
_MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,monospace"


def _is_heading(line: str) -> bool:
    letters = [c for c in line if c.isalpha()]
    return bool(letters) and len(line) <= 60 and all(c.isupper() for c in letters) and ":" not in line


def _inline(text: str) -> str:
    """Escape text and turn web addresses into links."""
    out, last = [], 0
    for m in _URL_RE.finditer(text):
        out.append(html.escape(text[last:m.start()]))
        url = m.group(1).rstrip(".,)")
        out.append(f'<a href="{html.escape(url)}" style="color:#059669;text-decoration:none;font-weight:600;word-break:break-all">{html.escape(url)}</a>')
        out.append(html.escape(m.group(1)[len(url):]))
        last = m.end()
    out.append(html.escape(text[last:]))
    return "".join(out)


def _row(label: str, value: str) -> str:
    if label.strip().lower().startswith(_SECRET_LABELS) and not _URL_RE.search(value):
        val = (f'<span style="font-family:{_MONO};font-size:14px;background:#f1f5f9;border:1px solid #e2e8f0;'
               f'border-radius:6px;padding:3px 8px;color:#0f172a;word-break:break-all">{html.escape(value)}</span>')
    else:
        val = f'<span style="font-size:14px;color:#0f172a;font-weight:600;overflow-wrap:anywhere">{_inline(value)}</span>'
    return (f'<tr><td style="padding:7px 0;color:#64748b;font-size:13px;width:36%;padding-right:10px;vertical-align:top;overflow-wrap:anywhere">{html.escape(label)}</td>'
            f'<td style="padding:7px 0;vertical-align:top">{val}</td></tr>')


def _note(text: str, small: bool = False) -> str:
    style = "margin:6px 0 0;color:#64748b;font-size:12px" if small else "margin:0 0 14px;color:#334155;font-size:15px;line-height:1.6"
    return f'<p style="{style}">{_inline(text)}</p>'


def logo_data_uri() -> str:
    return "data:image/png;base64," + base64.b64encode(LOGO_FILE.read_bytes()).decode() if LOGO_FILE.exists() else ""


def to_html(subject: str, body: str, logo_src: str = f"cid:{LOGO_CID}") -> str:
    blocks = [b.strip("\n") for b in re.split(r"\n\s*\n", body.strip())]
    parts = []
    for block in blocks:
        lines = [ln.rstrip() for ln in block.splitlines() if ln.strip()]
        if not lines:
            continue
        if _is_heading(lines[0]):
            title = lines[0].strip()
            icon = next((ic for key, ic in _SECTION_ICONS if key in title.upper()), "▪️")
            rows, notes = [], []
            for ln in lines[1:]:
                label, sep, value = ln.partition(":")
                if sep and label.strip() and len(label) <= 40 and value.strip():
                    if value.strip() in ("—", "-", ""):
                        continue
                    rows.append(_row(label.strip(), value.strip()))
                else:
                    notes.append(_note(ln.strip().strip("()"), small=True))
            if not rows and len(lines) > 1:
                continue  # nothing filled in for this site (e.g. no database)
            parts.append(
                '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
                'style="border:1px solid #e2e8f0;border-radius:12px;margin:0 0 14px;border-collapse:separate">'
                f'<tr><td style="padding:14px 18px 6px;font-size:12px;font-weight:700;letter-spacing:.08em;color:#059669">'
                f'{icon}&nbsp; {html.escape(title)}</td></tr>'
                f'<tr><td style="padding:0 18px 12px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="table-layout:fixed">'
                f'{"".join(rows)}</table>{"".join(notes)}</td></tr></table>')
        else:
            parts.append("".join(_note(ln.strip()) for ln in lines))
    return f"""<!DOCTYPE html>
<html lang="pl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(subject)}</title></head>
<body style="margin:0;padding:0;background:#f1f5f9;font-family:{_FONT}">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f1f5f9"><tr><td align="center" style="padding:28px 12px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:600px;background:#ffffff;border-radius:16px;overflow:hidden;box-shadow:0 1px 3px rgba(15,23,42,.08)">
<tr><td style="padding:22px 28px 18px;border-bottom:1px solid #f1f5f9">
<table role="presentation" cellpadding="0" cellspacing="0"><tr>
{f'<td style="padding-right:12px;vertical-align:middle"><img src="{logo_src}" width="40" height="40" alt="" style="display:block;border:0;border-radius:10px"></td>' if logo_src else ''}
<td style="vertical-align:middle"><div style="font-size:16px;font-weight:700;color:#09090b;line-height:1.2">VPS Panel</div>
<div style="font-size:12px;color:#71717a;line-height:1.4">Zarządzanie serwerem</div></td></tr></table></td></tr>
<tr><td style="padding:24px 28px 12px">{"".join(parts)}</td></tr>
<tr><td style="padding:14px 28px 22px;border-top:1px solid #f1f5f9;color:#94a3b8;font-size:11px;line-height:1.5">
Wiadomość wysłana automatycznie przez panel serwera. Nie przekazuj tych danych nikomu.</td></tr>
</table></td></tr></table></body></html>"""


def send(to: List[str], subject: str, body: str, attachments: Optional[List[tuple]] = None) -> None:
    if not to:
        raise ValueError("Brak adresu odbiorcy")
    smtp = load_smtp()
    msg = EmailMessage()
    msg["Subject"] = subject
    host_name = os.uname().nodename if hasattr(os, "uname") else "localhost"
    msg["From"] = smtp.get("sender") or smtp.get("username") or f"vps-panel@{host_name}"
    msg["To"] = ", ".join(to)
    msg.set_content(body)
    has_logo = LOGO_FILE.exists()
    msg.add_alternative(to_html(subject, body, f"cid:{LOGO_CID}" if has_logo else ""), subtype="html")  # plain text stays as fallback
    if has_logo:  # the logo travels inside the message, so it shows without loading pictures from the web
        msg.get_payload()[1].add_related(LOGO_FILE.read_bytes(), "image", "png", cid=f"<{LOGO_CID}>", filename="logo.png")
    for name, data in attachments or []:  # e.g. the client's SSH private key
        msg.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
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
