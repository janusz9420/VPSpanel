"""Access data of a newly created SFTP account or database: who gets it by e-mail, and sending it.

An administrator may send it to any address (by default the owner of the site, else their
own). A client can only send it to the address of their own panel account, so the panel
cannot be used to mail strangers. The password is not stored: it is shown once in the
browser that created the account and sent in the e-mail.
"""
from fastapi import HTTPException, Request

from app import mailer
from app.system import validate_email
from app.users import current_user, is_admin, load_users, require_domain


def contact(request: Request, domain: str = "") -> dict:
    """{"mail_to": default address, "can_change": may another address be given}"""
    me = current_user(request)
    if domain:
        require_domain(request, domain)
    users = load_users()
    own = users.get(me["username"], {}).get("email", "")
    if not is_admin(request):
        return {"mail_to": own, "can_change": False}
    from app import siteapps
    owner = (siteapps.load_sites().get(domain) or {}).get("owner", "") if domain else ""
    return {"mail_to": users.get(owner, {}).get("email", "") or own, "can_change": True}


def recipient(request: Request, domain: str, mail_to: str) -> str:
    """The address to use; checked before anything is created."""
    c = contact(request, domain)
    if not c["can_change"]:
        if not c["mail_to"]:
            raise HTTPException(status_code=400, detail="Twoje konto w panelu nie ma adresu e-mail — odznacz wysyłkę albo poproś administratora o jego dodanie")
        return c["mail_to"]
    try:
        return validate_email(mail_to or c["mail_to"])
    except ValueError:
        raise HTTPException(status_code=400, detail="Podaj poprawny adres e-mail albo odznacz wysyłkę")


def send(request: Request, template: str, to: str, values: dict) -> dict:
    return deliver(template, to, values, is_admin(request))


def deliver(template: str, to: str, values: dict, admin: bool = False) -> dict:
    """The account already exists, so a failed e-mail is reported, not raised."""
    try:
        subject, body = mailer.render_template(template, values)
        mailer.send([to], subject, body)
        return {"mail_sent": True, "mail_to": to}
    except Exception as e:  # noqa: BLE001
        why = mailer.describe_error(e) if admin else "Nie udało się wysłać e-maila — zapisz dane teraz."
        return {"mail_sent": False, "mail_to": to, "mail_error": why}
