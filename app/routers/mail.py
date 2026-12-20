import re
from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app import mailer
from app.system import validate_email
from app.users import require_admin

router = APIRouter(prefix="/api/mail", tags=["mail"])
HOST_RE = re.compile(r"^[A-Za-z0-9.\-]{1,253}$")


class SmtpIn(BaseModel):
    host: str = "localhost"
    port: int = 25
    security: str = "none"
    username: str = ""
    password: Optional[str] = None  # empty = keep the stored one
    sender: str = ""


class TemplateIn(BaseModel):
    subject: str
    body: str


class TestIn(BaseModel):
    to: str


@router.get("")
def overview(request: Request):
    require_admin(request)
    return {
        "smtp": mailer.public_smtp(),
        "templates": [
            {"key": k, "label": t["label"], **mailer.get_template(k), "placeholders": t["placeholders"], "sample": t["sample"]}
            for k, t in mailer.TEMPLATES.items()
        ],
    }


@router.put("/smtp")
def save_smtp(payload: SmtpIn, request: Request):
    require_admin(request)
    host = payload.host.strip() or "localhost"
    if not HOST_RE.match(host):
        raise HTTPException(status_code=400, detail="Niepoprawny serwer SMTP")
    if not (1 <= payload.port <= 65535):
        raise HTTPException(status_code=400, detail="Niepoprawny port SMTP")
    if payload.security not in ("none", "starttls", "ssl"):
        raise HTTPException(status_code=400, detail="Szyfrowanie: none, starttls lub ssl")
    try:
        sender = validate_email(payload.sender) if payload.sender.strip() else ""
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    smtp = mailer.load_smtp()
    smtp.update({"host": host, "port": payload.port, "security": payload.security,
                 "username": payload.username.strip(), "sender": sender})
    if payload.password:
        smtp["password"] = payload.password
    if not smtp["username"]:
        smtp["password"] = ""
    mailer.save_smtp(smtp)
    return {"status": "saved", "smtp": mailer.public_smtp()}


@router.post("/test")
def test(payload: TestIn, request: Request):
    require_admin(request)
    try:
        to = validate_email(payload.to)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    try:
        mailer.send([to], "[VPS Panel] Test wysyłki e-maili", "To jest testowa wiadomość z VPS Panel.\nJeśli ją widzisz, wysyłka e-maili działa.")
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=mailer.describe_error(e))
    return {"status": "sent", "to": to}


@router.post("/preview")
def preview(payload: TemplateIn, request: Request):
    """The graphic version of a (filled-in) template, for the preview in Settings."""
    require_admin(request)
    return {"html": mailer.to_html(payload.subject[:300], payload.body[:20000], mailer.logo_data_uri())}


@router.put("/templates/{key}")
def save_template(key: str, payload: TemplateIn, request: Request):
    require_admin(request)
    if key not in mailer.TEMPLATES:
        raise HTTPException(status_code=404, detail="Nie ma takiego szablonu")
    if not payload.subject.strip() or not payload.body.strip():
        raise HTTPException(status_code=400, detail="Temat i treść nie mogą być puste")
    if len(payload.subject) > 300 or len(payload.body) > 20000:
        raise HTTPException(status_code=400, detail="Szablon jest za długi")
    mailer.save_template(key, payload.subject.strip(), payload.body)
    return {"status": "saved"}


@router.delete("/templates/{key}")
def reset_template(key: str, request: Request):
    require_admin(request)
    if key not in mailer.TEMPLATES:
        raise HTTPException(status_code=404, detail="Nie ma takiego szablonu")
    mailer.reset_template(key)
    return {"status": "reset", **mailer.get_template(key)}


@router.post("/templates/{key}/test")
def send_template_test(key: str, payload: TestIn, request: Request):
    """Send the template filled with example data, to see how it looks in a real mailbox."""
    require_admin(request)
    if key not in mailer.TEMPLATES:
        raise HTTPException(status_code=404, detail="Nie ma takiego szablonu")
    try:
        to = validate_email(payload.to)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    subject, body = mailer.render_template(key, mailer.TEMPLATES[key]["sample"])
    try:
        mailer.send([to], "[PRZYKŁAD] " + subject, body)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=mailer.describe_error(e))
    return {"status": "sent", "to": to}
