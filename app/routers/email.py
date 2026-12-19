from pathlib import Path
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.system import run_cmd, validate_email
from app.users import allowed_domains, current_user, require_domain

router = APIRouter(prefix="/api/email", tags=["email"])

VIRTUAL_MAILBOX_FILE = Path("/etc/postfix/virtual_mailboxes")


class MailboxCreate(BaseModel):
    email: str
    password: str


@router.get("")
def list_mailboxes(request: Request):
    if not VIRTUAL_MAILBOX_FILE.exists():
        return {"mailboxes": [], "note": "Postfix virtual_mailboxes not configured yet."}
    lines = [
        line.split()[0]
        for line in VIRTUAL_MAILBOX_FILE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    u = current_user(request)
    if u and u.get("role") == "admin":
        return {"mailboxes": lines}
    own = set(allowed_domains(request, [m.split("@", 1)[-1] for m in lines]))
    return {"mailboxes": [m for m in lines if m.split("@", 1)[-1] in own]}


@router.post("")
def create_mailbox(payload: MailboxCreate, request: Request):
    try:
        email = validate_email(payload.email)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    user, domain = email.split("@", 1)
    u = current_user(request)
    if not (u and u.get("role") == "admin"):
        require_domain(request, domain)
    maildir = Path(f"/var/mail/vhosts/{domain}/{user}")
    maildir.mkdir(parents=True, exist_ok=True)

    VIRTUAL_MAILBOX_FILE.parent.mkdir(parents=True, exist_ok=True)
    existing = VIRTUAL_MAILBOX_FILE.read_text(encoding="utf-8") if VIRTUAL_MAILBOX_FILE.exists() else ""
    entry = f"{email} {domain}/{user}/\n"
    if not any(line.split()[:1] == [email] for line in existing.splitlines()):
        VIRTUAL_MAILBOX_FILE.write_text(existing + entry, encoding="utf-8")

    run_cmd(["postmap", str(VIRTUAL_MAILBOX_FILE)])
    run_cmd(["systemctl", "reload", "postfix"])
    return {"status": "created", "email": email, "maildir": str(maildir)}


@router.delete("/{email_addr}")
def delete_mailbox(email_addr: str, request: Request):
    try:
        email = validate_email(email_addr)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _, domain = email.split("@", 1)
    u = current_user(request)
    if not (u and u.get("role") == "admin"):
        require_domain(request, domain)
    if VIRTUAL_MAILBOX_FILE.exists():
        lines = [
            line for line in VIRTUAL_MAILBOX_FILE.read_text(encoding="utf-8").splitlines()
            if line.strip() and line.split()[0] != email
        ]
        VIRTUAL_MAILBOX_FILE.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        run_cmd(["postmap", str(VIRTUAL_MAILBOX_FILE)])
        run_cmd(["systemctl", "reload", "postfix"])
    return {"status": "deleted", "email": email}
