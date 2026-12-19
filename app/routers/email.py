from pathlib import Path
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.system import run_cmd, validate_email

router = APIRouter(prefix="/api/email", tags=["email"])

VIRTUAL_MAILBOX_FILE = Path("/etc/postfix/virtual_mailboxes")


class MailboxCreate(BaseModel):
    email: str
    password: str


@router.get("")
def list_mailboxes():
    if not VIRTUAL_MAILBOX_FILE.exists():
        return {"mailboxes": [], "note": "Postfix virtual_mailboxes not configured yet."}
    lines = [
        line.split()[0]
        for line in VIRTUAL_MAILBOX_FILE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    return {"mailboxes": lines}


@router.post("")
def create_mailbox(payload: MailboxCreate):
    try:
        email = validate_email(payload.email)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    user, domain = email.split("@", 1)
    maildir = Path(f"/var/mail/vhosts/{domain}/{user}")
    maildir.mkdir(parents=True, exist_ok=True)

    VIRTUAL_MAILBOX_FILE.parent.mkdir(parents=True, exist_ok=True)
    existing = VIRTUAL_MAILBOX_FILE.read_text(encoding="utf-8") if VIRTUAL_MAILBOX_FILE.exists() else ""
    entry = f"{email} {domain}/{user}/\n"
    if email not in existing:
        VIRTUAL_MAILBOX_FILE.write_text(existing + entry, encoding="utf-8")

    run_cmd(["postmap", str(VIRTUAL_MAILBOX_FILE)])
    run_cmd(["systemctl", "reload", "postfix"])
    return {"status": "created", "email": email, "maildir": str(maildir)}
