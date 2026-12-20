from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app import secscan, sshaccess, sshkeys
from app.users import require_admin

router = APIRouter(prefix="/api/security", tags=["security"])


@router.post("/scan")
def scan(request: Request):
    """Quick security check of the server (read-only)."""
    require_admin(request)
    return secscan.quick_scan()


@router.get("/lynis")
def lynis(request: Request):
    require_admin(request)
    return secscan.lynis_status()


@router.post("/lynis")
def lynis_start(request: Request):
    """Full audit with Lynis (installed on first use); runs in the background for a few minutes."""
    require_admin(request)
    secscan.start_lynis()
    return secscan.lynis_status()


# ---------- root's SSH keys (admin only)

class KeyAdd(BaseModel):
    public_key: str


class KeyGenerate(BaseModel):
    passphrase: str = ""


class KeyRemove(BaseModel):
    fingerprint: str


class KeyOnly(BaseModel):
    enabled: bool


@router.get("/ssh-keys")
def root_keys(request: Request):
    require_admin(request)
    return {"user": "root", "keys": sshkeys.list_keys(sshkeys.ROOT), "key_only": sshkeys.key_only(sshkeys.ROOT),
            "port": sshaccess.public_port(), "local_ips": sshaccess.local_ips(), "local_port": sshaccess.sshd_port()}


@router.post("/ssh-keys")
def root_key_add(payload: KeyAdd, request: Request):
    require_admin(request)
    try:
        return {"key": sshkeys.add_key(sshkeys.ROOT, payload.public_key)}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/ssh-keys/generate")
def root_key_generate(payload: KeyGenerate, request: Request):
    require_admin(request)
    host = (request.url.hostname or "server").replace(":", "")
    try:
        out = sshkeys.generate(sshkeys.ROOT, f"root@{host}", payload.passphrase)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))
    out["filename"] = f"root_{host.replace('.', '-')}_ed25519"  # no dots: Windows reads them as an extension
    return out


@router.post("/ssh-keys/remove")
def root_key_remove(payload: KeyRemove, request: Request):
    require_admin(request)
    try:
        sshkeys.remove_key(sshkeys.ROOT, payload.fingerprint)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True}


@router.post("/ssh-keys/key-only")
def root_key_only(payload: KeyOnly, request: Request):
    require_admin(request)
    try:
        return {"ok": True, "note": sshkeys.set_key_only(sshkeys.ROOT, payload.enabled)}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))


class PasswordLogin(BaseModel):
    enabled: bool
    force: bool = False  # also when some server accounts have no key (they lose SSH access)


@router.get("/ssh-password")
def ssh_password(request: Request):
    require_admin(request)
    return sshkeys.password_login_status()


@router.post("/ssh-password")
def ssh_password_set(payload: PasswordLogin, request: Request):
    require_admin(request)
    try:
        note = sshkeys.set_password_login(payload.enabled, payload.force)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))
    return {**sshkeys.password_login_status(), "note": note}


# ---------- how SSH/SFTP is reached from outside (admin only)

class SshAccess(BaseModel):
    public_port: int


@router.get("/ssh-access")
def ssh_access(request: Request):
    require_admin(request)
    return sshaccess.info()


@router.post("/ssh-access")
def ssh_access_set(payload: SshAccess, request: Request):
    require_admin(request)
    try:
        sshaccess.set_public_port(payload.public_port)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return sshaccess.info()
