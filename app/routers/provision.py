from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app import hosting, provision, siteapps
from app.routers import domains
from app.system import validate_domain, validate_email
from app.users import USERNAME_RE, current_user, load_users, require_admin

router = APIRouter(prefix="/api/provision", tags=["provision"])

MAX_DISK_MB = 500 * 1024
MAX_DB_MB = 100 * 1024


class ProvisionIn(BaseModel):
    domain: str
    email: str
    username: str = ""
    existing_user: str = ""
    disk_mb: int = 5120
    db_mb: int = 1024
    db_engine: str = "mysql"
    app: str = "wordpress"
    ftp: bool = True


class ResendIn(BaseModel):
    email: Optional[str] = None


class BaseDomainIn(BaseModel):
    base_domain: str = ""


def suggest_username(domain: str) -> str:
    base = "".join(c if c.isalnum() else "_" for c in domain.lower().split(".")[0])
    if not base or not base[0].isalpha():
        base = "u" + base
    base = base[:16].strip("_")
    if len(base) < 3:
        base = (base + "www")[:3]
    users = load_users()
    name, i = base, 2
    while name in users:
        name, i = f"{base}{i}"[:20], i + 1
    return name


@router.get("/settings/base-domain")
def get_base_domain(request: Request):
    require_admin(request)
    return {"base_domain": hosting.base_domain()}


@router.put("/settings/base-domain")
def put_base_domain(payload: BaseDomainIn, request: Request):
    require_admin(request)
    try:
        value = hosting.set_base_domain(payload.base_domain)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"base_domain": value, "dns": hosting.check_dns() if value else None}


@router.get("/settings/base-domain/check")
def check_base_domain(request: Request):
    require_admin(request)
    return hosting.check_dns()


@router.get("/subdomain-suggestion")
def subdomain_suggestion(request: Request, hint: str = ""):
    require_admin(request)
    if not hosting.base_domain():
        raise HTTPException(status_code=400, detail="Najpierw ustaw domenę serwera w Ustawieniach")
    taken = {p.name for p in domains.NGINX_AVAILABLE.iterdir()} if domains.NGINX_AVAILABLE.exists() else set()
    label = hosting.suggest_label(hint, taken)
    return {"label": label, "domain": f"{label}.{hosting.base_domain()}"}


@router.get("/defaults")
def defaults(request: Request, domain: str = ""):
    require_admin(request)
    suggestion = ""
    if domain.strip():
        try:
            suggestion = suggest_username(validate_domain(domain))
        except ValueError:
            pass
    users = [{"username": u, "email": d.get("email", ""), "role": d["role"]} for u, d in sorted(load_users().items()) if d["role"] == "user"]
    return {"username": suggestion, "users": users, "disk": provision.disk_free(),
            "apps": [{"id": k, "name": v} for k, v in provision.APP_LABELS.items()],
            "db_engines": provision.DB_ENGINES, "base_domain": hosting.base_domain(),
            "no_db_apps": [k for k, v in siteapps.APPS.items() if not v.get("db", True)]}


@router.post("")
def create(payload: ProvisionIn, request: Request):
    require_admin(request)
    try:
        domain = validate_domain(payload.domain)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if (domains.NGINX_AVAILABLE / domain).exists():
        raise HTTPException(status_code=409, detail=f"Domena {domain} już istnieje w panelu")
    if payload.app not in provision.APP_LABELS:
        raise HTTPException(status_code=400, detail="Nieznana aplikacja")
    if payload.db_engine not in provision.DB_ENGINES:
        raise HTTPException(status_code=400, detail="Nieznany silnik bazy")
    if payload.app in siteapps.APPS and not siteapps.APPS[payload.app].get("db", True):
        payload.db_engine = "none"
    elif payload.app in siteapps.APPS and payload.db_engine != "mysql":
        raise HTTPException(status_code=400, detail=f"{provision.APP_LABELS[payload.app]} wymaga bazy MySQL / MariaDB")
    if payload.app == "magento":
        from app import magento
        try:
            magento.check_requirements()
        except RuntimeError as e:
            raise HTTPException(status_code=400, detail=str(e))
    if not (50 <= payload.disk_mb <= MAX_DISK_MB):
        raise HTTPException(status_code=400, detail="Limit dysku: 50 MB – 500 GB")
    if payload.db_engine != "none" and not (10 <= payload.db_mb <= MAX_DB_MB):
        raise HTTPException(status_code=400, detail="Limit bazy: 10 MB – 100 GB")

    users = load_users()
    if payload.existing_user:
        username = payload.existing_user
        if username not in users or users[username]["role"] != "user":
            raise HTTPException(status_code=400, detail="Nie ma takiego klienta")
        email = users[username].get("email", "")
        if payload.email.strip():
            email = payload.email.strip()
        new_user = False
    else:
        username = (payload.username or suggest_username(domain)).strip().lower()
        if not USERNAME_RE.match(username):
            raise HTTPException(status_code=400, detail="Login: 3-24 znaki, małe litery, cyfry i _, zaczyna się od litery")
        if username in users:
            raise HTTPException(status_code=409, detail=f"Konto {username} już istnieje — wybierz je jako istniejącego klienta albo podaj inny login")
        email = payload.email
        new_user = True
    try:
        email = validate_email(email)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Adres e-mail klienta: {e}")

    host = request.url.hostname or "serwer"
    cfg = {
        "domain": domain, "username": username, "new_user": new_user, "email": email,
        "disk_mb": payload.disk_mb, "db_mb": payload.db_mb if payload.db_engine != "none" else 0,
        "db_engine": payload.db_engine, "app": payload.app, "ftp": payload.ftp,
        "panel_url": f"{request.url.scheme}://{request.url.netloc}", "server_host": host,
        "admin": current_user(request)["username"],
    }
    if not provision.start(cfg):
        raise HTTPException(status_code=409, detail="Ta domena właśnie jest tworzona")
    return {"status": "started", "domain": domain, "username": username}


@router.get("/{domain}")
def status(domain: str, request: Request):
    require_admin(request)
    j = provision.job(domain)
    if "state" not in j:
        raise HTTPException(status_code=404, detail="Brak kreatora dla tej domeny")
    return j


@router.post("/{domain}/resend")
def resend(domain: str, payload: ResendIn, request: Request):
    require_admin(request)
    to = None
    if payload.email:
        try:
            to = [validate_email(payload.email)]
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
    try:
        provision.send_welcome(domain, to)
    except RuntimeError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except Exception as e:  # noqa: BLE001
        from app import mailer
        raise HTTPException(status_code=502, detail=mailer.describe_error(e))
    return {"status": "sent"}
