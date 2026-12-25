"""Databases of a single site: the list, a new password, and the site's own Supabase.
For the client the site belongs to, and the admin."""
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app import accounts, siteapps, supabase
from app.routers import databases, sites
from app.users import current_user

router = APIRouter(prefix="/api/sites/{domain}", tags=["site databases"])


class PasswordIn(BaseModel):
    engine: str
    name: str
    send_mail: bool = False
    mail_to: str = ""


class SupabaseIn(BaseModel):
    send_mail: bool = False
    mail_to: str = ""


class ControlIn(BaseModel):
    action: str


class RemoveIn(BaseModel):
    confirm: str  # the domain name, typed by the user


def _hidden(request: Request, domain: str) -> bool:
    """Passwords of a client's site are for the client only, as with the site's app."""
    me = current_user(request)
    owner = (siteapps.load_sites().get(domain) or {}).get("owner", "")
    return me["role"] == "admin" and bool(owner) and owner != me["username"]


@router.get("/databases")
def site_databases(domain: str, request: Request):
    domain = sites._domain(request, domain)
    out = []
    for db in databases.load_registry().values():
        if db.get("domain") == domain:
            host, port = databases._address(db["engine"])
            out.append({"name": db["name"], "user": db["user"], "engine": db["engine"], "host": host, "port": port,
                        "label": databases.ENGINE_LABELS.get(db["engine"], db["engine"]), "app": "",
                        "can_reset": db["engine"] != "supabase"})
    rec = siteapps.load_sites().get(domain) or {}
    db = rec.get("db") or {}
    if db.get("name"):
        engine = db.get("engine") or "mysql"
        host, port = databases._address(engine)
        out.append({"name": db["name"], "user": db.get("user", ""), "engine": engine, "host": db.get("host") or host, "port": port,
                    "label": databases.ENGINE_LABELS.get(engine, engine), "app": rec.get("app_name", ""), "can_reset": False})
    return {"databases": sorted(out, key=lambda d: (d["engine"], d["name"]))}


@router.post("/databases/password")
def reset_password(domain: str, payload: PasswordIn, request: Request):
    domain = sites._domain(request, domain)
    db = databases.load_registry().get(f"{payload.engine}:{payload.name}")
    if not db or db.get("domain") != domain:
        raise HTTPException(status_code=404, detail=f"Strona {domain} nie ma bazy {payload.name}")
    to = accounts.recipient(request, domain, payload.mail_to) if payload.send_mail else ""
    password = siteapps.gen_password()
    databases.change_password(db, password)
    host, port = databases._address(db["engine"])
    out = {"engine": db["engine"], "database": db["name"], "user": db["user"], "password": password, "host": host, "port": port}
    if to:
        out.update(accounts.send(request, "account_db", to, {
            "domena": domain, "baza_silnik": databases.ENGINE_LABELS.get(db["engine"], db["engine"]), "baza_serwer": host,
            "baza_port": str(port), "baza_nazwa": "—" if db["engine"] == "redis" else db["name"],
            "baza_uzytkownik": db["user"], "baza_haslo": password}))
    return out


# ---------- Supabase of the site

def _stack(request: Request, domain: str) -> supabase.Stack:
    return supabase.Stack(sites._domain(request, domain))


@router.get("/supabase")
def supabase_status(domain: str, request: Request, secrets: bool = False):
    st = _stack(request, domain)
    hidden = _hidden(request, st.domain)
    out = supabase.status(st, with_secrets=secrets and not hidden)
    return dict(out, host=st.host, secrets_hidden=hidden)


@router.post("/supabase/install")
def supabase_install(domain: str, payload: SupabaseIn, request: Request):
    st = _stack(request, domain)
    if st.installed():
        raise HTTPException(status_code=409, detail="Supabase tej strony jest już zainstalowany")
    to = accounts.recipient(request, st.domain, payload.mail_to) if payload.send_mail else ""
    try:
        supabase.start_install(st.host, st=st, mail_to=to)
    except (RuntimeError, ValueError) as e:
        raise HTTPException(status_code=409, detail=str(e))
    return {"status": "started"}


@router.post("/supabase/control")
def supabase_control(domain: str, payload: ControlIn, request: Request):
    st = _idle(_stack(request, domain))
    try:
        supabase.control(payload.action, st)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))
    return {"status": "ok"}


def _idle(st: supabase.Stack) -> supabase.Stack:
    if supabase.job(st)["state"] == "running":
        raise HTTPException(status_code=409, detail="Instalacja Supabase już trwa")
    return st


@router.post("/supabase/publish")
def supabase_publish(domain: str, request: Request):
    """Try the address again, once supabase.<domain> points to this server."""
    st = _idle(_stack(request, domain))
    if not st.installed():
        raise HTTPException(status_code=404, detail="Supabase nie jest zainstalowany")
    try:
        supabase.publish(st, st.host)
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))
    with supabase._lock:
        supabase._state(st.domain)["warning"] = ""
    return {"status": "published", "url": f"https://{st.host}"}


@router.post("/supabase/remove")
def supabase_remove(domain: str, payload: RemoveIn, request: Request):
    st = _idle(_stack(request, domain))
    if payload.confirm.strip().lower() != st.domain:
        raise HTTPException(status_code=400, detail="Wpisana nazwa domeny się nie zgadza")
    return {"status": "removed", "notes": supabase.remove(st)}
