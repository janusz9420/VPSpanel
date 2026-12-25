from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.templating import Jinja2Templates

from app.auth import SessionAuthMiddleware
from app import backups as backups_core
from app import quotas
from app import monitoring as monitoring_core
from app import autoupdate
from app.cli import ensure_wrapper
from app.routers import appstore, backups, containers, databases, dns, domains, email, files, firewall, mail, monitoring, provision, security, server, sitedb, sitefiles, sites, users

app = FastAPI(title="VPS Panel", version="0.1.0")

app.add_middleware(SessionAuthMiddleware)

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))

app.include_router(users.router)
app.include_router(domains.router)
app.include_router(dns.router)
app.include_router(databases.router)
app.include_router(email.router)
app.include_router(server.router)
app.include_router(containers.router)
app.include_router(files.router)
app.include_router(monitoring.router)
app.include_router(security.router)
app.include_router(firewall.router)
app.include_router(backups.router)
app.include_router(appstore.router)
app.include_router(sites.router)
app.include_router(sitefiles.router)
app.include_router(sitedb.router)
app.include_router(mail.router)
app.include_router(provision.router)


@app.on_event("startup")
def _start_background_jobs():
    ensure_wrapper()
    monitoring_core.start_alert_checker()
    backups_core.start_scheduler()
    quotas.start_checker()
    autoupdate.start_scheduler()
    try:
        from app import geoblock
        geoblock.start_refresher()
    except Exception:  # noqa: BLE001
        pass
    try:
        from app.routers import domains as _domains
        _domains.fix_web_access_all()
    except Exception:  # noqa: BLE001 — never stop the panel from starting
        pass
    try:
        from app import monitoring as _monitoring, scanblock as _scanblock
        _monitoring.separate_panel_log()
        _scanblock.refresh_ignore()
    except Exception:  # noqa: BLE001
        pass


STATIC_DIR = Path(__file__).parent / "static"


@app.get("/static/{name}")
def static_file(name: str):
    # only the two language files; served without login because the login page uses them too
    if name not in ("i18n.js", "i18n-en.js"):
        from fastapi import HTTPException
        raise HTTPException(status_code=404)
    return FileResponse(STATIC_DIR / name, media_type="application/javascript", headers={"Cache-Control": "no-cache"})


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request})


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})
