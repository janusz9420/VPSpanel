from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app import siteapps
from app.routers import domains
from app.system import validate_domain
from app.users import current_user, require_domain

router = APIRouter(prefix="/api/sites", tags=["sites"])


class SiteAppInstall(BaseModel):
    app: str


def _domain(request: Request, domain: str) -> str:
    try:
        domain = validate_domain(domain)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    require_domain(request, domain)
    if not (domains.NGINX_AVAILABLE / domain).exists():
        raise HTTPException(status_code=404, detail=f"Nie ma strony {domain}")
    return domain


@router.get("/apps")
def list_apps():
    return {"apps": [{"id": k, **v} for k, v in siteapps.APPS.items()]}


@router.get("/{domain}")
def site_info(domain: str, request: Request):
    domain = _domain(request, domain)
    root = siteapps.site_root(domains.NGINX_AVAILABLE, domain)
    rec = siteapps.load_sites().get(domain)
    db_names = [rec["db"]["name"]] if rec and rec.get("db") else []
    return {
        "domain": domain,
        "root": str(root) if root else "",
        "php": siteapps.site_is_php(domains.NGINX_AVAILABLE, domain),
        "usage": siteapps.usage(domain, root, db_names),
        "app": rec,
        "job": siteapps.job(domain),
    }


@router.post("/{domain}/usage/refresh")
def refresh_usage(domain: str, request: Request):
    domain = _domain(request, domain)
    siteapps.forget_usage(domain)
    return {"status": "ok"}


@router.post("/{domain}/install")
def install_app(domain: str, payload: SiteAppInstall, request: Request):
    domain = _domain(request, domain)
    app = payload.app.strip().lower()
    if app not in siteapps.APPS:
        raise HTTPException(status_code=400, detail=f"Nieznana aplikacja: {app}")
    root = siteapps.site_root(domains.NGINX_AVAILABLE, domain)
    if not root:
        raise HTTPException(status_code=500, detail="Nie udało się odczytać folderu strony z konfiguracji nginx")
    leftovers = siteapps._site_files(root)
    if leftovers:
        raise HTTPException(status_code=409, detail=(
            f"Folder strony {root} nie jest pusty ({len(leftovers)} plików/folderów, np. {', '.join(leftovers[:3])}). "
            "Usuń jego zawartość w Menedżerze plików, żeby zainstalować aplikację."))
    if not siteapps.site_is_php(domains.NGINX_AVAILABLE, domain):
        # switch a static site to PHP (keeps the same folder; certbot re-attaches the certificate)
        domains.add_domain(domains.DomainCreate(domain=domain, runtime="php", root_path=str(root)))
    user = current_user(request)
    prefix = "" if user["role"] == "admin" else f"{user['username']}_"
    if not siteapps.start(app, domain, root, prefix):
        raise HTTPException(status_code=409, detail="Na tej stronie trwa już instalacja")
    return {"status": "started", "app": app}
