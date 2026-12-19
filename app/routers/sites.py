from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app import siteapps
from app.routers import domains
from app.system import validate_domain
from app.users import current_user, require_admin, require_domain

router = APIRouter(prefix="/api/sites", tags=["sites"])


class SiteAppInstall(BaseModel):
    app: str


class LimitsIn(BaseModel):
    disk_mb: int = 0  # 0 = bez limitu
    db_mb: int = 0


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


@router.get("/installed")
def installed_apps(request: Request):
    require_admin(request)
    sites = siteapps.load_sites()
    return {"apps": sorted(({"domain": d, "app": r["app"], "app_name": r.get("app_name", r["app"]),
                             "installed_at": r.get("installed_at", ""), "owner": r.get("owner", "")}
                            for d, r in sites.items() if r.get("app")), key=lambda a: a["domain"])}


@router.get("/{domain}")
def site_info(domain: str, request: Request):
    domain = _domain(request, domain)
    job = siteapps.job(domain)  # read before the record: a job finishing in between must not hide the new app
    rec = siteapps.load_sites().get(domain)
    root = siteapps.site_dir(domains.NGINX_AVAILABLE, domain, rec)
    db = (rec or {}).get("db") or {}
    db_names = [("pg:" if db.get("engine") == "postgresql" else "") + db["name"]] if db.get("name") else []
    me = current_user(request)
    if rec:
        rec = dict(rec)
        if db:
            rec["db"] = dict(db)
            # passwords of a client's site are sent to the client only — the admin does not see them
            if me["role"] == "admin" and rec.get("owner") and rec["owner"] != me["username"]:
                rec["db"]["password"] = None
                rec["db"]["hidden"] = True
        if rec.get("app_admin"):
            rec["app_admin"] = dict(rec["app_admin"])
            if me["role"] == "admin" and rec.get("owner") and rec["owner"] != me["username"] and rec["app_admin"].get("password"):
                rec["app_admin"]["password"] = None
                rec["app_admin"]["hidden"] = True
    return {
        "domain": domain,
        "root": str(root) if root else "",
        "php": siteapps.site_is_php(domains.NGINX_AVAILABLE, domain),
        "usage": siteapps.usage(domain, root, db_names, [rec["data_dir"]] if rec and rec.get("data_dir") else None),
        "app": rec if rec and rec.get("app") else None,
        "site": rec or {},
        "limits": (rec or {}).get("limits") or {},
        "quota": (rec or {}).get("quota") or {},
        "job": job,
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
    if not siteapps.start(app, domain, root, prefix, user.get("email", "")):
        raise HTTPException(status_code=409, detail="Na tej stronie trwa już instalacja")
    return {"status": "started", "app": app}


@router.post("/{domain}/remove-app")
def remove_app(domain: str, request: Request):
    domain = _domain(request, domain)
    if siteapps.job(domain).get("state") == "running":
        raise HTTPException(status_code=409, detail="Na tej stronie trwa instalacja")
    try:
        notes = siteapps.remove_app(domain, domains.NGINX_AVAILABLE)
    except RuntimeError as e:
        raise HTTPException(status_code=409, detail=str(e))
    return {"status": "removed", "notes": notes}


@router.put("/{domain}/limits")
def set_limits(domain: str, payload: LimitsIn, request: Request):
    require_admin(request)
    domain = _domain(request, domain)
    if not (0 <= payload.disk_mb <= 500 * 1024) or not (0 <= payload.db_mb <= 100 * 1024):
        raise HTTPException(status_code=400, detail="Limit dysku 0-500 GB, bazy 0-100 GB (0 = bez limitu)")
    from app import quotas
    limits = {"disk_mb": payload.disk_mb, "db_mb": payload.db_mb}
    siteapps.update_site(domain, {"limits": limits})
    site = siteapps.load_sites()[domain]
    if not payload.disk_mb and not payload.db_mb:
        quotas.set_ftp_block(site.get("ftp_user", ""), False)
        siteapps.update_site(domain, {"quota": {}})
        return {"status": "saved", "limits": limits, "quota": {}}
    return {"status": "saved", "limits": limits, "quota": quotas.check_site(domain, site)}
