"""File manager of a single site, for the client it belongs to (and the admin).

The same calls and answers as /api/files, under /api/sites/<domain>/files, with paths
relative to the site's folder. See app/sitefiles.py for how it stays inside.
"""
import json
import os
from datetime import datetime
from typing import Iterator, List
from urllib.parse import quote

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import StreamingResponse

from app import quotas, siteapps
from app.routers import domains
from app.routers.files import MAX_EDIT_BYTES, MAX_UPLOAD_BYTES, CreateIn, FileWrite, MkdirsIn, MoveIn, PathIn, RenameIn, _ascii, split_dirs
from app.sitefiles import CHUNK, SiteFileError, SiteFiles
from app.system import validate_domain
from app.users import require_domain

router = APIRouter(prefix="/api/sites/{domain}/files", tags=["site files"])


def _site(request: Request, domain: str) -> SiteFiles:
    try:
        domain = validate_domain(domain)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    require_domain(request, domain)
    root = siteapps.site_dir(domains.NGINX_AVAILABLE, domain)
    if not root:
        raise HTTPException(status_code=404, detail=f"Strona {domain} nie ma folderu z plikami")
    if not domains._safe_site_dir(root, domain):
        raise HTTPException(status_code=403, detail="Ta strona używa nietypowego folderu — jej pliki są dostępne tylko w głównej zakładce Pliki administratora")
    return SiteFiles(root)


def _http(e: SiteFileError) -> HTTPException:
    return HTTPException(status_code=e.status, detail=str(e))


def _space_left(domain: str) -> int:
    """Bytes the client may still add. Over the limit nothing can be added, as over SFTP."""
    site = siteapps.load_sites().get(domain) or {}
    if (site.get("quota") or {}).get("ftp_blocked"):
        raise HTTPException(status_code=403, detail="Limit miejsca jest przekroczony — usuń niepotrzebne pliki, żeby znów dodawać nowe")
    limit = (site.get("limits") or {}).get("disk_mb", 0)
    if not limit:
        return MAX_UPLOAD_BYTES
    u = siteapps.usage(domain, siteapps.site_dir(domains.NGINX_AVAILABLE, domain, site), [],
                       [site["data_dir"]] if site.get("data_dir") else None)
    return max(0, limit * 1024 * 1024 - u["files"] - u["mail"])


@router.get("")
def list_dir(domain: str, request: Request, path: str = "/"):
    try:
        return _site(request, domain).list(path)
    except SiteFileError as e:
        raise _http(e)


@router.get("/read")
def read_file(domain: str, request: Request, path: str):
    try:
        f, size, _ = _site(request, domain).open_read(path)
    except SiteFileError as e:
        raise _http(e)
    with f:
        if size > MAX_EDIT_BYTES:
            raise HTTPException(status_code=413, detail="Plik większy niż 2 MB — pobierz go i edytuj u siebie")
        data = f.read(MAX_EDIT_BYTES + 1)
    if b"\x00" in data[:8192]:
        raise HTTPException(status_code=415, detail="To plik binarny — nie da się go edytować jako tekst")
    try:
        return {"path": path, "content": data.decode("utf-8"), "size": size}
    except UnicodeDecodeError:  # saving it as UTF-8 would damage it
        raise HTTPException(status_code=415, detail="Ten plik nie jest zapisany w UTF-8 — pobierz go i edytuj u siebie")


@router.post("/write")
def write_file(domain: str, payload: FileWrite, request: Request):
    site = _site(request, domain)
    data = payload.content.encode("utf-8")
    if len(data) > MAX_EDIT_BYTES:
        raise HTTPException(status_code=413, detail="Plik większy niż 2 MB")
    if len(data) > _space_left(validate_domain(domain)):
        raise HTTPException(status_code=413, detail="Zabrakłoby miejsca w limicie strony")
    try:
        site.write(payload.path, data)
    except SiteFileError as e:
        raise _http(e)
    return {"status": "saved", "path": payload.path}


@router.post("/create")
def create(domain: str, payload: CreateIn, request: Request):
    site = _site(request, domain)
    _space_left(validate_domain(domain))
    try:
        return {"status": "created", "path": site.create(payload.path, payload.name, payload.is_dir)}
    except SiteFileError as e:
        raise _http(e)


@router.post("/mkdirs")
def mkdirs(domain: str, payload: MkdirsIn, request: Request):
    site = _site(request, domain)
    _space_left(validate_domain(domain))
    try:
        return {"status": "created", "made": site.mkdirs(payload.path, split_dirs(payload.dirs))}
    except SiteFileError as e:
        raise _http(e)


@router.post("/rename")
def rename(domain: str, payload: RenameIn, request: Request):
    try:
        return {"status": "renamed", "path": _site(request, domain).rename(payload.path, payload.new_name)}
    except SiteFileError as e:
        raise _http(e)


@router.post("/move")
def move(domain: str, payload: MoveIn, request: Request):
    if not payload.paths:
        raise HTTPException(status_code=400, detail="Nie zaznaczono żadnych plików")
    try:
        return _site(request, domain).move(payload.paths, payload.dest)
    except SiteFileError as e:
        raise _http(e)


@router.post("/delete")
def delete(domain: str, payload: PathIn, request: Request):
    try:
        _site(request, domain).delete(payload.path)
    except SiteFileError as e:
        raise _http(e)
    domain = validate_domain(domain)
    siteapps.forget_usage(domain)
    rec = siteapps.load_sites().get(domain) or {}
    if (rec.get("quota") or {}).get("ftp_blocked"):  # space was freed: unblock now, not at the next check
        try:
            quotas.check_site(domain, rec, notify=False)
        except Exception as e:  # noqa: BLE001
            print(f"[vps-panel] limit check {domain}: {e}", flush=True)
    return {"status": "deleted", "path": payload.path}


@router.post("/upload")
def upload(domain: str, request: Request, path: str = Form(...), file: UploadFile = File(...), overwrite: bool = Form(False)):
    site = _site(request, domain)
    left = _space_left(validate_domain(domain))
    name = os.path.basename(file.filename or "")
    too_big = ("Plik większy niż 512 MB — wgraj go przez SFTP" if left >= MAX_UPLOAD_BYTES
               else "Plik nie zmieści się w limicie miejsca strony")
    try:
        size = site.upload(path, name, file.file, min(left, MAX_UPLOAD_BYTES), too_big, overwrite)
    except SiteFileError as e:
        raise _http(e)
    siteapps.add_usage(validate_domain(domain), size)
    return {"status": "uploaded", "path": path.rstrip("/") + "/" + name, "size": size}


@router.get("/download")
def download(domain: str, request: Request, path: str):
    try:
        f, size, name = _site(request, domain).open_read(path)
    except SiteFileError as e:
        raise _http(e)

    def body() -> Iterator[bytes]:
        left = size  # exactly what Content-Length says, even if the file grows meanwhile
        with f:
            while left > 0 and (chunk := f.read(min(CHUNK, left))):
                left -= len(chunk)
                yield chunk

    return StreamingResponse(body(), media_type="application/octet-stream", headers={
        "Content-Length": str(size), "X-Content-Type-Options": "nosniff",
        "Content-Disposition": f"attachment; filename*=utf-8''{quote(name, safe='', errors='replace')}"})


@router.post("/download-zip")
def download_zip(domain: str, request: Request, paths: str = Form(...)):
    site = _site(request, domain)
    try:
        items = json.loads(paths)
    except ValueError:
        items = None
    if not isinstance(items, list) or not items or not all(isinstance(x, str) for x in items):
        raise HTTPException(status_code=400, detail="Nie zaznaczono żadnych plików")
    try:
        for p in items:
            if not site.exists(p):
                raise HTTPException(status_code=404, detail=f"Nie ma {p}")
    except SiteFileError as e:
        raise _http(e)
    stamp = datetime.now().strftime("%Y%m%d-%H%M")
    return StreamingResponse(site.zip(items), media_type="application/zip",
                             headers={"Content-Disposition": f'attachment; filename="{_ascii(domain)}-{stamp}.zip"'})
