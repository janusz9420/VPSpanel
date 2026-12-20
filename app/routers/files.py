"""File manager (admin only): browse, edit, create, rename, delete, upload, download.

Guards: only absolute paths; system folders and the panel itself cannot be deleted
or renamed; text editing is limited to 2 MB and non-binary files; new files and
folders get the owner of the folder they are created in (so www-data keeps
access to site files).
"""
import os
import shutil
import stat
from datetime import datetime
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel

router = APIRouter(prefix="/api/files", tags=["files"])

MAX_EDIT_BYTES = 2 * 1024 * 1024
MAX_UPLOAD_BYTES = 512 * 1024 * 1024
# never delete/rename these (or anything above them)
PROTECTED = {
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib32", "/lib64", "/libx32", "/media", "/mnt",
    "/opt", "/proc", "/root", "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var", "/var/www", "/var/lib",
    "/var/log", "/var/mail", "/var/backups", "/etc/nginx", "/etc/nginx/sites-available", "/etc/nginx/sites-enabled",
    "/etc/postfix", "/etc/ssh", "/etc/letsencrypt", "/opt/vps-panel", "/etc/vps-panel", "/var/lib/mysql",
    "/var/lib/postgresql", "/var/lib/docker",
}
PROTECTED_TREES = ("/opt/vps-panel", "/etc/vps-panel", "/proc", "/sys", "/dev", "/boot", "/var/lib/mysql", "/var/lib/postgresql")


class FileWrite(BaseModel):
    path: str
    content: str


class PathIn(BaseModel):
    path: str


class RenameIn(BaseModel):
    path: str
    new_name: str


class CreateIn(BaseModel):
    path: str  # parent folder
    name: str
    is_dir: bool = False


def _abs(path: str) -> Path:
    if not path or not path.startswith("/"):
        raise HTTPException(status_code=400, detail="Podaj pełną ścieżkę zaczynającą się od /")
    if "\x00" in path:
        raise HTTPException(status_code=400, detail="Nieprawidłowa ścieżka")
    return Path(os.path.normpath(path))


def _posix(p: Path) -> str:
    return p.as_posix()


def _guard(p: Path, action: str) -> None:
    s = _posix(p).rstrip("/") or "/"
    if s in PROTECTED or any(s == t or s.startswith(t + "/") for t in PROTECTED_TREES):
        raise HTTPException(status_code=403, detail=f"{s} to folder systemowy albo plik panelu — {action} jest zablokowane, żeby nie uszkodzić serwera.")


def _valid_name(name: str) -> str:
    name = name.strip()
    if not name or name in (".", "..") or "/" in name or "\\" in name or "\x00" in name or len(name) > 255:
        raise HTTPException(status_code=400, detail="Nieprawidłowa nazwa (bez ukośników, max 255 znaków)")
    return name


def _inherit_owner(p: Path) -> None:
    try:
        st = p.parent.stat()
        os.chown(p, st.st_uid, st.st_gid)
    except (AttributeError, OSError):
        pass


def _entry(item: Path) -> dict:
    try:
        st = item.lstat()
    except OSError:
        return {"name": item.name, "path": _posix(item), "is_dir": False, "size": 0, "error": True}
    is_link = stat.S_ISLNK(st.st_mode)
    is_dir = item.is_dir()
    owner = ""
    try:
        import pwd
        owner = pwd.getpwuid(st.st_uid).pw_name
    except (ImportError, KeyError):
        owner = str(st.st_uid)
    return {
        "name": item.name, "path": _posix(item), "is_dir": is_dir, "is_link": is_link,
        "size": st.st_size if not is_dir else 0,
        "modified": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
        "mode": stat.filemode(st.st_mode), "owner": owner,
        "protected": _posix(item) in PROTECTED,
    }


@router.get("")
def list_dir(path: str = "/home"):
    p = _abs(path)
    if not p.exists() or not p.is_dir():
        raise HTTPException(status_code=404, detail=f"Nie ma takiego folderu: {path}")
    try:
        items = sorted(p.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))
    except PermissionError:
        raise HTTPException(status_code=403, detail=f"Brak dostępu do {path}")
    return {"path": _posix(p), "entries": [_entry(i) for i in items]}


@router.get("/read")
def read_file(path: str):
    p = _abs(path)
    if not p.exists() or not p.is_file():
        raise HTTPException(status_code=404, detail="Nie ma takiego pliku")
    size = p.stat().st_size
    if size > MAX_EDIT_BYTES:
        raise HTTPException(status_code=413, detail=f"Plik ma {size // 1024} KB — w edytorze można otwierać pliki do 2 MB. Pobierz go zamiast tego.")
    data = p.read_bytes()
    if b"\x00" in data[:8192]:
        raise HTTPException(status_code=415, detail="To plik binarny (np. obrazek, archiwum) — nie da się go edytować jako tekst. Możesz go pobrać.")
    return {"path": _posix(p), "content": data.decode("utf-8", errors="replace"), "size": size}


@router.post("/write")
def write_file(payload: FileWrite):
    p = _abs(payload.path)
    if p.is_dir():
        raise HTTPException(status_code=400, detail="To folder, nie plik")
    if not p.parent.is_dir():
        raise HTTPException(status_code=404, detail=f"Nie ma folderu {_posix(p.parent)}")
    existed = p.exists()
    mode = p.stat().st_mode if existed else None
    tmp = p.with_name(f".{p.name}.panel-tmp")
    tmp.write_text(payload.content, encoding="utf-8", newline="")
    if existed:
        try:
            st = p.stat()
            os.chown(tmp, st.st_uid, st.st_gid)
        except (AttributeError, OSError):
            pass
        os.chmod(tmp, stat.S_IMODE(mode))
    os.replace(tmp, p)
    if not existed:
        _inherit_owner(p)
    return {"status": "saved", "path": _posix(p)}


@router.post("/create")
def create(payload: CreateIn):
    parent = _abs(payload.path)
    if not parent.is_dir():
        raise HTTPException(status_code=404, detail=f"Nie ma folderu {payload.path}")
    target = parent / _valid_name(payload.name)
    if target.exists():
        raise HTTPException(status_code=409, detail=f"{target.name} już istnieje")
    if payload.is_dir:
        target.mkdir()
    else:
        target.touch()
    _inherit_owner(target)
    return {"status": "created", "path": _posix(target)}


@router.post("/rename")
def rename(payload: RenameIn):
    p = _abs(payload.path)
    if not p.exists() and not p.is_symlink():
        raise HTTPException(status_code=404, detail="Nie ma takiego pliku ani folderu")
    _guard(p, "zmiana nazwy")
    target = p.parent / _valid_name(payload.new_name)
    if target.exists():
        raise HTTPException(status_code=409, detail=f"{target.name} już istnieje w tym folderze")
    p.rename(target)
    return {"status": "renamed", "path": _posix(target)}


@router.post("/delete")
def delete(payload: PathIn):
    p = _abs(payload.path)
    if not p.exists() and not p.is_symlink():
        raise HTTPException(status_code=404, detail="Nie ma takiego pliku ani folderu")
    _guard(p, "usuwanie")
    if p.is_dir() and not p.is_symlink():
        shutil.rmtree(p)
    else:
        p.unlink()
    return {"status": "deleted", "path": _posix(p)}


@router.get("/download")
def download(path: str):
    p = _abs(path)
    if not p.is_file():
        raise HTTPException(status_code=404, detail="Nie ma takiego pliku")
    return FileResponse(p, filename=p.name, media_type="application/octet-stream")


@router.post("/upload")
async def upload(path: str = Form(...), file: UploadFile = File(...), overwrite: Optional[bool] = Form(False)):
    parent = _abs(path)
    if not parent.is_dir():
        raise HTTPException(status_code=404, detail=f"Nie ma folderu {path}")
    target = parent / _valid_name(os.path.basename(file.filename or ""))
    if target.exists() and not overwrite:
        raise HTTPException(status_code=409, detail=f"{target.name} już istnieje — zaznacz nadpisywanie albo zmień nazwę")
    tmp = parent / f".{target.name}.upload-tmp"
    written = 0
    try:
        with open(tmp, "wb") as out:
            while chunk := await file.read(1024 * 1024):
                written += len(chunk)
                if written > MAX_UPLOAD_BYTES:
                    raise HTTPException(status_code=413, detail="Plik większy niż 512 MB — wgraj go przez SFTP")
                out.write(chunk)
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            tmp.unlink()
    _inherit_owner(target)
    return {"status": "uploaded", "path": _posix(target), "size": written}
