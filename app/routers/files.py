"""File manager (admin only): browse, edit, create, rename, move, delete, upload, download
(one file, or several files and folders at once as a ZIP streamed while it is built).

Guards: only absolute paths; system folders and the panel itself cannot be deleted
or renamed; text editing is limited to 2 MB and non-binary files; new files and
folders get the owner of the folder they are created in (so www-data keeps
access to site files).
"""
import json
import os
import shutil
import stat
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Iterator, List, Optional

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, StreamingResponse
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


class MoveIn(BaseModel):
    paths: List[str]
    dest: str  # target folder


class MkdirsIn(BaseModel):
    path: str  # existing folder
    dirs: List[str]  # folders to make in it, e.g. "photos/2024"; those that exist are fine


MAX_DIRS = 20000


def split_dirs(dirs: List[str]) -> List[List[str]]:
    """Checked parts of each relative folder, parents first."""
    if len(dirs) > MAX_DIRS:
        raise HTTPException(status_code=413, detail="Za dużo folderów naraz — wgraj je przez SFTP")
    out = set()
    for d in dirs:
        parts = d.split("/")
        for part in parts:
            _valid_name(part)
        out.update(tuple(parts[:i]) for i in range(1, len(parts) + 1))
    return [list(p) for p in sorted(out)]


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


@router.post("/mkdirs")
def mkdirs(payload: MkdirsIn):
    """The folders of an uploaded folder tree, before its files are sent."""
    base = _abs(payload.path)
    if not base.is_dir():
        raise HTTPException(status_code=404, detail=f"Nie ma folderu {payload.path}")
    made = 0
    for parts in split_dirs(payload.dirs):
        target = base.joinpath(*parts)
        if target.is_dir():
            continue
        try:
            target.mkdir()
        except FileExistsError:
            raise HTTPException(status_code=409, detail=f"{'/'.join(parts)} już istnieje i nie jest folderem")
        except OSError as e:
            raise HTTPException(status_code=400, detail=f"{'/'.join(parts)}: {e.strerror}")
        _inherit_owner(target)
        made += 1
    return {"status": "created", "made": made}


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


@router.post("/move")
def move(payload: MoveIn):
    """Move files and folders into another folder. Each item is done on its own: the reply
    lists what moved and what did not (and why)."""
    if not payload.paths:
        raise HTTPException(status_code=400, detail="Nie zaznaczono żadnych plików")
    dest = _abs(payload.dest)
    if not dest.is_dir():
        raise HTTPException(status_code=404, detail=f"Nie ma folderu {payload.dest}")
    ds = _posix(dest).rstrip("/") or "/"
    if any(ds == t or ds.startswith(t + "/") for t in PROTECTED_TREES):
        raise HTTPException(status_code=403, detail=f"Do {ds} nie można przenosić plików (folder systemowy albo panelu).")
    moved, failed = [], []
    for raw in payload.paths:
        try:
            src = _abs(raw)
            if not src.exists() and not src.is_symlink():
                raise HTTPException(status_code=404, detail="nie istnieje")
            _guard(src, "przenoszenie")
            ss = _posix(src)
            if src.parent == dest:
                raise HTTPException(status_code=400, detail="już jest w tym folderze")
            if ds == ss or ds.startswith(ss.rstrip("/") + "/"):
                raise HTTPException(status_code=400, detail="nie można przenieść folderu do niego samego")
            target = dest / src.name
            if target.exists() or target.is_symlink():
                raise HTTPException(status_code=409, detail=f"{src.name} już istnieje w folderze docelowym")
            shutil.move(str(src), str(target))
            moved.append(_posix(target))
        except HTTPException as e:
            failed.append({"path": raw, "error": str(e.detail)})
        except OSError as e:
            failed.append({"path": raw, "error": e.strerror or str(e)})
    return {"moved": moved, "failed": failed}


class _Pipe:
    """A write-only stream for zipfile: collects what is written so it can be sent at once."""
    def __init__(self):
        self.buf = bytearray()

    def write(self, b) -> int:
        self.buf += b
        return len(b)

    def flush(self) -> None:
        pass

    def take(self) -> bytes:
        out = bytes(self.buf)
        self.buf.clear()
        return out


def zip_time(mtime: float) -> tuple:
    """ZIP cannot hold dates outside 1980-2107 (some packages ship files dated 1970)."""
    t = datetime.fromtimestamp(mtime).timetuple()[:6]
    return min(max(t, (1980, 1, 1, 0, 0, 0)), (2107, 12, 31, 23, 59, 58))


def _zip_items(paths: List[Path]) -> Iterator[bytes]:
    """Stream a ZIP of files and folders (no temporary file; symlinks are skipped)."""
    pipe = _Pipe()
    with zipfile.ZipFile(pipe, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as zf:
        for top in paths:
            base = top.parent
            if top.is_symlink():
                continue
            files = [top] if top.is_file() else []
            if top.is_dir():
                for root, dirs, names in os.walk(top, followlinks=False):
                    dirs[:] = sorted(d for d in dirs if not os.path.islink(os.path.join(root, d)))
                    rel = Path(root).relative_to(base).as_posix()
                    if not names and not dirs:
                        zf.writestr(rel + "/", b"")  # keep empty folders
                    files += [Path(root) / n for n in sorted(names)]
            for f in files:
                if f.is_symlink() or not f.is_file():
                    continue
                try:
                    st = f.stat()
                    info = zipfile.ZipInfo(f.relative_to(base).as_posix(), zip_time(st.st_mtime))
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.external_attr = (st.st_mode & 0xFFFF) << 16
                    with open(f, "rb") as src, zf.open(info, "w", force_zip64=True) as dst:
                        while chunk := src.read(1024 * 1024):
                            dst.write(chunk)
                            if len(pipe.buf) >= 1024 * 1024:
                                yield pipe.take()
                except OSError:
                    continue  # unreadable file: skip it, keep the rest
                yield pipe.take()
    yield pipe.take()


@router.post("/download-zip")
def download_zip(paths: str = Form(...)):
    """paths: a JSON list. Sent by a plain form (so the browser saves the file as it arrives)."""
    try:
        items = json.loads(paths)
        assert isinstance(items, list) and items and all(isinstance(x, str) for x in items)
    except (ValueError, AssertionError):
        raise HTTPException(status_code=400, detail="Nie zaznaczono żadnych plików")
    resolved = []
    for raw in items:
        p = _abs(raw)
        if not p.exists():
            raise HTTPException(status_code=404, detail=f"Nie ma {raw}")
        resolved.append(p)
    name = (resolved[0].name if len(resolved) == 1 else (resolved[0].parent.name or "pliki")) or "pliki"
    stamp = datetime.now().strftime("%Y%m%d-%H%M")
    return StreamingResponse(_zip_items(resolved), media_type="application/zip",
                             headers={"Content-Disposition": f'attachment; filename="{_ascii(name)}-{stamp}.zip"'})


def _ascii(name: str) -> str:
    return "".join(c if c.isascii() and (c.isalnum() or c in "._-") else "_" for c in name)[:60] or "pliki"
