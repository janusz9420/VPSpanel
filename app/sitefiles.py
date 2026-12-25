"""Files of one site, for its client: everything stays inside the site's folder.

The panel runs as root while the client controls what is in the folder (over SFTP or with
a script on the site), e.g. a symbolic link to /etc/shadow or to another client's site.
Checking a path and then using it is not enough, as it can be swapped in between. So paths
are never handed to the system as text: each folder is opened relative to the previous one
with O_NOFOLLOW (openat), and the operation is done relative to that open folder. A symbolic
link anywhere on the way is refused; a link itself can only be renamed, moved or deleted.
Paths in this module are relative to the site ("/" is the site's folder).
"""
import errno
import os
import secrets
import stat
import zipfile
from datetime import datetime
from pathlib import Path
from typing import BinaryIO, Iterator, List, Optional, Tuple

_os = os  # one name for every call with dir_fd
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
_DIR = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _NOFOLLOW
_FILE = _NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)  # NONBLOCK: a FIFO must not hang the panel
CHUNK = 1024 * 1024


class SiteFileError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def _err(e: OSError) -> SiteFileError:
    if e.errno in (errno.ELOOP, errno.ENOTDIR):
        return SiteFileError(403, "To nie jest zwykły folder ani plik strony (dowiązania są zablokowane)")
    if e.errno == errno.ENOENT:
        return SiteFileError(404, "Nie ma takiego pliku ani folderu")
    if e.errno == errno.EEXIST:
        return SiteFileError(409, "Taki plik lub folder już istnieje")
    if e.errno == errno.EINVAL:
        return SiteFileError(400, "Nie można przenieść folderu do niego samego")
    if e.errno in (errno.ENOSPC, errno.EDQUOT):
        return SiteFileError(507, "Brak miejsca na dysku")
    return SiteFileError(400, e.strerror or str(e))


def split(path: str) -> List[str]:
    if not path.startswith("/") or "\x00" in path:
        raise SiteFileError(400, "Podaj ścieżkę zaczynającą się od /")
    parts = [p for p in path.split("/") if p not in ("", ".")]
    if ".." in parts:
        raise SiteFileError(400, "Nieprawidłowa ścieżka")
    return parts


def join(parts: List[str]) -> str:
    return "/" + "/".join(parts)


def valid_name(name: str) -> str:
    name = name.strip()
    if not name or name in (".", "..") or "/" in name or "\\" in name or "\x00" in name or len(name.encode("utf-8", "replace")) > 255:
        raise SiteFileError(400, "Nieprawidłowa nazwa (bez ukośników, max 255 znaków)")
    return name


class SiteFiles:
    def __init__(self, root: Path):
        self.root = root

    # ------------------------------------------------ opening

    def _dir(self, parts: List[str]) -> int:
        """An open folder of the site; the caller closes it."""
        try:
            # The last two levels (…/htdocs/<site>) may be writable by the site's user as well,
            # so they are opened without following links too.
            fd = _os.open(str(self.root.parent.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
            for part in [self.root.parent.name, self.root.name, *parts]:
                try:
                    nxt = _os.open(part, _DIR, dir_fd=fd)
                finally:
                    _os.close(fd)
                fd = nxt
            return fd
        except OSError as e:
            raise _err(e)

    def _parent(self, path: str) -> Tuple[int, str]:
        parts = split(path)
        if not parts:
            raise SiteFileError(403, "Głównego folderu strony nie można zmieniać")
        return self._dir(parts[:-1]), parts[-1]

    @staticmethod
    def _lstat(fd: int, name: str) -> Optional[os.stat_result]:
        try:
            return _os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return None

    @staticmethod
    def _open_file(dir_fd: int, name: str, flags: int) -> int:
        fd = _os.open(name, flags | _FILE, dir_fd=dir_fd)
        if not stat.S_ISREG(_os.fstat(fd).st_mode):
            _os.close(fd)
            raise SiteFileError(400, "To nie jest zwykły plik")
        return fd

    @staticmethod
    def _inherit_owner(fd: int, dir_fd: int) -> None:
        """New files belong to the owner of the folder they are made in."""
        try:
            st = _os.fstat(dir_fd)
            _os.fchown(fd, st.st_uid, st.st_gid)
        except (AttributeError, OSError):
            pass

    # ------------------------------------------------ reading

    def list(self, path: str) -> dict:
        parts = split(path)
        fd = self._dir(parts)
        out = []
        try:
            for name in _os.listdir(fd):
                st = self._lstat(fd, name)
                if st is None:
                    continue
                shown = name.encode("utf-8", "replace").decode("utf-8")
                is_dir = stat.S_ISDIR(st.st_mode)
                out.append({"name": shown, "path": join(parts + [shown]), "is_dir": is_dir,
                            "is_link": stat.S_ISLNK(st.st_mode), "size": 0 if is_dir else st.st_size,
                            "modified": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
                            "mode": stat.filemode(st.st_mode), "owner": "", "protected": False})
        except OSError as e:
            raise _err(e)
        finally:
            _os.close(fd)
        return {"path": join(parts), "entries": sorted(out, key=lambda x: (not x["is_dir"], x["name"].lower()))}

    def open_read(self, path: str) -> Tuple[BinaryIO, int, str]:
        fd, name = self._parent(path)
        try:
            f = self._open_file(fd, name, os.O_RDONLY)
            return _os.fdopen(f, "rb"), _os.fstat(f).st_size, name
        except OSError as e:
            raise _err(e)
        finally:
            _os.close(fd)

    def zip(self, paths: List[str]) -> Iterator[bytes]:
        """A ZIP streamed while it is built. Links and special files are left out."""
        from app.routers.files import _Pipe, zip_time
        pipe = _Pipe()

        def add(zf: zipfile.ZipFile, dir_fd: int, name: str, arc: str) -> Iterator[bytes]:
            st = self._lstat(dir_fd, name)
            if st is None:
                return
            if stat.S_ISDIR(st.st_mode):
                fd = _os.open(name, _DIR, dir_fd=dir_fd)
                try:
                    names = sorted(_os.listdir(fd))
                    if not names:
                        zf.writestr(arc + "/", b"")
                    for n in names:
                        try:
                            yield from add(zf, fd, n, f"{arc}/{n}")
                        except (OSError, SiteFileError):
                            continue  # changed or unreadable meanwhile: leave it out
                finally:
                    _os.close(fd)
            elif stat.S_ISREG(st.st_mode):
                with _os.fdopen(self._open_file(dir_fd, name, os.O_RDONLY), "rb") as src:
                    info = zipfile.ZipInfo(arc.encode("utf-8", "replace").decode("utf-8"), zip_time(st.st_mtime))
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.external_attr = (st.st_mode & 0xFFFF) << 16
                    with zf.open(info, "w", force_zip64=True) as dst:
                        while chunk := src.read(CHUNK):
                            dst.write(chunk)
                            if len(pipe.buf) >= CHUNK:
                                yield pipe.take()
                yield pipe.take()

        with zipfile.ZipFile(pipe, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as zf:
            for path in paths:
                fd, name = self._parent(path)
                try:
                    yield from add(zf, fd, name, name)
                except (OSError, SiteFileError):
                    continue
                finally:
                    _os.close(fd)
        yield pipe.take()

    def exists(self, path: str) -> bool:
        fd, name = self._parent(path)
        try:
            return self._lstat(fd, name) is not None
        finally:
            _os.close(fd)

    # ------------------------------------------------ changing

    def write(self, path: str, data: bytes) -> None:
        """Save an existing file (its owner and permissions stay)."""
        fd, name = self._parent(path)
        try:
            f = self._open_file(fd, name, os.O_WRONLY)
            with _os.fdopen(f, "wb") as out:
                out.truncate(0)
                out.write(data)
        except OSError as e:
            raise _err(e)
        finally:
            _os.close(fd)

    def create(self, folder: str, name: str, is_dir: bool) -> str:
        parts, name = split(folder), valid_name(name)
        fd = self._dir(parts)
        try:
            if is_dir:
                _os.mkdir(name, 0o777, dir_fd=fd)  # the umask / the folder's default ACL narrows it
                f = _os.open(name, _DIR, dir_fd=fd)
            else:
                f = _os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _FILE, 0o666, dir_fd=fd)
            try:
                self._inherit_owner(f, fd)
            finally:
                _os.close(f)
        except OSError as e:
            raise _err(e)
        finally:
            _os.close(fd)
        return join(parts + [name])

    def mkdirs(self, folder: str, dirs: List[List[str]]) -> int:
        """Make folders (parents come first in the list); existing ones are left as they are."""
        base, made = split(folder), 0
        for parts in dirs:
            fd = self._dir(base + parts[:-1])
            try:
                st = self._lstat(fd, parts[-1])
                if st is None:
                    _os.mkdir(parts[-1], 0o777, dir_fd=fd)
                    new = _os.open(parts[-1], _DIR, dir_fd=fd)
                    try:
                        self._inherit_owner(new, fd)
                    finally:
                        _os.close(new)
                    made += 1
                elif not stat.S_ISDIR(st.st_mode):
                    raise SiteFileError(409, f"{'/'.join(parts)} już istnieje i nie jest folderem")
            except OSError as e:
                raise _err(e)
            finally:
                _os.close(fd)
        return made

    def upload(self, folder: str, name: str, src: BinaryIO, max_bytes: int, too_big: str, overwrite: bool) -> int:
        parts, name = split(folder), valid_name(name)
        fd = self._dir(parts)
        tmp, made, written = f".{secrets.token_hex(8)}.upload-tmp", False, 0
        try:
            old = self._lstat(fd, name)
            if old is not None and stat.S_ISDIR(old.st_mode):
                raise SiteFileError(400, f"{name} to folder — zmień nazwę wgrywanego pliku")
            if old is not None and not overwrite:
                raise SiteFileError(409, f"{name} już istnieje — zaznacz nadpisywanie albo zmień nazwę")
            f = _os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _FILE, 0o666, dir_fd=fd)
            made = True
            with _os.fdopen(f, "wb") as out:
                self._inherit_owner(f, fd)
                while chunk := src.read(CHUNK):
                    written += len(chunk)
                    if written > max_bytes:
                        raise SiteFileError(413, too_big)
                    out.write(chunk)
            _os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
            made = False
        except OSError as e:
            raise _err(e)
        finally:
            if made:
                try:
                    _os.unlink(tmp, dir_fd=fd)
                except OSError:
                    pass
            _os.close(fd)
        return written

    def rename(self, path: str, new_name: str) -> str:
        parts, new_name = split(path), valid_name(new_name)
        fd, name = self._parent(path)
        try:
            self._rename(fd, name, fd, new_name)
        finally:
            _os.close(fd)
        return join(parts[:-1] + [new_name])

    def _rename(self, src_fd: int, name: str, dst_fd: int, new_name: str) -> None:
        try:
            if self._lstat(src_fd, name) is None:
                raise SiteFileError(404, "Nie ma takiego pliku ani folderu")
            if self._lstat(dst_fd, new_name) is not None:
                raise SiteFileError(409, f"{new_name} już istnieje w folderze docelowym")
            _os.rename(name, new_name, src_dir_fd=src_fd, dst_dir_fd=dst_fd)
        except OSError as e:
            raise _err(e)

    def move(self, paths: List[str], dest: str) -> dict:
        dest_parts = split(dest)
        dst = self._dir(dest_parts)
        moved, failed = [], []
        try:
            for path in paths:
                try:
                    parts = split(path)
                    if parts[:-1] == dest_parts and parts:
                        raise SiteFileError(400, "już jest w tym folderze")
                    if parts and dest_parts[:len(parts)] == parts:
                        raise SiteFileError(400, "nie można przenieść folderu do niego samego")
                    src, name = self._parent(path)
                    try:
                        self._rename(src, name, dst, name)
                    finally:
                        _os.close(src)
                    moved.append(join(dest_parts + [name]))
                except SiteFileError as e:
                    failed.append({"path": path, "error": str(e)})
        finally:
            _os.close(dst)
        return {"moved": moved, "failed": failed}

    def delete(self, path: str) -> None:
        fd, name = self._parent(path)
        try:
            self._remove(fd, name)
        except OSError as e:
            raise _err(e)
        finally:
            _os.close(fd)

    def _remove(self, dir_fd: int, name: str) -> None:
        st = _os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if not stat.S_ISDIR(st.st_mode):
            _os.unlink(name, dir_fd=dir_fd)  # a link is removed itself, never what it points to
            return
        fd = _os.open(name, _DIR, dir_fd=dir_fd)
        try:
            for n in _os.listdir(fd):
                self._remove(fd, n)
        finally:
            _os.close(fd)
        _os.rmdir(name, dir_fd=dir_fd)
