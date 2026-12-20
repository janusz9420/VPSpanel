"""SSH keys: log in with a key instead of a password.

- The panel's SFTP accounts keep their keys in /etc/ssh/vps-panel-keys/<user> (root-owned,
  outside the site folder, so a key file can never be downloaded over the web); the SFTP
  Match block in sshd_config points AuthorizedKeysFile there. Each client manages the keys
  of the SFTP accounts of their own sites.
- root (admin only) uses the usual /root/.ssh/authorized_keys.

A key pair can be generated in the panel: the public half is added, the private half is
returned once for download and is never stored on the server.

"Key only" turns password login off: for an SFTP account by joining the group
vps-sftp-key (a Match block placed first in sshd_config), for root with a drop-in in
sshd_config.d (PermitRootLogin prohibit-password). Both need at least one key first, so
nobody locks themself out.
"""
import base64
import hashlib
import re
import shutil
import struct
import tempfile
from pathlib import Path
from typing import List, Optional

from app.system import cmd_error, run_cmd

KEYS_DIR = Path("/etc/ssh/vps-panel-keys")
ROOT_KEYS = Path("/root/.ssh/authorized_keys")
SSHD_DROPIN_DIR = Path("/etc/ssh/sshd_config.d")
ROOT_DROPIN = SSHD_DROPIN_DIR / "00-vps-panel-root.conf"
KEY_GROUP = "vps-sftp-key"
ROOT = "root"
MAX_KEYS = 20

KEY_TYPES = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
             "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")
COMMENT_RE = re.compile(r"^[\w .@:+=,/()-]{0,100}$", re.UNICODE)


def parse_key(line: str) -> dict:
    """Check one public key line ("type base64 [comment]"); options before the type are refused."""
    parts = (line or "").strip().split(None, 2)
    if len(parts) < 2 or parts[0] not in KEY_TYPES:
        raise ValueError("To nie jest klucz publiczny SSH. Wklej zawartość pliku .pub (zaczyna się od ssh-ed25519 albo ssh-rsa), "
                         "nigdy klucza prywatnego.")
    if "\n" in line.strip() or "PRIVATE KEY" in line:
        raise ValueError("Wklej jedną linię klucza publicznego (.pub) — nigdy klucza prywatnego.")
    try:
        blob = base64.b64decode(parts[1], validate=True)
        (n,) = struct.unpack(">I", blob[:4])
        inner_type = blob[4:4 + n].decode("ascii")
    except Exception:  # noqa: BLE001 — anything malformed
        raise ValueError("Klucz jest uszkodzony (niepoprawny base64) — skopiuj całą linię jeszcze raz.")
    if inner_type != parts[0]:
        raise ValueError("Klucz jest uszkodzony (typ w środku nie zgadza się z początkiem linii).")
    if parts[0] == "ssh-rsa" and len(blob) < 270:  # < 2048 bits
        raise ValueError("Klucz RSA jest za krótki (minimum 2048 bitów) — najlepiej wygeneruj ed25519.")
    comment = parts[2].strip() if len(parts) > 2 else ""
    if not COMMENT_RE.match(comment):
        comment = re.sub(r"[^\w .@:+=,/()-]", "", comment)[:100]
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return {"type": parts[0], "data": parts[1], "comment": comment, "fingerprint": fp,
            "line": f"{parts[0]} {parts[1]}" + (f" {comment}" if comment else "")}


def _path(user: str) -> Path:
    return ROOT_KEYS if user == ROOT else KEYS_DIR / user


def list_keys(user: str) -> List[dict]:
    try:
        text = _path(user).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            k = parse_key(line)
        except ValueError:
            # a line with options (from="..." ssh-ed25519 ...) written by hand: show it, never touch it
            out.append({"type": "?", "comment": line[:60] + "…", "fingerprint": "", "foreign": True})
            continue
        out.append({"type": k["type"], "comment": k["comment"], "fingerprint": k["fingerprint"]})
    return out


def _write(user: str, lines: List[str]) -> None:
    p = _path(user)
    if user == ROOT:
        p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        p.write_text("".join(l + "\n" for l in lines), encoding="utf-8")
        p.chmod(0o600)
    else:
        KEYS_DIR.mkdir(parents=True, exist_ok=True)
        KEYS_DIR.chmod(0o755)
        p.write_text("".join(l + "\n" for l in lines), encoding="utf-8")
        p.chmod(0o644)  # root-owned and read-only for the user: sshd's StrictModes accepts it
        run_cmd(["chown", "root:root", str(KEYS_DIR), str(p)])


def _lines(user: str) -> List[str]:
    try:
        return [l.rstrip("\n") for l in _path(user).read_text(encoding="utf-8", errors="replace").splitlines()]
    except OSError:
        return []


def add_key(user: str, public_key: str) -> dict:
    k = parse_key(public_key)
    keys = list_keys(user)
    if any(x["fingerprint"] == k["fingerprint"] for x in keys):
        raise ValueError("Ten klucz jest już dodany.")
    if len(keys) >= MAX_KEYS:
        raise ValueError(f"Najwyżej {MAX_KEYS} kluczy na konto.")
    lines = _lines(user)
    _write(user, lines + [k["line"]])
    return {"type": k["type"], "comment": k["comment"], "fingerprint": k["fingerprint"]}


def remove_key(user: str, fingerprint: str) -> None:
    lines, kept, removed = _lines(user), [], False
    for line in lines:
        try:
            if parse_key(line)["fingerprint"] == fingerprint:
                removed = True
                continue
        except ValueError:
            pass
        kept.append(line)
    if not removed:
        raise ValueError("Nie ma takiego klucza.")
    if key_only(user) and not any(_is_key(l) for l in kept):
        raise ValueError("To ostatni klucz, a logowanie hasłem jest wyłączone — najpierw włącz z powrotem hasło, "
                         "inaczej nikt nie wejdzie na to konto.")
    _write(user, kept)


def _is_key(line: str) -> bool:
    try:
        parse_key(line)
        return True
    except ValueError:
        return False


def generate(user: str, comment: str, passphrase: str = "") -> dict:
    """Make an ed25519 key pair, add the public half; return the private half once (not stored)."""
    if not shutil.which("ssh-keygen"):
        raise RuntimeError("Brak programu ssh-keygen (pakiet openssh-client)")
    if any(c in passphrase for c in "\r\n"):
        raise ValueError("Hasło klucza nie może zawierać nowych linii")
    comment = re.sub(r"[^\w.@-]", "", comment)[:60] or user
    tmp = Path(tempfile.mkdtemp(prefix="vps-key-"))
    try:
        tmp.chmod(0o700)
        keyfile = tmp / "id_ed25519"
        res = run_cmd(["ssh-keygen", "-q", "-t", "ed25519", "-a", "64", "-N", passphrase, "-C", comment, "-f", str(keyfile)])
        if not res.ok:
            raise RuntimeError(cmd_error(res, "Generowanie klucza"))
        public = (tmp / "id_ed25519.pub").read_text(encoding="utf-8").strip()
        private = keyfile.read_text(encoding="utf-8")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)  # the private key does not stay on the server
    info = add_key(user, public)
    return {"key": info, "private_key": private, "public_key": public}


# ---------------------------------------------------------------- password off ("key only")

def key_only(user: str) -> bool:
    if user == ROOT:
        try:
            return "PermitRootLogin prohibit-password" in ROOT_DROPIN.read_text(encoding="utf-8")
        except OSError:
            return False
    r = run_cmd(["id", "-nG", user])
    return r.ok and KEY_GROUP in r.stdout.split()


def _reload_ssh() -> None:
    if not run_cmd(["systemctl", "reload", "ssh"]).ok:
        run_cmd(["systemctl", "reload", "sshd"])


def _root_effective() -> Optional[str]:
    r = run_cmd(["sshd", "-T", "-C", "user=root,host=localhost,addr=127.0.0.1"])
    for line in r.stdout.splitlines():
        if line.lower().startswith("permitrootlogin "):
            return line.split(None, 1)[1].strip().lower()
    return None


def set_key_only(user: str, enabled: bool) -> str:
    if enabled and not any(k.get("fingerprint") for k in list_keys(user)):
        raise ValueError("Najpierw dodaj klucz i sprawdź, że logowanie nim działa — inaczej zablokujesz sobie dostęp.")
    if user != ROOT:
        from app import sftp
        sftp.ensure_sshd()  # make sure the key-only Match block exists
        if enabled:
            res = run_cmd(["usermod", "-aG", KEY_GROUP, user])
            if not res.ok:
                raise RuntimeError(cmd_error(res, "Wyłączanie hasła"))
        else:
            run_cmd(["gpasswd", "-d", user, KEY_GROUP])
        return "Zmiana działa od następnego logowania."
    old = ROOT_DROPIN.read_text(encoding="utf-8") if ROOT_DROPIN.exists() else None
    if enabled:
        SSHD_DROPIN_DIR.mkdir(parents=True, exist_ok=True)
        ROOT_DROPIN.write_text("# vps-panel: root logs in with an SSH key only\nPermitRootLogin prohibit-password\n", encoding="utf-8")
    else:
        ROOT_DROPIN.unlink(missing_ok=True)
    test = run_cmd(["sshd", "-t"])
    if not test.ok:
        if old is None:
            ROOT_DROPIN.unlink(missing_ok=True)
        else:
            ROOT_DROPIN.write_text(old, encoding="utf-8")
        raise RuntimeError(cmd_error(test, "Konfiguracja SSH (sshd -t)"))
    if enabled and _root_effective() not in (None, "prohibit-password", "without-password", "no"):
        ROOT_DROPIN.unlink(missing_ok=True)  # sshd_config does not read sshd_config.d (no Include line)
        if old is not None:
            ROOT_DROPIN.write_text(old, encoding="utf-8")
        raise RuntimeError("SSH nie czyta plików z /etc/ssh/sshd_config.d (brak linii Include w sshd_config) — "
                           "ustaw ręcznie w /etc/ssh/sshd_config: PermitRootLogin prohibit-password")
    _reload_ssh()
    return "Gotowe. Otwarte sesje SSH zostają; nowe logowania roota działają tylko kluczem."


def forget(user: str) -> None:
    """Remove an SFTP account's key file (the account is being deleted)."""
    if user != ROOT:
        (KEYS_DIR / user).unlink(missing_ok=True)


# ---------------------------------------------------------------- password login for everybody else

PASSWORD_DROPIN = SSHD_DROPIN_DIR / "01-vps-panel-password.conf"
PASSWD = Path("/etc/passwd")
GROUP_FILE = Path("/etc/group")
NO_LOGIN_SHELLS = ("nologin", "false", "sync", "halt", "shutdown")


def _global_password_login() -> Optional[bool]:
    r = run_cmd(["sshd", "-T"])
    for line in r.stdout.splitlines():
        if line.lower().startswith("passwordauthentication "):
            return line.split(None, 1)[1].strip().lower() == "yes"
    return None


def _has_keys(path: Path) -> bool:
    try:
        return any(_is_key(l) for l in path.read_text(encoding="utf-8", errors="replace").splitlines())
    except OSError:
        return False


def _sftp_members() -> set:
    from app import sftp
    out = set()
    try:
        for line in GROUP_FILE.read_text(encoding="utf-8").splitlines():
            parts = line.split(":")
            if len(parts) >= 4 and parts[0] in (sftp.GROUP, sftp.RO_GROUP, KEY_GROUP):
                out.update(u for u in parts[3].split(",") if u)
    except OSError:
        pass
    return out


def users_without_key() -> List[str]:
    """Server accounts (not the panel's SFTP ones) that can log in but have no SSH key:
    they lose SSH access when passwords go off."""
    sftp_users, out = _sftp_members(), []
    try:
        lines = PASSWD.read_text(encoding="utf-8").splitlines()
    except OSError:
        return out
    for line in lines:
        p = line.split(":")
        if len(p) < 7 or not p[2].isdigit():
            continue
        name, uid, home, shell = p[0], int(p[2]), p[5], p[6]
        if name == ROOT or not (1000 <= uid < 60000) or shell.rsplit("/", 1)[-1] in NO_LOGIN_SHELLS or name in sftp_users:
            continue
        if not _has_keys(Path(home) / ".ssh" / "authorized_keys"):
            out.append(name)
    return out


def password_login_status() -> dict:
    return {"password_login": _global_password_login(), "managed": PASSWORD_DROPIN.exists(),
            "root_keys": sum(1 for k in list_keys(ROOT) if k.get("fingerprint")),
            "users_without_key": users_without_key()}


def set_password_login(enabled: bool, force: bool = False) -> str:
    """enabled=False: password login off for every account except the panel's SFTP accounts,
    which keep their own Match block (PasswordAuthentication yes, key-only ones excepted).
    enabled=True: back on (only what the panel itself turned off)."""
    if enabled:
        if not PASSWORD_DROPIN.exists():
            raise ValueError("Logowanie hasłem nie było wyłączone przez panel — sprawdź /etc/ssh/sshd_config")
        PASSWORD_DROPIN.unlink()
        _reload_ssh()
        return "Logowanie hasłem przez SSH jest z powrotem włączone."
    if not any(k.get("fingerprint") for k in list_keys(ROOT)):
        raise ValueError("Root nie ma jeszcze żadnego klucza SSH. Najpierw dodaj klucz roota i sprawdź, że logowanie nim "
                         "działa — inaczej stracisz dostęp do serwera.")
    missing = users_without_key()
    if missing and not force:
        raise ValueError("Te konta nie mają klucza SSH i stracą dostęp przez SSH: " + ", ".join(missing))
    from app import sftp
    sftp.ensure_sshd()  # the SFTP accounts' own "password yes" block must be in place first
    SSHD_DROPIN_DIR.mkdir(parents=True, exist_ok=True)
    PASSWORD_DROPIN.write_text("# vps-panel: SSH password login off (the panel's SFTP accounts keep theirs)\n"
                               "PasswordAuthentication no\nKbdInteractiveAuthentication no\n", encoding="utf-8")
    test = run_cmd(["sshd", "-t"])
    if not test.ok:
        PASSWORD_DROPIN.unlink(missing_ok=True)
        raise RuntimeError(cmd_error(test, "Konfiguracja SSH (sshd -t)"))
    if _global_password_login() is not False:
        PASSWORD_DROPIN.unlink(missing_ok=True)
        raise RuntimeError("SSH dalej przyjmuje hasła: albo nie czyta /etc/ssh/sshd_config.d (brak linii Include na początku "
                           "sshd_config), albo PasswordAuthentication yes stoi w sshd_config przed tą linią. "
                           "Ustaw ręcznie w /etc/ssh/sshd_config: PasswordAuthentication no")
    _reload_ssh()
    return ("Gotowe. Otwarte sesje zostają; nowe logowania przez SSH działają tylko kluczem "
            "(konta SFTP z panelu — tak jak im ustawiono).")
