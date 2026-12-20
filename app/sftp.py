"""SFTP with a password for the panel's FTP accounts.

Each FTP account joins the group vps-sftp. One Match block at the end of sshd_config
lets that group (and only it) log in with a password, allows nothing but file
transfer (internal-sftp) and locks the account in /srv/sftp/<user>: a root-owned
folder, as sshd's chroot requires, in which the site folder is bind-mounted
(/srv/sftp/<user>/<domain>, kept in /etc/fstab so it survives a reboot).
Root and the server's own users keep logging in with their keys as before.
"""
import re
from pathlib import Path
from typing import List

from app.system import cmd_error, run_cmd

GROUP = "vps-sftp"
SFTP_ROOT = Path("/srv/sftp")
SSHD_CONFIG = Path("/etc/ssh/sshd_config")
FSTAB = Path("/etc/fstab")
PROC_MOUNTS = Path("/proc/mounts")
BEGIN = "# --- vps-panel sftp: begin (managed by the panel) ---"
END = "# --- vps-panel sftp: end ---"
BLOCK = f"""{BEGIN}
Match Group {GROUP}
    ChrootDirectory {SFTP_ROOT}/%u
    ForceCommand internal-sftp
    PasswordAuthentication yes
    AuthenticationMethods any
    AllowTcpForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTunnel no
{END}
"""
SAFE_PATH = re.compile(r"^/[A-Za-z0-9._/-]+$")


def _reload_ssh() -> None:
    if not run_cmd(["systemctl", "reload", "ssh"]).ok:
        run_cmd(["systemctl", "reload", "sshd"])


def ensure_sshd() -> None:
    """Create the group and add the Match block to sshd_config once; check the config with sshd -t."""
    run_cmd(["groupadd", "-f", GROUP])
    text = SSHD_CONFIG.read_text(encoding="utf-8") if SSHD_CONFIG.exists() else ""
    if BEGIN in text:
        return
    # a Match block lasts to the end of the file, so it has to go last
    new = text if text.endswith("\n") or not text else text + "\n"
    SSHD_CONFIG.write_text(new + "\n" + BLOCK, encoding="utf-8")
    test = run_cmd(["sshd", "-t"])
    if not test.ok:
        SSHD_CONFIG.write_text(text, encoding="utf-8")  # never leave SSH with a broken config
        raise RuntimeError(cmd_error(test, "Konfiguracja SSH (sshd -t)"))
    _reload_ssh()


def _mounted(target: Path) -> bool:
    if not PROC_MOUNTS.exists():
        return False
    return any(len(p := ln.split()) > 1 and p[1] == str(target)
               for ln in PROC_MOUNTS.read_text(encoding="utf-8", errors="replace").splitlines())


def enable(username: str, home_dir: str) -> str:
    """Let an FTP account log in over SFTP, locked in its site folder. Returns a note for the admin."""
    if not SAFE_PATH.match(home_dir) or ".." in home_dir:
        raise RuntimeError(f"Nietypowa ścieżka folderu: {home_dir}")
    ensure_sshd()
    res = run_cmd(["usermod", "-aG", GROUP, username])
    if not res.ok:
        raise RuntimeError(cmd_error(res, "Dodawanie konta do SFTP"))
    jail = SFTP_ROOT / username
    target = jail / Path(home_dir).name
    for d in (SFTP_ROOT, jail):
        d.mkdir(parents=True, exist_ok=True)
        run_cmd(["chown", "root:root", str(d)])
        run_cmd(["chmod", "755", str(d)])
    target.mkdir(exist_ok=True)
    line = f"{home_dir} {target} none bind 0 0"
    fstab = FSTAB.read_text(encoding="utf-8") if FSTAB.exists() else ""
    if line not in fstab.splitlines():
        FSTAB.write_text(fstab + ("" if fstab.endswith("\n") or not fstab else "\n") + line + "\n", encoding="utf-8")
    if not _mounted(target):
        res = run_cmd(["mount", "--bind", home_dir, str(target)])
        if not res.ok:
            raise RuntimeError(cmd_error(res, "Podpinanie folderu strony do SFTP"))
    return f"SFTP: port 22, ten sam login i hasło; po zalogowaniu folder {target.name}"


def disable(username: str) -> List[str]:
    """Undo enable(): unmount and forget the account's folders. Run before the user is deleted."""
    jail = SFTP_ROOT / username
    if FSTAB.exists():
        lines = FSTAB.read_text(encoding="utf-8").splitlines()
        keep = [ln for ln in lines if not (len(ln.split()) > 1 and Path(ln.split()[1]).parent == jail)]
        if keep != lines:
            FSTAB.write_text("\n".join(keep) + "\n", encoding="utf-8")
    removed = []
    if jail.is_dir():
        for target in jail.iterdir():
            if _mounted(target):
                run_cmd(["umount", str(target)])
            if not _mounted(target):
                try:
                    target.rmdir()  # empty once unmounted; never deletes site files
                    removed.append(target.name)
                except OSError:
                    pass
        try:
            jail.rmdir()
        except OSError:
            pass
    return removed


def enabled(username: str) -> bool:
    return (SFTP_ROOT / username).is_dir()
