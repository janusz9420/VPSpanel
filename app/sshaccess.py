"""How SSH/SFTP is reached: the port open to the internet and the server's local addresses.

A server at home often has port 22 closed on the router (less scanning) and forwards an
unusual port instead (e.g. 2222 -> 22). The panel shows that port in its connection hints,
key window and e-mails; at home the server is reached directly on its local address.
"""
import ipaddress
import json
from typing import List

from app.system import run_cmd
from app.users import CONFIG_DIR, _write_private

ACCESS_FILE = CONFIG_DIR / "ssh-access.json"
SKIP_IFACES = ("docker", "br-", "veth", "virbr", "lxc", "lo")


def public_port() -> int:
    try:
        p = int(json.loads(ACCESS_FILE.read_text(encoding="utf-8")).get("public_port", 22))
        return p if 1 <= p <= 65535 else 22
    except (OSError, ValueError, TypeError):
        return 22


def set_public_port(port: int) -> None:
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("Port musi być liczbą od 1 do 65535")
    _write_private(ACCESS_FILE, json.dumps({"public_port": port}))


def sshd_port() -> int:
    """The port sshd listens on, on the server itself (what the local network uses)."""
    r = run_cmd(["sshd", "-T"])
    for line in r.stdout.splitlines():
        if line.lower().startswith("port "):
            try:
                return int(line.split()[1])
            except ValueError:
                break
    return 22


def local_ips() -> List[str]:
    """Private IPv4 addresses of the server's real network cards (not Docker bridges)."""
    out = []
    r = run_cmd(["ip", "-4", "-o", "addr", "show", "scope", "global"])
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[1].startswith(SKIP_IFACES):
            continue
        try:
            ip = ipaddress.ip_interface(parts[3]).ip
        except ValueError:
            continue
        if ip.is_private and not ip.is_loopback and str(ip) not in out:
            out.append(str(ip))
    return out


def info() -> dict:
    return {"public_port": public_port(), "local_port": sshd_port(), "local_ips": local_ips()}
