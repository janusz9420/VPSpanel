"""Operating system: version, support status, pending apt updates, automatic
updates (unattended-upgrades) and a background full system upgrade."""
import re
import shutil
import threading
from datetime import date, datetime
from pathlib import Path
from typing import Optional

from app.system import run_cmd

OS_RELEASE = Path("/etc/os-release")
REBOOT_FLAG = Path("/var/run/reboot-required")
REBOOT_PKGS = Path("/var/run/reboot-required.pkgs")
APT_LISTS = Path("/var/lib/apt/lists")
AUTO_FILE = Path("/etc/apt/apt.conf.d/20auto-upgrades")
PANEL_UU_FILE = Path("/etc/apt/apt.conf.d/52vps-panel-unattended")
UU_LOG = Path("/var/log/unattended-upgrades/unattended-upgrades.log")

# End of standard (free) support. Ubuntu LTS: 5 years, interim releases: 9 months.
# Debian: until the end of Debian LTS. Dates of releases after mid-2026 are planned dates.
SUPPORT_END = {
    ("ubuntu", "18.04"): "2023-05-31", ("ubuntu", "20.04"): "2025-05-31",
    ("ubuntu", "22.04"): "2027-06-01", ("ubuntu", "24.04"): "2029-05-31",
    ("ubuntu", "24.10"): "2025-07-10", ("ubuntu", "25.04"): "2026-01-15",
    ("ubuntu", "25.10"): "2026-07-09", ("ubuntu", "26.04"): "2031-05-31",
    ("debian", "10"): "2024-06-30", ("debian", "11"): "2026-08-31",
    ("debian", "12"): "2028-06-30", ("debian", "13"): "2030-06-30",
}
NEWEST = {"ubuntu": "26.04", "debian": "13"}   # newest LTS / stable release

_upgrade = {"running": False, "started": "", "finished": "", "ok": None, "log": ""}
_lock = threading.Lock()


def _os_release() -> dict:
    out = {}
    try:
        for line in OS_RELEASE.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                out[k] = v.strip().strip('"')
    except OSError:
        pass
    return out


def _vkey(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:2]) or (0,)


def support_status(distro: str, version: str, today: Optional[date] = None) -> dict:
    today = today or date.today()
    end = SUPPORT_END.get((distro, version))
    newest = NEWEST.get(distro)
    newer = bool(newest and version and _vkey(newest) > _vkey(version))
    if not end:
        return {"state": "unknown", "until": "", "days_left": None, "newest": newest or "", "newer_available": newer}
    days = (date.fromisoformat(end) - today).days
    state = "ended" if days < 0 else "ending" if days < 180 else "supported"
    return {"state": state, "until": end, "days_left": days, "newest": newest or "", "newer_available": newer}


def _mtime(p: Path) -> str:
    try:
        return datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
    except OSError:
        return ""


def pending_updates() -> dict:
    """Simulate the same upgrade the panel runs; nothing is installed."""
    if not shutil.which("apt-get"):
        return {"available": False, "packages": [], "security": 0}
    res = run_cmd(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade", "--with-new-pkgs"], timeout=120)
    pkgs = []
    for line in res.stdout.splitlines():
        m = re.match(r"Inst (\S+) (?:\[(\S+)\] )?\((\S+) (\S+)", line)
        if m:
            pkgs.append({"name": m.group(1), "from": m.group(2) or "", "to": m.group(3),
                         "security": "-security" in line.lower()})
    return {"available": True, "packages": pkgs, "security": sum(p["security"] for p in pkgs)}


def _apt_bool(text: str, key: str) -> Optional[bool]:
    m = re.search(re.escape(key) + r'\s+"(\w+)"', text)
    return None if not m else m.group(1).lower() in ("1", "true")


def auto_updates_state() -> dict:
    installed = bool(shutil.which("unattended-upgrade") or shutil.which("unattended-upgrades"))
    try:
        auto = AUTO_FILE.read_text(encoding="utf-8")
    except OSError:
        auto = ""
    try:
        ours = PANEL_UU_FILE.read_text(encoding="utf-8")
    except OSError:
        ours = ""
    m = re.search(r'Automatic-Reboot-Time\s+"(\d\d:\d\d)"', ours)
    last_line = ""
    try:
        for line in UU_LOG.read_text(encoding="utf-8", errors="replace").splitlines()[-200:]:
            if "Packages that were upgraded" in line or "No packages found" in line or "All upgrades installed" in line:
                last_line = line
    except OSError:
        pass
    return {
        "installed": installed,
        "enabled": installed and bool(_apt_bool(auto, "APT::Periodic::Unattended-Upgrade")),
        "scope": "all" if "-updates" in ours else "security",
        "reboot": bool(_apt_bool(ours, "Unattended-Upgrade::Automatic-Reboot")),
        "reboot_time": m.group(1) if m else "04:30",
        "last_run": _mtime(UU_LOG),
        "last_result": last_line[:300],
    }


def set_auto_updates(enabled: bool, scope: str, reboot: bool, reboot_time: str) -> dict:
    distro = _os_release().get("ID", "")
    if enabled and not auto_updates_state()["installed"]:
        r = run_cmd(["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "--no-remove", "unattended-upgrades"], timeout=600)
        if not r.ok:
            raise RuntimeError(r.stderr.strip()[-500:] or "apt-get install unattended-upgrades")
    flag = "1" if enabled else "0"
    AUTO_FILE.write_text(f'APT::Periodic::Update-Package-Lists "{flag}";\nAPT::Periodic::Unattended-Upgrade "{flag}";\n',
                         encoding="utf-8")
    lines = ["// Managed by VPS Panel (Settings -> Operating system). Changes here are overwritten."]
    if scope == "all":
        # the default config already allows security updates; this adds the regular -updates pocket
        if distro == "debian":
            lines.append('Unattended-Upgrade::Origins-Pattern { "origin=Debian,codename=${distro_codename}-updates"; };')
        else:
            lines.append('Unattended-Upgrade::Allowed-Origins { "${distro_id}:${distro_codename}-updates"; };')
    lines.append(f'Unattended-Upgrade::Automatic-Reboot "{"true" if reboot else "false"}";')
    lines.append(f'Unattended-Upgrade::Automatic-Reboot-Time "{reboot_time}";')
    PANEL_UU_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return auto_updates_state()


def info(refresh: bool = False) -> dict:
    osr = _os_release()
    distro, version = osr.get("ID", ""), osr.get("VERSION_ID", "")
    if refresh and shutil.which("apt-get"):
        run_cmd(["apt-get", "update", "-qq"], timeout=180)
    kernel = run_cmd(["uname", "-r"])
    reboot_pkgs = []
    try:
        reboot_pkgs = sorted(set(REBOOT_PKGS.read_text(encoding="utf-8").split()))
    except OSError:
        pass
    return {
        "name": osr.get("PRETTY_NAME", "") or "Nieznany system",
        "distro": distro,
        "version": version,
        "codename": osr.get("VERSION_CODENAME", ""),
        "kernel": kernel.stdout if kernel.ok else "",
        "support": support_status(distro, version),
        "updates": pending_updates(),
        "lists_updated": _mtime(APT_LISTS),
        "reboot_required": REBOOT_FLAG.exists(),
        "reboot_packages": reboot_pkgs,
        "auto": auto_updates_state(),
        "upgrade": dict(_upgrade),
    }


def start_upgrade() -> bool:
    """Install all pending updates in the background (no removals, keep changed config files)."""
    with _lock:
        if _upgrade["running"]:
            return False
        _upgrade.update(running=True, started=datetime.now().strftime("%Y-%m-%d %H:%M:%S"), finished="", ok=None, log="")

    def work():
        run_cmd(["apt-get", "update", "-qq"], timeout=300)
        r = run_cmd(["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "-y",
                     "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold",
                     "upgrade", "--with-new-pkgs"], timeout=3600)
        _upgrade.update(running=False, finished=datetime.now().strftime("%Y-%m-%d %H:%M:%S"), ok=r.ok,
                        log="\n".join((r.stdout + "\n" + r.stderr).strip().splitlines()[-30:]))

    threading.Thread(target=work, name="os-upgrade", daemon=True).start()
    return True
