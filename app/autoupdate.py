"""Nightly self-update of the panel from GitHub (main), with rollback.

The update runs as a separate transient systemd unit (systemd-run), not inside
the panel: restarting vps-panel would otherwise kill the update half-way. The
script fetches origin/main and, only if there is a new commit, swaps the files,
installs requirements, restarts the panel and waits for it to answer. If it
does not come back, the script goes back to the previous commit and restarts
again. It writes the outcome to autoupdate-status.json.
"""
import json
import threading
import time
from datetime import datetime
from pathlib import Path

from app.system import run_cmd
from app.users import CONFIG_DIR, _write_private

PANEL_DIR = Path("/opt/vps-panel")
SETTINGS_FILE = CONFIG_DIR / "autoupdate.json"
STATUS_FILE = CONFIG_DIR / "autoupdate-status.json"
SCRIPT_FILE = Path("/run/vps-panel-autoupdate.sh")
DEFAULTS = {"enabled": True, "hour": 4}

_started = False

# Plain bash, run by root. $1 = panel dir, $2 = status file.
UPDATE_SCRIPT = r"""#!/bin/bash
set -u
DIR="$1"; STATUS="$2"
now() { date '+%Y-%m-%d %H:%M:%S'; }
status() {  # result, reason code, old commit, new commit
  printf '{"time": "%s", "result": "%s", "message": "%s", "old": "%s", "new": "%s"}\n' \
    "$(now)" "$1" "$2" "${3:-}" "${4:-}" > "$STATUS.tmp" && chmod 600 "$STATUS.tmp" && mv "$STATUS.tmp" "$STATUS"
}
healthy() {
  for i in $(seq 1 45); do
    sleep 2
    code=$(curl -ks -o /dev/null -w '%{http_code}' --max-time 5 https://127.0.0.1:8080/login || true)
    [ "$code" = "200" ] && return 0
  done
  return 1
}
cd "$DIR" || { status error no_dir; exit 1; }
git fetch -q origin main || { status error fetch; exit 1; }
OLD=$(git rev-parse HEAD); NEW=$(git rev-parse origin/main)
if [ "$OLD" = "$NEW" ]; then status up_to_date "" "$OLD" "$NEW"; exit 0; fi
# a version that already had to be rolled back is not tried again; the next push is
if grep -q "\"result\": \"rolled_back\".*\"new\": \"$NEW\"" "$STATUS" 2>/dev/null; then exit 0; fi
status running "" "$OLD" "$NEW"
git reset -q --hard "$NEW" || { status error reset "$OLD" "$NEW"; exit 1; }
if ! "$DIR/.venv/bin/pip" install -q -r "$DIR/requirements.txt"; then
  git reset -q --hard "$OLD"
  status rolled_back pip "$OLD" "$NEW"; exit 1
fi
systemctl restart vps-panel
if healthy; then status updated "" "$OLD" "$NEW"; exit 0; fi
git reset -q --hard "$OLD"
"$DIR/.venv/bin/pip" install -q -r "$DIR/requirements.txt"
systemctl restart vps-panel
if healthy; then status rolled_back no_start "$OLD" "$NEW"
else status error no_start_after_rollback "$OLD" "$NEW"; fi
exit 1
"""


def load_settings() -> dict:
    try:
        data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    out = dict(DEFAULTS)
    out.update({k: data[k] for k in ("enabled", "hour", "last_run_date") if k in data})
    return out


def save_settings(enabled: bool, hour: int) -> dict:
    s = load_settings()
    s["enabled"], s["hour"] = bool(enabled), int(hour)
    _write_private(SETTINGS_FILE, json.dumps(s, indent=2))
    return s


def load_status() -> dict:
    try:
        return json.loads(STATUS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def available() -> bool:
    return (PANEL_DIR / ".git").is_dir()


def run_now() -> dict:
    """Start the update script outside the panel's own service."""
    if not available():
        return {"ok": False, "message": f"{PANEL_DIR} nie jest repozytorium git"}
    SCRIPT_FILE.write_text(UPDATE_SCRIPT, encoding="utf-8")
    SCRIPT_FILE.chmod(0o700)
    unit = "vps-panel-autoupdate-" + datetime.now().strftime("%Y%m%d%H%M%S")
    res = run_cmd(["systemd-run", f"--unit={unit}", "--collect", "--quiet",
                   "/bin/bash", str(SCRIPT_FILE), str(PANEL_DIR), str(STATUS_FILE)], timeout=30)
    return {"ok": res.ok, "message": res.stderr.strip()}


def start_scheduler() -> None:
    global _started
    if _started:
        return
    _started = True

    def loop():
        while True:
            time.sleep(60)
            try:
                s = load_settings()
                now = datetime.now()
                today = now.strftime("%Y-%m-%d")
                if s["enabled"] and now.hour == s["hour"] and s.get("last_run_date") != today and available():
                    s["last_run_date"] = today
                    _write_private(SETTINGS_FILE, json.dumps(s, indent=2))
                    r = run_now()
                    if not r["ok"]:
                        print(f"[vps-panel] auto-update could not start: {r['message']}", flush=True)
            except Exception as e:  # noqa: BLE001
                print(f"[vps-panel] auto-update error: {e}", flush=True)

    threading.Thread(target=loop, name="auto-update", daemon=True).start()
