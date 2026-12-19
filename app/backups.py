"""Scheduled backups: jobs with sources, optional DB dumps, schedule and retention.

Jobs live in <PANEL_CONFIG_DIR>/backups.json. A background thread inside the
panel checks every minute which jobs are due. Archives go to
/var/backups/linux-panel/<job-id>/<job-id>-YYYYmmdd-HHMMSS.tar.gz.
"""
import json
import os
import secrets
import shutil
import tempfile
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional

from app.system import cmd_error, run_cmd
from app.users import CONFIG_DIR, _write_private

JOBS_FILE = CONFIG_DIR / "backups.json"
BACKUP_ROOT = Path(os.environ.get("PANEL_BACKUP_DIR", "/var/backups/linux-panel"))
FREQUENCIES = ("hourly", "daily", "weekly", "monthly")

_lock = threading.Lock()
_running: Dict[str, bool] = {}


def load_jobs() -> List[dict]:
    if not JOBS_FILE.exists():
        return []
    return json.loads(JOBS_FILE.read_text(encoding="utf-8"))


def save_jobs(jobs: List[dict]) -> None:
    _write_private(JOBS_FILE, json.dumps(jobs, indent=2, ensure_ascii=False))


def new_job_id() -> str:
    return "job" + secrets.token_hex(4)


def next_run(job: dict, after: Optional[datetime] = None) -> Optional[datetime]:
    """Next time the job is due, strictly after `after` (default: now)."""
    if not job.get("enabled"):
        return None
    now = (after or datetime.now()).replace(second=0, microsecond=0)
    freq = job.get("frequency", "daily")
    minute, hour = int(job.get("minute", 0)), int(job.get("hour", 3))
    if freq == "hourly":
        t = now.replace(minute=minute)
        return t if t > now else t + timedelta(hours=1)
    t = now.replace(hour=hour, minute=minute)
    if freq == "daily":
        return t if t > now else t + timedelta(days=1)
    if freq == "weekly":
        wd = int(job.get("weekday", 0))  # 0 = Monday
        t += timedelta(days=(wd - t.weekday()) % 7)
        return t if t > now else t + timedelta(days=7)
    if freq == "monthly":
        day = min(int(job.get("day", 1)), 28)
        t = t.replace(day=day)
        if t <= now:
            t = (t.replace(day=1) + timedelta(days=32)).replace(day=day)
        return t
    return None


def job_dir(job_id: str) -> Path:
    return BACKUP_ROOT / job_id


def list_archives() -> List[dict]:
    if not BACKUP_ROOT.exists():
        return []
    jobs = {j["id"]: j["name"] for j in load_jobs()}
    out = []
    for f in BACKUP_ROOT.rglob("*.tar.gz"):
        rel = f.relative_to(BACKUP_ROOT).as_posix()
        job_id = rel.split("/", 1)[0] if "/" in rel else ""
        st = f.stat()
        out.append({
            "name": rel,
            "job_id": job_id,
            "job_name": jobs.get(job_id, "Ręczna kopia" if not job_id else job_id),
            "size": st.st_size,
            "created": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
        })
    return sorted(out, key=lambda a: a["created"], reverse=True)


def archive_path(name: str) -> Path:
    """Resolve an archive name from the list safely inside BACKUP_ROOT."""
    p = (BACKUP_ROOT / name).resolve()
    root = BACKUP_ROOT.resolve()
    if root not in p.parents or not p.name.endswith(".tar.gz") or not p.is_file():
        raise ValueError("Nie ma takiego archiwum")
    return p


def _dump_databases(target: Path) -> List[str]:
    """Dump all MySQL/MariaDB and PostgreSQL databases that are installed. Returns notes."""
    notes = []
    if shutil.which("mysqldump"):
        out = target / "mysql-all-databases.sql"
        res = run_cmd(["bash", "-c", f"mysqldump --all-databases --single-transaction --routines --events > '{out}'"], timeout=1800)
        notes.append("MySQL: OK" if res.ok else f"MySQL: błąd — {cmd_error(res)[:300]}")
    if shutil.which("pg_dumpall"):
        out = target / "postgresql-all.sql"
        res = run_cmd(["bash", "-c", f"sudo -u postgres pg_dumpall > '{out}'"], timeout=1800)
        notes.append("PostgreSQL: OK" if res.ok else f"PostgreSQL: błąd — {cmd_error(res)[:300]}")
    if not notes:
        notes.append("Bazy danych: nie znaleziono MySQL ani PostgreSQL")
    return notes


def run_job(job_id: str) -> dict:
    with _lock:
        if _running.get(job_id):
            return {"status": "already_running"}
        _running[job_id] = True
    started = time.time()
    jobs = load_jobs()
    job = next((j for j in jobs if j["id"] == job_id), None)
    result = {"status": "error", "error": "", "archive": "", "notes": []}
    try:
        if not job:
            raise RuntimeError("Nie ma takiego zadania")
        sources = [s for s in job.get("sources", []) if Path(s).exists()]
        missing = [s for s in job.get("sources", []) if not Path(s).exists()]
        if missing:
            result["notes"].append("Pominięto nieistniejące: " + ", ".join(missing))
        dest = job_dir(job_id)
        dest.mkdir(parents=True, exist_ok=True)
        os.chmod(BACKUP_ROOT, 0o700)
        archive = dest / f"{job_id}-{datetime.now().strftime('%Y%m%d-%H%M%S')}.tar.gz"
        with tempfile.TemporaryDirectory(prefix="vps-panel-db-") as tmp:
            items = list(sources)
            if job.get("include_databases"):
                dbdir = Path(tmp) / "databases"
                dbdir.mkdir()
                result["notes"] += _dump_databases(dbdir)
                if any(dbdir.iterdir()):
                    items.append(str(dbdir))
            if not items:
                raise RuntimeError("Brak czego kopiować — żaden folder nie istnieje i brak baz danych")
            res = run_cmd(["tar", "--warning=no-file-changed", "-czf", str(archive), "--", *items], timeout=6 * 3600)
            # tar exit 1 = "some files changed while reading" — archive is still usable
            if res.returncode not in (0, 1):
                archive.unlink(missing_ok=True)
                raise RuntimeError(cmd_error(res, "tar"))
        os.chmod(archive, 0o600)
        # retention: keep the newest N archives of this job
        keep = max(1, int(job.get("keep", 7)))
        old = sorted(dest.glob(f"{job_id}-*.tar.gz"), key=lambda p: p.stat().st_mtime, reverse=True)[keep:]
        for p in old:
            p.unlink(missing_ok=True)
        if old:
            result["notes"].append(f"Usunięto {len(old)} najstarszych kopii (zostaje {keep})")
        result.update(status="ok", archive=archive.relative_to(BACKUP_ROOT).as_posix(), size=archive.stat().st_size)
    except Exception as e:  # noqa: BLE001 — every failure is recorded on the job
        result["error"] = str(e)
    finally:
        result["duration_s"] = round(time.time() - started, 1)
        with _lock:
            _running.pop(job_id, None)
            jobs = load_jobs()
            for j in jobs:
                if j["id"] == job_id:
                    j["last_run"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    j["last_status"] = result["status"]
                    j["last_error"] = result["error"]
                    j["last_archive"] = result["archive"]
                    j["last_notes"] = result["notes"]
            save_jobs(jobs)
    return result


def run_job_async(job_id: str) -> None:
    threading.Thread(target=run_job, args=(job_id,), name=f"backup-{job_id}", daemon=True).start()


def is_running(job_id: str) -> bool:
    return bool(_running.get(job_id))


_scheduler_started = False


def start_scheduler() -> None:
    global _scheduler_started
    if _scheduler_started:
        return
    _scheduler_started = True

    def loop():
        last_check = datetime.now().replace(second=0, microsecond=0)
        while True:
            time.sleep(30)
            now = datetime.now().replace(second=0, microsecond=0)
            if now <= last_check:
                continue
            try:
                for job in load_jobs():
                    due = next_run(job, after=last_check)
                    if due and due <= now and not is_running(job["id"]):
                        run_job_async(job["id"])
            except Exception as e:  # noqa: BLE001
                print(f"[vps-panel] backup scheduler error: {e}", flush=True)
            last_check = now

    threading.Thread(target=loop, name="backup-scheduler", daemon=True).start()
