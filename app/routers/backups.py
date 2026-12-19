from pathlib import Path
from typing import List

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel

from app import backups
from app.users import require_admin

router = APIRouter(prefix="/api/backups", tags=["backups"])


class JobIn(BaseModel):
    name: str
    sources: List[str] = []
    include_databases: bool = False
    frequency: str = "daily"
    hour: int = 3
    minute: int = 0
    weekday: int = 0
    day: int = 1
    keep: int = 7
    enabled: bool = True


def _validate(p: JobIn) -> dict:
    name = p.name.strip()
    if not name or len(name) > 60:
        raise HTTPException(status_code=400, detail="Nazwa: 1-60 znaków")
    if p.frequency not in backups.FREQUENCIES:
        raise HTTPException(status_code=400, detail="Częstotliwość: hourly, daily, weekly lub monthly")
    if not (0 <= p.hour <= 23 and 0 <= p.minute <= 59 and 0 <= p.weekday <= 6 and 1 <= p.day <= 28):
        raise HTTPException(status_code=400, detail="Niepoprawna godzina / dzień")
    if not (1 <= p.keep <= 365):
        raise HTTPException(status_code=400, detail="Liczba przechowywanych kopii: 1-365")
    sources = []
    for s in p.sources:
        s = s.strip()
        if not s:
            continue
        path = Path(s)
        if not path.is_absolute() or ".." in path.parts:
            raise HTTPException(status_code=400, detail=f"Ścieżka musi być bezwzględna: {s}")
        if path.resolve() == backups.BACKUP_ROOT.resolve() or backups.BACKUP_ROOT.resolve() in path.resolve().parents:
            raise HTTPException(status_code=400, detail="Nie można kopiować samego katalogu kopii zapasowych")
        if str(path) == "/":
            raise HTTPException(status_code=400, detail="Kopia całego dysku (/) nie jest obsługiwana — wybierz konkretne foldery")
        sources.append(str(path))
    if not sources and not p.include_databases:
        raise HTTPException(status_code=400, detail="Wybierz co najmniej jeden folder albo bazy danych")
    return {
        "name": name, "sources": sources, "include_databases": p.include_databases,
        "frequency": p.frequency, "hour": p.hour, "minute": p.minute, "weekday": p.weekday,
        "day": p.day, "keep": p.keep, "enabled": p.enabled,
    }


def _public(job: dict) -> dict:
    nxt = backups.next_run(job)
    return {**job, "next_run": nxt.strftime("%Y-%m-%d %H:%M") if nxt else "", "running": backups.is_running(job["id"])}


@router.get("")
def overview(request: Request):
    require_admin(request)
    usage = None
    try:
        import shutil
        root = backups.BACKUP_ROOT if backups.BACKUP_ROOT.exists() else Path("/")
        du = shutil.disk_usage(root)
        usage = {"free": du.free, "total": du.total}
    except OSError:
        pass
    return {
        "jobs": [_public(j) for j in backups.load_jobs()],
        "archives": backups.list_archives(),
        "root": str(backups.BACKUP_ROOT),
        "disk": usage,
    }


@router.post("/jobs")
def create_job(payload: JobIn, request: Request):
    require_admin(request)
    job = {"id": backups.new_job_id(), **_validate(payload)}
    jobs = backups.load_jobs()
    jobs.append(job)
    backups.save_jobs(jobs)
    return {"status": "created", "job": _public(job)}


@router.put("/jobs/{job_id}")
def update_job(job_id: str, payload: JobIn, request: Request):
    require_admin(request)
    jobs = backups.load_jobs()
    job = next((j for j in jobs if j["id"] == job_id), None)
    if not job:
        raise HTTPException(status_code=404, detail="Nie ma takiego zadania")
    job.update(_validate(payload))
    backups.save_jobs(jobs)
    return {"status": "updated", "job": _public(job)}


@router.delete("/jobs/{job_id}")
def delete_job(job_id: str, request: Request, delete_archives: bool = False):
    require_admin(request)
    jobs = backups.load_jobs()
    if not any(j["id"] == job_id for j in jobs):
        raise HTTPException(status_code=404, detail="Nie ma takiego zadania")
    backups.save_jobs([j for j in jobs if j["id"] != job_id])
    removed = 0
    if delete_archives and backups.job_dir(job_id).exists():
        for f in backups.job_dir(job_id).glob("*.tar.gz"):
            f.unlink()
            removed += 1
    return {"status": "deleted", "archives_removed": removed}


@router.post("/jobs/{job_id}/run")
def run_now(job_id: str, request: Request):
    require_admin(request)
    if not any(j["id"] == job_id for j in backups.load_jobs()):
        raise HTTPException(status_code=404, detail="Nie ma takiego zadania")
    if backups.is_running(job_id):
        raise HTTPException(status_code=409, detail="Ta kopia właśnie się wykonuje")
    backups.run_job_async(job_id)
    return {"status": "started"}


@router.get("/archives/download")
def download(name: str, request: Request):
    require_admin(request)
    try:
        p = backups.archive_path(name)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return FileResponse(p, filename=p.name, media_type="application/gzip")


@router.delete("/archives")
def delete_archive(name: str, request: Request):
    require_admin(request)
    try:
        p = backups.archive_path(name)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    p.unlink()
    return {"status": "deleted", "name": name}
