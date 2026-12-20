from fastapi import APIRouter, Request

from app import secscan
from app.users import require_admin

router = APIRouter(prefix="/api/security", tags=["security"])


@router.post("/scan")
def scan(request: Request):
    """Quick security check of the server (read-only)."""
    require_admin(request)
    return secscan.quick_scan()


@router.get("/lynis")
def lynis(request: Request):
    require_admin(request)
    return secscan.lynis_status()


@router.post("/lynis")
def lynis_start(request: Request):
    """Full audit with Lynis (installed on first use); runs in the background for a few minutes."""
    require_admin(request)
    secscan.start_lynis()
    return secscan.lynis_status()
