import re
from typing import List, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app import monitoring
from app.system import validate_email
from app.users import require_admin

router = APIRouter(prefix="/api/monitoring", tags=["monitoring"])

HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


@router.get("/sources")
def sources(request: Request):
    require_admin(request)
    return {"sources": monitoring.list_sources()}


@router.get("/logs")
def logs(request: Request, source: str = "nginx_error", lines: int = 200, search: str = "", level: str = ""):
    require_admin(request)
    try:
        return monitoring.read_log(source, lines, search.strip(), level)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/stats")
def stats(request: Request, hours: int = 24):
    require_admin(request)
    out = monitoring.compute_stats(hours)
    me = request.client.host if request.client else ""
    out["own_ips"] = sorted(monitoring.own_ips([me]))  # shown as "you", without a block button
    out["your_ip"] = me
    from app.routers.firewall import which_blocked
    seen = [x["key"] for t in (out["http"]["top_ips"], out["http"]["scanners"], out["ssh"]["top_ips"],
                                out["panel"]["top_ips"], out["firewall"]["top_ips"]) for x in t]
    out["blocked_ips"] = which_blocked(seen)  # already blocked: shown as such, not with a block button
    return out


class StatsReset(BaseModel):
    clear: bool = False  # True = show the full range again


@router.post("/stats/reset")
def stats_reset(payload: StatsReset, request: Request):
    """"Wyczyść statystyki": count only what happens from now on (logs are not deleted)."""
    require_admin(request)
    monitoring.reset_stats(payload.clear)
    return {"ok": True}


class SmtpSettings(BaseModel):
    host: str = "localhost"
    port: int = 25
    security: str = "none"
    username: str = ""
    password: Optional[str] = None  # None / "" = keep the stored password
    sender: str = ""


class RuleSettings(BaseModel):
    enabled: bool
    threshold: int


class AlertSettings(BaseModel):
    enabled: bool
    recipients: List[str]
    smtp: Optional[SmtpSettings] = None  # ignored: SMTP lives in Ustawienia → Wysyłka e-maili
    check_minutes: int = 5
    window_minutes: int = 15
    cooldown_minutes: int = 60
    rules: dict


def _validate(payload: AlertSettings) -> dict:
    try:
        recipients = [validate_email(r) for r in payload.recipients if r.strip()]
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if payload.enabled and not recipients:
        raise HTTPException(status_code=400, detail="Podaj co najmniej jeden adres e-mail odbiorcy")
    for name, val, lo, hi in (("check_minutes", payload.check_minutes, 1, 1440),
                              ("window_minutes", payload.window_minutes, 1, 1440),
                              ("cooldown_minutes", payload.cooldown_minutes, 1, 10080)):
        if not (lo <= val <= hi):
            raise HTTPException(status_code=400, detail=f"{name}: zakres {lo}-{hi}")

    cfg = monitoring.load_alerts()
    cfg.update({
        "enabled": payload.enabled,
        "recipients": recipients,
        "check_minutes": payload.check_minutes,
        "window_minutes": payload.window_minutes,
        "cooldown_minutes": payload.cooldown_minutes,
    })
    for key, rule in payload.rules.items():
        if key in cfg["rules"]:
            try:
                r = RuleSettings(**rule)
            except Exception:  # noqa: BLE001
                raise HTTPException(status_code=400, detail=f"Niepoprawna reguła {key}")
            if r.threshold < 1:
                raise HTTPException(status_code=400, detail=f"Próg reguły {key} musi być ≥ 1")
            cfg["rules"][key].update({"enabled": r.enabled, "threshold": r.threshold})
    return cfg


@router.get("/alerts")
def get_alerts(request: Request):
    require_admin(request)
    return monitoring.public_alerts(monitoring.load_alerts())


@router.put("/alerts")
def put_alerts(payload: AlertSettings, request: Request):
    require_admin(request)
    cfg = _validate(payload)
    monitoring.save_alerts(cfg)
    return {"status": "saved", "alerts": monitoring.public_alerts(cfg)}


@router.post("/alerts/test")
def test_alert(payload: AlertSettings, request: Request):
    """Send a test e-mail with the settings from the form (also saves them)."""
    require_admin(request)
    cfg = _validate(payload)
    if not cfg["recipients"]:
        raise HTTPException(status_code=400, detail="Podaj co najmniej jeden adres e-mail odbiorcy")
    monitoring.save_alerts(cfg)
    try:
        monitoring.send_email(cfg, "[VPS Panel] Testowe powiadomienie",
                              "To jest testowa wiadomość z VPS Panel.\nJeśli ją widzisz, powiadomienia o atakach działają.")
    except Exception as e:  # noqa: BLE001
        from app import mailer
        raise HTTPException(status_code=502, detail=mailer.describe_error(e))
    return {"status": "sent", "recipients": cfg["recipients"]}


@router.post("/alerts/check")
def check_now(request: Request):
    require_admin(request)
    return {"alerts": monitoring.run_alert_check(force_send=True)}


@router.get("/alerts/history")
def history(request: Request, limit: int = 100):
    require_admin(request)
    return {"entries": monitoring.alert_history(max(1, min(limit, 500)))}
