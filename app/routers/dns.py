from pathlib import Path
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.system import run_cmd, validate_domain

router = APIRouter(prefix="/api/dns", tags=["dns"])

BIND_ZONES_DIR = Path("/etc/bind/zones")
ALLOWED_TYPES = {"A", "AAAA", "CNAME", "MX", "TXT", "NS"}


class DNSRecordCreate(BaseModel):
    domain: str
    record_type: str
    name: str
    value: str
    ttl: int = 3600


@router.get("/{domain}")
def list_records(domain: str):
    try:
        domain = validate_domain(domain)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    zone_file = BIND_ZONES_DIR / f"db.{domain}"
    if not zone_file.exists():
        return {"domain": domain, "records": []}
    return {"domain": domain, "raw": zone_file.read_text(encoding="utf-8")}


@router.post("")
def add_record(payload: DNSRecordCreate):
    try:
        domain = validate_domain(payload.domain)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    rtype = payload.record_type.strip().upper()
    if rtype not in ALLOWED_TYPES:
        raise HTTPException(status_code=400, detail=f"Unsupported record type: {rtype}")

    name = payload.name.strip() or "@"
    value = payload.value.strip()
    if not value:
        raise HTTPException(status_code=400, detail="Record value cannot be empty")

    BIND_ZONES_DIR.mkdir(parents=True, exist_ok=True)
    zone_file = BIND_ZONES_DIR / f"db.{domain}"

    if not zone_file.exists():
        header = (
            f"$TTL {payload.ttl}\n"
            f"@ IN SOA ns1.{domain}. admin.{domain}. (1 3600 1800 604800 86400)\n"
            f"@ IN NS ns1.{domain}.\n"
        )
        zone_file.write_text(header, encoding="utf-8")

    line = f"{name} {payload.ttl} IN {rtype} {value}\n"
    with zone_file.open("a", encoding="utf-8") as f:
        f.write(line)

    run_cmd(["systemctl", "reload", "bind9"])
    return {"status": "added", "domain": domain, "record": line.strip()}
