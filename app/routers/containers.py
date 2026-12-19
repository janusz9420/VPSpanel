from pathlib import Path
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.system import run_cmd

router = APIRouter(prefix="/api/containers", tags=["containers"])


class ContainerAction(BaseModel):
    container_id: str
    action: str  # start, stop, restart, rm


class ComposeDeploy(BaseModel):
    name: str
    yaml_content: str


@router.get("")
def list_containers():
    res = run_cmd(["docker", "ps", "-a", "--format", "{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}"])
    if not res.ok:
        return {"containers": [], "note": res.stderr or "Docker nie jest uruchomiony."}
    items = []
    for line in res.stdout.splitlines():
        parts = line.split("|", 3)
        if len(parts) == 4:
            items.append({"id": parts[0], "name": parts[1], "image": parts[2], "status": parts[3]})
    return {"containers": items}


@router.post("/action")
def container_action(payload: ContainerAction):
    if payload.action not in ("start", "stop", "restart", "rm"):
        raise HTTPException(status_code=400, detail="Invalid container action")
    cmd = ["docker", payload.action]
    if payload.action == "rm":
        cmd.append("-f")
    cmd.append(payload.container_id.strip())
    res = run_cmd(cmd)
    if not res.ok:
        raise HTTPException(status_code=500, detail=res.stderr)
    return {"status": "ok", "container": payload.container_id, "action": payload.action}


@router.get("/images")
def list_images():
    res = run_cmd(["docker", "images", "--format", "{{.Repository}}:{{.Tag}}|{{.Size}}"])
    if not res.ok:
        return {"images": []}
    return {"images": [line.split("|", 1) for line in res.stdout.splitlines() if "|" in line]}


@router.post("/compose")
def deploy_compose(payload: ComposeDeploy):
    stack_dir = Path("/opt/stacks") / payload.name.strip()
    stack_dir.mkdir(parents=True, exist_ok=True)
    compose_file = stack_dir / "docker-compose.yml"
    compose_file.write_text(payload.yaml_content, encoding="utf-8")
    res = run_cmd(["docker", "compose", "-f", str(compose_file), "up", "-d"], timeout=300)
    if not res.ok:
        raise HTTPException(status_code=500, detail=res.stderr)
    return {"status": "deployed", "stack": payload.name, "path": str(compose_file)}


@router.post("/install")
def install_docker():
    run_cmd(["apt-get", "update", "-y"])
    res = run_cmd(["apt-get", "install", "-y", "docker.io", "docker-compose-v2"], timeout=300)
    if not res.ok:
        raise HTTPException(status_code=500, detail=res.stderr)
    run_cmd(["systemctl", "enable", "--now", "docker"])
    return {"status": "installed"}
