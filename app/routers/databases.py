import json as _json
import threading

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.system import cmd_error, run_cmd, validate_domain, validate_identifier
from app.users import CONFIG_DIR, _write_private, require_domain, require_own_prefix

# which site a database belongs to, so deleting the site deletes its databases too
DB_REGISTRY = CONFIG_DIR / "databases.json"
_reg_lock = threading.Lock()


def load_registry() -> dict:
    try:
        return _json.loads(DB_REGISTRY.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _register(name: str, engine: str, user: str, domain: str) -> None:
    with _reg_lock:
        reg = load_registry()
        reg[f"{engine}:{name}"] = {"name": name, "engine": engine, "user": user, "domain": domain}
        _write_private(DB_REGISTRY, _json.dumps(reg, indent=2))


def forget_domain(domain: str) -> list:
    """Take the domain's databases out of the registry and return them."""
    with _reg_lock:
        reg = load_registry()
        mine = [v for v in reg.values() if v.get("domain") == domain]
        if mine:
            _write_private(DB_REGISTRY, _json.dumps({k: v for k, v in reg.items() if v.get("domain") != domain}, indent=2))
    return mine

router = APIRouter(prefix="/api/databases", tags=["databases"])

SUPPORTED_ENGINES = {
    "mysql": {"pkg": "mysql-server", "service": "mysql"},
    "mariadb": {"pkg": "mariadb-server", "service": "mariadb"},
    "postgresql": {"pkg": "postgresql", "service": "postgresql"},
    "redis": {"pkg": "redis-server", "service": "redis-server"},
    "mongodb": {"pkg": "mongodb", "service": "mongod"},
    "supabase": {"pkg": "docker.io", "service": "docker"},
}


class EngineInstall(BaseModel):
    engine: str


class DatabaseCreate(BaseModel):
    engine: str
    db_name: str
    username: str
    password: str
    domain: str = ""  # the site it belongs to ("" = none): deleted together with the site


@router.get("/engines")
def list_engines():
    statuses = {}
    for name, info in SUPPORTED_ENGINES.items():
        res = run_cmd(["systemctl", "is-active", info["service"]])
        statuses[name] = res.stdout if res.ok else "inactive / not installed"
    return {"engines": statuses}


@router.post("/engines/install")
def install_engine(payload: EngineInstall):
    engine = payload.engine.strip().lower()
    if engine not in SUPPORTED_ENGINES:
        raise HTTPException(status_code=400, detail=f"Unsupported engine: {engine}")

    if engine == "supabase":
        from app.routers import appstore
        try:
            if not appstore.is_installed("docker"):
                appstore.install("docker")
            if not appstore.is_installed("git"):
                appstore.install("git")
        except RuntimeError as e:
            raise HTTPException(status_code=500, detail=str(e))
        clone_res = run_cmd(["git", "clone", "--depth", "1", "https://github.com/supabase/supabase", "/opt/supabase"], timeout=300)
        if not clone_res.ok and "already exists" not in clone_res.stderr:
            raise HTTPException(status_code=500, detail=cmd_error(clone_res, "Pobieranie Supabase"))
        run_cmd(["cp", "/opt/supabase/docker/.env.example", "/opt/supabase/docker/.env"])
        up_res = run_cmd(["docker", "compose", "-f", "/opt/supabase/docker/docker-compose.yml", "up", "-d"], timeout=300)
        if not up_res.ok:
            raise HTTPException(status_code=500, detail=cmd_error(up_res, "Uruchamianie Supabase"))
        return {"status": "installed", "engine": "supabase"}

    if engine in ("mysql", "mariadb"):
        other = "mariadb-server" if engine == "mysql" else "mysql-server"
        chk = run_cmd(["dpkg-query", "-W", "-f=${Status}", other])
        if chk.ok and "install ok installed" in chk.stdout:
            raise HTTPException(status_code=409, detail=f"Nie można zainstalować {engine} — na serwerze jest już {other}. MySQL i MariaDB się wykluczają.")

    pkg = SUPPORTED_ENGINES[engine]["pkg"]
    service = SUPPORTED_ENGINES[engine]["service"]

    update_res = run_cmd(["apt-get", "update", "-y"])
    if not update_res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(update_res, "apt-get update"))

    install_res = run_cmd(["apt-get", "install", "-y", "--no-remove", pkg], timeout=300)
    if not install_res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(install_res, f"Instalacja {pkg}"))

    run_cmd(["systemctl", "enable", "--now", service])
    return {"status": "installed", "engine": engine}


@router.post("/create")
def create_database(payload: DatabaseCreate, request: Request = None):
    engine = payload.engine.strip().lower()
    try:
        db_name = validate_identifier(payload.db_name)
        username = validate_identifier(payload.username)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if request is not None:
        require_own_prefix(request, db_name, username)
    site = ""
    if payload.domain.strip():
        try:
            site = validate_domain(payload.domain.strip())
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        if request is not None:
            require_domain(request, site)

    if not payload.password or any(c in payload.password for c in "\r\n\x00"):
        raise HTTPException(status_code=400, detail="Password must not be empty or contain newlines")
    password = payload.password.replace("'", "''")
    # MySQL/MariaDB and JS treat backslash as an escape character too.
    mysql_password = payload.password.replace("\\", "\\\\").replace("'", "\\'")
    js_password = mysql_password

    if engine in ("mysql", "mariadb"):
        sql = (
            f"CREATE DATABASE IF NOT EXISTS `{db_name}`; "
            f"CREATE USER IF NOT EXISTS '{username}'@'localhost' IDENTIFIED BY '{mysql_password}'; "
            f"GRANT ALL PRIVILEGES ON `{db_name}`.* TO '{username}'@'localhost'; "
            f"FLUSH PRIVILEGES;"
        )
        res = run_cmd(["mysql", "-e", sql])
    elif engine == "postgresql":
        res_user = run_cmd([
            "sudo", "-u", "postgres", "psql", "-c",
            f"CREATE USER {username} WITH PASSWORD '{password}';"
        ])
        res = run_cmd([
            "sudo", "-u", "postgres", "psql", "-c",
            f"CREATE DATABASE {db_name} OWNER {username};"
        ])
        if not res.ok and not res_user.ok:
            raise HTTPException(status_code=500, detail=cmd_error(res if not res.ok else res_user, "Tworzenie bazy/użytkownika"))
    elif engine == "mongodb":
        js = f"db.getSiblingDB('{db_name}').createUser({{user: '{username}', pwd: '{js_password}', roles: [{{role: 'readWrite', db: '{db_name}'}}]}})"
        res = run_cmd(["mongosh", "--eval", js])
    elif engine == "supabase":
        res_user = run_cmd([
            "docker", "exec", "supabase-db", "psql", "-U", "postgres", "-c",
            f"CREATE USER {username} WITH PASSWORD '{password}';"
        ])
        res = run_cmd([
            "docker", "exec", "supabase-db", "psql", "-U", "postgres", "-c",
            f"CREATE DATABASE {db_name} OWNER {username};"
        ])
        if not res.ok and not res_user.ok:
            raise HTTPException(status_code=500, detail=cmd_error(res if not res.ok else res_user, "Tworzenie bazy/użytkownika"))
    elif engine == "redis":
        res = run_cmd(["redis-cli", "ACL", "SETUSER", username, "on", f">{password}", "~*", "+@all"])
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported engine: {engine}")

    if not res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(res, f"Tworzenie bazy ({engine})"))
    if site:
        _register(db_name, engine, username, site)
    return {"status": "created", "engine": engine, "database": db_name, "user": username, "domain": site}


import json


class MongoDocSave(BaseModel):
    db_name: str
    collection: str
    doc_json: str
    doc_id: str = ""


@router.get("/mongodb/browse")
def mongo_browse():
    js = "JSON.stringify(db.adminCommand('listDatabases').databases.map(d => d.name))"
    res = run_cmd(["mongosh", "--quiet", "--eval", js])
    if not res.ok:
        return {"databases": [], "error": res.stderr or "MongoDB nie odpowiada."}
    try:
        dbs = json.loads(res.stdout)
    except Exception:
        dbs = []
    return {"databases": dbs}


@router.get("/mongodb/collections")
def mongo_collections(db_name: str):
    db_n = validate_identifier(db_name)
    res = run_cmd(["mongosh", db_n, "--quiet", "--eval", "JSON.stringify(db.getCollectionNames())"])
    if not res.ok:
        raise HTTPException(status_code=500, detail=res.stderr or res.stdout)
    try:
        cols = json.loads(res.stdout)
    except Exception:
        cols = []
    return {"collections": cols}


@router.get("/mongodb/docs")
def mongo_docs(db_name: str, collection: str):
    db_n = validate_identifier(db_name)
    col_n = validate_identifier(collection)
    js = f"EJSON.stringify(db.getCollection('{col_n}').find().limit(50).toArray())"
    res = run_cmd(["mongosh", db_n, "--quiet", "--eval", js])
    if not res.ok:
        raise HTTPException(status_code=500, detail=res.stderr or res.stdout)
    try:
        docs = json.loads(res.stdout)
    except Exception:
        docs = []
    return {"docs": docs}


@router.post("/mongodb/doc")
def mongo_save_doc(payload: MongoDocSave):
    db_n = validate_identifier(payload.db_name)
    col_n = validate_identifier(payload.collection)
    raw = payload.doc_json.strip()
    if payload.doc_id:
        did = payload.doc_id.strip()
        js = f"const d = EJSON.parse({json.dumps(raw)}); delete d._id; db.getCollection('{col_n}').replaceOne({{_id: ObjectId('{did}')}}, d);"
    else:
        js = f"db.getCollection('{col_n}').insertOne(EJSON.parse({json.dumps(raw)}));"
    res = run_cmd(["mongosh", db_n, "--quiet", "--eval", js])
    if not res.ok:
        raise HTTPException(status_code=500, detail=res.stderr or res.stdout)
    return {"status": "saved"}


@router.delete("/mongodb/doc")
def mongo_delete_doc(db_name: str, collection: str, doc_id: str):
    db_n = validate_identifier(db_name)
    col_n = validate_identifier(collection)
    did = doc_id.strip()
    js = f"db.getCollection('{col_n}').deleteOne({{_id: ObjectId('{did}')}});"
    res = run_cmd(["mongosh", db_n, "--quiet", "--eval", js])
    if not res.ok:
        raise HTTPException(status_code=500, detail=res.stderr or res.stdout)
    return {"status": "deleted"}
