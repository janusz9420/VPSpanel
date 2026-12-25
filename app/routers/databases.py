import re
import json as _json
import threading

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.system import cmd_error, run_cmd, validate_domain, validate_identifier
from app.users import CONFIG_DIR, _write_private, is_admin, require_admin, require_domain, require_own_prefix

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
    send_mail: bool = False
    mail_to: str = ""  # admin only; a client's data goes to their own address


ENGINE_LABELS = {"mysql": "MySQL", "mariadb": "MariaDB", "postgresql": "PostgreSQL", "redis": "Redis",
                 "mongodb": "MongoDB", "supabase": "Supabase (Postgres)"}
ENGINE_PORTS = {"mysql": 3306, "mariadb": 3306, "postgresql": 5432, "redis": 6379, "mongodb": 27017}


def _address(engine: str) -> tuple:
    """(host, port) an application on this server connects to."""
    if engine == "supabase":
        from app import supabase
        return "127.0.0.1", supabase.ports().get("POSTGRES_PORT", 5432)
    return ("127.0.0.1" if engine in ("redis", "mongodb") else "localhost"), ENGINE_PORTS.get(engine, 0)


@router.get("/engines")
def list_engines():
    statuses = {}
    for name, info in SUPPORTED_ENGINES.items():
        res = run_cmd(["systemctl", "is-active", info["service"]])
        statuses[name] = res.stdout if res.ok else "inactive / not installed"
    return {"engines": statuses}


def available_engines() -> list:
    """Engines running on this server, the ones a database can be created in."""
    def active(engine: str) -> bool:
        return run_cmd(["systemctl", "is-active", SUPPORTED_ENGINES[engine]["service"]]).ok
    out = ["mariadb"] if active("mariadb") else ["mysql"] if active("mysql") else []  # "mysql" is an alias of mariadb
    return out + [e for e in ("postgresql", "redis", "mongodb") if active(e)]


@router.get("/available")
def list_available(request: Request):
    from app import supabase
    engines = available_engines()
    if is_admin(request) and supabase.Stack().installed():
        engines.append("supabase")
    return {"engines": [{"id": e, "name": ENGINE_LABELS[e]} for e in engines]}


@router.post("/engines/install")
def install_engine(payload: EngineInstall):
    engine = payload.engine.strip().lower()
    if engine not in SUPPORTED_ENGINES:
        raise HTTPException(status_code=400, detail=f"Unsupported engine: {engine}")

    if engine == "supabase":  # the safe installer (own secrets, local ports), in the background
        from app import supabase
        try:
            supabase.start_install()
        except (RuntimeError, ValueError) as e:
            raise HTTPException(status_code=400, detail=str(e))
        return {"status": "installing", "engine": "supabase"}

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


def _redis_account(username: str, password: str):
    from app import redisdb
    return redisdb.account(username, password)


def change_password(db: dict, password: str) -> None:
    """New password of a database account from the registry. `password` is generated (letters and digits)."""
    engine, user = db["engine"], validate_identifier(db["user"])
    if engine in ("mysql", "mariadb"):
        res = run_cmd(["mysql"], input_text=f"ALTER USER '{user}'@'localhost' IDENTIFIED BY '{password}';")
    elif engine == "postgresql":
        res = run_cmd(["sudo", "-u", "postgres", "psql", "-v", "ON_ERROR_STOP=1"],
                      input_text=f"ALTER USER {user} WITH PASSWORD '{password}';\n")
    elif engine == "redis":
        res = _redis_account(user, password)
    elif engine == "mongodb":
        from app import mongo
        res = mongo.run_js(f"db.changeUserPassword('{user}', process.env.NEW_PW)", db=validate_identifier(db["name"]),
                           extra_env={"NEW_PW": password})
        if not res.ok:
            raise HTTPException(status_code=500, detail=mongo.error_text(res, "Zmiana hasła (mongodb)"))
    else:
        raise HTTPException(status_code=400, detail="Hasła tej bazy nie można zmienić w panelu")
    if not res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(res, "Zmiana hasła bazy"))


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
    if engine == "supabase" and request is not None and not is_admin(request):
        raise HTTPException(status_code=403, detail="Zainstaluj Supabase dla swojej strony — w zakładce Bazy danych tej strony")
    to = ""
    if payload.send_mail and request is not None:
        from app import accounts
        to = accounts.recipient(request, site, payload.mail_to)
    password = payload.password.replace("'", "''")
    # MySQL/MariaDB and JS treat backslash as an escape character too.
    mysql_password = payload.password.replace("\\", "\\\\").replace("'", "\\'")

    if engine in ("mysql", "mariadb"):
        sql = (
            f"CREATE DATABASE IF NOT EXISTS `{db_name}`; "
            f"CREATE USER IF NOT EXISTS '{username}'@'localhost' IDENTIFIED BY '{mysql_password}'; "
            f"GRANT ALL PRIVILEGES ON `{db_name}`.* TO '{username}'@'localhost'; "
            f"FLUSH PRIVILEGES;"
        )
        res = run_cmd(["mysql"], input_text=sql)  # SQL on stdin: the password never shows in the process list
    elif engine == "postgresql":
        psql = ["sudo", "-u", "postgres", "psql", "-v", "ON_ERROR_STOP=1"]
        res_user = run_cmd(psql, input_text=f"CREATE USER {username} WITH PASSWORD '{password}';\n")
        res = run_cmd(psql, input_text=f"CREATE DATABASE {db_name} OWNER {username};\n")
        if not res.ok and not res_user.ok:
            raise HTTPException(status_code=500, detail=cmd_error(res if not res.ok else res_user, "Tworzenie bazy/użytkownika"))
        if res.ok:  # by default every account of the server may connect to every database
            run_cmd(psql, input_text=f"REVOKE CONNECT ON DATABASE {db_name} FROM PUBLIC;\n")
    elif engine == "mongodb":
        from app import mongo
        # the password goes in an environment variable, never on the command line
        js = f"db.createUser({{user: '{username}', pwd: process.env.NEW_PW, roles: [{{role: 'readWrite', db: '{db_name}'}}]}})"
        res = mongo.run_js(js, db=db_name, extra_env={"NEW_PW": payload.password})
        if not res.ok:
            raise HTTPException(status_code=500, detail=mongo.error_text(res, "Tworzenie bazy (mongodb)"))
    elif engine == "supabase":
        psql = ["docker", "exec", "-i", "supabase-db", "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1"]
        res_user = run_cmd(psql, input_text=f"CREATE USER {username} WITH PASSWORD '{password}';\n")
        res = run_cmd(psql, input_text=f"CREATE DATABASE {db_name} OWNER {username};\n")
        if not res.ok and not res_user.ok:
            raise HTTPException(status_code=500, detail=cmd_error(res if not res.ok else res_user, "Tworzenie bazy/użytkownika"))
    elif engine == "redis":
        res = _redis_account(username, payload.password)
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported engine: {engine}")

    if not res.ok:
        raise HTTPException(status_code=500, detail=cmd_error(res, f"Tworzenie bazy ({engine})"))
    if site:
        _register(db_name, engine, username, site)
    out = {"status": "created", "engine": engine, "database": db_name, "user": username, "domain": site}
    if engine == "redis":
        out["note"] = f"Konto Redis widzi tylko klucze zaczynające się od „{username}:”."
    out["host"], out["port"] = _address(engine)
    if to:
        out.update(accounts.send(request, "account_db", to, {
            "domena": site or "—", "baza_silnik": ENGINE_LABELS.get(engine, engine), "baza_serwer": out["host"],
            "baza_port": str(out["port"]), "baza_nazwa": "—" if engine == "redis" else db_name,
            "baza_uzytkownik": username, "baza_haslo": payload.password}))
    return out


import json


class MongoDocSave(BaseModel):
    db_name: str
    collection: str
    doc_json: str
    doc_id: str = ""


OBJECT_ID_RE = re.compile(r"^[0-9a-fA-F]{24}$")


def _mongo(js: str, db: str = "admin"):
    from app import mongo
    res = mongo.run_js(js, db=db)
    if not res.ok:
        raise HTTPException(status_code=500, detail=mongo.error_text(res, "MongoDB"))
    return res.stdout.strip().splitlines()[-1] if res.stdout.strip() else ""


def _object_id(doc_id: str) -> str:
    did = (doc_id or "").strip()
    if not OBJECT_ID_RE.match(did):
        raise HTTPException(status_code=400, detail="Nieprawidłowy identyfikator dokumentu")
    return did


@router.get("/mongodb/browse")
def mongo_browse():
    from app import mongo
    res = mongo.run_js("print(JSON.stringify(db.adminCommand('listDatabases').databases.map(d => d.name)))")
    if not res.ok:
        return {"databases": [], "error": mongo.error_text(res, "MongoDB") if res.stderr or res.stdout else "MongoDB nie odpowiada."}
    try:
        dbs = json.loads(res.stdout.strip().splitlines()[-1])
    except Exception:
        dbs = []
    return {"databases": dbs}


@router.get("/mongodb/collections")
def mongo_collections(db_name: str):
    db_n = validate_identifier(db_name)
    try:
        cols = json.loads(_mongo("print(JSON.stringify(db.getCollectionNames()))", db_n) or "[]")
    except ValueError:
        cols = []
    return {"collections": cols}


@router.get("/mongodb/docs")
def mongo_docs(db_name: str, collection: str):
    db_n = validate_identifier(db_name)
    col_n = validate_identifier(collection)
    try:
        docs = json.loads(_mongo(f"print(EJSON.stringify(db.getCollection('{col_n}').find().limit(50).toArray()))", db_n) or "[]")
    except ValueError:
        docs = []
    return {"docs": docs}


@router.post("/mongodb/doc")
def mongo_save_doc(payload: MongoDocSave):
    db_n = validate_identifier(payload.db_name)
    col_n = validate_identifier(payload.collection)
    raw = payload.doc_json.strip()
    if payload.doc_id:
        did = _object_id(payload.doc_id)
        js = f"const d = EJSON.parse({json.dumps(raw)}); delete d._id; db.getCollection('{col_n}').replaceOne({{_id: ObjectId('{did}')}}, d);"
    else:
        js = f"db.getCollection('{col_n}').insertOne(EJSON.parse({json.dumps(raw)}));"
    _mongo(js, db_n)
    return {"status": "saved"}


@router.delete("/mongodb/doc")
def mongo_delete_doc(db_name: str, collection: str, doc_id: str):
    db_n = validate_identifier(db_name)
    col_n = validate_identifier(collection)
    did = _object_id(doc_id)
    _mongo(f"db.getCollection('{col_n}').deleteOne({{_id: ObjectId('{did}')}});", db_n)
    return {"status": "deleted"}


# ---------- MongoDB passwords (admin only)

class MongoAdopt(BaseModel):
    user: str
    password: str


@router.get("/mongodb/security")
def mongo_security():
    from app import mongo
    return mongo.status()


@router.post("/mongodb/secure")
def mongo_secure():
    from app import mongo
    try:
        return mongo.secure()
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/mongodb/insecure")
def mongo_insecure():
    from app import mongo
    try:
        return mongo.disable_auth()
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/mongodb/adopt")
def mongo_adopt(payload: MongoAdopt):
    from app import mongo
    try:
        mongo.adopt(payload.user.strip(), payload.password)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True}


# ---------- password of the main Redis account (admin only)

class RedisAdopt(BaseModel):
    password: str


@router.get("/redis/security")
def redis_security(request: Request, secrets: bool = False):
    from app import redisdb
    require_admin(request)
    return redisdb.status(with_password=secrets)


@router.post("/redis/secure")
def redis_secure(request: Request):
    from app import redisdb
    require_admin(request)
    try:
        return redisdb.secure()
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/redis/insecure")
def redis_insecure(request: Request):
    from app import redisdb
    require_admin(request)
    try:
        return redisdb.disable()
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/redis/adopt")
def redis_adopt(payload: RedisAdopt, request: Request):
    from app import redisdb
    require_admin(request)
    try:
        redisdb.adopt(payload.password)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True}


# ---------- Supabase (admin only)

class SupabaseInstall(BaseModel):
    domain: str = ""
    wipe: bool = False  # reinstall an installation on the example secrets (deletes its data)


class SupabaseControl(BaseModel):
    action: str


@router.get("/supabase")
def supabase_status(secrets: bool = False):
    from app import supabase
    return supabase.status(with_secrets=secrets)


@router.post("/supabase/install")
def supabase_install(payload: SupabaseInstall):
    from app import supabase
    try:
        supabase.start_install(payload.domain.strip(), payload.wipe)
    except (RuntimeError, ValueError) as e:
        raise HTTPException(status_code=400, detail=str(e))
    return supabase.status()


@router.post("/supabase/control")
def supabase_control(payload: SupabaseControl):
    from app import supabase
    try:
        supabase.control(payload.action)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))
    return supabase.status()
