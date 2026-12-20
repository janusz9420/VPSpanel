from typing import List, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.auth import (
    SESSION_COOKIE,
    SESSION_TTL,
    IDLE_TIMEOUT,
    clear_failures,
    client_ip,
    locked_out,
    make_session,
    register_failure,
)
from app.system import validate_domain, validate_email
from app.users import (
    ROLES,
    current_user,
    hash_password,
    load_users,
    log_login,
    read_login_log,
    public_view,
    require_admin,
    save_users,
    validate_new_password,
    validate_username,
    verify_password,
)

router = APIRouter(tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str


class LangIn(BaseModel):
    lang: str


class PasswordChange(BaseModel):
    current_password: str
    new_password: str


class UserCreate(BaseModel):
    username: str
    password: str
    email: str = ""
    role: str = "user"
    domains: List[str] = []


class UserUpdate(BaseModel):
    email: Optional[str] = None
    role: Optional[str] = None
    domains: Optional[List[str]] = None
    password: Optional[str] = None


def _bad(e: ValueError):
    raise HTTPException(status_code=400, detail=str(e))


def _clean_email(email: str) -> str:
    try:
        return validate_email(email) if email.strip() else ""
    except ValueError as e:
        _bad(e)


def _clean_domains(domains: List[str]) -> List[str]:
    try:
        return sorted({validate_domain(d) for d in domains if d.strip()})
    except ValueError as e:
        _bad(e)


# ---------- login / session ----------

@router.post("/api/auth/login")
def login(payload: LoginRequest, request: Request):
    ip = client_ip(request)
    ua = request.headers.get("user-agent", "")
    username = payload.username.strip().lower()
    if locked_out(ip):
        log_login(username, ip, False, "IP zablokowane (zbyt wiele prób)", ua)
        raise HTTPException(status_code=429, detail="Zbyt wiele nieudanych prób. Spróbuj za kilka minut.")
    user = load_users().get(username)
    if not user or not verify_password(payload.password, user["password"]):
        register_failure(ip)
        log_login(username, ip, False, "nieznany login" if not user else "złe hasło", ua)
        raise HTTPException(status_code=401, detail="Nieprawidłowy login lub hasło")
    clear_failures(ip)
    log_login(username, ip, True, "zalogowano", ua)
    user = load_users()[username]
    if user.get("role") == "admin":
        try:  # an admin's address is never banned as a scanner
            from app import scanblock
            scanblock.refresh_ignore([ip])
        except Exception:  # noqa: BLE001
            pass
    resp = JSONResponse({"status": "ok", "user": public_view(username, user)})
    resp.set_cookie(
        SESSION_COOKIE,
        make_session(username, user.get("session_version", 1)),
        max_age=SESSION_TTL,
        httponly=True,
        samesite="strict",
        secure=request.url.scheme == "https",
    )
    return resp


@router.post("/api/auth/ping")
def ping(request: Request):
    """The user did something on the page: push the idle logout back (same session end)."""
    user = request.state.user
    resp = JSONResponse({"status": "ok", "idle_timeout": IDLE_TIMEOUT})
    resp.set_cookie(SESSION_COOKIE, make_session(user["username"], user.get("session_version", 1), user.get("_session_exp", 0)),
                    max_age=SESSION_TTL, httponly=True, samesite="strict", secure=request.url.scheme == "https")
    return resp


@router.post("/api/auth/logout")
def logout():
    resp = JSONResponse({"status": "logged_out"})
    resp.delete_cookie(SESSION_COOKIE)
    return resp


@router.get("/api/auth/me")
def me(request: Request):
    u = current_user(request)
    return {**public_view(u["username"], u), "idle_timeout": IDLE_TIMEOUT}


@router.post("/api/auth/lang")
def set_own_language(payload: LangIn, request: Request):
    if payload.lang not in ("pl", "en"):
        raise HTTPException(status_code=400, detail="Język: pl lub en")
    username = current_user(request)["username"]
    users = load_users()
    users[username]["lang"] = payload.lang
    save_users(users)
    return {"lang": payload.lang}


@router.post("/api/auth/password")
def change_own_password(payload: PasswordChange, request: Request):
    username = current_user(request)["username"]
    users = load_users()
    user = users[username]
    if not verify_password(payload.current_password, user["password"]):
        raise HTTPException(status_code=400, detail="Obecne hasło jest nieprawidłowe")
    try:
        validate_new_password(payload.new_password)
    except ValueError as e:
        _bad(e)
    if verify_password(payload.new_password, user["password"]):
        raise HTTPException(status_code=400, detail="Nowe hasło musi być inne niż obecne")
    user["password"] = hash_password(payload.new_password)
    user["session_version"] = user.get("session_version", 1) + 1
    user["must_change_password"] = False
    save_users(users)
    resp = JSONResponse({"status": "password_changed"})
    resp.set_cookie(SESSION_COOKIE, make_session(username, user["session_version"]), max_age=SESSION_TTL,
                    httponly=True, samesite="strict", secure=request.url.scheme == "https")
    return resp


# ---------- user management (admin only) ----------

@router.get("/api/users/logins")
def login_history(request: Request, limit: int = 200, failed_only: bool = False, username: str = ""):
    require_admin(request)
    limit = max(1, min(limit, 1000))
    return {"entries": read_login_log(limit, failed_only, username.strip().lower())}

@router.get("/api/users")
def list_users(request: Request):
    require_admin(request)
    return {"users": [public_view(n, u) for n, u in sorted(load_users().items())]}


@router.post("/api/users")
def create_user(payload: UserCreate, request: Request):
    require_admin(request)
    try:
        username = validate_username(payload.username)
        validate_new_password(payload.password)
    except ValueError as e:
        _bad(e)
    if payload.role not in ROLES:
        raise HTTPException(status_code=400, detail="Rola musi być admin lub user")
    users = load_users()
    if username in users:
        raise HTTPException(status_code=409, detail=f"Użytkownik {username} już istnieje")
    users[username] = {
        "password": hash_password(payload.password),
        "email": _clean_email(payload.email),
        "role": payload.role,
        "domains": _clean_domains(payload.domains),
        "session_version": 1,
        "must_change_password": True,  # the admin knows it, so the user must pick their own
    }
    save_users(users)
    return {"status": "created", "user": public_view(username, users[username])}


def _admin_count(users) -> int:
    return sum(1 for u in users.values() if u["role"] == "admin")


@router.put("/api/users/{username}")
def update_user(username: str, payload: UserUpdate, request: Request):
    require_admin(request)
    users = load_users()
    user = users.get(username)
    if not user:
        raise HTTPException(status_code=404, detail="Nie ma takiego użytkownika")
    if payload.role is not None:
        if payload.role not in ROLES:
            raise HTTPException(status_code=400, detail="Rola musi być admin lub user")
        if user["role"] == "admin" and payload.role != "admin" and _admin_count(users) <= 1:
            raise HTTPException(status_code=400, detail="Musi zostać co najmniej jeden administrator")
        if payload.role != user["role"]:
            user["session_version"] = user.get("session_version", 1) + 1
        user["role"] = payload.role
    if payload.domains is not None:
        user["domains"] = _clean_domains(payload.domains)
    if payload.email is not None:
        user["email"] = _clean_email(payload.email)
    if payload.password:
        try:
            validate_new_password(payload.password)
        except ValueError as e:
            _bad(e)
        is_self = username == current_user(request)["username"]
        user["password"] = hash_password(payload.password)
        if not is_self:  # log the other person out; keep the admin's own session
            user["session_version"] = user.get("session_version", 1) + 1
        user["must_change_password"] = not is_self
    save_users(users)
    return {"status": "updated", "user": public_view(username, user)}


@router.delete("/api/users/{username}")
def delete_user(username: str, request: Request):
    require_admin(request)
    if username == current_user(request)["username"]:
        raise HTTPException(status_code=400, detail="Nie możesz usunąć własnego konta")
    users = load_users()
    if username not in users:
        raise HTTPException(status_code=404, detail="Nie ma takiego użytkownika")
    if users[username]["role"] == "admin" and _admin_count(users) <= 1:
        raise HTTPException(status_code=400, detail="Musi zostać co najmniej jeden administrator")
    del users[username]
    save_users(users)
    return {"status": "deleted", "username": username}
