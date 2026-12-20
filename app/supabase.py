"""Self-hosted Supabase (the official Docker stack), installed safely.

The stack from github.com/supabase/supabase (docker/) ships an .env.example whose passwords
and keys are public: the Postgres password, the JWT secret and the anon/service_role keys
signed with it, the Studio login. Its compose file also publishes Kong (8000/8443) and the
Postgres pooler (5432/6543) on every address, and Docker bypasses UFW. So the panel:

- writes .env with fresh random secrets and anon/service_role JWTs signed with the new
  JWT secret (HS256, 10 years);
- publishes every port on 127.0.0.1 only, moving a host port when it is taken (e.g. 5432 by
  the server's own PostgreSQL); the original compose file is kept as docker-compose.yml.orig;
- optionally puts Supabase behind nginx on a domain with a Let's Encrypt certificate (the
  site file is vps-panel-supabase, so it is not listed as a client site); without SSL it is
  not published at all;
- checks after start that no Supabase container listens on a public address.

An earlier installation still using the example secrets cannot be fixed in place (the
database was initialised with them), so reinstalling it wipes its data, after a warning.
Installing takes minutes (several GB of images), so it runs in the background.
"""
import base64
import hashlib
import hmac
import json
import re
import secrets
import shutil
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional

from app.system import cmd_error, run_cmd, validate_domain

BASE = Path("/opt/supabase")
DOCKER_DIR = BASE / "docker"
ENV_FILE = DOCKER_DIR / ".env"
COMPOSE = DOCKER_DIR / "docker-compose.yml"
COMPOSE_ORIG = DOCKER_DIR / "docker-compose.yml.orig"
NGINX_SITE = "vps-panel-supabase"
NGINX_AVAILABLE = Path("/etc/nginx/sites-available")
NGINX_ENABLED = Path("/etc/nginx/sites-enabled")
REPO = "https://github.com/supabase/supabase"

# values from .env.example that everybody knows
KNOWN_DEFAULTS = ("your-super-secret", "this_password_is_insecure", "your-encryption-key", "your-tenant-id",
                  "UpNVntn3cDxHJpq99YMc1T1AQgQpc8kfYTuRgBiYa15BLrx8etQoXz3gZv1")
DEMO_KEY_ISS = '"iss":"supabase-demo"'

# a "- host:container" line in a ports list, without an address yet
PORT_LINE = re.compile(r'^(\s*-\s*["\']?)(\$\{([A-Z0-9_]+)\}|\d+):(\d+)((?:/(?:tcp|udp))?["\']?\s*)$', re.M)

_state = {"state": "idle", "step": "", "error": "", "log": []}
_lock = threading.Lock()


# ---------------------------------------------------------------- .env

def read_env(path: Path = ENV_FILE) -> Dict[str, str]:
    out = {}
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, _, v = line.partition("=")
                out[k.strip()] = v.strip()
    except OSError:
        pass
    return out


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def make_jwt(role: str, secret: str, years: int = 10) -> str:
    now = int(time.time())
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64url(json.dumps({"role": role, "iss": "supabase", "iat": now, "exp": now + years * 365 * 86400},
                                 separators=(",", ":")).encode())
    sig = _b64url(hmac.new(secret.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


def new_secrets() -> Dict[str, str]:
    jwt_secret = secrets.token_hex(32)
    return {
        "POSTGRES_PASSWORD": secrets.token_hex(24),          # hex: safe inside connection URLs
        "JWT_SECRET": jwt_secret,
        "ANON_KEY": make_jwt("anon", jwt_secret),
        "SERVICE_ROLE_KEY": make_jwt("service_role", jwt_secret),
        "DASHBOARD_USERNAME": "supabase",
        "DASHBOARD_PASSWORD": "S" + secrets.token_hex(16),   # Studio wants at least one letter
        "SECRET_KEY_BASE": secrets.token_hex(32),
        "VAULT_ENC_KEY": secrets.token_hex(16),
        "PG_META_CRYPTO_KEY": secrets.token_hex(16),
        "POOLER_TENANT_ID": "vps-panel",
        "LOGFLARE_PUBLIC_ACCESS_TOKEN": secrets.token_hex(24),
        "LOGFLARE_PRIVATE_ACCESS_TOKEN": secrets.token_hex(24),
        "LOGFLARE_API_KEY": secrets.token_hex(24),
        "LOGFLARE_LOGGER_BACKEND_API_KEY": secrets.token_hex(24),
    }


def build_env(example: str, values: Dict[str, str]) -> str:
    """The example file with our values; keys missing from it are added at the end."""
    lines, seen = [], set()
    for line in example.splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k = line.split("=", 1)[0].strip()
            if k in values:
                lines.append(f"{k}={values[k]}")
                seen.add(k)
                continue
        lines.append(line)
    must = ("POSTGRES_PASSWORD", "JWT_SECRET", "ANON_KEY", "SERVICE_ROLE_KEY", "DASHBOARD_USERNAME", "DASHBOARD_PASSWORD")
    extra = [f"{k}={values[k]}" for k in must if k in values and k not in seen]
    return "\n".join(lines + (["", "# added by vps-panel"] + extra if extra else [])) + "\n"


def insecure(env: Dict[str, str]) -> bool:
    """Still running on the example secrets (or the demo keys)."""
    for k in ("POSTGRES_PASSWORD", "JWT_SECRET", "DASHBOARD_PASSWORD", "SECRET_KEY_BASE", "VAULT_ENC_KEY"):
        if any(d in env.get(k, "") for d in KNOWN_DEFAULTS):
            return True
    for k in ("ANON_KEY", "SERVICE_ROLE_KEY"):
        tok = env.get(k, "")
        try:
            body = base64.urlsafe_b64decode(tok.split(".")[1] + "==").decode()
            if DEMO_KEY_ISS in body.replace(" ", ""):
                return True
        except (IndexError, ValueError):
            pass
    return not env.get("JWT_SECRET")


# ---------------------------------------------------------------- ports

def _listening() -> set:
    ports = set()
    for line in run_cmd(["ss", "-ltnH"]).stdout.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            port = parts[3].rsplit(":", 1)[-1]
            if port.isdigit():
                ports.add(int(port))
    return ports


def localize_ports(compose: str, env: Dict[str, str], busy: set) -> tuple:
    """Bind every published port to 127.0.0.1; move a host port that is taken. Returns (text, {var or port: host port})."""
    used = set(busy)
    mapping: Dict[str, int] = {}

    def repl(m: re.Match) -> str:
        var, literal, container = m.group(3), m.group(2), m.group(4)
        try:
            host = int(env.get(var, "") if var else literal)
        except ValueError:
            host = int(container)
        if host in used:
            cand = host + 50000 if host + 50000 <= 65535 else 20000 + host % 10000
            while cand in used:
                cand += 1
            host = cand
        used.add(host)
        mapping[var or literal] = host
        return f"{m.group(1)}127.0.0.1:{host}:{container}{m.group(5)}"

    return PORT_LINE.sub(repl, compose), mapping


def public_bindings() -> List[str]:
    """Supabase container ports published on a non-local address."""
    r = run_cmd(["docker", "ps", "--filter", "name=supabase", "--format", "{{.Names}} {{.Ports}}"])
    bad = []
    for line in r.stdout.splitlines():
        if re.search(r"(0\.0\.0\.0|\[::\]|:::):\d+->", line):
            bad.append(line.split()[0])
    return bad


# ---------------------------------------------------------------- nginx + SSL

def _nginx_conf(domain: str, kong_port: int) -> str:
    return f"""# vps-panel: Supabase (Kong on 127.0.0.1:{kong_port})
server {{
    listen 80;
    server_name {domain};
    client_max_body_size 100m;

    location / {{
        proxy_pass http://127.0.0.1:{kong_port};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 3600;
    }}
}}
"""


def _unpublish() -> None:
    (NGINX_ENABLED / NGINX_SITE).unlink(missing_ok=True)
    (NGINX_AVAILABLE / NGINX_SITE).unlink(missing_ok=True)
    run_cmd(["systemctl", "reload", "nginx"])


def publish(domain: str, kong_port: int, email: str = "") -> None:
    """nginx + Let's Encrypt. Without a certificate nothing is left published (the Studio
    login would otherwise travel in plain text)."""
    NGINX_AVAILABLE.mkdir(parents=True, exist_ok=True)
    NGINX_ENABLED.mkdir(parents=True, exist_ok=True)
    (NGINX_AVAILABLE / NGINX_SITE).write_text(_nginx_conf(domain, kong_port), encoding="utf-8")
    link = NGINX_ENABLED / NGINX_SITE
    if not link.exists():
        link.symlink_to(NGINX_AVAILABLE / NGINX_SITE)
    test = run_cmd(["nginx", "-t"])
    if not test.ok:
        _unpublish()
        raise RuntimeError(cmd_error(test, "Konfiguracja nginx"))
    run_cmd(["systemctl", "reload", "nginx"])
    r = run_cmd(["certbot", "--nginx", "-d", domain, "--non-interactive", "--agree-tos", "--redirect",
                 "-m", email or f"admin@{domain}"], timeout=180)
    if not r.ok:
        _unpublish()
        raise RuntimeError("Nie udało się wystawić certyfikatu SSL dla " + domain
                           + " (sprawdź, czy domena wskazuje na ten serwer) — Supabase działa tylko lokalnie. "
                           + cmd_error(r, "certbot")[:300])


def published_domain() -> str:
    try:
        m = re.search(r"server_name\s+([^;\s]+)", (NGINX_AVAILABLE / NGINX_SITE).read_text(encoding="utf-8"))
        return m.group(1) if m else ""
    except OSError:
        return ""


# ---------------------------------------------------------------- install

def _log(msg: str) -> None:
    with _lock:
        _state["step"] = msg
        _state["log"].append(time.strftime("%H:%M:%S ") + msg)


def _compose(*args: str, timeout: int = 1800):
    return run_cmd(["docker", "compose", "-f", str(COMPOSE), "--env-file", str(ENV_FILE), *args], timeout=timeout)


def _install(domain: str, wipe: bool) -> None:
    from app.routers import appstore
    if not appstore.is_installed("docker"):
        _log("Instalowanie Dockera…")
        appstore.install("docker")
    if not shutil.which("git"):
        _log("Instalowanie git…")
        r = run_cmd(["apt-get", "install", "-y", "--no-remove", "git"], timeout=600)
        if not r.ok:
            raise RuntimeError(cmd_error(r, "Instalacja git"))
    if not (DOCKER_DIR / "docker-compose.yml").exists():
        _log("Pobieranie Supabase z GitHuba…")
        shutil.rmtree(BASE, ignore_errors=True)
        r = run_cmd(["git", "clone", "--depth", "1", REPO, str(BASE)], timeout=900)
        if not r.ok:
            raise RuntimeError(cmd_error(r, "Pobieranie Supabase"))

    env = read_env()
    if env and insecure(env):
        if not wipe:
            raise RuntimeError("Supabase działa na przykładowych, publicznie znanych hasłach. Naprawa wymaga "
                               "ponownej instalacji, która usuwa jego dane — potwierdź ją w panelu.")
        _log("Usuwanie niebezpiecznej instalacji (z danymi)…")
        _compose("down", "--volumes", "--remove-orphans", timeout=600)
        for sub in ("volumes/db/data", "volumes/storage"):
            shutil.rmtree(DOCKER_DIR / sub, ignore_errors=True)
        env = {}

    if not env:
        _log("Generowanie haseł i kluczy…")
        example = (DOCKER_DIR / ".env.example").read_text(encoding="utf-8")
        values = new_secrets()
        url = f"https://{domain}" if domain else "http://127.0.0.1:8000"
        values.update(SITE_URL=url, API_EXTERNAL_URL=url, SUPABASE_PUBLIC_URL=url)
        ENV_FILE.write_text(build_env(example, values), encoding="utf-8")
        ENV_FILE.chmod(0o600)
        env = read_env()
    elif domain:
        text = ENV_FILE.read_text(encoding="utf-8")
        for k in ("SITE_URL", "API_EXTERNAL_URL", "SUPABASE_PUBLIC_URL"):
            text = re.sub(rf"^{k}=.*$", f"{k}=https://{domain}", text, flags=re.M)
        ENV_FILE.write_text(text, encoding="utf-8")
        env = read_env()

    _log("Zamykanie portów (tylko 127.0.0.1)…")
    if not COMPOSE_ORIG.exists():
        shutil.copy2(COMPOSE, COMPOSE_ORIG)
    _compose("down", timeout=600)  # free its own ports before checking which are taken
    text, mapping = localize_ports(COMPOSE_ORIG.read_text(encoding="utf-8"), env, _listening())
    COMPOSE.write_text(text, encoding="utf-8")
    (DOCKER_DIR / "vps-panel-ports.json").write_text(json.dumps(mapping), encoding="utf-8")

    _log("Pobieranie obrazów i uruchamianie (kilka minut, kilka GB)…")
    r = _compose("up", "-d", timeout=3600)
    if not r.ok:
        raise RuntimeError(cmd_error(r, "Uruchamianie Supabase"))
    bad = public_bindings()
    if bad:
        _compose("down", timeout=600)
        raise RuntimeError("Kontenery Supabase nasłuchiwały na publicznym adresie (" + ", ".join(bad)
                           + ") — zatrzymano je dla bezpieczeństwa.")
    if domain:
        _log(f"Wystawianie pod https://{domain} (nginx + SSL)…")
        publish(domain, mapping.get("KONG_HTTP_PORT", 8000))
    _log("Gotowe.")


def _run(domain: str, wipe: bool) -> None:
    try:
        _install(domain, wipe)
        with _lock:
            _state.update(state="done", error="")
    except Exception as e:  # noqa: BLE001
        with _lock:
            _state.update(state="error", error=str(e)[:800])


def start_install(domain: str = "", wipe: bool = False) -> None:
    domain = validate_domain(domain) if domain.strip() else ""
    with _lock:
        if _state["state"] == "running":
            raise RuntimeError("Instalacja Supabase już trwa")
        _state.update(state="running", step="Start…", error="", log=[])
    threading.Thread(target=_run, args=(domain, wipe), daemon=True).start()


def ports() -> Dict[str, int]:
    try:
        return {k: int(v) for k, v in json.loads((DOCKER_DIR / "vps-panel-ports.json").read_text(encoding="utf-8")).items()}
    except (OSError, ValueError):
        return {}


def status(with_secrets: bool = False) -> dict:
    with _lock:
        job = {k: (list(v) if isinstance(v, list) else v) for k, v in _state.items()}
    env = read_env()
    installed = bool(env) and COMPOSE.exists()
    out = {"job": job, "installed": installed, "insecure": installed and insecure(env),
           "domain": published_domain(), "running": [], "public": [], "ports": ports()}
    if installed:
        r = run_cmd(["docker", "ps", "--filter", "name=supabase", "--format", "{{.Names}}"])
        out["running"] = sorted(r.stdout.split())
        out["public"] = public_bindings()
        p = out["ports"]
        out["api_url"] = f"https://{out['domain']}" if out["domain"] else f"http://127.0.0.1:{p.get('KONG_HTTP_PORT', 8000)}"
        out["db_port"] = p.get("POSTGRES_PORT", 5432)
        out["anon_key"] = env.get("ANON_KEY", "")  # public by design (goes into the browser)
        if with_secrets:
            out["secrets"] = {k: env.get(k, "") for k in ("SERVICE_ROLE_KEY", "DASHBOARD_USERNAME", "DASHBOARD_PASSWORD",
                                                         "POSTGRES_PASSWORD", "JWT_SECRET")}
    return out


def control(action: str) -> None:
    if action not in ("start", "stop"):
        raise ValueError("Nieznana akcja")
    r = _compose("up", "-d") if action == "start" else _compose("stop", timeout=600)
    if not r.ok:
        raise RuntimeError(cmd_error(r, "Supabase"))
    if action == "start" and public_bindings():
        _compose("stop", timeout=600)
        raise RuntimeError("Kontenery Supabase nasłuchiwały na publicznym adresie — zatrzymano je.")
