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

There can be one Supabase for the server (/opt/supabase, admin only) and one for each site
(/opt/stacks/supabase-<domain>, published at supabase.<domain>). The official stack runs only
once per machine, because of its fixed container names, so for a site they become network
aliases inside that site's own Docker network and the project gets its own name. Each site
has its own database, secrets and ports; nothing is shared but the images.
"""
import base64
import hashlib
import hmac
import json
import re
import secrets
import shutil
import tempfile
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional

from app.system import cmd_error, run_cmd, validate_domain

BASE = Path("/opt/supabase")
STACKS_DIR = Path("/opt/stacks")
MEMINFO = Path("/proc/meminfo")
MIN_RAM_MB = 3000    # free memory needed for one more Supabase (it uses about 2-2.5 GB)
MIN_DISK_MB = 8000
NGINX_AVAILABLE = Path("/etc/nginx/sites-available")
NGINX_ENABLED = Path("/etc/nginx/sites-enabled")
REPO = "https://github.com/supabase/supabase"

# values from .env.example that everybody knows
KNOWN_DEFAULTS = ("your-super-secret", "this_password_is_insecure", "your-encryption-key", "your-tenant-id",
                  "UpNVntn3cDxHJpq99YMc1T1AQgQpc8kfYTuRgBiYa15BLrx8etQoXz3gZv1")
DEMO_KEY_ISS = '"iss":"supabase-demo"'

# S3 access to Storage in .env.example; unlike the others it can be replaced at any time
KNOWN_S3_ID = "625729a08b95bf1b7ff351a663f3a23c"

# a "- host:container" line in a ports list, without an address yet; the host part may be
# a number, ${VAR}, ${VAR:-8000} or ${VAR:-${OTHER:-8000}}
PORT_LINE = re.compile(r'^([ \t]*-[ \t]*["\']?)(\$\{[^{}\n]*(?:\$\{[^{}\n]*\}[^{}\n]*)?\}|\d+):(\d+)((?:/(?:tcp|udp))?["\']?[ \t]*)$', re.M)
VAR_RE = re.compile(r"\$\{([A-Z0-9_]+)(?::?-([^{}]*))?\}")

_states: Dict[str, dict] = {}
_lock = threading.Lock()


class Stack:
    """Where one Supabase lives: the server's (domain "") or a site's."""

    def __init__(self, domain: str = ""):
        self.domain = validate_domain(domain) if domain else ""
        if self.domain:
            self.dir = STACKS_DIR / f"supabase-{self.domain}"
            # readable, but different for a-b.pl and a.b.pl
            self.project = "supabase-" + re.sub(r"[^a-z0-9]", "-", self.domain)[:30] + "-" + hashlib.sha256(self.domain.encode()).hexdigest()[:6]
            self.nginx_site = f"vps-panel-supabase-{self.domain}"
        else:
            self.dir = BASE / "docker"
            self.project = "supabase"
            self.nginx_site = "vps-panel-supabase"

    @property
    def host(self) -> str:
        return f"supabase.{self.domain}" if self.domain else ""

    @property
    def env_file(self) -> Path:
        return self.dir / ".env"

    @property
    def compose_file(self) -> Path:
        return self.dir / "docker-compose.yml"

    @property
    def ports_file(self) -> Path:
        return self.dir / "vps-panel-ports.json"

    def installed(self) -> bool:
        return self.env_file.exists() and self.compose_file.exists()

    def compose(self, *args: str, timeout: int = 1800):
        return run_cmd(["docker", "compose", "-p", self.project, "-f", str(self.compose_file),
                        "--env-file", str(self.env_file), *args], timeout=timeout)

    def containers(self, fmt: str) -> List[str]:
        r = run_cmd(["docker", "ps", "--filter", f"label=com.docker.compose.project={self.project}", "--format", fmt])
        return r.stdout.splitlines() if r.ok else []

    def ports(self) -> Dict[str, int]:
        try:
            return {k: int(v) for k, v in json.loads(self.ports_file.read_text(encoding="utf-8")).items()}
        except (OSError, ValueError):
            return {}

    def gateway_port(self) -> int:
        p = self.ports()
        return p.get("API_GW_HTTP_PORT") or p.get("KONG_HTTP_PORT") or 8000


# ---------------------------------------------------------------- .env

def read_env(path: Path) -> Dict[str, str]:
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


def s3_keys() -> Dict[str, str]:
    return {"S3_PROTOCOL_ACCESS_KEY_ID": secrets.token_hex(16), "S3_PROTOCOL_ACCESS_KEY_SECRET": secrets.token_hex(32)}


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
        "REALTIME_DB_ENC_KEY": secrets.token_hex(8),         # exactly 16 characters
        "MINIO_ROOT_PASSWORD": secrets.token_hex(16),
        **s3_keys(),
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


def expand(expr: str, env: Dict[str, str]) -> str:
    """${VAR}, ${VAR:-default}, also nested, the way docker compose reads them."""
    for _ in range(5):
        new = VAR_RE.sub(lambda m: env.get(m.group(1)) or m.group(2) or "", expr)
        if new == expr:
            break
        expr = new
    return expr


def localize_ports(compose: str, env: Dict[str, str], busy: set) -> tuple:
    """Bind every published port to 127.0.0.1; move a host port that is taken. Returns (text, {var or port: host port})."""
    used = set(busy)
    mapping: Dict[str, int] = {}

    def repl(m: re.Match) -> str:
        expr, container = m.group(2), m.group(3)
        try:
            host = int(expand(expr, env))
        except ValueError:
            host = int(container)
        if host in used:
            cand = host + 50000 if host + 50000 <= 65535 else 20000 + host % 10000
            while cand in used:
                cand += 1
            host = cand
        used.add(host)
        var = re.match(r"\$\{([A-Z0-9_]+)", expr)
        mapping[var.group(1) if var else expr] = host
        return f"{m.group(1)}127.0.0.1:{host}:{container}{m.group(4)}"

    return PORT_LINE.sub(repl, compose), mapping


def isolate(compose: str, project: str) -> str:
    """The stack for one of many: its own project name, and container names turned into
    aliases in its own network (some services address each other by them)."""
    out: List[str] = []
    blocks = re.split(r"(?m)^(?=  [A-Za-z0-9_-]+:[ \t]*$)", compose)
    for b in blocks:
        m = re.search(r"(?m)^    container_name:[ \t]*(\S+)[ \t]*\n", b)
        if m:
            # a service with networks of its own already has the aliases it needs
            alias = "" if re.search(r"(?m)^    networks:", b) else (
                f"    networks:\n      default:\n        aliases:\n          - {m.group(1)}\n")
            b = b[:m.start()] + alias + b[m.end():]
        out.append(b)
    text = "".join(out)
    if re.search(r"(?m)^name:", text):
        return re.sub(r"(?m)^name:.*$", f"name: {project}", text, count=1)
    return f"name: {project}\n{text}"


def public_bindings(st: Stack) -> List[str]:
    """Container ports of this Supabase published on a non-local address."""
    return [line.split()[0] for line in st.containers("{{.Names}} {{.Ports}}")
            if re.search(r"(0\.0\.0\.0|\[::\]|:::):\d+->", line)]


def _reserved_ports(st: Stack) -> set:
    """Ports of the other Supabases, which may be stopped right now."""
    others = [Stack()] + [Stack(d) for d in site_stacks()]
    return {p for o in others if o.dir != st.dir for p in o.ports().values()}


def site_stacks() -> List[str]:
    out = []
    if STACKS_DIR.is_dir():
        for d in STACKS_DIR.glob("supabase-*"):
            try:
                out.append(validate_domain(d.name[len("supabase-"):]))
            except ValueError:
                continue
    return sorted(out)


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


def _unpublish(st: Stack) -> None:
    (NGINX_ENABLED / st.nginx_site).unlink(missing_ok=True)
    (NGINX_AVAILABLE / st.nginx_site).unlink(missing_ok=True)
    run_cmd(["systemctl", "reload", "nginx"])


def publish(st: Stack, host: str, email: str = "") -> None:
    """nginx + Let's Encrypt. Without a certificate nothing is left published (the Studio
    login would otherwise travel in plain text)."""
    if (NGINX_AVAILABLE / host).exists():
        raise RuntimeError(f"{host} jest już osobną stroną w panelu — usuń ją, żeby wystawić tam Supabase")
    NGINX_AVAILABLE.mkdir(parents=True, exist_ok=True)
    NGINX_ENABLED.mkdir(parents=True, exist_ok=True)
    (NGINX_AVAILABLE / st.nginx_site).write_text(_nginx_conf(host, st.gateway_port()), encoding="utf-8")
    link = NGINX_ENABLED / st.nginx_site
    if not link.exists():
        link.symlink_to(NGINX_AVAILABLE / st.nginx_site)
    test = run_cmd(["nginx", "-t"])
    if not test.ok:
        _unpublish(st)
        raise RuntimeError(cmd_error(test, "Konfiguracja nginx"))
    run_cmd(["systemctl", "reload", "nginx"])
    r = run_cmd(["certbot", "--nginx", "-d", host, "--non-interactive", "--agree-tos", "--redirect",
                 "-m", email or f"admin@{host}"], timeout=180)
    if not r.ok:
        _unpublish(st)
        raise RuntimeError("Nie udało się wystawić certyfikatu SSL dla " + host
                           + " (sprawdź, czy domena wskazuje na ten serwer) — Supabase działa tylko lokalnie. "
                           + cmd_error(r, "certbot")[:300])


def published_domain(st: Stack) -> str:
    try:
        m = re.search(r"server_name\s+([^;\s]+)", (NGINX_AVAILABLE / st.nginx_site).read_text(encoding="utf-8"))
        return m.group(1) if m else ""
    except OSError:
        return ""


# ---------------------------------------------------------------- install

def _state(key: str) -> dict:
    return _states.setdefault(key, {"state": "idle", "step": "", "error": "", "warning": "", "log": []})


def _log(st: Stack, msg: str) -> None:
    with _lock:
        job = _state(st.domain)
        job["step"] = msg
        job["log"].append(time.strftime("%H:%M:%S ") + msg)


def check_room() -> None:
    """Refuse one more Supabase when the server would run out of memory or disk."""
    try:
        m = re.search(r"MemAvailable:\s+(\d+)", MEMINFO.read_text(encoding="utf-8"))
        free_mb = int(m.group(1)) // 1024 if m else None
    except OSError:
        free_mb = None
    if free_mb is not None and free_mb < MIN_RAM_MB:
        raise RuntimeError(f"Za mało wolnej pamięci na serwerze: {free_mb} MB, a każdy Supabase potrzebuje ok. {MIN_RAM_MB} MB")
    where = next((p for p in (STACKS_DIR, STACKS_DIR.parent) if p.is_dir()), Path("/"))
    disk_mb = shutil.disk_usage(where).free // (1024 * 1024)
    if disk_mb < MIN_DISK_MB:
        raise RuntimeError(f"Za mało miejsca na dysku serwera: {disk_mb} MB, a Supabase potrzebuje ok. {MIN_DISK_MB} MB")


def _fetch(dest: Path) -> None:
    """The docker/ folder of the Supabase repository, without the rest of it."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=".supabase-src-", dir=str(dest.parent)))
    try:
        r = run_cmd(["git", "clone", "--depth", "1", "--filter=blob:none", "--sparse", REPO, str(tmp / "src")], timeout=900)
        if r.ok:
            r = run_cmd(["git", "-C", str(tmp / "src"), "sparse-checkout", "set", "docker"], timeout=900)
        if not r.ok or not (tmp / "src" / "docker" / "docker-compose.yml").exists():
            raise RuntimeError(cmd_error(r, "Pobieranie Supabase"))
        shutil.rmtree(dest, ignore_errors=True)
        shutil.move(str(tmp / "src" / "docker"), str(dest))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _urls(example: str, public: str, site: str) -> Dict[str, str]:
    # newer releases want the path of the auth service in API_EXTERNAL_URL
    auth = "/auth/v1" if re.search(r"(?m)^API_EXTERNAL_URL=.*/auth/v1\s*$", example) else ""
    return {"SITE_URL": site, "SUPABASE_PUBLIC_URL": public, "API_EXTERNAL_URL": public + auth}


def _set_env(st: Stack, values: Dict[str, str]) -> None:
    text = st.env_file.read_text(encoding="utf-8")
    for k, v in values.items():
        text = re.sub(rf"^{k}=.*$", lambda _m, line=f"{k}={v}": line, text, flags=re.M)
    st.env_file.write_text(text, encoding="utf-8")


def _install(st: Stack, domain: str, wipe: bool) -> None:
    """`domain`: where to publish it ("" = only on this server)."""
    from app.routers import appstore
    if not appstore.is_installed("docker"):
        _log(st, "Instalowanie Dockera…")
        appstore.install("docker")
    if not shutil.which("git"):
        _log(st, "Instalowanie git…")
        r = run_cmd(["apt-get", "install", "-y", "--no-remove", "git"], timeout=600)
        if not r.ok:
            raise RuntimeError(cmd_error(r, "Instalacja git"))
    if not st.compose_file.exists():
        _log(st, "Pobieranie Supabase z GitHuba…")
        _fetch(st.dir)
        st.dir.chmod(0o700)

    env = read_env(st.env_file)
    if env and insecure(env):
        if not wipe:
            raise RuntimeError("Supabase działa na przykładowych, publicznie znanych hasłach. Naprawa wymaga "
                               "ponownej instalacji, która usuwa jego dane — potwierdź ją w panelu.")
        _log(st, "Usuwanie niebezpiecznej instalacji (z danymi)…")
        st.compose("down", "--volumes", "--remove-orphans", timeout=600)
        for sub in ("volumes/db/data", "volumes/storage"):
            shutil.rmtree(st.dir / sub, ignore_errors=True)
        env = {}

    example_file = st.dir / ".env.example"
    example = example_file.read_text(encoding="utf-8") if example_file.exists() else ""
    if not env:
        _log(st, "Generowanie haseł i kluczy…")
        values = new_secrets()
        public = f"https://{domain}" if domain else "http://127.0.0.1:8000"
        values.update(_urls(example, public, f"https://{st.domain}" if st.domain else public))
        if st.domain:
            values["POOLER_TENANT_ID"] = st.project
            values["FUNCTIONS_MEMORY_LIMIT"] = "512m"
            # no mail server is set up for it, so a confirmation e-mail would never arrive
            values["ENABLE_EMAIL_AUTOCONFIRM"] = "true"
        st.env_file.touch(mode=0o600)
        st.env_file.write_text(build_env(example, values), encoding="utf-8")
        st.env_file.chmod(0o600)
    else:
        if domain and not st.domain:
            _set_env(st, _urls(example, f"https://{domain}", f"https://{domain}"))
        if env.get("S3_PROTOCOL_ACCESS_KEY_ID") == KNOWN_S3_ID:
            _set_env(st, s3_keys())
    env = read_env(st.env_file)

    _log(st, "Zamykanie portów (tylko 127.0.0.1)…")
    orig = st.dir / "docker-compose.yml.orig"
    if not orig.exists():
        shutil.copy2(st.compose_file, orig)
    st.compose("down", timeout=600)  # free its own ports before checking which are taken
    text = orig.read_text(encoding="utf-8")
    if st.domain:
        text = isolate(text, st.project)
    text, mapping = localize_ports(text, env, _listening() | _reserved_ports(st))
    st.compose_file.write_text(text, encoding="utf-8")
    st.ports_file.write_text(json.dumps(mapping), encoding="utf-8")

    _log(st, "Pobieranie obrazów i uruchamianie (kilka minut, kilka GB)…")
    r = st.compose("up", "-d", timeout=3600)
    if not r.ok:
        raise RuntimeError(cmd_error(r, "Uruchamianie Supabase"))
    bad = public_bindings(st)
    if bad:
        st.compose("down", timeout=600)
        raise RuntimeError("Kontenery Supabase nasłuchiwały na publicznym adresie (" + ", ".join(bad)
                           + ") — zatrzymano je dla bezpieczeństwa.")
    if domain:
        _log(st, f"Wystawianie pod https://{domain} (nginx + SSL)…")
        try:
            publish(st, domain)
        except RuntimeError as e:
            if not st.domain:
                raise
            with _lock:  # it works, only the address is missing: the site page has a button to retry
                _state(st.domain)["warning"] = str(e)[:800]
    _log(st, "Gotowe.")


def _run(st: Stack, domain: str, wipe: bool, mail_to: str = "") -> None:
    fresh = bool(st.domain) and not st.installed()
    try:
        _install(st, domain, wipe)
        if mail_to:
            _mail(st, mail_to)
        with _lock:
            _state(st.domain).update(state="done", error="")
    except Exception as e:  # noqa: BLE001
        if fresh:  # a half-made one would only block the next attempt
            remove(st)
        with _lock:
            _state(st.domain).update(state="error", error=str(e)[:800])


def _mail(st: Stack, to: str) -> None:
    from app import accounts
    d = status(st, with_secrets=True)
    sec = d["secrets"]
    res = accounts.deliver("account_supabase", to, {
        "domena": st.domain, "supabase_adres": f"https://{st.host}", "supabase_login": sec["DASHBOARD_USERNAME"],
        "supabase_haslo": sec["DASHBOARD_PASSWORD"], "supabase_anon": d["anon_key"], "baza_serwer": "127.0.0.1",
        "baza_port": str(d["db_port"]), "baza_nazwa": "postgres", "baza_uzytkownik": d["db_user"],
        "baza_haslo": sec["POSTGRES_PASSWORD"]})
    with _lock:
        _state(st.domain).update(mail_to=to, mail_sent=res["mail_sent"])


def start_install(domain: str = "", wipe: bool = False, st: Optional[Stack] = None, mail_to: str = "") -> None:
    st = st or Stack()
    domain = validate_domain(domain) if domain.strip() else ""
    if st.domain:
        check_room()
    with _lock:
        if _state(st.domain)["state"] == "running":
            raise RuntimeError("Instalacja Supabase już trwa")
        if any(j["state"] == "running" for j in _states.values()):
            raise RuntimeError("Na serwerze trwa właśnie inna instalacja Supabase — spróbuj za kilka minut")
        _states[st.domain] = {"state": "running", "step": "Start…", "error": "", "warning": "", "log": []}
    threading.Thread(target=_run, args=(st, domain, wipe, mail_to), daemon=True).start()


def remove(st: Stack) -> List[str]:
    """A site's Supabase with all its data. The server's own one is not removed this way."""
    if not st.domain or not (st.dir.exists() or published_domain(st)):
        return []
    notes = []
    if st.compose_file.exists():
        r = st.compose("down", "--volumes", "--remove-orphans", timeout=600)
        if not r.ok:
            notes.append("Nie udało się zatrzymać kontenerów Supabase: " + cmd_error(r)[:200])
    if published_domain(st):
        _unpublish(st)
        if Path("/etc/letsencrypt/live", st.host).exists():
            run_cmd(["certbot", "delete", "--cert-name", st.host, "--non-interactive"], timeout=120)
    shutil.rmtree(st.dir, ignore_errors=True)
    notes.append("Usunięto Supabase z danymi" if not st.dir.exists() else f"Nie udało się usunąć folderu {st.dir}")
    with _lock:
        if _state(st.domain)["state"] != "running":
            _states.pop(st.domain, None)
    return notes


def ports() -> Dict[str, int]:
    return Stack().ports()


def job(st: Stack) -> dict:
    with _lock:
        return {k: (list(v) if isinstance(v, list) else v) for k, v in _state(st.domain).items()}


def status(st: Optional[Stack] = None, with_secrets: bool = False) -> dict:
    st = st or Stack()
    env = read_env(st.env_file)
    installed = st.installed()
    out = {"job": job(st), "installed": installed, "insecure": installed and insecure(env),
           "domain": published_domain(st), "running": [], "public": [], "ports": st.ports(), "gateway_port": st.gateway_port()}
    if installed:
        out["running"] = sorted(st.containers("{{.Names}}"))
        out["public"] = public_bindings(st)
        out["api_url"] = f"https://{out['domain']}" if out["domain"] else f"http://127.0.0.1:{out['gateway_port']}"
        out["db_port"] = out["ports"].get("POSTGRES_PORT", 5432)
        out["db_user"] = "postgres." + env.get("POOLER_TENANT_ID", "")  # the pooler finds the database by this suffix
        out["anon_key"] = env.get("ANON_KEY", "")  # public by design (goes into the browser)
        if with_secrets:
            out["secrets"] = {k: env.get(k, "") for k in ("SERVICE_ROLE_KEY", "DASHBOARD_USERNAME", "DASHBOARD_PASSWORD",
                                                         "POSTGRES_PASSWORD", "JWT_SECRET")}
    return out


def control(action: str, st: Optional[Stack] = None) -> None:
    st = st or Stack()
    if action not in ("start", "stop"):
        raise ValueError("Nieznana akcja")
    if not st.installed():
        raise ValueError("Supabase nie jest zainstalowany")
    if action == "start" and st.domain and not st.containers("{{.Names}}"):
        check_room()
    r = st.compose("up", "-d") if action == "start" else st.compose("stop", timeout=600)
    if not r.ok:
        raise RuntimeError(cmd_error(r, "Supabase"))
    if action == "start" and public_bindings(st):
        st.compose("stop", timeout=600)
        raise RuntimeError("Kontenery Supabase nasłuchiwały na publicznym adresie — zatrzymano je.")
