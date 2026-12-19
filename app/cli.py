"""Console tools: `sudo vps-panel-passwd [login]` sets a panel password.

The password is typed twice without echo and stored only as a hash.
"""
import getpass
import os
import sys
from pathlib import Path

from app.users import (
    hash_password,
    load_users,
    save_users,
    validate_new_password,
    validate_username,
)


def passwd(username: str) -> int:
    try:
        username = validate_username(username)
    except ValueError as e:
        print(e, file=sys.stderr)
        return 2
    users = load_users(quiet=True)
    if username not in users:
        if users and any(u["role"] == "admin" for n, u in users.items() if n != username):
            print(f"Nie ma konta '{username}'. Dodaj je w panelu (Użytkownicy).", file=sys.stderr)
            return 1
    for _ in range(3):
        p1 = getpass.getpass(f"Nowe hasło dla '{username}' (min. 8 znaków): ")
        try:
            validate_new_password(p1)
        except ValueError as e:
            print(e)
            continue
        if p1 != getpass.getpass("Powtórz hasło: "):
            print("Hasła się różnią, spróbuj jeszcze raz.")
            continue
        user = users.setdefault(username, {"role": "admin", "domains": [], "session_version": 0})
        user["password"] = hash_password(p1)
        user["session_version"] = user.get("session_version", 0) + 1
        user["must_change_password"] = False
        save_users(users)
        print(f"Hasło dla '{username}' zostało ustawione (zapisane jako hash). Aktywne sesje tego konta wylogowano.")
        return 0
    print("Nie ustawiono hasła.", file=sys.stderr)
    return 1


WRAPPER = Path("/usr/local/bin/vps-panel-passwd")
WRAPPER_BODY = """#!/bin/sh
if [ "$(id -u)" -ne 0 ]; then echo "Uruchom jako root: sudo vps-panel-passwd [login]"; exit 1; fi
cd /opt/vps-panel && exec /opt/vps-panel/.venv/bin/python -m app.cli passwd "${1:-admin}"
"""


def ensure_wrapper() -> None:
    """Install the console command on servers updated from the panel (no install.sh run)."""
    try:
        if hasattr(os, "geteuid") and os.geteuid() == 0 and WRAPPER.parent.is_dir() and not WRAPPER.exists():
            WRAPPER.write_text(WRAPPER_BODY, encoding="utf-8")
            WRAPPER.chmod(0o755)
    except OSError:
        pass


def main(argv) -> int:
    if len(argv) >= 1 and argv[0] == "passwd":
        return passwd(argv[1] if len(argv) > 1 else "admin")
    print("Użycie: vps-panel-passwd [login]   (domyślnie: admin)", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
