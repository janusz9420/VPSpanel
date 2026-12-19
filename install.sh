#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Uruchom instalator jako root: sudo bash"
  exit 1
fi

INSTALL_DIR="/opt/vps-panel"
REPO_URL="https://github.com/janusz9420/VPSpanel.git"

echo "[1/4] Instalacja pakietów systemowych..."
apt-get update -y
apt-get install -y python3 python3-venv python3-pip nginx certbot python3-certbot-nginx postfix bind9 ufw curl git openssl

echo "[2/4] Pobieranie / aktualizacja plików panelu w ${INSTALL_DIR}..."
if [[ -d "${INSTALL_DIR}/.git" ]]; then
  git -C "${INSTALL_DIR}" fetch origin
  git -C "${INSTALL_DIR}" reset --hard origin/main
else
  rm -rf "${INSTALL_DIR}"
  git clone "${REPO_URL}" "${INSTALL_DIR}"
fi

echo "[3/4] Konfiguracja środowiska Python..."
python3 -m venv "${INSTALL_DIR}/.venv"
"${INSTALL_DIR}/.venv/bin/pip" install --upgrade pip
"${INSTALL_DIR}/.venv/bin/pip" install -r "${INSTALL_DIR}/requirements.txt"

echo "[4/4] Generowanie certyfikatu SSL, danych logowania i uruchamianie usługi..."
mkdir -p "${INSTALL_DIR}/certs"
SERVER_IP=$(hostname -I | awk '{print $1}')

CRED_FILE="/etc/vps-panel/credentials"
if [[ ! -f "${CRED_FILE}" ]]; then
  mkdir -p /etc/vps-panel
  PANEL_PASS=$(openssl rand -base64 18 | tr -d '/+=' | cut -c1-20)
  ( umask 077; echo "admin:${PANEL_PASS}" > "${CRED_FILE}" )
fi
chmod 600 "${CRED_FILE}"

if [[ ! -f "${INSTALL_DIR}/certs/cert.pem" ]]; then
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "${INSTALL_DIR}/certs/key.pem" \
  -out "${INSTALL_DIR}/certs/cert.pem" \
  -days 3650 \
  -subj "/CN=${SERVER_IP}"
fi
chmod 600 "${INSTALL_DIR}/certs/key.pem"

cp "${INSTALL_DIR}/vps-panel.service" /etc/systemd/system/vps-panel.service
systemctl daemon-reload
systemctl enable --now vps-panel
systemctl restart vps-panel

if command -v ufw >/dev/null 2>&1; then
  ufw allow 8080/tcp || true
fi
if command -v iptables >/dev/null 2>&1; then
  iptables -I INPUT -p tcp --dport 8080 -j ACCEPT || true
fi

echo ""
echo "Instalacja zakończona! VPS Panel działa jako usługa systemowa."
echo "Otwórz w przeglądarce: https://${SERVER_IP}:8080"
echo "Login:  $(cut -d: -f1 "${CRED_FILE}")"
echo "Hasło:  $(cut -d: -f2- "${CRED_FILE}")"
echo "(to hasło startowe — zmień je po zalogowaniu: Zmień hasło w lewym dolnym rogu panelu)"
echo "Sprawdź status: systemctl status vps-panel"
