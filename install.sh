#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Uruchom instalator jako root: sudo ./install.sh"
  exit 1
fi

INSTALL_DIR="/opt/vps-panel"

echo "[1/4] Instalacja pakietów systemowych..."
apt-get update -y
apt-get install -y python3 python3-venv python3-pip nginx certbot python3-certbot-nginx postfix bind9 ufw curl git openssl

echo "[2/4] Kopiowanie plików panelu do ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}"
cp -r app requirements.txt vps-panel.service "${INSTALL_DIR}/"

echo "[3/4] Konfiguracja środowiska Python i certyfikatu SSL..."
python3 -m venv "${INSTALL_DIR}/.venv"
"${INSTALL_DIR}/.venv/bin/pip" install --upgrade pip
"${INSTALL_DIR}/.venv/bin/pip" install -r "${INSTALL_DIR}/requirements.txt"

mkdir -p "${INSTALL_DIR}/certs"
SERVER_IP=$(hostname -I | awk '{print $1}')
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "${INSTALL_DIR}/certs/key.pem" \
  -out "${INSTALL_DIR}/certs/cert.pem" \
  -days 3650 \
  -subj "/CN=${SERVER_IP}"

echo "[4/4] Konfiguracja usługi systemd (vps-panel)..."
cp "${INSTALL_DIR}/vps-panel.service" /etc/systemd/system/vps-panel.service
systemctl daemon-reload
systemctl enable --now vps-panel

if command -v ufw >/dev/null 2>&1; then
  ufw allow 8080/tcp || true
fi
if command -v iptables >/dev/null 2>&1; then
  iptables -I INPUT -p tcp --dport 8080 -j ACCEPT || true
fi

echo ""
echo "Instalacja zakończona! VPS Panel działa jako usługa systemowa."
echo "Otwórz w przeglądarce: https://${SERVER_IP}:8080"
echo "Sprawdź status: systemctl status vps-panel"
