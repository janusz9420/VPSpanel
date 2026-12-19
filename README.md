# VPS Panel — Server Control

Lekki panel zarządzania serwerem Linux (Ubuntu / Debian) oparty o **FastAPI**.

## Funkcje
- **Strony i Domeny**: izolowane konta hostingowe per domena, Full Autopilot (WordPress, Joomla, Laravel, Next.js, Node.js, PHP, HTML) oraz automatyczny **SSL (Let's Encrypt)**.
- **Bazy danych & App Store**: instalacja i zarządzanie **MySQL, MariaDB, PostgreSQL, Supabase (Self-Hosted), Redis, MongoDB**.
- **Strefy DNS, Poczta i FTP**: rekordy DNS w **Bind9**, skrzynki w **Postfix** oraz konta **FTP** przypisane do konkretnej domeny.
- **Kontenery, Pliki, Logi i System**: zarządzanie **Docker / Docker Compose**, menedżer plików, podgląd logów, kopie zapasowe `.tar.gz`, **Cron**, **UFW** i usługi `systemd`.

## Instalacja na serwerze Linux (Ubuntu / Debian)
Sklonuj repo i zainstaluj za pomocą komendy:
```bash
git clone https://github.com/janusz9420/VPSpanel.git && cd VPSpanel && chmod +x install.sh && ./install.sh
```
lub

Skopiuj folder `linux-panel` na swój serwer (np. przez `scp` lub `git`) i uruchom jako `root`:

```bash
cd linux-panel
chmod +x install.sh
sudo ./install.sh
```

Instalator automatycznie skonfiguruje zależności, przeniesie panel do `/opt/vps-panel` i uruchomi usługę `vps-panel` w `systemd`.
Panel będzie dostępny pod adresem `http://<IP-TWOJEGO-SERWERA>:8080`.
