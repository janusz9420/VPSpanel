# VPS Panel — Server Control

Lekki panel zarządzania serwerem Linux (Ubuntu / Debian) oparty o **FastAPI**.

## Funkcje
- **Strony i Domeny**: izolowane konta hostingowe per domena, Full Autopilot (WordPress, Joomla, Laravel, Next.js, Node.js, PHP, HTML) oraz automatyczny **SSL (Let's Encrypt)**.
- **Bazy danych & App Store**: instalacja i zarządzanie **MySQL, MariaDB, PostgreSQL, Supabase (Self-Hosted), Redis, MongoDB**.
- **Strefy DNS, Poczta i FTP**: rekordy DNS w **Bind9**, skrzynki w **Postfix** oraz konta **FTP** przypisane do konkretnej domeny.
- **Kontenery, Pliki, Logi i System**: zarządzanie **Docker / Docker Compose**, menedżer plików, podgląd logów, kopie zapasowe `.tar.gz`, **Cron**, **UFW** i usługi `systemd`.

## Szybka instalacja (1 linia)
Uruchom na swoim serwerze Ubuntu / Debian jako `root` (lub z `sudo`):

```bash
git clone https://github.com/janusz9420/VPSpanel.git && cd VPSpanel && chmod +x install.sh && sudo ./install.sh
```

Po zakończeniu skrypt wyświetli dokładny adres (`http://<IP-TWOJEGO-SERWERA>:8080`) i uruchomi panel jako usługę `vps-panel` w `systemd`.

## Otwarcie portu w zaporze (UFW)
Jeśli port `8080` jest zablokowany przez zaporę:

```bash
sudo ufw allow 8080/tcp && sudo ufw reload
```
