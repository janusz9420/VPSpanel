# VPS Panel — Server Control

Lekki panel zarządzania serwerem Linux (Ubuntu / Debian) oparty o **FastAPI**.

## Funkcje
- **Strony i Domeny**: izolowane konta hostingowe per domena, Full Autopilot (WordPress, Joomla, Laravel, Next.js, Node.js, PHP, HTML) oraz automatyczny **SSL (Let's Encrypt)**.
- **Bazy danych & App Store**: instalacja i zarządzanie **MySQL, MariaDB, PostgreSQL, Supabase (Self-Hosted), Redis, MongoDB**.
- **Strefy DNS, Poczta i FTP**: rekordy DNS w **Bind9**, skrzynki w **Postfix** oraz konta **FTP** przypisane do konkretnej domeny.
- **Kontenery, Pliki, Logi i System**: zarządzanie **Docker / Docker Compose**, menedżer plików, podgląd logów, kopie zapasowe `.tar.gz`, **Cron**, **UFW** i usługi `systemd`.

## Szybka autoinstalacja (1 linia, z dowolnego miejsca)
Uruchom na swoim serwerze Ubuntu / Debian jako `root` (lub z `sudo`):

```bash
curl -sSL https://raw.githubusercontent.com/janusz9420/VPSpanel/main/install.sh | sudo bash
```

Po zakończeniu skrypt automatycznie pobierze repozytorium do `/opt/vps-panel`, wygeneruje certyfikat SSL, uruchomi usługę `vps-panel` w `systemd` i wyświetli adres `https://<IP-TWOJEGO-SERWERA>:8080`.

## Aktualizacja panelu (Auto-Update)
Po instalacji każdą nową wersję z GitHuba możesz wgrać **bezpośrednio z poziomu panelu**:
1. Wejdź w **System i Firewall**.
2. Kliknij przycisk **Aktualizuj panel z GitHuba** — panel sam pobierze najnowszy kod, doinstaluje zależności i zrestartuje usługę `vps-panel`.

Możesz też uruchomić aktualizację z terminala:
```bash
curl -sSL https://raw.githubusercontent.com/janusz9420/VPSpanel/main/install.sh | sudo bash
```

## Otwarcie portu w zaporze (UFW)
Jeśli port `8080` jest zablokowany przez zaporę:

```bash
sudo ufw allow 8080/tcp && sudo ufw reload
```
