# VPS Panel — Server Control

Lekki panel zarządzania serwerem Linux (Ubuntu / Debian) oparty o **FastAPI**.

## Funkcje
- **Strony i Domeny**: izolowane konta hostingowe per domena, Full Autopilot (WordPress, Joomla, Laravel, Next.js, Node.js, PHP, HTML) oraz automatyczny **SSL (Let's Encrypt)**.
- **Bazy danych & App Store**: instalacja i zarządzanie **MySQL, MariaDB, PostgreSQL, Supabase (Self-Hosted), Redis, MongoDB**.
- **Strefy DNS, Poczta i FTP**: rekordy DNS w **Bind9**, skrzynki w **Postfix** oraz konta **FTP** przypisane do konkretnej domeny.
- **Kontenery, Pliki, Logi i System**: zarządzanie **Docker / Docker Compose**, menedżer plików, podgląd logów, kopie zapasowe `.tar.gz`, **Cron** i **UFW**.
- **Usługi**: osobna zakładka do uruchamiania, zatrzymywania, restartu i autostartu usług `systemd` (nginx, bazy danych, postfix, bind9, docker, ssh, cron, ufw) z ich rzeczywistym statusem.

## Szybka autoinstalacja (1 linia, z dowolnego miejsca)
Uruchom na swoim serwerze Ubuntu / Debian jako `root` (lub z `sudo`):

```bash
curl -sSL https://raw.githubusercontent.com/janusz9420/VPSpanel/main/install.sh | sudo bash
```

Po zakończeniu skrypt automatycznie pobierze repozytorium do `/opt/vps-panel`, wygeneruje certyfikat SSL, uruchomi usługę `vps-panel` w `systemd` i wyświetli adres `https://<IP-TWOJEGO-SERWERA>:8080`.

## Logowanie i konta użytkowników
Panel wymaga zalogowania (strona `/login`). Instalator tworzy konto **admin** z losowym hasłem i wypisuje je na końcu instalacji. Hasło startowe jest też w pliku dostępnym tylko dla roota:

```bash
sudo cat /etc/vps-panel/credentials
```

Po zalogowaniu zmień hasło przyciskiem **Zmień hasło** w lewym dolnym rogu. Plik `credentials` służy tylko do pierwszego uruchomienia — później konta są w `/etc/vps-panel/users.json` (hasła jako hashe PBKDF2).

W zakładce **Użytkownicy** administrator może:
- dodawać konta **administratorów** (pełny dostęp),
- dodawać konta **użytkowników** i przypisywać im domeny. Użytkownik widzi tylko swoje domeny i może nimi zarządzać: SSL, DNS, poczta, FTP, instalacja aplikacji. Może też tworzyć bazy danych i konta FTP, których nazwa zaczyna się od `jegologin_`. Nie ma dostępu do usług, firewalla, plików serwera, kontenerów, kopii ani aktualizacji.

Po 10 nieudanych próbach logowania adres IP jest blokowany na 5 minut.

> Zapomniane hasło admina: usuń `/etc/vps-panel/users.json`, wpisz nowe hasło do `/etc/vps-panel/credentials` (`admin:noweHaslo`) i zrób `sudo systemctl restart vps-panel` (uwaga: to usuwa też pozostałe konta).

## Aktualizacja panelu (Auto-Update)
Po instalacji każdą nową wersję z GitHuba możesz wgrać **bezpośrednio z poziomu panelu**:
1. Wejdź w **Ustawienia**.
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
