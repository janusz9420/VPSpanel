# VPS Panel — zarządzanie serwerem

Lekki panel zarządzania serwerem Linux (Ubuntu / Debian) oparty o **FastAPI**.

## Funkcje
- **Strony i Domeny**: izolowane konta hostingowe per domena, Full Autopilot (WordPress, Joomla, Laravel, Next.js, Node.js, PHP, HTML) oraz automatyczny **SSL (Let's Encrypt)**.
- **Bazy danych**: instalacja i zarządzanie **MySQL, MariaDB, PostgreSQL, Supabase (Self-Hosted), Redis, MongoDB**.
- **Strefy DNS, Poczta i FTP**: rekordy DNS w **Bind9**, skrzynki w **Postfix** oraz konta **FTP** przypisane do konkretnej domeny.
- **Instalator aplikacji**: jednym kliknięciem MySQL/MariaDB (pilnuje, by nie instalować obu), PostgreSQL, MongoDB 8, Redis, Memcached, Adminer (port 8081), Node.js 20 + PM2, PHP z rozszerzeniami, Composer, Python, Git, serwer FTP (vsftpd), Fail2ban, Certbot.
- **Kontenery, Pliki, Logi i System**: zarządzanie **Docker / Docker Compose**, menedżer plików, podgląd logów, kopie zapasowe `.tar.gz`, **Cron** i **UFW**.
- **Usługi**: osobna zakładka do uruchamiania, zatrzymywania, restartu i autostartu usług `systemd` (nginx, bazy danych, postfix, bind9, docker, ssh, cron, ufw) z ich rzeczywistym statusem.

## Szybka autoinstalacja (1 linia, z dowolnego miejsca)
Uruchom na swoim serwerze Ubuntu / Debian jako `root` (lub z `sudo`):

```bash
curl -sSL https://raw.githubusercontent.com/janusz9420/VPSpanel/main/install.sh | sudo bash
```

Po zakończeniu skrypt automatycznie pobierze repozytorium do `/opt/vps-panel`, wygeneruje certyfikat SSL, uruchomi usługę `vps-panel` w `systemd` i wyświetli adres `https://<IP-TWOJEGO-SERWERA>:8080`.

## Logowanie i konta użytkowników
Panel wymaga zalogowania (strona `/login`). Podczas instalacji instalator **pyta o hasło administratora** (login `admin`). Hasło nie jest wyświetlane ani zapisywane jawnym tekstem — w `/etc/vps-panel/users.json` trafia tylko jego hash (PBKDF2).

Ustawienie lub reset hasła z konsoli serwera (np. gdy zapomnisz hasła):

```bash
sudo vps-panel-passwd admin
```

W zakładce **Użytkownicy** administrator może:
- dodawać konta **administratorów** (pełny dostęp) i **użytkowników** z przypisanymi domenami oraz adresem e-mail,
- widzieć, kto ma jaki dostęp, kiedy i skąd ostatnio się logował,
- przeglądać **historię logowań** (udane i nieudane próby, IP, przeglądarka).

Użytkownik widzi tylko swoje domeny i może nimi zarządzać: SSL, DNS, poczta, FTP, instalacja aplikacji. Może też tworzyć bazy danych i konta FTP, których nazwa zaczyna się od `jegologin_`.

Hasło nadane przez administratora (nowe konto, reset) trzeba **zmienić przy pierwszym logowaniu**. Po 10 nieudanych próbach logowania adres IP jest blokowany na 5 minut.

## Logi, statystyki i powiadomienia o atakach
Zakładka **Logi i Monitoring**:
- **Statystyki** (1 h / 24 h / 7 dni / 30 dni): ruch na stronach, kody HTTP, najaktywniejsze IP, błędy 404, próby skanowania (wp-login, .env, phpmyadmin…), ataki na SSH, blokady firewalla, nieudane logowania do panelu.
- **Przeglądarka logów**: nginx, PHP-FPM, Certbot, SSH/sudo, UFW, Fail2ban, logowania do panelu, syslog, jądro, usługa panelu, MySQL, PostgreSQL, poczta, Docker — z wyszukiwaniem, filtrem błędów i podglądem na żywo.
- **Powiadomienia o atakach**: e-mail po przekroczeniu progów (np. 5 nieudanych logowań do panelu w 15 min). Działa przez lokalnego Postfixa albo dowolny serwer SMTP (np. Gmail z hasłem aplikacji). Przycisk „Wyślij testowy e-mail” sprawdza konfigurację.

> Statystyki zapory wymagają włączonego logowania UFW: `sudo ufw logging on`.

## Szybka strona dla klienta
**Strony i Domeny → ⚡ Szybka strona dla klienta**: podajesz domenę i e-mail klienta, wybierasz aplikację (WordPress, sklep, czyste PHP, pusta strona) i bazę (MySQL/MariaDB, PostgreSQL, brak), suwakami ustawiasz miejsce na pliki i na bazę. Panel tworzy domenę z SSL, konto klienta w panelu (z wymuszoną zmianą hasła), bazę, konto FTP i instaluje aplikację, a dane dostępowe wysyła **tylko e-mailem do klienta** — administrator nie widzi wygenerowanych haseł. Jeśli wysyłka się nie uda, można ją ponowić (dane czekają w pamięci panelu do jego restartu).

**Limity są miękkie**: panel co 10 minut mierzy zajętość. Przy 90% wysyła ostrzeżenie (do klienta i na adresy alarmów), po przekroczeniu limitu plików blokuje wgrywanie przez FTP, a po zwolnieniu miejsca odblokowuje. Przekroczenie limitu bazy daje tylko ostrzeżenie. Limity zmienisz w domenie: **Przegląd i aplikacje → Zmień limity**.

**Ustawienia → Wysyłka e-maili**: jeden serwer SMTP dla całego panelu (dane klientów, limity, alarmy) i edytor szablonów wiadomości z podglądem oraz wysyłką przykładu.


### Klient bez własnej domeny

W **Ustawieniach → Domena serwera** wpisz domenę lub subdomenę, którą masz (np. `klienci.mojafirma.pl`), a w jej DNS dodaj jeden rekord **A**: `*.klienci.mojafirma.pl` → IP serwera. Przycisk „Sprawdź DNS” potwierdzi, że rekord działa. Od tej chwili w kreatorze można wybrać „Bez domeny — adres na naszym serwerze”, a panel zaproponuje adres w rodzaju `anna-nowak.klienci.mojafirma.pl` (z e-maila klienta). Certyfikat SSL każdy taki adres dostaje osobno, jak zwykła domena.

## Aplikacje dla stron
W domenie, w zakładce **Przegląd i aplikacje**, widać zajęte miejsce (pliki strony, bazy danych, poczta) i można jednym kliknięciem zainstalować **WordPress (PL), WooCommerce, PrestaShop, OpenCart, Magento, Joomlę, Moodle (platforma kursów online), Nextcloud (chmura na pliki), MediaWiki (baza wiedzy) lub Matomo (statystyki odwiedzin)**. Nextcloud i MediaWiki instalują się w całości z gotowym kontem administratora (Nextcloud trzyma pliki użytkowników w osobnym folderze `nextcloud-data-<domena>`, wliczanym do limitu dysku); Matomo kończy się krótkim kreatorem w przeglądarce. Magento wymaga min. 4 GB RAM; panel sam doinstaluje OpenSearch i Composer, przeprowadzi instalację (po polsku, PLN), ustawi nginx na folder `pub/` i cron (Moodle: pliki kursów trzymane w osobnym folderze `moodledata-<domena>` poza stroną, wliczane do limitu dysku; cron co minutę), a login do panelu sklepu pokaże w karcie aplikacji. Kod pochodzi z Mage-OS — społecznościowej dystrybucji Magento Open Source, instalowanej bez kluczy Adobe. Panel sam: doinstaluje PHP z rozszerzeniami i MariaDB (jeśli ich brak), utworzy bazę i użytkownika z losowym hasłem, pobierze najnowszą wersję, wpisze konfigurację (WordPress), ustawi właściciela plików `www-data`. Dane bazy widać w karcie aplikacji (hasło ukryte, przycisk „Pokaż”). Działa też dla zwykłych użytkowników na ich domenach. Folder strony musi być pusty.

## Firewall
Zakładka **Firewall** pokazuje reguły UFW i otwarte porty jako tabele z akcjami: dodawanie i usuwanie reguł, otwieranie i blokowanie portów, blokowanie adresów IP (także jednym kliknięciem ze statystyk ataków), włączanie zapory. Panel nie pozwala odciąć sobie dostępu: porty 22 (SSH) i 8080 (panel) są chronione, a przy włączaniu zapory otwierane automatycznie.

## Automatyczne kopie zapasowe
Zakładka **Kopie zapasowe**: harmonogramy (co godzinę / codziennie / co tydzień / co miesiąc) z wybranymi folderami i opcjonalnie wszystkimi bazami MySQL/MariaDB i PostgreSQL. Panel trzyma tylko N ostatnich kopii, pozwala uruchomić kopię od ręki, pobrać i usunąć archiwum. Archiwa: `/var/backups/linux-panel/`. Harmonogram działa, gdy działa usługa panelu.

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
