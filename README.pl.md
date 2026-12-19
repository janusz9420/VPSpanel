# VPS Panel — zarządzanie serwerem

🇬🇧 [English](README.md) | 🇵🇱 **Polski**

Lekki panel do zarządzania serwerem Linux (Ubuntu / Debian) oparty o **FastAPI**. Jeden panel na serwer: strony klientów, bazy danych, poczta, FTP, kopie zapasowe, firewall i monitoring w jednym miejscu.

## Funkcje
- **Strony i domeny**: osobne konto hostingowe dla każdej domeny, automatyczna konfiguracja (WordPress, Joomla, Laravel, Next.js, Node.js, PHP, HTML) i darmowy **SSL (Let's Encrypt)**.
- **Szybka strona dla klienta**: domena, konto w panelu, baza, FTP i aplikacja w jednym kroku; dane dostępowe idą tylko e-mailem do klienta.
- **Aplikacje dla stron** jednym kliknięciem: WordPress, WooCommerce, PrestaShop, OpenCart, Magento, Joomla, Moodle, Nextcloud, MediaWiki, Matomo oraz automatyzacje **n8n**.
- **Instalator komponentów**: MySQL / MariaDB, PostgreSQL, MongoDB, Redis, Memcached, OpenSearch, Adminer, Node.js + PM2, PHP, Composer, Python, Git, Docker + Compose, serwer FTP, Fail2ban, Certbot.
- **Bazy danych, DNS, poczta, FTP**: bazy MySQL/MariaDB/PostgreSQL, strefy DNS w **Bind9**, skrzynki w **Postfix**, konta **FTP** zamknięte w folderze strony.
- **Menedżer plików**: przeglądanie, edycja, wgrywanie, pobieranie, zmiana nazwy i usuwanie, z ochroną folderów systemowych.
- **Kontenery, logi, system**: **Docker / Docker Compose**, przeglądarka logów i statystyki ataków, kopie zapasowe według harmonogramu, **Cron**, **UFW**, usługi `systemd`.
- **Przegląd serwera**: CPU, RAM, dysk oraz liczniki stron, użytkowników, baz danych, skrzynek, kont FTP, aplikacji i kopii zapasowych.
- **System operacyjny**: wersja Linuksa i jądra, do kiedy jest wspierana, oczekujące aktualizacje (z zaznaczeniem poprawek bezpieczeństwa), instalacja jednym kliknięciem, przycisk restartu, gdy system go wymaga, oraz automatyczne aktualizacje systemu (unattended-upgrades: tylko bezpieczeństwo albo wszystkie, opcjonalny restart o wybranej godzinie).
- **Polski i angielski**: przycisk PL / EN na górnym pasku przełącza język panelu; każde konto pamięta swój wybór. E-maile do klientów są w języku ich szablonów.

## Szybka instalacja (jedna linia)
Uruchom na serwerze Ubuntu / Debian jako `root` (lub z `sudo`):

```bash
curl -sSL https://raw.githubusercontent.com/janusz9420/VPSpanel/main/install.sh | sudo bash
```

Skrypt pobierze repozytorium do `/opt/vps-panel`, wygeneruje certyfikat SSL, uruchomi usługę `vps-panel` w `systemd` i pokaże adres `https://<IP-SERWERA>:8080`.

## Logowanie i konta użytkowników
Panel wymaga zalogowania (strona `/login`). Instalator **pyta o hasło administratora** (login `admin`). Hasło nie jest wyświetlane ani zapisywane jawnym tekstem — w `/etc/vps-panel/users.json` trafia tylko jego hash (PBKDF2).

Ustawienie lub reset hasła z konsoli serwera:

```bash
sudo vps-panel-passwd admin
```

W zakładce **Użytkownicy** administrator może:
- dodawać konta **administratorów** (pełny dostęp) i **użytkowników** z przypisanymi domenami i adresem e-mail,
- widzieć, kto ma jaki dostęp, kiedy i skąd ostatnio się logował,
- przeglądać **historię logowań** (udane i nieudane próby, IP, przeglądarka).

Użytkownik widzi tylko swoje domeny: SSL, DNS, poczta, FTP, zajętość miejsca, instalacja aplikacji. Może tworzyć bazy danych i konta FTP, których nazwa zaczyna się od `jegologin_`.

Hasło nadane przez administratora trzeba **zmienić przy pierwszym logowaniu**. Po 10 nieudanych próbach logowania adres IP jest blokowany na 5 minut.

## Szybka strona dla klienta
**Strony i Domeny → ⚡ Szybka strona dla klienta**: podajesz domenę i e-mail klienta, wybierasz aplikację i bazę (MySQL/MariaDB, PostgreSQL albo brak), suwakami ustawiasz miejsce na pliki i na bazę. Panel tworzy domenę z SSL, konto klienta w panelu (z wymuszoną zmianą hasła), bazę, konto FTP i instaluje aplikację. Dane dostępowe wysyła **tylko e-mailem do klienta** — administrator nie widzi wygenerowanych haseł. Jeśli wysyłka się nie uda, można ją ponowić (dane czekają w pamięci panelu do jego restartu).

**Limity są miękkie**: panel co 10 minut mierzy zajętość. Przy 90% wysyła ostrzeżenie (do klienta i na adresy alarmów), po przekroczeniu limitu plików blokuje wgrywanie przez FTP, a po zwolnieniu miejsca odblokowuje. Przekroczenie limitu bazy daje tylko ostrzeżenie. Limity zmienisz w domenie: **Przegląd i aplikacje → Zmień limity**.

### Klient bez własnej domeny
W **Ustawieniach → Domena serwera** wpisz domenę lub subdomenę, którą masz (np. `klienci.mojafirma.pl`), a w jej DNS dodaj jeden rekord **A**: `*.klienci.mojafirma.pl` → IP serwera. Przycisk „Sprawdź DNS” potwierdzi, że rekord działa. Wtedy w kreatorze można wybrać „Bez domeny — adres na naszym serwerze”, a panel zaproponuje adres w rodzaju `anna-nowak.klienci.mojafirma.pl`. Każdy taki adres dostaje własny certyfikat SSL.

### Wysyłka e-maili
**Ustawienia → Wysyłka e-maili**: jeden serwer SMTP dla całego panelu (dane klientów, limity, alarmy) i edytor szablonów wiadomości z podglądem oraz wysyłką przykładu.

## Aplikacje dla stron
W domenie, w zakładce **Przegląd i aplikacje**, widać zajęte miejsce (pliki, bazy danych, poczta) i można jednym kliknięciem zainstalować aplikację. Folder strony musi być pusty. Panel sam doinstaluje PHP z rozszerzeniami i MariaDB, utworzy bazę z losowym hasłem, pobierze najnowszą wersję i ustawi właściciela plików `www-data`. Dane bazy i konta administratora widać w karcie aplikacji (hasło pod przyciskiem „Pokaż”; przy stronach klientów hasła zna tylko klient).

| Aplikacja | Do czego | Uwagi |
|---|---|---|
| WordPress, WooCommerce | strona / blog / sklep | polska wersja, `wp-config.php` ustawiany automatycznie |
| PrestaShop, OpenCart | sklep | kończy się kreatorem w przeglądarce |
| Magento | duży sklep | min. 4 GB RAM; panel doinstaluje OpenSearch i Composer, instaluje po polsku z PLN; kod z Mage-OS (Magento Open Source bez kluczy Adobe) |
| Joomla | strona / CMS | kreator w przeglądarce |
| Moodle | platforma kursów | gotowe konto administratora; pliki kursów w `moodledata-<domena>` poza stroną |
| Nextcloud | chmura na pliki | gotowe konto administratora; pliki w `nextcloud-data-<domena>` poza stroną |
| MediaWiki | baza wiedzy | po polsku, gotowe konto administratora |
| Matomo | statystyki odwiedzin | kreator w przeglądarce, potem kod śledzący na stronę |
| n8n | automatyzacje (jak Zapier / Make) | działa w Dockerze (panel go doinstaluje), tylko lokalnie za nginx z SSL; bez bazy MySQL; konto właściciela zakładasz przy pierwszym wejściu — zrób to od razu |

Foldery z danymi (Moodle, Nextcloud, n8n w `/opt/stacks/n8n-<domena>`) wliczają się do limitu dysku strony.

Docker instaluje się na całym serwerze (raz), a aplikacje w kontenerach — jak n8n — są przypinane do konkretnej domeny przez nginx. Porty kontenerów są otwarte tylko lokalnie, bo Docker omija reguły UFW.

## Menedżer plików
Zakładka **Pliki** (tylko administrator): przeglądanie folderów, edycja plików tekstowych do 2 MB (Ctrl+S zapisuje), tworzenie plików i folderów, zmiana nazwy, usuwanie, wgrywanie (do 512 MB) i pobieranie. Foldery systemowe, pliki panelu i dane baz są chronione przed usunięciem. Nowe pliki dostają właściciela folderu, w którym powstają.

## Logi, statystyki i powiadomienia o atakach
Zakładka **Logi i Monitoring**:
- **Statystyki** (1 h / 24 h / 7 dni / 30 dni): ruch na stronach, kody HTTP, najaktywniejsze IP, błędy 404, próby skanowania (wp-login, .env, phpmyadmin…), ataki na SSH, blokady firewalla, nieudane logowania do panelu.
- **Przeglądarka logów**: nginx, PHP-FPM, Certbot, SSH/sudo, UFW, Fail2ban, logowania do panelu, syslog, jądro, usługa panelu, MySQL, PostgreSQL, poczta, Docker — z wyszukiwaniem, filtrem błędów i podglądem na żywo.
- **Powiadomienia o atakach**: e-mail po przekroczeniu progów (np. 5 nieudanych logowań do panelu w 15 min).

> Statystyki zapory wymagają włączonego logowania UFW: `sudo ufw logging on`.

## Firewall
Zakładka **Firewall** pokazuje reguły UFW i otwarte porty jako tabele z akcjami: dodawanie i usuwanie reguł, otwieranie i blokowanie portów, blokowanie adresów IP (także jednym kliknięciem ze statystyk ataków), włączanie zapory. Panel nie pozwala odciąć sobie dostępu: porty 22 (SSH) i 8080 (panel) są chronione, a przy włączaniu zapory otwierane automatycznie.

## Automatyczne kopie zapasowe
Zakładka **Kopie zapasowe**: harmonogramy (co godzinę / codziennie / co tydzień / co miesiąc) z wybranymi folderami i opcjonalnie wszystkimi bazami MySQL/MariaDB i PostgreSQL. Panel trzyma tylko N ostatnich kopii, pozwala uruchomić kopię od ręki, pobrać i usunąć archiwum. Archiwa: `/var/backups/linux-panel/`. Harmonogram działa, gdy działa usługa panelu.

## Aktualizacja panelu
Panel aktualizuje się sam co noc (domyślnie o 4:00): sprawdza GitHuba i jeśli jest nowa wersja, instaluje ją i się restartuje. Jeśli nowa wersja się nie uruchomi, wraca do poprzedniej i nie próbuje tej wersji ponownie, dopóki nie pojawi się nowsza. Wyłączysz to albo zmienisz godzinę w **Ustawienia → Wersje oprogramowania i aktualizacje**; **Sprawdź i zaktualizuj teraz** robi to od razu.

Ręcznie: w **Ustawieniach** kliknij **Aktualizuj panel z GitHuba** — panel pobierze najnowszy kod, doinstaluje zależności i zrestartuje usługę `vps-panel`. Można też z terminala:

```bash
curl -sSL https://raw.githubusercontent.com/janusz9420/VPSpanel/main/install.sh | sudo bash
```

## Otwarcie portu panelu w zaporze
Jeśli port `8080` jest zablokowany:

```bash
sudo ufw allow 8080/tcp && sudo ufw reload
```
