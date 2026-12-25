# VPS Panel — zarządzanie serwerem

🇬🇧 [English](README.md) | 🇵🇱 **Polski**

Lekki panel do zarządzania serwerem Linux (Ubuntu / Debian) oparty o **FastAPI**. Jeden panel na serwer: strony klientów, bazy danych, poczta, SFTP, kopie zapasowe, firewall i monitoring w jednym miejscu. Interfejs po polsku i angielsku.

## Funkcje
- **Strony i domeny**: osobne konto hostingowe dla każdej domeny, automatyczna konfiguracja (WordPress, Joomla, Laravel, Next.js, Node.js, PHP, HTML) i darmowy **SSL (Let's Encrypt)**.
- **Szybka strona dla klienta**: domena, konto w panelu, baza, konto SFTP i aplikacja w jednym kroku; dane dostępowe idą tylko e-mailem do klienta, w czytelnej graficznej wiadomości z logo panelu.
- **Aplikacje dla stron** jednym kliknięciem: WordPress, WooCommerce, PrestaShop, OpenCart, Joomla, Moodle, Nextcloud, MediaWiki, Matomo oraz automatyzacje **n8n**; aplikację można też usunąć ze strony jednym przyciskiem.
- **Instalator komponentów**: MySQL / MariaDB, PostgreSQL, MongoDB, Redis, Memcached, Adminer, Node.js + PM2, PHP, Composer, Python, Git, Docker + Compose, serwer FTP (opcjonalny), Fail2ban, Certbot. Każdy komponent można **naprawić** albo **usunąć** z panelu.
- **Bazy danych, DNS, poczta, pliki**: bazy MySQL/MariaDB/PostgreSQL (z przyciskiem do **Adminera**), strefy DNS w **Bind9**, skrzynki w **Postfix**, konta **SFTP** zamknięte w folderze strony.
- **Menedżer plików**: przeglądanie, edycja, wgrywanie, pobieranie (także wielu plików i folderów naraz jako ZIP), przenoszenie, zmiana nazwy i usuwanie, z ochroną folderów systemowych.
- **Kontenery, logi, system**: **Docker / Docker Compose**, przeglądarka logów i statystyki ataków, kopie zapasowe według harmonogramu, **Cron**, **UFW**, usługi `systemd`.
- **Przegląd serwera**: CPU, RAM, dysk oraz liczniki stron, użytkowników, baz danych, skrzynek, kont SFTP, aplikacji i kopii zapasowych.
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

Użytkownik widzi tylko swoje domeny: SSL, DNS, poczta, pliki, SFTP, zajętość miejsca, instalacja aplikacji, Adminer. Może tworzyć bazy danych i konta SFTP, których nazwa zaczyna się od `jegologin_`.

Hasło nadane przez administratora trzeba **zmienić przy pierwszym logowaniu**. Po 10 nieudanych próbach logowania adres IP jest blokowany na 5 minut.

## Szybka strona dla klienta
**Strony i Domeny → ⚡ Szybka strona dla klienta**: podajesz domenę i e-mail klienta, wybierasz aplikację i bazę (MySQL/MariaDB, PostgreSQL albo brak), ustawiasz miejsce na pliki i na bazę (suwakiem albo wpisując dokładną wartość w MB lub GB). Panel tworzy domenę z SSL, konto klienta w panelu (z losowym loginem, np. `k7m2xq`, i wymuszoną zmianą hasła), bazę, konto SFTP i instaluje aplikację. Dane dostępowe wysyła **tylko e-mailem do klienta** — administrator nie widzi wygenerowanych haseł. Jeśli wysyłka się nie uda, można ją ponowić (dane czekają w pamięci panelu do jego restartu).

**Limity są miękkie**: panel co 10 minut mierzy zajętość. Przy 90% wysyła ostrzeżenie (do klienta i na adresy alarmów), po przekroczeniu limitu plików blokuje wgrywanie (SFTP przechodzi w tryb tylko do odczytu, FTP też), a po zwolnieniu miejsca odblokowuje. Przekroczenie limitu bazy daje tylko ostrzeżenie. Limity zmienisz w domenie: **Przegląd i aplikacje → Zmień limity**.

### Klient bez własnej domeny
W **Ustawieniach → Domena serwera** wpisz domenę lub subdomenę, którą masz (np. `klienci.mojafirma.pl`), a w jej DNS dodaj jeden rekord **A**: `*.klienci.mojafirma.pl` → IP serwera. W OVH i u większości dostawców to rekord typu A z subdomeną `*` (albo `*.klienci`). Przycisk „Sprawdź DNS” potwierdzi, że rekord działa. Wtedy w kreatorze można wybrać „Bez domeny — adres na naszym serwerze”, a panel nada losowy adres w rodzaju `k7m2xq.klienci.mojafirma.pl`. Każdy taki adres dostaje własny certyfikat SSL.

### Wysyłka e-maili
**Ustawienia → Wysyłka e-maili**: jeden serwer SMTP dla całego panelu (dane klientów, limity, alarmy). Z listy **Dostawca poczty** wybierasz OVH, Gmail, Microsoft 365, Zoho albo „Ten serwer” — serwer, port i szyfrowanie wpisują się same, zostaje login i hasło. Gdy wysyłka się nie uda, panel mówi, co jest najpewniej źle (login, port, szyfrowanie, połączenie).

Edytor szablonów ma podgląd graficzny i tekstowy oraz wysyłkę przykładu. Klient dostaje wiadomość graficzną (karty z danymi, logo panelu) i tekstową w zapasie; obie powstają z tego samego szablonu: linia WIELKIMI LITERAMI zaczyna sekcję, „Etykieta: wartość” to wiersz, a wiersze z „—” są pomijane.

**Serwer w domu albo u operatora, który blokuje port 25**: maile wysłane prosto z serwera nie dojdą. Zostaw w panelu „Ten serwer”, a Postfixowi każ oddawać pocztę przez skrzynkę u dostawcy (np. OVH) na porcie 587 z szyfrowaniem:

```bash
sudo apt install -y libsasl2-modules
echo '[smtp.mail.ovh.net]:587 kontakt@twojadomena.pl:HASLO' | sudo tee /etc/postfix/sasl_passwd >/dev/null
sudo chmod 600 /etc/postfix/sasl_passwd && sudo postmap /etc/postfix/sasl_passwd
sudo postconf -e 'relayhost = [smtp.mail.ovh.net]:587' 'smtp_sasl_auth_enable = yes' \
  'smtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd' 'smtp_sasl_security_options = noanonymous' \
  'smtp_tls_security_level = encrypt' 'inet_protocols = ipv4'
sudo systemctl restart postfix
```

Jako nadawcę w panelu wpisz adres tej skrzynki — dostawca odrzuca innych nadawców.

## Wgrywanie plików (SFTP)
Każde konto z zakładki **Konta SFTP** w domenie loguje się przez **SFTP** (port 22, np. w FileZilli: protokół SFTP) i widzi tylko folder swojej strony — nie widzi innych stron ani reszty serwera. Logowanie hasłem działa tylko dla tych kont; root i administratorzy dalej wchodzą przez SSH tak jak wcześniej. Zwykłe FTP (port 21) działa tylko, jeśli w Instalatorze zainstalujesz serwer FTP.

**Generowanie kont:** w formularzu nowego konta SFTP i nowej bazy przycisk „Wygeneruj login i hasło” wypełnia dane. Po utworzeniu panel pokazuje je w oknie z kopiowaniem i na życzenie wysyła e-mailem: administrator wybiera adres (domyślnie właściciela strony), klient wysyła tylko na adres swojego konta. Hasło nie jest zapisywane w panelu, więc po zamknięciu okna nie da się go podejrzeć. Treść wiadomości zmienisz w szablonach poczty w Ustawieniach.

## Usuwanie domeny
**Usuń** przy domenie (po potwierdzeniu i wpisaniu nazwy domeny) kasuje wszystko, co z nią związane: pliki strony z jej użytkownikiem systemowym, aplikację z kontenerem i danymi, bazę danych, konta SFTP, certyfikat SSL, skrzynki pocztowe `@domena` i strefę DNS na serwerze. Kopie zapasowe i konto klienta w panelu zostają. Panel kasuje tylko foldery nazwane od domeny i nigdy folderów systemowych.

## Aplikacje dla stron
W domenie, w zakładce **Przegląd i aplikacje**, widać zajęte miejsce (pliki, bazy danych, poczta) i można jednym kliknięciem zainstalować aplikację. Folder strony musi być pusty. Panel sam doinstaluje PHP z rozszerzeniami i MariaDB, utworzy bazę z losowym hasłem, pobierze najnowszą wersję i ustawi właściciela plików `www-data`. Dane bazy i konta administratora widać w karcie aplikacji (hasło pod przyciskiem „Pokaż”; przy stronach klientów hasła zna tylko klient).

| Aplikacja | Do czego | Uwagi |
|---|---|---|
| WordPress, WooCommerce | strona / blog / sklep | polska wersja, `wp-config.php` ustawiany automatycznie |
| PrestaShop, OpenCart | sklep | kończy się kreatorem w przeglądarce |
| Joomla | strona / CMS | kreator w przeglądarce |
| Moodle | platforma kursów | gotowe konto administratora; pliki kursów w `moodledata-<domena>` poza stroną |
| Nextcloud | chmura na pliki | gotowe konto administratora; pliki w `nextcloud-data-<domena>` poza stroną |
| MediaWiki | baza wiedzy | po polsku, gotowe konto administratora |
| Matomo | statystyki odwiedzin | kreator w przeglądarce, potem kod śledzący na stronę |
| n8n | automatyzacje (jak Zapier / Make) | działa w Dockerze (panel go doinstaluje), tylko lokalnie za nginx z SSL; bez bazy MySQL; konto właściciela zakładasz przy pierwszym wejściu — zrób to od razu |

Foldery z danymi (Moodle, Nextcloud, n8n w `/opt/stacks/n8n-<domena>`) wliczają się do limitu dysku strony.

Docker instaluje się na całym serwerze (raz), a aplikacje w kontenerach — jak n8n — są przypinane do konkretnej domeny przez nginx. Porty kontenerów są otwarte tylko lokalnie, bo Docker omija reguły UFW.

## Menedżer plików
Zakładka **Pliki** (tylko administrator): przeglądanie folderów, edycja plików tekstowych do 2 MB (Ctrl+S zapisuje), tworzenie plików i folderów, zmiana nazwy, usuwanie, wgrywanie (do 512 MB) i pobieranie. Foldery systemowe, pliki panelu i dane baz są chronione przed usunięciem. Nowe pliki dostają właściciela folderu, w którym powstają. „Wgraj folder” wysyła cały folder z podfolderami; pliki i foldery z komputera można też upuścić na listę, a elementy listy przeciągać na foldery i na ścieżkę u góry (przytrzymanie nad folderem go otwiera).

**Pliki jednej strony** (Strony i Domeny → strona → **Pliki**): ten sam menedżer dla klienta, zamknięty w folderze jego strony — wgrywanie, edycja, przenoszenie, usuwanie i pobieranie jako ZIP. Dowiązania symboliczne nie są otwierane, więc nie da się przez nie wyjść poza stronę. Obowiązuje limit miejsca strony.

**Zaznaczanie wielu plików:** pola wyboru przy plikach i folderach (oraz „zaznacz wszystko”) pokazują pasek z akcjami: **Pobierz jako ZIP** (archiwum jest pakowane w locie, bez pliku tymczasowego na serwerze; dowiązania symboliczne są pomijane), **Przenieś do…** (wybór folderu docelowego; pliki, które już tam są, nie są nadpisywane, a folder nie trafi do samego siebie) i **Usuń zaznaczone**. Foldery systemowe i pliki panelu są chronione tak jak przy pojedynczych plikach.

## Logi, statystyki i powiadomienia o atakach
Zakładka **Logi i Monitoring**:
- **Statystyki** (1 h / 24 h / 7 dni / 30 dni): ruch na stronach, kody HTTP, najaktywniejsze IP, błędy 404, próby skanowania (wp-login, .env, phpmyadmin…), ataki na SSH, blokady firewalla, nieudane logowania do panelu.
- **Przeglądarka logów**: nginx, PHP-FPM, Certbot, SSH/sudo, UFW, Fail2ban, logowania do panelu, syslog, jądro, usługa panelu, MySQL, PostgreSQL, poczta, Docker — z wyszukiwaniem, filtrem błędów i podglądem na żywo.
- **Powiadomienia o atakach**: e-mail po przekroczeniu progów (np. 5 nieudanych logowań do panelu w 15 min).

> Statystyki zapory wymagają włączonego logowania UFW: `sudo ufw logging on`.

**Wyczyść statystyki** (Logi i Monitoring → Statystyki): liczenie zaczyna się od zera od chwili kliknięcia, żeby było widać, kto atakuje teraz. Logi na serwerze zostają, a „Pokaż pełny okres” wraca do całego zakresu. Alerty e-mail działają dalej normalnie.

**Bazy danych a strony:** tworząc bazę w zakładce „Bazy danych”, wybierasz stronę, do której należy (domyślnie otwartą). Usunięcie strony usuwa wtedy także jej bazy MySQL/MariaDB/PostgreSQL. **Pozostałości po usuniętych stronach:** jeśli na serwerze zostały konta SFTP, foldery, wpisy aplikacji albo bazy po stronach, których nie ma już w panelu (np. usuniętych starszą wersją), zakładka stron pokazuje je w żółtej ramce z przyciskiem „Usuń wszystko”.

**Automatyczne wylogowanie:** po 15 minutach bez żadnej aktywności (kliknięcia, pisanie, przewijanie — we wszystkich otwartych kartach panelu) panel wylogowuje. Minutę wcześniej pokazuje ostrzeżenie z przyciskiem „Zostań zalogowany”. Pilnuje tego też serwer: automatyczne odświeżanie statystyk w tle nie przedłuża sesji.

**Hasła w MongoDB** (Bazy danych, karta „Hasła w MongoDB”): domyślnie MongoDB wpuszcza każdy program na serwerze bez hasła. „Zabezpiecz MongoDB” zakłada własne konto administratora panelu (hasło zna tylko serwer, w `/etc/vps-panel/mongo-admin.json`), włącza `authorization: enabled` w `/etc/mongod.conf` i uruchamia MongoDB ponownie — jeśli nie wstanie, przywraca poprzednie ustawienia. Karta pokazuje, które bazy nie mają własnego konta: aplikacja łącząca się z nimi bez hasła po zabezpieczeniu przestanie działać, więc najpierw daj jej konto („+ Utwórz bazę” z tą samą nazwą) i wpisz login w jej ustawieniach. „Wyłącz hasła” cofa zmianę. Jeśli hasła włączono ręcznie, „Podaj dane administratora” zapisuje istniejące konto, żeby przeglądarka MongoDB w panelu działała dalej. Hasła nigdy nie trafiają do linii poleceń.

## Klucze SSH
Logowanie kluczem zamiast hasła — dla administratora (konto root: Ustawienia → „Klucze SSH”) i dla każdego klienta do jego kont SFTP (Strony i Domeny → strona → konta SFTP → „Klucze SSH”). Można wkleić własny klucz publiczny (`.pub`) albo kliknąć „Wygeneruj i pobierz”: panel tworzy klucz ed25519 (opcjonalnie z hasłem), od razu dodaje jego publiczną część i daje do pobrania klucz prywatny — tylko raz, serwer go nie przechowuje. Okno podpowiada polecenie (`sftp -i plik login@domena`) i ustawienia FileZilli/WinSCP. Klucze kont SFTP leżą w `/etc/ssh/vps-panel-keys/` (poza folderami stron), roota w `/root/.ssh/authorized_keys`. „Wyłącz logowanie hasłem” jest dostępne dopiero, gdy konto ma klucz; panel nie pozwoli też usunąć ostatniego klucza, gdy hasło jest wyłączone. Klient widzi i zmienia tylko konta swoich stron.

**Logowanie hasłem przez SSH dla całego serwera** (Ustawienia → Logowanie do serwera kluczem SSH): przycisk „Wyłącz logowanie hasłem przez SSH” dodaje `/etc/ssh/sshd_config.d/01-vps-panel-password.conf` (`PasswordAuthentication no`) — root i zwykłe konta serwera logują się wtedy tylko kluczem, a konta SFTP z panelu działają dalej tak, jak im ustawiono (ich własny blok `Match`). Panel odmówi, jeśli root nie ma klucza, i pokaże konta serwera bez klucza, które straciłyby dostęp. Sprawdza też, czy SSH faktycznie przestał przyjmować hasła; jeśli nie, cofa zmianę.

**Klucz SSH dla nowych stron:** w kreatorze „Szybka strona dla klienta” opcja „Logowanie kluczem SSH zamiast hasła” (domyślnie włączona) generuje klucz ed25519 dla konta SFTP strony i wyłącza temu kontu logowanie hasłem. Klucz prywatny nie zostaje na serwerze i nie jest pokazywany administratorowi — trafia tylko do klienta, jako załącznik e-maila z danymi dostępu (`{{ftp_klucz}}`, `{{ftp_klucz_jak}}`). Jeśli hasła nie uda się wyłączyć, klient dostaje klucz, a hasło dalej działa.

**Port SSH/SFTP z internetu** (Ustawienia, karta kluczy SSH roota): jeśli w routerze port 22 jest zamknięty (mniej skanowania), a przekierowany jest inny, np. 2222 → 22 serwera, wpisz go tutaj. Panel użyje go w komendach w oknie kluczy (`ssh -p` / `sftp -P`), w podpowiedziach przy kontach SFTP i w e-mailu z danymi dostępu (`{{ftp_port}}`). Administrator dostaje też komendy z lokalnym adresem serwera — z domu łączysz się bezpośrednio, bez wychodzenia do internetu.

**Supabase** (Bazy danych → karta Supabase): panel instaluje oficjalny zestaw Supabase w Dockerze, ale **nie** z przykładowym plikiem `.env` — generuje własne hasło Postgresa, JWT secret, klucze `anon` i `service_role` (podpisane nowym sekretem) oraz hasło do Studio. Wszystkie porty kontenerów są wystawione tylko na `127.0.0.1` (Docker omija UFW, więc tak jest bezpiecznie), a zajęty port (np. 5432 lokalnego PostgreSQL) jest przesuwany. Z zewnątrz Supabase jest dostępny tylko pod domeną przez nginx z certyfikatem SSL. Instalację na przykładowych hasłach panel wykrywa i proponuje zainstalować od nowa (to usuwa jej dane).

**Supabase dla każdej strony** (Strony i Domeny → strona → **Bazy danych**): administrator albo klient strony instaluje jej własny, oddzielny Supabase pod adresem `supabase.<domena>` (potrzebny rekord DNS A). Ma osobną bazę, hasła, klucze i porty; dane można podejrzeć w panelu i dostać e-mailem. Hasła strony klienta widzi tylko on. Jeden Supabase zajmuje ok. 2–2,5 GB pamięci, więc panel nie zainstaluje kolejnego, gdy wolnych jest mniej niż 3 GB pamięci lub 8 GB dysku. Usunięcie strony usuwa też jej Supabase z danymi.

**Bazy strony:** ta sama zakładka pokazuje bazy przypisane do strony i pozwala wygenerować nowe hasło. „Zaloguj się do bazy” przy MySQL, MariaDB i PostgreSQL otwiera Adminera (port 8081) z wpisanym użytkownikiem i bazą. Przy tworzeniu bazy do wyboru są tylko silniki działające na serwerze.

**Hasło w Redisie** (Bazy danych → „Hasło w Redisie”): konto główne Redisa domyślnie nie ma hasła, więc każdy program na serwerze widzi dane wszystkich. „Zabezpiecz Redisa” generuje hasło i ustawia je bez restartu (`requirepass` w `/etc/redis/redis.conf`); jeśli nie da się go zapisać, zmiana jest cofana. Karta pokazuje, co jest teraz połączone i na jakim koncie, liczbę prób odrzuconych z powodu braku hasła oraz samo hasło (tylko administratorowi). Aplikacjom łączącym się bez hasła trzeba je potem wpisać. Konta klientów działają bez zmian. „Wyłącz hasło” cofa zmianę.

**Hasła baz poza listą procesów:** przy zakładaniu baz MySQL/MariaDB, PostgreSQL, Supabase i Redis polecenie z hasłem idzie na standardowe wejście, nie w linii poleceń. Konto Redis klienta widzi tylko klucze `login:*` i nie ma poleceń administracyjnych ani niebezpiecznych (`CONFIG`, `FLUSHALL`…).

**Filtr krajów** (Firewall → Filtr krajów): wpuszcza na serwer tylko adresy z zaznaczonych krajów (domyślnie tylko Polska), sieć lokalną i wyjątki; reszta świata jest odrzucana przed SSH, panelem i stronami. Listy adresów pochodzą z publicznych statystyk rejestrów (RIPE NCC, w razie potrzeby ARIN/APNIC/LACNIC/AFRINIC), trafiają do ipsetów `vps-geo4`/`vps-geo6` i są odświeżane co tydzień bez przerwy w działaniu. Reguły to oznaczony blok w `/etc/ufw/before.rules` i `before6.rules` (łańcuch `vps-panel-geo`); usługa `vps-panel-geo.service` wczytuje listy przy starcie przed UFW. Odpowiedzi na połączenia wychodzące serwera (aktualizacje, poczta, DNS) przechodzą normalnie. Domyślnie port 80 zostaje otwarty dla świata, bo Let's Encrypt sprawdza domenę z serwerów za granicą. Panel nie włączy filtra, jeśli Twój obecny adres zostałby odcięty (chyba że dodasz go do wyjątków), a karta pokazuje liczbę odrzuconych pakietów. Porty kontenerów Dockera wystawione bezpośrednio omijają UFW, więc i ten filtr.

**Limit łącza** (Firewall → Limit łącza): limit wysyłania i pobierania w Mbit/s dla całego serwera, żeby nie zapychał domowego internetu. Działa przez `tc` (HTB + fq_codel) na interfejsie trasy domyślnej; pobieranie jest kształtowane na urządzeniu `ifb-vpspanel`. Ruch do i z sieci lokalnej (10/8, 172.16/12, 192.168/16, fe80::/10, fc00::/7) nie jest ograniczany. Usługa `vps-panel-bandwidth.service` przywraca limit po restarcie. Karta pokazuje też bieżącą prędkość (licząc razem z ruchem lokalnym).

## Firewall
**Skaner bezpieczeństwa** (na górze zakładki): „Skanuj teraz” w kilkanaście sekund sprawdza najczęstsze luki — oczekujące poprawki bezpieczeństwa i automatyczne aktualizacje, wymagany restart, logowanie do SSH (root, hasła), zaporę, bazy danych i usługi wewnętrzne wystawione do internetu (także porty Dockera, które omijają UFW), Fail2ban, konta z prawami roota i bez hasła, certyfikaty SSL, pliki `.env`/`.git`/zrzuty baz w folderach stron, pliki z uprawnieniami 777 i ustawienia nginx/PHP zdradzające wersje lub błędy. Wyniki są podzielone na „Krytyczne”, „Do poprawy” i „W porządku”, każdy z opisem, jak naprawić. Skaner niczego nie zmienia. „Pełny audyt (Lynis)” instaluje przy pierwszym użyciu Lynis i uruchamia ponad 200 testów w tle (kilka minut); pokazuje wskaźnik utwardzenia 0–100, ostrzeżenia i sugestie (po angielsku).

**Automatyczne blokowanie skanerów** (na górze zakładki): po włączeniu panel instaluje Fail2ban (jeśli go nie ma) i sam blokuje adresy, które szukają na stronach plików z hasłami i dziur (`.env`, `.git`, phpMyAdmin…) — 3 próby w 10 minut to blokada na dobę — albo zbierają bardzo dużo błędów 404 (40 w 5 minut to blokada na godzinę). Lista zablokowanych z przyciskiem „Odblokuj”. Adresy, z których administratorzy logują się do panelu, nie są blokowane, a w statystykach są oznaczone „to Ty” zamiast przycisku „Zablokuj”.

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

## Panel pod własną domeną (np. panel.mojafirma.pl)
Żeby nie wpisywać `https://IP:8080`, postaw nginx jako pośrednika z certyfikatem Let's Encrypt. W DNS dodaj rekord A `panel` → IP serwera, potem:

```bash
sudo tee /etc/nginx/sites-available/vps-panel-proxy >/dev/null <<'EOF'
server {
    listen 80;
    server_name panel.mojafirma.pl;
    location / {
        proxy_pass https://127.0.0.1:8080;
        access_log /var/log/nginx/vps-panel-proxy.log;  # ruch panelu osobno, nie w statystykach stron
        proxy_ssl_verify off;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        client_max_body_size 512m;
    }
}
EOF
sudo ln -sf /etc/nginx/sites-available/vps-panel-proxy /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx -d panel.mojafirma.pl
```

Serwer w domu za routerem: przekieruj na router porty 80 i 443 (strony i certyfikaty) oraz 22 (SFTP), jeśli klienci mają wgrywać pliki z zewnątrz.
