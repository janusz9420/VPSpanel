# VPS Panel — server management

🇬🇧 **English** | 🇵🇱 [Polski](README.pl.md)

A lightweight management panel for Linux servers (Ubuntu / Debian), built on **FastAPI**. One panel per server: client websites, databases, mail, SFTP, backups, firewall and monitoring in one place. The interface is in Polish and English.

## Features
- **Websites and domains**: a separate hosting account for every domain, automatic setup (WordPress, Joomla, Laravel, Next.js, Node.js, PHP, HTML) and free **SSL (Let's Encrypt)**.
- **Quick site for a client**: domain, panel account, database, SFTP account and an app in one step; the login details go to the client by e-mail only, in a clear graphic message with the panel's logo.
- **One-click website apps**: WordPress, WooCommerce, PrestaShop, OpenCart, Joomla, Moodle, Nextcloud, MediaWiki, Matomo and **n8n** automations; an app can also be removed from a site with one button.
- **Component installer**: MySQL / MariaDB, PostgreSQL, MongoDB, Redis, Memcached, Adminer, Node.js + PM2, PHP, Composer, Python, Git, Docker + Compose, FTP server (optional), Fail2ban, Certbot. Every component can be **repaired** or **removed** from the panel.
- **Databases, DNS, mail, files**: MySQL/MariaDB/PostgreSQL databases (with a button to **Adminer**), DNS zones in **Bind9**, mailboxes in **Postfix**, **SFTP** accounts locked to the site's folder.
- **File manager**: browse, edit, upload, download (also several files and folders at once as a ZIP), move, rename and delete, with system folders protected.
- **Containers, logs, system**: **Docker / Docker Compose**, log viewer and attack statistics, scheduled backups, **Cron**, **UFW**, `systemd` services.
- **Server overview**: CPU, RAM, disk, plus counts of sites, users, databases, mailboxes, SFTP accounts, apps and backup schedules.
- **Operating system**: Linux version and kernel, how long it is supported, pending updates (security ones marked), one-click install, a restart button when the system needs one, and automatic system updates (unattended-upgrades: security only or all, optional restart at a set hour).
- **Polish and English**: the PL / EN button in the top bar switches the panel language; each account remembers its choice. E-mails to clients stay in the language of their templates.

## Quick install (one line)
Run on an Ubuntu / Debian server as `root` (or with `sudo`):

```bash
curl -sSL https://raw.githubusercontent.com/janusz9420/VPSpanel/main/install.sh | sudo bash
```

The script clones the repository to `/opt/vps-panel`, creates an SSL certificate, starts the `vps-panel` `systemd` service and prints the address `https://<SERVER-IP>:8080`.

## Login and user accounts
The panel requires a login (`/login`). The installer **asks for the administrator password** (login `admin`). The password is never shown or stored in plain text — only its hash (PBKDF2) goes to `/etc/vps-panel/users.json`.

Set or reset a password from the server console:

```bash
sudo vps-panel-passwd admin
```

In **Użytkownicy** (Users) an administrator can:
- add **administrator** accounts (full access) and **user** accounts with assigned domains and an e-mail address,
- see who has which access and when and from where they last logged in,
- browse the **login history** (successful and failed attempts, IP, browser).

A user sees only their own domains: SSL, DNS, mail, files, SFTP, disk usage, app installation, Adminer. They can create databases and SFTP accounts whose names start with `theirlogin_`.

A password set by an administrator must be **changed at first login**. After 10 failed login attempts the IP address is blocked for 5 minutes.

## Quick site for a client
**Strony i Domeny → ⚡ Szybka strona dla klienta**: enter the domain and the client's e-mail, pick an app and a database (MySQL/MariaDB, PostgreSQL or none), and set file and database space (with a slider or by typing the exact amount in MB or GB). The panel creates the domain with SSL, a client panel account (with a random login such as `k7m2xq` and a forced password change), the database and an SFTP account, and installs the app. Login details are sent **only to the client by e-mail** — the administrator never sees the generated passwords. If sending fails it can be retried (the details stay in the panel's memory until it restarts).

**Limits are soft**: every 10 minutes the panel measures usage. At 90% it sends a warning (to the client and the alert addresses); over the file limit it blocks uploads (SFTP becomes read-only, FTP too), and unblocks them once space is freed. Going over the database limit only sends a warning. Change limits in the domain: **Przegląd i aplikacje → Zmień limity**.

### Client without a domain
In **Ustawienia → Domena serwera** (Settings → Server domain) enter a domain or subdomain you own (e.g. `clients.mycompany.com`) and add one **A** record to its DNS: `*.clients.mycompany.com` → server IP. At OVH and most providers this is an A record with the subdomain `*` (or `*.clients`). The "Sprawdź DNS" button confirms the record works. The wizard then offers "Bez domeny" (no domain) and gives a random address like `k7m2xq.clients.mycompany.com`. Each such address gets its own SSL certificate.

### Outgoing e-mail
**Ustawienia → Wysyłka e-maili**: one SMTP server for the whole panel (client details, limits, alerts). Pick OVH, Gmail, Microsoft 365, Zoho or "this server" from the **mail provider** list — server, port and encryption fill in by themselves; only the login and password are left. When sending fails, the panel says what is most likely wrong (login, port, encryption, connection).

The template editor has a graphic and a text preview and sends a sample. Clients get a graphic message (cards with the details, the panel's logo) with a text version as a fallback; both come from the same template: a line in CAPITALS starts a section, "Label: value" is a row, and rows with "—" are left out.

**Server at home or with an ISP that blocks port 25**: mail sent straight from the server will not arrive. Keep "this server" in the panel and have Postfix hand mail to a mailbox at a provider (e.g. OVH) on port 587 with encryption:

```bash
sudo apt install -y libsasl2-modules
echo '[smtp.mail.ovh.net]:587 contact@yourdomain.com:PASSWORD' | sudo tee /etc/postfix/sasl_passwd >/dev/null
sudo chmod 600 /etc/postfix/sasl_passwd && sudo postmap /etc/postfix/sasl_passwd
sudo postconf -e 'relayhost = [smtp.mail.ovh.net]:587' 'smtp_sasl_auth_enable = yes' \
  'smtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd' 'smtp_sasl_security_options = noanonymous' \
  'smtp_tls_security_level = encrypt' 'inet_protocols = ipv4'
sudo systemctl restart postfix
```

Set the sender in the panel to that mailbox's address — the provider refuses other senders.

## Uploading files (SFTP)
Every account in a domain's **Konta SFTP** (SFTP accounts) tab logs in over **SFTP** (port 22, e.g. FileZilla with the SFTP protocol) and sees only its site's folder — not other sites or the rest of the server. Password login works only for these accounts; root and administrators keep using SSH as before. Plain FTP (port 21) works only if you install the FTP server in the installer.

**Generated accounts:** in the new SFTP account and new database forms, the "Generate login and password" button fills in the details. Once created, the panel shows them in a window with copy buttons and can e-mail them: an administrator picks the address (the site owner's by default), a client can only send them to their own account's address. The password is not stored in the panel, so it cannot be viewed after the window is closed. The message can be edited in the mail templates in Settings.

## Deleting a domain
**Usuń** (Delete) next to a domain (after confirming and typing the domain name) removes everything tied to it: the site files with its system user, the app with its container and data, the database, SFTP accounts, the SSL certificate, `@domain` mailboxes and the DNS zone on the server. Backups and the client's panel account stay. The panel deletes only folders named after the domain, never system folders.

## Website apps
In a domain, the **Przegląd i aplikacje** tab shows used space (files, databases, mail) and installs an app with one click. The site folder must be empty. The panel installs PHP with extensions and MariaDB if missing, creates a database with a random password, downloads the newest release and sets `www-data` as the file owner. Database and admin details are shown on the app card (password behind "Pokaż"; for client sites only the client knows the passwords).

| App | For | Notes |
|---|---|---|
| WordPress, WooCommerce | website / blog / shop | Polish edition, `wp-config.php` written automatically |
| PrestaShop, OpenCart | shop | finishes with a setup wizard in the browser |
| Joomla | website / CMS | setup wizard in the browser |
| Moodle | online courses | admin account ready; course files in `moodledata-<domain>` outside the web root |
| Nextcloud | file cloud | admin account ready; files in `nextcloud-data-<domain>` outside the web root |
| MediaWiki | knowledge base | Polish, admin account ready |
| Matomo | visitor statistics | setup wizard in the browser, then a tracking code for your sites |
| n8n | automations (like Zapier / Make) | runs in Docker (installed by the panel), local only behind nginx with SSL; no MySQL; you create the owner account on first visit — do it right away |

Data folders (Moodle, Nextcloud, n8n in `/opt/stacks/n8n-<domain>`) count towards the site's disk limit.

Docker is installed once for the whole server; container apps such as n8n are attached to a specific domain through nginx. Container ports listen on localhost only, because Docker bypasses UFW rules.

## File manager
The **Pliki** tab (administrators only): browse folders, edit text files up to 2 MB (Ctrl+S saves), create files and folders, rename, delete, upload (up to 512 MB) and download. System folders, the panel's own files and database data are protected from deletion. New files get the owner of the folder they are created in. "Upload folder" sends a whole folder with its subfolders; files and folders from your computer can also be dropped onto the list, and list items dragged onto folders and onto the path at the top (holding over a folder opens it).

**Files of one site** (Sites and Domains → site → **Files**): the same manager for the client, locked to their site's folder — upload, edit, move, delete and download as a ZIP. Symbolic links are not opened, so they cannot lead outside the site. The site's space limit applies.

**Selecting several files:** checkboxes next to files and folders (and "select all") show a bar of actions: **Download as ZIP** (the archive is packed on the fly, no temporary file on the server; symbolic links are skipped), **Move to…** (pick the target folder; files already there are not overwritten and a folder never goes into itself) and **Delete selected**. System folders and the panel's files are protected just as for single files.

## Logs, statistics and attack alerts
The **Logi i Monitoring** tab:
- **Statistics** (1 h / 24 h / 7 days / 30 days): site traffic, HTTP codes, most active IPs, 404 errors, scanning attempts (wp-login, .env, phpmyadmin…), SSH attacks, firewall blocks, failed panel logins.
- **Log viewer**: nginx, PHP-FPM, Certbot, SSH/sudo, UFW, Fail2ban, panel logins, syslog, kernel, panel service, MySQL, PostgreSQL, mail, Docker — with search, an error filter and live view.
- **Attack alerts**: an e-mail when thresholds are exceeded (e.g. 5 failed panel logins in 15 minutes).

> Firewall statistics need UFW logging turned on: `sudo ufw logging on`.

**Wyczyść statystyki** (clear statistics, Logs and Monitoring → Statistics): counting starts from zero at the moment of the click, so you see who is attacking now. The logs on the server stay, and "Pokaż pełny okres" goes back to the full range. E-mail alerts keep working as before.

**Databases and sites:** when creating a database in "Bazy danych" you pick the site it belongs to (the open one by default). Deleting the site then deletes its MySQL/MariaDB/PostgreSQL databases too. **Leftovers of deleted sites:** if SFTP accounts, folders, app records or databases of sites no longer in the panel are still on the server (e.g. deleted with an older version), the sites tab lists them in a yellow box with a "Usuń wszystko" (delete everything) button.

**Automatic logout:** after 15 minutes without any activity (clicks, typing, scrolling — in all open panel tabs) the panel logs out. A minute before, it shows a warning with a "Zostań zalogowany" (stay logged in) button. The server enforces it too: background refreshes of statistics do not extend the session.

**MongoDB passwords** (Databases, "Hasła w MongoDB" card): by default MongoDB lets every program on the server in without a password. "Zabezpiecz MongoDB" (secure) creates the panel's own admin account (only the server knows the password, in `/etc/vps-panel/mongo-admin.json`), sets `authorization: enabled` in `/etc/mongod.conf` and restarts MongoDB — if it does not come up, the previous settings are restored. The card shows which databases have no account of their own: an app connecting to them without a password stops working once secured, so give it an account first ("+ Utwórz bazę" with the same name) and put the login into its settings. "Wyłącz hasła" undoes it. If passwords were turned on by hand, "Podaj dane administratora" stores the existing admin so the panel's MongoDB browser keeps working. Passwords never appear on the command line.

## SSH keys
Log in with a key instead of a password — for the administrator (the root account: Settings → "Klucze SSH") and for each client on their own SFTP accounts (Sites and Domains → site → SFTP accounts → "Klucze SSH"). Paste your own public key (`.pub`) or click "Wygeneruj i pobierz" (generate and download): the panel creates an ed25519 key (optionally with a password), adds its public half right away and offers the private key for download — once only, the server does not keep it. The window shows the command (`sftp -i file login@domain`) and the FileZilla/WinSCP settings. SFTP account keys are kept in `/etc/ssh/vps-panel-keys/` (outside the site folders), root's in `/root/.ssh/authorized_keys`. "Wyłącz logowanie hasłem" (turn off password login) is available only once the account has a key, and the panel refuses to delete the last key while the password is off. A client sees and changes only the accounts of their own sites.

**SSH password login for the whole server** (Settings → Server login with an SSH key): the "Turn off SSH password login" button adds `/etc/ssh/sshd_config.d/01-vps-panel-password.conf` (`PasswordAuthentication no`) — root and ordinary server accounts then log in with a key only, while the panel's SFTP accounts keep working as set (their own `Match` block). The panel refuses if root has no key and lists server accounts without a key that would lose access. It also checks that SSH really stopped accepting passwords; if not, it reverts the change.

**SSH key for new sites:** in the "Quick site for a client" wizard, the option "SSH key login instead of a password" (on by default) generates an ed25519 key for the site's SFTP account and turns password login off for that account. The private key does not stay on the server and is not shown to the administrator — it goes only to the client, attached to the access-details e-mail (`{{ftp_klucz}}`, `{{ftp_klucz_jak}}`). If the password cannot be turned off, the client gets the key and the password keeps working.

**SSH/SFTP port from the internet** (Settings, root's SSH key card): if port 22 is closed on the router (less scanning) and another one is forwarded, e.g. 2222 → the server's 22, enter it here. The panel uses it in the key window commands (`ssh -p` / `sftp -P`), in the hints next to SFTP accounts and in the access-details e-mail (`{{ftp_port}}`). The administrator also gets commands with the server's local address — at home you connect directly, without going out to the internet.

**Supabase** (Databases → Supabase card): the panel installs the official Supabase Docker stack, but **not** with the example `.env` — it generates its own Postgres password, JWT secret, `anon` and `service_role` keys (signed with the new secret) and a Studio password. All container ports are published on `127.0.0.1` only (Docker bypasses UFW, so this is what keeps them private), and a taken port (e.g. 5432 of a local PostgreSQL) is moved. From outside, Supabase is reachable only on a domain through nginx with an SSL certificate. An installation on the example secrets is detected and the panel offers a reinstall (which deletes its data).

**Supabase for each site** (Sites and Domains → site → **Databases**): the administrator or the site's client installs its own, separate Supabase at `supabase.<domain>` (a DNS A record is needed). It has its own database, passwords, keys and ports; the details can be viewed in the panel and e-mailed. Only the client sees the passwords of their site. One Supabase takes about 2–2.5 GB of memory, so the panel refuses another one when less than 3 GB of memory or 8 GB of disk is free. Deleting the site also deletes its Supabase with the data.

**Databases of a site:** the same tab lists the databases of the site and can generate a new password. "Log in to the database" next to MySQL, MariaDB and PostgreSQL opens Adminer (port 8081) with the user and database filled in. Only engines running on the server can be chosen for a new database.

**Redis password** (Databases → "Hasło w Redisie" card): the main Redis account has no password by default, so every program on the server sees everyone's data. "Zabezpiecz Redisa" (secure) generates a password and sets it without a restart (`requirepass` in `/etc/redis/redis.conf`); if it cannot be saved, the change is undone. The card shows what is connected now and on which account, the number of attempts refused for lack of a password, and the password itself (administrator only). Apps that connect without a password need it entered afterwards. Client accounts work as before. "Wyłącz hasło" undoes it.

**Database passwords off the process list:** when creating MySQL/MariaDB, PostgreSQL, Supabase and Redis databases, the command with the password goes on standard input, not on the command line. A client's Redis account sees only `login:*` keys and has no admin or dangerous commands (`CONFIG`, `FLUSHALL`…).

**Country filter** (Firewall → Country filter): lets in only addresses from the selected countries (Poland only by default), the local network and exceptions; the rest of the world is dropped before SSH, the panel and the sites. Address lists come from the registries' public statistics (RIPE NCC, and ARIN/APNIC/LACNIC/AFRINIC when needed), go into the ipsets `vps-geo4`/`vps-geo6` and are refreshed weekly without a gap. The rules are a marked block in `/etc/ufw/before.rules` and `before6.rules` (chain `vps-panel-geo`); the `vps-panel-geo.service` unit loads the lists at boot before UFW. Replies to the server's own outgoing connections (updates, mail, DNS) pass normally. Port 80 stays open to the world by default, as Let's Encrypt checks the domain from servers abroad. The panel refuses to turn the filter on if your current address would be cut off (unless you add it as an exception), and the card shows how many packets were dropped. Docker container ports published directly bypass UFW, and so this filter too.

**Bandwidth limit** (Firewall → Bandwidth limit): an upload and download limit in Mbit/s for the whole server, so it does not clog the home internet. Done with `tc` (HTB + fq_codel) on the default route's interface; download is shaped on the `ifb-vpspanel` device. Traffic to and from the local network (10/8, 172.16/12, 192.168/16, fe80::/10, fc00::/7) is not limited. The `vps-panel-bandwidth.service` unit restores the limit after a reboot. The card also shows the current speed (local traffic included).

## Firewall
**Security scanner** (top of the tab): "Skanuj teraz" (scan now) checks the most common holes in a dozen or so seconds — pending security patches and automatic updates, a needed restart, SSH login (root, passwords), the firewall, databases and internal services exposed to the internet (including Docker ports, which bypass UFW), Fail2ban, accounts with root rights or without a password, SSL certificates, `.env`/`.git`/database dumps in site folders, files with 777 permissions and nginx/PHP settings that reveal versions or errors. Results are grouped as critical, to fix and OK, each with how to fix it. The scanner changes nothing. "Pełny audyt (Lynis)" installs Lynis on first use and runs over 200 tests in the background (a few minutes); it shows a 0–100 hardening index, warnings and suggestions.

**Automatic scanner blocking** (top of the tab): when turned on, the panel installs Fail2ban (if missing) and blocks addresses that search the sites for password files and holes (`.env`, `.git`, phpMyAdmin…) — 3 attempts in 10 minutes means a one-day block — or collect very many 404 errors (40 in 5 minutes means a one-hour block). The blocked list has an "Odblokuj" (unblock) button. Addresses administrators log in to the panel from are never blocked, and the statistics mark them "to Ty" (you) instead of showing a block button.

The **Firewall** tab shows UFW rules and open ports as tables with actions: add and delete rules, open and block ports, block IP addresses (also with one click from the attack statistics), turn the firewall on. The panel will not let you lock yourself out: ports 22 (SSH) and 8080 (panel) are protected and opened automatically when the firewall is turned on.

## Scheduled backups
The **Kopie zapasowe** tab: schedules (hourly / daily / weekly / monthly) with chosen folders and optionally all MySQL/MariaDB and PostgreSQL databases. The panel keeps only the last N backups and lets you run a backup now, download and delete archives. Archives: `/var/backups/linux-panel/`. Schedules run while the panel service is running.

## Updating the panel
The panel updates itself every night (by default at 4:00): it checks GitHub and, if there is a new version, installs it and restarts. If the new version does not start, it goes back to the previous one and does not try that version again until a newer one is published. Turn it off or change the hour in **Settings → Software versions and updates**; **Check and update now** runs it at once.

To update by hand, in **Settings** click **Update panel from GitHub** — the panel pulls the newest code, installs dependencies and restarts the `vps-panel` service. Or from a terminal:

```bash
curl -sSL https://raw.githubusercontent.com/janusz9420/VPSpanel/main/install.sh | sudo bash
```

## Opening the panel port in the firewall
If port `8080` is blocked:

```bash
sudo ufw allow 8080/tcp && sudo ufw reload
```

## The panel under your own domain (e.g. panel.mycompany.com)
To avoid typing `https://IP:8080`, put nginx in front with a Let's Encrypt certificate. Add a DNS A record `panel` → server IP, then:

```bash
sudo tee /etc/nginx/sites-available/vps-panel-proxy >/dev/null <<'EOF'
server {
    listen 80;
    server_name panel.mycompany.com;
    location / {
        proxy_pass https://127.0.0.1:8080;
        access_log /var/log/nginx/vps-panel-proxy.log;  # panel traffic kept apart from site statistics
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
sudo certbot --nginx -d panel.mycompany.com
```

Server at home behind a router: forward ports 80 and 443 (sites and certificates) and 22 (SFTP) on the router, if clients upload files from outside.
