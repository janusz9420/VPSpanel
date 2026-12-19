# VPS Panel — server management

🇬🇧 **English** | 🇵🇱 [Polski](README.pl.md)

A lightweight management panel for Linux servers (Ubuntu / Debian), built on **FastAPI**. One panel per server: client websites, databases, mail, FTP, backups, firewall and monitoring in one place. The panel's interface is in Polish.

## Features
- **Websites and domains**: a separate hosting account for every domain, automatic setup (WordPress, Joomla, Laravel, Next.js, Node.js, PHP, HTML) and free **SSL (Let's Encrypt)**.
- **Quick site for a client**: domain, panel account, database, FTP and an app in one step; the login details go to the client by e-mail only.
- **One-click website apps**: WordPress, WooCommerce, PrestaShop, OpenCart, Magento, Joomla, Moodle, Nextcloud, MediaWiki, Matomo and **n8n** automations.
- **Component installer**: MySQL / MariaDB, PostgreSQL, MongoDB, Redis, Memcached, OpenSearch, Adminer, Node.js + PM2, PHP, Composer, Python, Git, Docker + Compose, FTP server, Fail2ban, Certbot.
- **Databases, DNS, mail, FTP**: MySQL/MariaDB/PostgreSQL databases, DNS zones in **Bind9**, mailboxes in **Postfix**, **FTP** accounts locked to the site's folder.
- **File manager**: browse, edit, upload, download, rename and delete, with system folders protected.
- **Containers, logs, system**: **Docker / Docker Compose**, log viewer and attack statistics, scheduled backups, **Cron**, **UFW**, `systemd` services.
- **Server overview**: CPU, RAM, disk, plus counts of sites, users, databases, mailboxes, FTP accounts, apps and backup schedules.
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

A user sees only their own domains: SSL, DNS, mail, FTP, disk usage, app installation. They can create databases and FTP accounts whose names start with `theirlogin_`.

A password set by an administrator must be **changed at first login**. After 10 failed login attempts the IP address is blocked for 5 minutes.

## Quick site for a client
**Strony i Domeny → ⚡ Szybka strona dla klienta**: enter the domain and the client's e-mail, pick an app and a database (MySQL/MariaDB, PostgreSQL or none), and set file and database space with sliders. The panel creates the domain with SSL, a client panel account (password change forced), the database and an FTP account, and installs the app. Login details are sent **only to the client by e-mail** — the administrator never sees the generated passwords. If sending fails it can be retried (the details stay in the panel's memory until it restarts).

**Limits are soft**: every 10 minutes the panel measures usage. At 90% it sends a warning (to the client and the alert addresses); over the file limit it blocks FTP uploads, and unblocks them once space is freed. Going over the database limit only sends a warning. Change limits in the domain: **Przegląd i aplikacje → Zmień limity**.

### Client without a domain
In **Ustawienia → Domena serwera** (Settings → Server domain) enter a domain or subdomain you own (e.g. `clients.mycompany.com`) and add one **A** record to its DNS: `*.clients.mycompany.com` → server IP. The "Sprawdź DNS" button confirms the record works. The wizard then offers "Bez domeny" (no domain) and suggests an address like `anna-nowak.clients.mycompany.com`. Each such address gets its own SSL certificate.

### Outgoing e-mail
**Ustawienia → Wysyłka e-maili**: one SMTP server for the whole panel (client details, limits, alerts) and a message template editor with preview and test sending.

## Website apps
In a domain, the **Przegląd i aplikacje** tab shows used space (files, databases, mail) and installs an app with one click. The site folder must be empty. The panel installs PHP with extensions and MariaDB if missing, creates a database with a random password, downloads the newest release and sets `www-data` as the file owner. Database and admin details are shown on the app card (password behind "Pokaż"; for client sites only the client knows the passwords).

| App | For | Notes |
|---|---|---|
| WordPress, WooCommerce | website / blog / shop | Polish edition, `wp-config.php` written automatically |
| PrestaShop, OpenCart | shop | finishes with a setup wizard in the browser |
| Magento | large shop | at least 4 GB RAM; the panel adds OpenSearch and Composer, installs in Polish with PLN; code from Mage-OS (Magento Open Source without Adobe keys) |
| Joomla | website / CMS | setup wizard in the browser |
| Moodle | online courses | admin account ready; course files in `moodledata-<domain>` outside the web root |
| Nextcloud | file cloud | admin account ready; files in `nextcloud-data-<domain>` outside the web root |
| MediaWiki | knowledge base | Polish, admin account ready |
| Matomo | visitor statistics | setup wizard in the browser, then a tracking code for your sites |
| n8n | automations (like Zapier / Make) | runs in Docker (installed by the panel), local only behind nginx with SSL; no MySQL; you create the owner account on first visit — do it right away |

Data folders (Moodle, Nextcloud, n8n in `/opt/stacks/n8n-<domain>`) count towards the site's disk limit.

Docker is installed once for the whole server; container apps such as n8n are attached to a specific domain through nginx. Container ports listen on localhost only, because Docker bypasses UFW rules.

## File manager
The **Pliki** tab (administrators only): browse folders, edit text files up to 2 MB (Ctrl+S saves), create files and folders, rename, delete, upload (up to 512 MB) and download. System folders, the panel's own files and database data are protected from deletion. New files get the owner of the folder they are created in.

## Logs, statistics and attack alerts
The **Logi i Monitoring** tab:
- **Statistics** (1 h / 24 h / 7 days / 30 days): site traffic, HTTP codes, most active IPs, 404 errors, scanning attempts (wp-login, .env, phpmyadmin…), SSH attacks, firewall blocks, failed panel logins.
- **Log viewer**: nginx, PHP-FPM, Certbot, SSH/sudo, UFW, Fail2ban, panel logins, syslog, kernel, panel service, MySQL, PostgreSQL, mail, Docker — with search, an error filter and live view.
- **Attack alerts**: an e-mail when thresholds are exceeded (e.g. 5 failed panel logins in 15 minutes).

> Firewall statistics need UFW logging turned on: `sudo ufw logging on`.

## Firewall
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
