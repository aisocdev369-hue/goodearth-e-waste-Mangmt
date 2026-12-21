# GoodEarth EcoTechOps

GoodEarth EcoTechOps brings e-waste disposal, asset inventory, fault reports, and scheduled IT maintenance together in one app. It uses Python 3's standard library and SQLite; there are no third-party Python packages.

## Stack

| Layer | Choice |
| --- | --- |
| Language | Python 3, standard library only |
| Web server | `http.server.ThreadingHTTPServer` |
| Database | SQLite (`data/itops.db`) |
| Frontend | Server-rendered HTML with inline CSS and a small password show/hide script |
| Authentication | Individual accounts, PBKDF2-hashed passwords, expiring sessions |
| Reports | Printable HTML and CSV via Python's `csv` module |
| Codespaces | `run.sh` |
| Ubuntu | `install.sh`, systemd service, UFW loopback rule, daily cron backup |

## GitHub Codespaces

```sh
sh run.sh
```

On first run, the script creates an Admin account and prints a one-time temporary password. Sign in as `admin` and change it before continuing. Open port 8090 in the Codespaces **Ports** tab and keep it **Private**. To reset the Admin password later:

```sh
python3 app.py reset-admin admin
```

The command prints a temporary password once; the next sign-in must change it.

## Ubuntu

From the project directory, run:

```sh
sudo sh install.sh
```

The installer creates a dedicated `itops` service account, installs the app under `/opt/itops`, stores data under `/var/lib/itops`, configures systemd and a daily 02:15 SQLite backup, and adds a UFW loopback rule for port 8090. The service listens only on `127.0.0.1`; configure a TLS reverse proxy before granting remote access. The installer does not enable UFW, to avoid unexpectedly blocking SSH. If UFW is not installed, install it before running the installer.

Reset the Ubuntu Admin password with:

```sh
sudo -u itops env ITOPS_DATA=/var/lib/itops python3 /opt/itops/app.py reset-admin admin
```

## Accounts and roles

Users can request an account from the sign-in page. Registrations are inactive until an Admin approves them, assigns a role and confirms the department. Admins can update, disable, re-enable, and issue one-time temporary passwords for accounts.

- **Admin:** users, settings, all records, reports, backups, and audit log.
- **IT Engineer:** assets, e-waste, maintenance, requests, and reports.
- **Manager:** dashboards, reports, and disposal approval or rejection.
- **Department User:** submit faults and pickup requests, and view requests belonging to their assigned department.

Sessions expire after 30 minutes of inactivity. Five failed sign-ins lock an account for 15 minutes. Passwords are PBKDF2-hashed; all forms, including login and registration, require CSRF tokens.

## Data and backups

Existing `ewaste`, `task`, and `log` rows are retained. The app adds schema fields and inventory links in place; before the first legacy migration it creates a SQLite snapshot in `data/backups/`. Legacy e-waste and maintenance assets are backfilled into inventory.

On Ubuntu, the installer copies the project database into `/var/lib/itops/itops.db` with SQLite's backup API only when that destination database does not already exist. Existing target data is not overwritten.

The app stores uploaded recycler certificates in `data/certificates/` and asset documents in `data/asset-files/`. Admins and IT Engineers can attach PDF, image, Office, TXT, or CSV files (up to 5 MB) to inventory assets; attached files are available from the asset record and included in backup ZIPs. Admins can create and download backup ZIPs containing the SQLite database and uploaded files. Scheduled backups are retained up to 30 files; keep a separate off-host copy for disaster recovery. A manual backup can be created with:

```sh
python3 app.py backup
```

## Security and operations

This is intended for a small, trusted, single-host deployment. `http.server` is not a production-grade application server. Do not expose it directly to the public internet: use HTTPS at a reverse proxy, restrict network access with a firewall, and keep Codespaces port visibility private. The Ubuntu systemd service binds to loopback and sets secure session cookies.
