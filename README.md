# GoodEarth EcoTechOps

GoodEarth EcoTechOps brings asset inventory, scheduled IT maintenance, fault and pickup requests, and e-waste disposal tracking together in one app. It uses Python 3's standard library and SQLite; there are no third-party Python packages.

## Stack

| Layer | Choice |
| --- | --- |
| Language | Python 3, standard library only |
| Web server | `http.server.ThreadingHTTPServer` |
| Database | SQLite (`data/itops.db`) |
| Frontend | Server-rendered HTML, inline CSS, and small JavaScript helpers for dialogs, dropdowns, and password visibility |
| Authentication | Individual accounts, PBKDF2-hashed passwords, expiring sessions |
| Reports | Printable HTML and CSV via Python's `csv` module |
| Codespaces | `run.sh` |
| Ubuntu | `install.sh`, systemd service, UFW loopback rule, daily cron backup |

## Features

- **Asset inventory:** Track asset tags, status, assignment, department, location, and hardware details. Attach documents, import assets from CSV, and archive or restore inventory records.
- **Maintenance:** Schedule recurring tasks, select multiple linked assets, and plan work by date, team, department, and location. The dashboard highlights active tasks that are overdue or due within seven days. Completion logs support an optional checklist and are available in reports and CSV exports.
- **E-waste:** Record disposals, track status, route requests for approval, and attach recycler certificates. Disposal entries can link to an inventory asset or record an outside asset manually.
- **Requests:** Let department users submit fault and pickup requests; authorized staff can update their status.
- **Administration and reporting:** Manage accounts, roles, and departments; review audit history; view date-filtered reports; and create database and upload backups.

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

Maintenance tasks and planned work use the same task-category options: software/OS and application upgrades, network and WiFi, hardware and spare-parts replacements, or other issues. Other issues require a descriptive note. The dashboard highlights active maintenance that is overdue or due within seven days. Completion logs can optionally record a short checklist: work completed as planned, asset function verified, and follow-up needs recorded. Checklist selections are retained in maintenance history and reports. The **Log Maintenance** menu shows the linked-inventory-asset options with checkboxes, open by default, so users can select one or more assets. Task assignments, planner participants, departments, locations, and linked assets use expandable multi-select controls. The **Log Maintenance Planner** schedules a task for a date and selected departments/locations/users; it links to task creation when no active task exists. Planner departments include configured departments and department values found in users, assets, and existing maintenance/disposal/request records. Logging a planned task records those selections and marks the plan complete. Asset forms offer configured department choices and a dropdown of registered users, including inactive accounts, while preserving legacy assignments. Disposal requests can link an inventory asset or record an outside asset manually without adding it to inventory. Maintenance reports and the task-page **Export logs** menu download a date-filtered CSV with the recorded checklist, team, departments, and locations.

Record removal is reversible where appropriate: inventory assets and maintenance tasks can be archived and restored, and planned maintenance can be cancelled and restored. These records and their history are retained. Admins can add users with one-time temporary passwords and disable or reactivate accounts. Settings provide add/remove controls for department rows; requests can be closed, filtered out of the active list, and reopened. E-waste disposals are rejected or advanced through their approval/status workflow rather than deleted. Audit entries and maintenance completion history remain immutable.

Choice fields use accessible custom dropdowns when JavaScript is available, while their native select values continue to back standard form submissions. Shared pop-outs provide creation drawers, anchored filter/export/action menus, keyboard-accessible row and dashboard detail dialogs, and confirmation prompts; they use native dialog/popover elements and keep server form submissions intact.

The app stores uploaded recycler certificates in `data/certificates/` and asset documents in `data/asset-files/`. Admins and IT Engineers can attach PDF, image, Office, TXT, or CSV files (up to 5 MB) to inventory assets; attached files are available from the asset record and included in backup ZIPs. The asset inventory also supports bulk import from CSV using its downloadable template. Common headers such as `asset_code`, `asset_type`, `assigned_user`, `serial_no`, `os`, and `ram` are mapped to inventory fields; if the CSV omits a separate name column, `asset_type` is used as the name and category. A `Checked` status is imported as `In service`; status matching ignores case and spacing differences. Hardware, condition, cost, and purchase-date details are retained, and an `id` column is ignored. Duplicate asset tags are automatically renamed with numeric suffixes, and imports are all-or-nothing. Admins can create and download backup ZIPs containing the SQLite database and uploaded files. Scheduled backups are retained up to 30 files; keep a separate off-host copy for disaster recovery. A manual backup can be created with:

```sh
python3 app.py backup
```

Tier 1 operations: Admin Settings controls reminder lead days (default 30, 14, 7, 0) and escalation timing. Configure `ITOPS_SMTP_HOST`, `ITOPS_SMTP_FROM`, and optional `ITOPS_SMTP_PORT`, `ITOPS_SMTP_USER`, `ITOPS_SMTP_PASSWORD`, and `ITOPS_SMTP_STARTTLS`; without SMTP, reminders appear in the Admin outbox. Set `ITOPS_BACKUP_TARGET` to an existing mounted directory for checksum-verified off-site copies. Asset assignment/location history is shown on each asset and in the Transfers CSV; CSV imports validate all rows before committing.

Run these commands daily/when needed; `notify-due` is intended for daily scheduling:
```sh
python3 app.py notify-due
python3 app.py backup
python3 app.py restore-test
```

## Security and operations

This is intended for a small, trusted, single-host deployment. `http.server` is not a production-grade application server. Do not expose it directly to the public internet: use HTTPS at a reverse proxy, restrict network access with a firewall, and keep Codespaces port visibility private. Session cookies are marked Secure on non-loopback Codespaces hosts; local HTTP loopback is exempt so browser form tokens work during local testing. Set `ITOPS_COOKIE_SECURE=1` to force Secure cookies, or use `ITOPS_COOKIE_SECURE=0` only for local non-HTTPS testing. The Ubuntu systemd service binds to loopback and sets secure session cookies.
