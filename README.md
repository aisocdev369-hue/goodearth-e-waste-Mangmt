# GoodEarth E-waste and IT Maintenance

A small internal app for tracking e-waste disposal and recurring IT maintenance. It uses Python's standard library and SQLite, so there are no third-party packages or database service to install.

## Stack

| Layer | Choice | Why |
| --- | --- | --- |
| Language | Python 3, standard library only | Minimal dependencies and simple deployment |
| Web server | `http.server.ThreadingHTTPServer` | Enough for a small, low-traffic internal tool |
| Database | SQLite at `data/itops.db` | Single-host storage with no separate database service |
| Frontend | Server-rendered HTML with inline CSS | No JavaScript build or frontend dependencies |
| Login | HTTP Basic auth, one shared `admin` account | Lightweight access gate for a trusted internal deployment |
| Reports | CSV export using Python's `csv` module | Opens in common spreadsheet applications |
| Codespaces | `run.sh` | Generates a local password and starts the app |
| Ubuntu | Planned `install.sh` deployment | Intended to configure systemd, UFW, and a daily backup |

## Run in GitHub Codespaces

Run:

```sh
sh run.sh
```

The script creates a password in `.password` if one does not exist, starts the server on port 8090, and prints the login. Open port 8090 in the Codespaces **Ports** tab and keep its visibility **Private**. The app uses the `admin` username.

Data is stored in `data/itops.db`; both the database directory and password file are excluded from Git.

## What it tracks

- E-waste assets, data-wipe details, recycler, certificates, and disposal status.
- Recurring maintenance tasks, due dates, owners, and completion logs.
- Date-filtered maintenance and e-waste reports with CSV downloads.
- Local SQLite backups via `python3 app.py backup`, retaining up to 30 dated backups in `data/backups/`.

## Deployment and security notes

This stack is aimed at a small, trusted, single-host deployment. `http.server` is not a production application server, and a shared Basic-auth account does not provide per-user identity or auditability. Do not expose the app directly to the public internet. For an Ubuntu host, put it behind a TLS-terminating reverse proxy, restrict network access with UFW, and run it as a dedicated unprivileged user.

The Ubuntu `install.sh` setup is not included yet. Before using this app for important records, arrange automated daily backups and test that they can be restored. Keep backups off the host as well if the records need disaster recovery.
commit 