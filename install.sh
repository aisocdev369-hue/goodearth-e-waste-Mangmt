#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Run this installer as root: sudo sh install.sh" >&2
    exit 1
fi

SOURCE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
APP_DIR=/opt/itops
DATA_DIR=/var/lib/itops
SERVICE_USER=itops

if ! command -v python3 >/dev/null 2>&1; then
    echo "Python 3 is required. Install it with your Ubuntu package manager first." >&2
    exit 1
fi
if ! command -v ufw >/dev/null 2>&1; then
    echo "UFW is required. Install it with: sudo apt-get install ufw" >&2
    exit 1
fi
if systemctl is-active --quiet itops.service; then
    systemctl stop itops.service
fi

if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --home-dir "$DATA_DIR" --create-home --shell /usr/sbin/nologin "$SERVICE_USER"
fi

install -d -o root -g root -m 0755 "$APP_DIR"
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0750 "$DATA_DIR"
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0750 "$DATA_DIR/backups" "$DATA_DIR/certificates"
install -o root -g root -m 0644 "$SOURCE_DIR/app.py" "$APP_DIR/app.py"

if [ -d "$SOURCE_DIR/data" ]; then
    for subdir in backups certificates; do
        if [ -d "$SOURCE_DIR/data/$subdir" ]; then
            install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0750 "$DATA_DIR/$subdir"
            cp -a -n "$SOURCE_DIR/data/$subdir/." "$DATA_DIR/$subdir/"
        fi
    done
    if [ -f "$SOURCE_DIR/data/itops.db" ] && [ ! -f "$DATA_DIR/itops.db" ]; then
        python3 - "$SOURCE_DIR/data/itops.db" "$DATA_DIR/itops.db" <<'PY'
import sqlite3
import sys

source = sqlite3.connect(sys.argv[1])
target = sqlite3.connect(sys.argv[2])
try:
    source.backup(target)
finally:
    target.close()
    source.close()
PY
    fi
    chown -R "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR"
fi

cat > /etc/systemd/system/itops.service <<'UNIT'
[Unit]
Description=GoodEarth EcoTechOps e-waste and IT maintenance app
After=network.target

[Service]
Type=simple
User=itops
Group=itops
WorkingDirectory=/opt/itops
Environment=ITOPS_DATA=/var/lib/itops
Environment=ITOPS_HOST=127.0.0.1
Environment=ITOPS_PORT=8090
Environment=ITOPS_COOKIE_SECURE=1
ExecStart=/usr/bin/python3 /opt/itops/app.py serve
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/itops

[Install]
WantedBy=multi-user.target
UNIT

cat > /etc/cron.d/itops-backup <<'CRON'
15 2 * * * itops ITOPS_DATA=/var/lib/itops /usr/bin/python3 /opt/itops/app.py backup >/dev/null
CRON
chmod 0644 /etc/cron.d/itops-backup

ufw allow in on lo to any port 8090 proto tcp comment 'GoodEarth EcoTechOps localhost service'

if command -v runuser >/dev/null 2>&1; then
    runuser -u "$SERVICE_USER" -- env ITOPS_DATA="$DATA_DIR" /usr/bin/python3 "$APP_DIR/app.py" bootstrap-admin
else
    su -s /bin/sh "$SERVICE_USER" -c "ITOPS_DATA='$DATA_DIR' /usr/bin/python3 '$APP_DIR/app.py' bootstrap-admin"
fi

systemctl daemon-reload
systemctl enable itops.service
systemctl start itops.service

cat <<'INFO'

GoodEarth EcoTechOps is listening on 127.0.0.1:8090.
Configure a TLS reverse proxy before granting remote access.
Daily SQLite backups are scheduled for 02:15 in /var/lib/itops/backups.
Use `sudo -u itops env ITOPS_DATA=/var/lib/itops python3 /opt/itops/app.py reset-admin admin`
to issue a new one-time Admin password if needed.
INFO
