#!/usr/bin/env python3
"""GoodEarth EcoTechOps e-waste and IT maintenance app. Python standard library only."""
import csv
import datetime as dt
import email.policy
import email.parser
import hashlib
import hmac
import io
import json
import mimetypes
import os
import re
import secrets
import shutil
import sqlite3
import smtplib
import sys
import tempfile
import time
import urllib.parse
import uuid
import zipfile
from contextlib import closing
from html import escape
from http.cookies import CookieError, SimpleCookie
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DATA = os.path.abspath(os.environ.get("ITOPS_DATA", "./data"))
DB = os.path.join(DATA, "itops.db")
PORT = int(os.environ.get("ITOPS_PORT", "8090"))
HOST = os.environ.get("ITOPS_HOST", "0.0.0.0")
SESSION_SECONDS = 30 * 60
LOCK_SECONDS = 15 * 60
MAX_REQUEST_BYTES = 6 * 1024 * 1024
MAX_CERTIFICATE_BYTES = 5 * 1024 * 1024
MAX_ASSET_FILE_BYTES = 5 * 1024 * 1024
MAX_ASSET_IMPORT_ROWS = 5000
PBKDF2_ROUNDS = 310_000
ROLES = ("Admin", "IT Engineer", "Manager", "Department User")
EWASTE_STATUSES = ("Collected", "Data wiped", "Sent to recycler", "Disposed")
ASSET_STATUSES = ("In service", "In repair", "Retired", "Disposed", "Recycled")
ASSET_IMPORT_STATUS_ALIASES = {"checked": "In service"}
TASK_CATEGORIES = (
    "Software (OS) & Application upgrade",
    "Network & WiFi",
    "Hardware & Spare Parts replacements",
    "Other issue",
)
MAINTENANCE_CHECKLIST = (
    "Work completed as planned",
    "Asset function verified",
    "Follow-up needs recorded",
)
CERTIFICATE_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg"}
ASSET_FILE_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".csv"}
ASSET_IMPORT_COLUMNS = (
    "asset_tag", "name", "category", "serial", "department", "location", "status", "assigned_to",
    "manufacturer", "model", "operating_system", "processor", "memory", "storage", "condition", "cost",
    "purchase_date",
)


def now_text():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def connect():
    con = sqlite3.connect(DB, timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=15000")
    return con


def q(sql, args=()):
    con = connect()
    try:
        return con.execute(sql, args).fetchall()
    finally:
        con.close()


def run(sql, args=()):
    con = connect()
    try:
        cur = con.execute(sql, args)
        con.commit()
        return cur.lastrowid, cur.rowcount
    finally:
        con.close()


def add_audit(actor_id, actor_name, action, entity, entity_id, details):
    con = connect()
    try:
        con.execute(
            "INSERT INTO audit_log(actor_id,actor_name,action,entity,entity_id,details,created_at) "
            "VALUES(?,?,?,?,?,?,?)",
            (actor_id, actor_name, action, entity, str(entity_id or ""), json.dumps(details, ensure_ascii=False), now_text()),
        )
        con.commit()
    finally:
        con.close()


def field_changes(before, after):
    return {
        key: {"from": before[key], "to": value}
        for key, value in after.items()
        if before[key] != value
    }


def record_asset_transfer(asset_id, field_name, before, after, actor, reason):
    occurred_at = now_text()
    details = {
        "field": field_name,
        "from": before,
        "to": after,
        "reason": reason,
    }
    with closing(connect()) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            cursor = con.execute(
                "INSERT INTO asset_transfer_events("
                "asset_id,field_name,from_value,to_value,actor_id,actor_name,occurred_at,reason) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (asset_id, field_name, before, after, actor["id"], actor["username"], occurred_at, reason),
            )
            event_id = cursor.lastrowid
            con.execute(
                "INSERT INTO audit_log(actor_id,actor_name,action,entity,entity_id,details,created_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (
                    actor["id"], actor["username"], "asset-transfer", "asset-transfer",
                    str(event_id), json.dumps(details, ensure_ascii=False), occurred_at,
                ),
            )
            con.commit()
        except Exception:
            con.rollback()
            raise


def table_exists(con, name):
    return con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def ensure_column(con, table, column, declaration):
    columns = {row["name"] for row in con.execute(f"PRAGMA table_info({table})")}
    if column not in columns:
        con.execute(f"ALTER TABLE {table} ADD COLUMN {column} {declaration}")


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_migrations():
    con = connect()
    try:
        con.execute("BEGIN IMMEDIATE")
        con.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations("
            "version INTEGER PRIMARY KEY,name TEXT NOT NULL,applied_at TEXT NOT NULL)"
        )
        if not con.execute("SELECT 1 FROM schema_migrations WHERE version=1").fetchone():
            ensure_column(con, "users", "email", "TEXT NOT NULL DEFAULT ''")
            ensure_column(con, "fault_requests", "due_on", "TEXT NOT NULL DEFAULT ''")
            statements = (
                "CREATE TABLE IF NOT EXISTS notification_outbox("
                "id INTEGER PRIMARY KEY,item_type TEXT NOT NULL,item_id INTEGER NOT NULL,"
                "due_date TEXT NOT NULL,lead_time INTEGER NOT NULL,recipient TEXT NOT NULL DEFAULT '',"
                "subject TEXT NOT NULL,body TEXT NOT NULL,status TEXT NOT NULL,"
                "created_at TEXT NOT NULL,sent_at TEXT NOT NULL DEFAULT '',error TEXT NOT NULL DEFAULT '',"
                "UNIQUE(item_type,item_id,due_date,lead_time))",
                "CREATE INDEX IF NOT EXISTS idx_notification_status ON notification_outbox(status,created_at)",
                "CREATE TABLE IF NOT EXISTS asset_transfer_events("
                "id INTEGER PRIMARY KEY,asset_id INTEGER NOT NULL,field_name TEXT NOT NULL,"
                "from_value TEXT NOT NULL,to_value TEXT NOT NULL,actor_id INTEGER,actor_name TEXT NOT NULL,"
                "occurred_at TEXT NOT NULL,reason TEXT NOT NULL)",
                "CREATE INDEX IF NOT EXISTS idx_asset_transfer_events ON asset_transfer_events(asset_id,occurred_at)",
                "CREATE TRIGGER IF NOT EXISTS asset_transfer_events_no_update "
                "BEFORE UPDATE ON asset_transfer_events BEGIN "
                "SELECT RAISE(ABORT,'asset transfer events are append-only'); END",
                "CREATE TRIGGER IF NOT EXISTS asset_transfer_events_no_delete "
                "BEFORE DELETE ON asset_transfer_events BEGIN "
                "SELECT RAISE(ABORT,'asset transfer events are append-only'); END",
                "CREATE TABLE IF NOT EXISTS backup_copies("
                "backup_name TEXT PRIMARY KEY,target TEXT NOT NULL,checksum TEXT NOT NULL,"
                "status TEXT NOT NULL,created_at TEXT NOT NULL,error TEXT NOT NULL DEFAULT '')",
            )
            for statement in statements:
                con.execute(statement)
            defaults = (
                ("reminder_lead_days", "30,14,7,0"),
                ("task_escalation_days", "3"),
                ("fault_due_days", "3"),
                ("fault_escalation_days", "3"),
            )
            con.executemany("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", defaults)
            for row in con.execute(
                "SELECT id,created_at FROM fault_requests WHERE due_on=''"
            ).fetchall():
                try:
                    created = dt.date.fromisoformat(row["created_at"][:10])
                except ValueError:
                    created = dt.date.today()
                due_on = created + dt.timedelta(days=3)
                con.execute("UPDATE fault_requests SET due_on=? WHERE id=?", (str(due_on), row["id"]))
            con.execute(
                "INSERT INTO schema_migrations(version,name,applied_at) VALUES(1,?,?)",
                ("notifications-transfers-backups", now_text()),
            )
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def backup_database(path=None):
    os.makedirs(os.path.join(DATA, "backups"), exist_ok=True)
    if path is not None:
        with closing(sqlite3.connect(DB, timeout=15)) as src, closing(sqlite3.connect(path)) as dst, src, dst:
            src.backup(dst)
        return path

    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    folder = os.path.join(DATA, "backups")
    path = os.path.join(folder, f"itops-{stamp}.zip")
    database_copy = os.path.join(folder, f".itops-{stamp}.db")
    try:
        with closing(sqlite3.connect(DB, timeout=15)) as src, closing(sqlite3.connect(database_copy)) as dst, src, dst:
            src.backup(dst)
        entries = [("itops.db", database_copy)]
        for directory, prefix in (
            (os.path.join(DATA, "certificates"), "certificates"),
            (os.path.join(DATA, "asset-files"), "asset-files"),
        ):
            for root, _dirs, files in os.walk(directory):
                for filename in files:
                    full_path = os.path.join(root, filename)
                    relative = os.path.relpath(full_path, directory)
                    entries.append((os.path.join(prefix, relative).replace(os.sep, "/"), full_path))
        with closing(sqlite3.connect(database_copy)) as snapshot:
            table_names = [
                row[0] for row in snapshot.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
                )
            ]
            row_counts = {
                name: snapshot.execute(f'SELECT COUNT(*) FROM "{name.replace(chr(34), chr(34) * 2)}"').fetchone()[0]
                for name in table_names
            }
        manifest = {
            "version": 1,
            "database_sha256": sha256_file(database_copy),
            "table_counts": row_counts,
            "files": {name: sha256_file(source) for name, source in entries if name != "itops.db"},
        }
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, source in entries:
                archive.write(source, name)
            archive.writestr("manifest.json", json.dumps(manifest, sort_keys=True))
    except Exception:
        if os.path.exists(path):
            os.remove(path)
        raise
    finally:
        if os.path.exists(database_copy):
            os.remove(database_copy)

    backups = [name for name in list_backups() if not name.startswith("itops-pre-upgrade-")]
    for old in backups[:-30]:
        os.remove(os.path.join(DATA, "backups", old))
    record_offsite_copy(path)
    return path


def record_offsite_copy(path):
    backup_name = os.path.basename(path)
    target = os.environ.get("ITOPS_BACKUP_TARGET", "").strip()
    checksum = sha256_file(path)
    status, error = "Not configured", ""
    if target:
        temporary = ""
        try:
            if not os.path.isdir(target):
                raise OSError("Configured backup target is not an existing directory or mounted volume.")
            descriptor, temporary = tempfile.mkstemp(prefix=".itops-backup-", dir=target)
            os.close(descriptor)
            shutil.copyfile(path, temporary)
            if sha256_file(temporary) != checksum:
                raise OSError("Off-site copy checksum does not match the local backup.")
            os.replace(temporary, os.path.join(target, backup_name))
            status = "Copied"
        except OSError as err:
            status, error = "Failed", str(err)
        finally:
            if temporary and os.path.exists(temporary):
                os.remove(temporary)
    run(
        "INSERT INTO backup_copies(backup_name,target,checksum,status,created_at,error) "
        "VALUES(?,?,?,?,?,?) ON CONFLICT(backup_name) DO UPDATE SET "
        "target=excluded.target,checksum=excluded.checksum,status=excluded.status,"
        "created_at=excluded.created_at,error=excluded.error",
        (backup_name, target, checksum, status, now_text(), error),
    )
    add_audit(
        None, "system", "offsite-backup", "backup", backup_name,
        {"target": target, "checksum": checksum, "status": status, "error": error},
    )
    return status, error


def restore_test():
    backups = [
        name for name in list_backups()
        if name.endswith(".zip") and not name.startswith("itops-pre-upgrade-")
    ]
    report = {
        "created_at": now_text(),
        "backup": backups[-1] if backups else "",
        "passed": False,
        "checks": {},
        "errors": [],
    }
    if not backups:
        report["errors"].append("No ZIP backup is available.")
    else:
        archive_path = os.path.join(DATA, "backups", backups[-1])
        try:
            with zipfile.ZipFile(archive_path) as archive:
                bad_member = archive.testzip()
                if bad_member:
                    raise ValueError(f"Backup CRC check failed for {bad_member}.")
                database_data = archive.read("itops.db")
                manifest_data = (
                    json.loads(archive.read("manifest.json"))
                    if "manifest.json" in archive.namelist() else None
                )
                file_hashes = {}
                for name in archive.namelist():
                    if name.startswith(("certificates/", "asset-files/")):
                        file_hashes[name] = hashlib.sha256(archive.read(name)).hexdigest()
                report["checks"]["archive_crc"] = "passed"
                report["checks"]["file_sha256"] = file_hashes
                if not manifest_data:
                    raise ValueError("Backup manifest is missing; checksums and row counts cannot be verified.")
                expected_files = manifest_data.get("files", {})
                if file_hashes != expected_files:
                    raise ValueError("Uploaded-file checksums do not match the backup manifest.")
                if hashlib.sha256(database_data).hexdigest() != manifest_data.get("database_sha256"):
                    raise ValueError("Database checksum does not match the backup manifest.")
                report["checks"]["manifest_checksums"] = "passed"
                with tempfile.TemporaryDirectory(prefix="itops-restore-test-") as scratch:
                    scratch_db = os.path.join(scratch, "itops.db")
                    with open(scratch_db, "wb") as destination:
                        destination.write(database_data)
                    with closing(sqlite3.connect(scratch_db)) as restored:
                        integrity = restored.execute("PRAGMA integrity_check").fetchone()[0]
                        if integrity != "ok":
                            raise ValueError(f"Restored database integrity check failed: {integrity}.")
                        table_names = [
                            row[0] for row in restored.execute(
                                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                            )
                        ]
                        counts = {
                            name: restored.execute(
                                f'SELECT COUNT(*) FROM "{name.replace(chr(34), chr(34) * 2)}"'
                            ).fetchone()[0]
                            for name in table_names
                        }
                        if counts != manifest_data.get("table_counts", {}):
                            raise ValueError("Restored table row counts do not match the backup manifest.")
                    report["checks"]["database_integrity"] = integrity
                    report["checks"]["table_row_counts"] = counts
                    report["checks"]["table_counts"] = "passed"
            report["passed"] = True
        except (OSError, ValueError, KeyError, sqlite3.Error, zipfile.BadZipFile, json.JSONDecodeError) as err:
            report["errors"].append(str(err))

    report_name = "restore-test-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + ".json"
    report_path = os.path.join(DATA, "backups", report_name)
    with open(report_path, "w", encoding="utf-8") as destination:
        json.dump(report, destination, indent=2, sort_keys=True)
        destination.write("\n")
    add_audit(
        None, "system", "restore-test", "backup", report["backup"],
        {"passed": report["passed"], "report": report_name, "errors": report["errors"]},
    )
    return report_path, report["passed"]


def setting_value(key, default=""):
    rows = q("SELECT value FROM settings WHERE key=?", (key,))
    return rows[0]["value"] if rows else default


def reminder_leads():
    values = [part.strip() for part in setting_value("reminder_lead_days", "30,14,7,0").split(",")]
    try:
        leads = sorted({int(value) for value in values})
    except ValueError:
        raise ValueError("Reminder lead days must be comma-separated whole numbers.") from None
    if not leads or 0 not in leads or any(value < 0 or value > 365 for value in leads):
        raise ValueError("Reminder lead days must include 0 and stay between 0 and 365.")
    return leads


def smtp_configuration():
    host = os.environ.get("ITOPS_SMTP_HOST", "").strip()
    sender = os.environ.get("ITOPS_SMTP_FROM", "").strip()
    if not host or not sender:
        return None
    try:
        port = int(os.environ.get("ITOPS_SMTP_PORT", "587"))
    except ValueError:
        raise ValueError("ITOPS_SMTP_PORT must be a valid port number.") from None
    if port < 1 or port > 65535:
        raise ValueError("ITOPS_SMTP_PORT must be between 1 and 65535.")
    return {
        "host": host,
        "port": port,
        "sender": sender,
        "username": os.environ.get("ITOPS_SMTP_USER", ""),
        "password": os.environ.get("ITOPS_SMTP_PASSWORD", ""),
        "starttls": os.environ.get("ITOPS_SMTP_STARTTLS", "1").strip().lower() not in ("0", "false", "no"),
    }


def deliver_notification(notification_id):
    rows = q("SELECT * FROM notification_outbox WHERE id=?", (notification_id,))
    if not rows:
        raise ValueError("Notification was not found.")
    notification = rows[0]
    config = smtp_configuration()
    if not config:
        run(
            "UPDATE notification_outbox SET status='Outbox',error=? WHERE id=?",
            ("SMTP is not configured.", notification_id),
        )
        return "Outbox"
    recipients = [part.strip() for part in notification["recipient"].split(",") if part.strip()]
    if not recipients:
        run(
            "UPDATE notification_outbox SET status='Outbox',error=? WHERE id=?",
            ("No owner email address is configured.", notification_id),
        )
        return "Outbox"
    message = EmailMessage()
    message["Subject"] = notification["subject"]
    message["From"] = config["sender"]
    message["To"] = ", ".join(recipients)
    message.set_content(notification["body"])
    try:
        with smtplib.SMTP(config["host"], config["port"], timeout=15) as server:
            server.ehlo()
            if config["starttls"]:
                server.starttls()
                server.ehlo()
            if config["username"]:
                server.login(config["username"], config["password"])
            refused = server.send_message(message)
            if refused:
                raise smtplib.SMTPRecipientsRefused(refused)
    except (OSError, smtplib.SMTPException, ValueError) as err:
        run(
            "UPDATE notification_outbox SET status='Failed',error=? WHERE id=?",
            (str(err)[:500], notification_id),
        )
        add_audit(
            None, "system", "notification-failed", "notification", notification_id,
            {"item_type": notification["item_type"], "error": str(err)[:500]},
        )
        return "Failed"
    sent_at = now_text()
    run(
        "UPDATE notification_outbox SET status='Sent',sent_at=?,error='' WHERE id=?",
        (sent_at, notification_id),
    )
    add_audit(
        None, "system", "notification-sent", "notification", notification_id,
        {"item_type": notification["item_type"], "recipient": recipients},
    )
    return "Sent"


def queue_notification(item_type, item_id, due_date, lead_time, recipients, subject, body):
    recipient = ",".join(dict.fromkeys(recipients))
    existing = q(
        "SELECT id,status FROM notification_outbox "
        "WHERE item_type=? AND item_id=? AND due_date=? AND lead_time=?",
        (item_type, item_id, due_date, lead_time),
    )
    if existing:
        if existing[0]["status"] in ("Outbox", "Pending"):
            return deliver_notification(existing[0]["id"])
        return "Duplicate"
    config = smtp_configuration()
    status = "Pending" if config and recipient else "Outbox"
    error = "" if status == "Pending" else (
        "SMTP is not configured." if not config else "No owner email address is configured."
    )
    ident, _ = run(
        "INSERT OR IGNORE INTO notification_outbox("
        "item_type,item_id,due_date,lead_time,recipient,subject,body,status,created_at,error) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (item_type, item_id, due_date, lead_time, recipient, subject, body, status, now_text(), error),
    )
    if not ident:
        return "Duplicate"
    add_audit(
        None, "system", "notification-queued", "notification", ident,
        {"item_type": item_type, "item_id": item_id, "due_date": due_date, "lead_time": lead_time},
    )
    return deliver_notification(ident) if status == "Pending" else "Outbox"


def user_emails_for_owner(owner, assignees="[]"):
    rows = q("SELECT id,username,full_name,email FROM users WHERE status='Active' AND email!=''")
    owner_key = owner.strip().casefold()
    selected_ids = set(stored_list(assignees))
    return list(dict.fromkeys(
        row["email"].strip()
        for row in rows
        if row["email"].strip() and (
            str(row["id"]) in selected_ids
            or owner_key in (row["username"].casefold(), row["full_name"].casefold(), row["email"].casefold())
        )
    ))


def admin_emails():
    configured = [
        value.strip() for value in os.environ.get("ITOPS_NOTIFICATION_ADMIN", "").split(",")
        if value.strip()
    ]
    configured.extend(
        row["email"].strip()
        for row in q("SELECT email FROM users WHERE role='Admin' AND status='Active' AND email!=''")
    )
    return list(dict.fromkeys(configured))


def run_due_notifications():
    today = dt.date.today()
    leads = reminder_leads()
    counts = {"Sent": 0, "Outbox": 0, "Failed": 0, "Duplicate": 0}

    pending = q("SELECT id FROM notification_outbox WHERE status='Outbox' AND recipient!=''")
    for row in pending:
        result = deliver_notification(row["id"])
        counts[result] = counts.get(result, 0) + 1

    tasks = q(
        "SELECT id,title,next_due,owner,assignees FROM task "
        "WHERE active='Yes' AND COALESCE(archived_at,'')=''"
    )
    faults = q(
        "SELECT f.id,f.title,f.due_on,f.requester_id,u.email FROM fault_requests f "
        "LEFT JOIN users u ON u.id=f.requester_id WHERE f.status IN ('Open','In progress')"
    )
    for item_type, items in (("maintenance-task", tasks), ("fault-request", faults)):
        for item in items:
            raw_date = item["next_due"] if item_type == "maintenance-task" else item["due_on"]
            try:
                due_date = dt.date.fromisoformat(raw_date or "")
            except ValueError:
                continue
            days_until = (due_date - today).days
            for lead in leads:
                if days_until != lead:
                    continue
                if item_type == "maintenance-task":
                    recipients = user_emails_for_owner(item["owner"] or "", item["assignees"])
                    title = item["title"]
                    body = f"Maintenance task '{title}' is due on {due_date}."
                    item_id = item["id"]
                else:
                    recipients = [item["email"]] if item["email"] else []
                    title = item["title"]
                    body = f"Fault request '{title}' is due on {due_date}."
                    item_id = item["id"]
                result = queue_notification(
                    item_type, item_id, str(due_date), lead, recipients,
                    f"GoodEarth: due in {lead} days - {title}", body,
                )
                counts[result] = counts.get(result, 0) + 1

    task_escalation_days = int(setting_value("task_escalation_days", "3"))
    fault_escalation_days = int(setting_value("fault_escalation_days", "3"))
    admin_recipients = admin_emails()
    for task in tasks:
        try:
            due_date = dt.date.fromisoformat(task["next_due"] or "")
        except ValueError:
            continue
        days_overdue = (today - due_date).days
        if days_overdue < task_escalation_days:
            continue
        owner = user_emails_for_owner(task["owner"] or "", task["assignees"])
        for recipient_type, recipients in (("owner", owner), ("admin", admin_recipients)):
            result = queue_notification(
                f"task-escalation-{recipient_type}", task["id"], str(due_date),
                -task_escalation_days, recipients,
                f"GoodEarth: overdue maintenance - {task['title']}",
                f"Maintenance task '{task['title']}' is {days_overdue} days overdue.",
            )
            counts[result] = counts.get(result, 0) + 1
    for fault in faults:
        try:
            due_date = dt.date.fromisoformat(fault["due_on"] or "")
        except ValueError:
            continue
        days_overdue = (today - due_date).days
        if days_overdue < fault_escalation_days:
            continue
        requester_email = [fault["email"]] if fault["email"] else []
        for recipient_type, recipients in (("owner", requester_email), ("admin", admin_recipients)):
            result = queue_notification(
                f"fault-escalation-{recipient_type}", fault["id"], str(due_date),
                -fault_escalation_days, recipients,
                f"GoodEarth: overdue fault request - {fault['title']}",
                f"Fault request '{fault['title']}' remains open {days_overdue} days after its due date.",
            )
            counts[result] = counts.get(result, 0) + 1

    add_audit(None, "system", "run-notifications", "notification", "", counts)
    return counts


def setup():
    os.makedirs(DATA, exist_ok=True)
    os.makedirs(os.path.join(DATA, "backups"), exist_ok=True)
    os.makedirs(os.path.join(DATA, "certificates"), exist_ok=True)
    os.makedirs(os.path.join(DATA, "asset-files"), exist_ok=True)

    with closing(sqlite3.connect(DB, timeout=15)) as con, con:
        con.row_factory = sqlite3.Row
        legacy = any(table_exists(con, name) for name in ("ewaste", "task", "log"))
        if legacy and not table_exists(con, "users"):
            stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            backup_database(os.path.join(DATA, "backups", f"itops-pre-upgrade-{stamp}.db"))

        con.execute(
            "CREATE TABLE IF NOT EXISTS ewaste("
            "id INTEGER PRIMARY KEY, asset_tag TEXT,item TEXT,serial TEXT,department TEXT,reason TEXT,"
            "location TEXT,data_bearing TEXT,status TEXT,wipe_method TEXT,recycler TEXT,certificate TEXT,entry_date TEXT)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS task("
            "id INTEGER PRIMARY KEY, title TEXT,asset TEXT,every_days TEXT,next_due TEXT,owner TEXT,active TEXT)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS log("
            "id INTEGER PRIMARY KEY, task_id INTEGER, done_on TEXT, done_by TEXT,result TEXT,notes TEXT)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS maintenance_plans("
            "id INTEGER PRIMARY KEY, task_id INTEGER NOT NULL, category TEXT NOT NULL DEFAULT '',"
            "scheduled_for TEXT NOT NULL,"
            "assignees TEXT NOT NULL DEFAULT '[]', departments TEXT NOT NULL DEFAULT '[]',"
            "locations TEXT NOT NULL DEFAULT '[]', notes TEXT NOT NULL DEFAULT '',"
            "status TEXT NOT NULL DEFAULT 'Planned', created_by INTEGER, created_at TEXT NOT NULL)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS users("
            "id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, salt TEXT NOT NULL,"
            "full_name TEXT NOT NULL, department TEXT NOT NULL DEFAULT '', role TEXT NOT NULL,"
            "status TEXT NOT NULL DEFAULT 'Pending', failed_attempts INTEGER NOT NULL DEFAULT 0,"
            "locked_until REAL NOT NULL DEFAULT 0, must_change_password INTEGER NOT NULL DEFAULT 0,"
            "created_at TEXT NOT NULL, approved_by INTEGER)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS auth_failures("
            "username TEXT PRIMARY KEY, failures INTEGER NOT NULL, locked_until REAL NOT NULL DEFAULT 0)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS sessions("
            "token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, csrf TEXT NOT NULL,"
            "expires_at REAL NOT NULL, created_at TEXT NOT NULL)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS assets("
            "id INTEGER PRIMARY KEY, asset_tag TEXT NOT NULL, name TEXT NOT NULL, category TEXT NOT NULL DEFAULT '',"
            "serial TEXT NOT NULL DEFAULT '', department TEXT NOT NULL DEFAULT '', location TEXT NOT NULL DEFAULT '',"
            "status TEXT NOT NULL DEFAULT 'In service', assigned_to TEXT NOT NULL DEFAULT '',"
            "created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS fault_requests("
            "id INTEGER PRIMARY KEY, requester_id INTEGER NOT NULL, department TEXT NOT NULL,"
            "asset_id INTEGER, title TEXT NOT NULL, description TEXT NOT NULL, location TEXT NOT NULL DEFAULT '',"
            "status TEXT NOT NULL DEFAULT 'Open', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS pickup_requests("
            "id INTEGER PRIMARY KEY, requester_id INTEGER NOT NULL, department TEXT NOT NULL,"
            "asset_id INTEGER, item TEXT NOT NULL, description TEXT NOT NULL, location TEXT NOT NULL DEFAULT '',"
            "status TEXT NOT NULL DEFAULT 'Pending', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS audit_log("
            "id INTEGER PRIMARY KEY, actor_id INTEGER, actor_name TEXT NOT NULL, action TEXT NOT NULL,"
            "entity TEXT NOT NULL, entity_id TEXT NOT NULL, details TEXT NOT NULL, created_at TEXT NOT NULL)"
        )
        ensure_column(con, "ewaste", "asset_id", "INTEGER")
        ensure_column(con, "ewaste", "approval_status", "TEXT NOT NULL DEFAULT 'Approved'")
        ensure_column(con, "ewaste", "approved_by", "INTEGER")
        ensure_column(con, "ewaste", "approved_at", "TEXT")
        ensure_column(con, "ewaste", "approval_comment", "TEXT NOT NULL DEFAULT ''")
        ensure_column(con, "ewaste", "certificate_file", "TEXT NOT NULL DEFAULT ''")
        ensure_column(con, "ewaste", "created_by", "INTEGER")
        ensure_column(con, "assets", "attachment_file", "TEXT NOT NULL DEFAULT ''")
        ensure_column(con, "assets", "attachment_name", "TEXT NOT NULL DEFAULT ''")
        for column in (
            "manufacturer", "model", "operating_system", "processor", "memory", "storage",
            "condition", "cost", "purchase_date",
        ):
            ensure_column(con, "assets", column, "TEXT NOT NULL DEFAULT ''")
        ensure_column(con, "assets", "archived_at", "TEXT NOT NULL DEFAULT ''")
        ensure_column(con, "task", "asset_id", "INTEGER")
        ensure_column(con, "task", "archived_at", "TEXT NOT NULL DEFAULT ''")
        ensure_column(con, "task", "category", "TEXT NOT NULL DEFAULT ''")
        ensure_column(con, "task", "notes", "TEXT NOT NULL DEFAULT ''")
        ensure_column(con, "task", "assignees", "TEXT NOT NULL DEFAULT '[]'")
        ensure_column(con, "task", "departments", "TEXT NOT NULL DEFAULT '[]'")
        ensure_column(con, "task", "locations", "TEXT NOT NULL DEFAULT '[]'")
        ensure_column(con, "task", "asset_ids", "TEXT NOT NULL DEFAULT '[]'")
        ensure_column(con, "log", "created_by", "INTEGER")
        ensure_column(con, "log", "assignees", "TEXT NOT NULL DEFAULT '[]'")
        ensure_column(con, "log", "departments", "TEXT NOT NULL DEFAULT '[]'")
        ensure_column(con, "log", "locations", "TEXT NOT NULL DEFAULT '[]'")
        ensure_column(con, "log", "checklist", "TEXT NOT NULL DEFAULT '[]'")
        ensure_column(con, "log", "plan_id", "INTEGER")
        ensure_column(con, "maintenance_plans", "category", "TEXT NOT NULL DEFAULT ''")
        con.execute("CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_maintenance_plans_due ON maintenance_plans(status,scheduled_for)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_fault_department ON fault_requests(department)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_pickup_department ON pickup_requests(department)")
        con.execute("INSERT OR IGNORE INTO settings(key,value) VALUES('organization','GoodEarth EcoTechOps')")
        con.execute("INSERT OR IGNORE INTO settings(key,value) VALUES('departments','IT')")

        # Backfill inventory links without changing any legacy row values.
        assets_by_tag = {
            row["asset_tag"]: row["id"]
            for row in con.execute("SELECT id,asset_tag FROM assets")
        }
        for row in con.execute("SELECT * FROM ewaste WHERE asset_id IS NULL").fetchall():
            tag = row["asset_tag"] or f"LEGACY-EWASTE-{row['id']}"
            asset_id = assets_by_tag.get(tag)
            if asset_id is None:
                cur = con.execute(
                    "INSERT INTO assets(asset_tag,name,category,serial,department,location,status,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?)",
                    (tag, row["item"] or tag, row["item"] or "", row["serial"] or "", row["department"] or "",
                     row["location"] or "", "Retired", now_text(), now_text()),
                )
                asset_id = cur.lastrowid
                assets_by_tag[tag] = asset_id
            con.execute("UPDATE ewaste SET asset_id=? WHERE id=?", (asset_id, row["id"]))
        for row in con.execute("SELECT * FROM task WHERE asset_id IS NULL").fetchall():
            name = row["asset"] or f"Legacy task asset {row['id']}"
            asset_id = assets_by_tag.get(name)
            if asset_id is None:
                cur = con.execute(
                    "INSERT INTO assets(asset_tag,name,status,created_at,updated_at) VALUES(?,?,?,?,?)",
                    (f"LEGACY-TASK-{row['id']}", name, "In service", now_text(), now_text()),
                )
                asset_id = cur.lastrowid
                assets_by_tag[name] = asset_id
            con.execute("UPDATE task SET asset_id=? WHERE id=?", (asset_id, row["id"]))
        for row in con.execute("SELECT id,asset_id,asset_ids FROM task").fetchall():
            if stored_list(row["asset_ids"]):
                continue
            if row["asset_id"]:
                con.execute(
                    "UPDATE task SET asset_ids=? WHERE id=?",
                    (json.dumps([str(row["asset_id"])]), row["id"]),
                )
    run_migrations()


def make_password_hash(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)
    return salt.hex(), digest.hex()


def password_matches(password, salt_hex, digest_hex):
    try:
        salt = bytes.fromhex(salt_hex)
    except ValueError:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS).hex()
    return hmac.compare_digest(actual, digest_hex)


def validate_password(password):
    if len(password) < 12:
        raise ValueError("Password must be at least 12 characters.")


def create_or_reset_admin(username="admin"):
    username = username.strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{1,39}", username):
        raise ValueError("Use a 2-40 character username with letters, numbers, dot, underscore, or hyphen.")
    temporary = secrets.token_urlsafe(18)
    salt, digest = make_password_hash(temporary)
    row = q("SELECT * FROM users WHERE username=?", (username,))
    if row:
        run(
            "UPDATE users SET password_hash=?,salt=?,role='Admin',status='Active',must_change_password=1,"
            "failed_attempts=0,locked_until=0 WHERE id=?",
            (digest, salt, row[0]["id"]),
        )
        run("DELETE FROM sessions WHERE user_id=?", (row[0]["id"],))
    else:
        user_id, _ = run(
            "INSERT INTO users(username,password_hash,salt,full_name,department,role,status,must_change_password,created_at) "
            "VALUES(?,?,?,?,?,'Admin','Active',1,?)",
            (username, digest, salt, username, "", now_text()),
        )
        add_audit(None, "CLI", "bootstrap-admin", "user", user_id, {"username": username})
    run("DELETE FROM auth_failures WHERE username=?", (username,))
    if row:
        add_audit(None, "CLI", "reset-admin", "user", row[0]["id"], {"username": username})
    return temporary


def bootstrap_admin():
    if q("SELECT id FROM users WHERE role='Admin'"):
        print("An Admin account already exists. Use `python3 app.py reset-admin [username]` if it needs recovery.")
        return
    temporary = create_or_reset_admin("admin")
    print("Initial Admin account created. Sign in as admin with this one-time password, then change it:")
    print(temporary)


def list_backups():
    folder = os.path.join(DATA, "backups")
    if not os.path.isdir(folder):
        return []
    return sorted(
        name for name in os.listdir(folder)
        if re.fullmatch(r"itops-(?:pre-upgrade-)?[0-9]{8}T[0-9]{6}Z\.(?:db|zip)", name)
        and os.path.isfile(os.path.join(folder, name))
    )


def e(value):
    return escape(str(value if value is not None else ""), quote=True)


def valid_email(value):
    return bool(re.fullmatch(r"[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+", value))


def field(name, label, kind="text", value="", required=False, choices=(), extra=""):
    req = " required" if required else ""
    val = e(value)
    if choices:
        options = ""
        for choice in choices:
            option_value, label_text = choice if isinstance(choice, tuple) else (choice, choice)
            selected = " selected" if str(option_value) == str(value) else ""
            options += f"<option value='{e(option_value)}'{selected}>{e(label_text)}</option>"
        control = f"<select id='{e(name)}' name='{e(name)}'{req}{extra}>{options}</select>"
    elif kind == "textarea":
        control = f"<textarea id='{e(name)}' name='{e(name)}'{req}>{val}</textarea>"
    elif kind == "password":
        return (
            f"<div class='password-field'><label for='{e(name)}'>{e(label)}</label>"
            f"<div class='password-input'><input id='{e(name)}' name='{e(name)}' type='password' value='{val}'{req}{extra}>"
            f"<button class='password-toggle secondary' type='button' aria-controls='{e(name)}' "
            "aria-label='Show password' aria-pressed='false' title='Show password'>"
            "<svg aria-hidden='true' viewBox='0 0 24 24'><path d='M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z'/>"
            "<circle cx='12' cy='12' r='3'/><path class='password-slash' d='M3 3l18 18' hidden/></svg>"
            "</button></div></div>"
        )
    else:
        control = f"<input id='{e(name)}' name='{e(name)}' type='{e(kind)}' value='{val}'{req}{extra}>"
    return f"<label for='{e(name)}'>{e(label)}{control}</label>"


def checkbox_group(name, label, choices, selected=(), open=False):
    selected_values = {str(value) for value in selected}
    boxes = []
    for value, label_text in choices:
        checked = " checked" if str(value) in selected_values else ""
        boxes.append(
            f"<label><input type='checkbox' name='{e(name)}[]' "
            f"value='{e(value)}'{checked}>{e(label_text)}</label>"
        )
    content = "".join(boxes) or "<span class='muted'>No options available.</span>"
    selection_label = (
        f"{len(selected_values)} selected" if selected_values else "Choose..."
    )
    open_attribute = " open" if open else ""
    return (
        f"<details class='multi-select'{open_attribute}><summary data-multi-select-summary "
        f"data-placeholder='{e(label)}'>{e(label)}: {selection_label}</summary>"
        f"<fieldset class='multi-select-options'><legend>{e(label)}</legend>"
        f"{content}</fieldset></details>"
    )


def editable_list(name, label, values):
    rows = "".join(
        "<div class='editable-list-row'><label>"
        + e(label)
        + f"<input name='{e(name)}[]' value='{e(value)}' maxlength='100' required></label>"
        + "<button type='button' class='secondary' data-editable-remove>Remove</button></div>"
        for value in values
    )
    return (
        f"<fieldset class='editable-list' data-editable-list><legend>{e(label)} list</legend>"
        f"<div data-editable-items>{rows}</div>"
        f"<template data-editable-template><div class='editable-list-row'><label>"
        f"{e(label)}<input name='{e(name)}[]' maxlength='100' required></label>"
        "<button type='button' class='secondary' data-editable-remove>Remove</button></div></template>"
        f"<button type='button' class='secondary' data-editable-add>Add {e(label.lower())}</button>"
        "</fieldset>"
    )


def stored_list(value):
    try:
        decoded = json.loads(value or "[]")
    except (TypeError, json.JSONDecodeError):
        return []
    return [str(item) for item in decoded if isinstance(item, (str, int))]


def table(headers, rows):
    if not rows:
        return "<p class='empty'>No records found.</p>"
    head = "".join(f"<th>{e(item)}</th>" for item in headers)
    body = "".join(
        "<tr class='eco-detail-row' data-eco-detail tabindex='0' aria-haspopup='dialog'>"
        + "".join(f"<td>{cell}</td>" for cell in row)
        + "</tr>"
        for row in rows
    )
    return f"<div class='table-wrap'><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"


def eco_drawer(dialog_id, title, content, auto_open=False):
    auto = " data-eco-autoshow" if auto_open else ""
    return (
        f"<dialog class='eco-drawer' id='{e(dialog_id)}' aria-labelledby='{e(dialog_id)}-title'{auto}>"
        f"<div class='eco-drawer-header'><h2 id='{e(dialog_id)}-title'>{e(title)}</h2>"
        "<button type='button' class='secondary' data-eco-close aria-label='Close panel'>Close</button></div>"
        f"<div class='eco-drawer-content'>{content}</div></dialog>"
    )


def eco_popover(popover_id, label, content):
    return (
        f"<button type='button' class='secondary eco-popover-trigger' popovertarget='{e(popover_id)}' "
        f"aria-controls='{e(popover_id)}'>{e(label)} ▾</button>"
        f"<div id='{e(popover_id)}' popover class='eco-popover'>{content}</div>"
    )


def eco_kpi(value, label, detail):
    return (
        f"<div class='card eco-kpi' tabindex='0' role='button' aria-haspopup='dialog' "
        f"data-eco-title='{e(label)}' data-eco-summary='{e(detail)}'>"
        f"<strong>{e(value)}</strong><span>{e(label)}</span></div>"
    )


def csrf_input(user):
    return f"<input type='hidden' name='csrf' value='{e(user['csrf'])}'>" if user and user.get("csrf") else ""


def form_start(action, user, enctype=""):
    encoded = f" enctype='{e(enctype)}'" if enctype else ""
    return f"<form method='post' action='{e(action)}'{encoded}>{csrf_input(user)}"


def option_rows(items, empty_label="Choose..."):
    return [("", empty_label)] + [(str(row["id"]), f"{row['asset_tag']} - {row['name']}") for row in items]


def status_badge(status):
    cls = re.sub(r"[^a-z0-9]+", "-", str(status).lower()).strip("-")
    return f"<span class='badge {e(cls)}'>{e(status)}</span>"


CSS = """
:root{color-scheme:light dark;--bg:#f4f7f6;--panel:#fff;--ink:#172a27;--muted:#60716d;--line:#d8e2df;--brand:#087766;--danger:#a92d2d;--warn:#946200;--shadow:0 6px 24px #1232;--select-surface:#1c2623;--select-border:#2e3d38;--select-ink:#e6ecea;--select-accent:#5ec7a2;--select-hover:#212d29}
@media(prefers-color-scheme:dark){:root{--bg:#101b19;--panel:#192724;--ink:#e6efec;--muted:#a5b7b2;--line:#344640;--brand:#60c8b3;--danger:#ff8c82;--warn:#ffd174;--shadow:0 6px 24px #0005;--select-surface:#1c2623;--select-border:#2e3d38;--select-ink:#e6ecea;--select-accent:#5ec7a2;--select-hover:#212d29}}
@media(prefers-color-scheme:light){:root{--select-surface:#fff;--select-border:#d8e2df;--select-ink:#172a27;--select-accent:#087766;--select-hover:#f4f7f6}}
:root{--eco-surface:#161d1c;--eco-input:#1f2927;--eco-border:#2e3b38;--eco-ink:#e6ecea;--eco-accent:#5cd6c0}
html[data-theme=light]{color-scheme:light;--bg:#f4f7f6;--panel:#fff;--ink:#172a27;--muted:#60716d;--line:#d8e2df;--brand:#087766;--danger:#a92d2d;--warn:#946200}
html[data-theme=dark]{color-scheme:dark;--bg:#101b19;--panel:#192724;--ink:#e6efec;--muted:#a5b7b2;--line:#344640;--brand:#60c8b3;--danger:#ff8c82;--warn:#ffd174;--select-surface:#1c2623;--select-border:#2e3d38;--select-ink:#e6ecea;--select-accent:#5ec7a2;--select-hover:#212d29}
html[data-theme=light]{--select-surface:#fff;--select-border:#d8e2df;--select-ink:#172a27;--select-accent:#087766;--select-hover:#f4f7f6;--eco-surface:#fff;--eco-input:#fff;--eco-border:#d8e2df;--eco-ink:#172a27;--eco-accent:#087766}
html[data-theme=dark]{--eco-surface:#161d1c;--eco-input:#1f2927;--eco-border:#2e3b38;--eco-ink:#e6ecea;--eco-accent:#5cd6c0}
@media(prefers-color-scheme:light){:root{--eco-surface:#fff;--eco-input:#fff;--eco-border:#d8e2df;--eco-ink:#172a27;--eco-accent:#087766}}
@media(prefers-color-scheme:dark){:root{--eco-surface:#161d1c;--eco-input:#1f2927;--eco-border:#2e3b38;--eco-ink:#e6ecea;--eco-accent:#5cd6c0}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,sans-serif}
a{color:var(--brand)}button,.button{border:0;border-radius:7px;background:var(--brand);color:#fff;padding:10px 15px;font:inherit;font-weight:650;text-decoration:none;cursor:pointer}
button,.button,.nav a,input,select,textarea,tbody tr{transition:background-color .18s ease,color .18s ease,border-color .18s ease,box-shadow .18s ease,transform .18s ease,filter .18s ease}
button.secondary,.button.secondary{background:var(--panel);color:var(--ink);border:1px solid var(--line)}button.danger{background:var(--danger);color:#fff}
input,select,textarea{display:block;width:100%;margin-top:5px;border:1px solid var(--line);border-radius:7px;padding:10px;background:var(--panel);color:var(--ink);font:inherit}
input:focus-visible,select:focus-visible,textarea:focus-visible{outline:none;border-color:#6ecba9;box-shadow:0 0 0 2px rgba(110,203,169,.25)}
.custom-select{position:relative;width:100%;margin-top:5px}
.custom-select-field{min-width:0}
.filters>.custom-select-field{min-width:160px;flex:1}
.custom-select.is-open{z-index:1001}
.custom-select-source{position:absolute!important;width:1px!important;height:1px!important;padding:0!important;margin:-1px!important;overflow:hidden!important;clip:rect(0,0,0,0)!important;white-space:nowrap!important;border:0!important;opacity:0!important;pointer-events:none!important}
.custom-select-trigger{display:flex;align-items:center;justify-content:space-between;gap:12px;width:100%;min-height:42px;padding:9px 12px;border:1px solid var(--select-border);border-radius:7px;background:var(--select-surface);color:var(--select-ink);text-align:left;font-weight:500}
.custom-select-trigger:focus-visible{outline:none;border-color:var(--select-accent);box-shadow:0 0 0 2px rgba(94,199,162,.25)}
.custom-select-chevron{width:9px;height:9px;flex:none;border-right:2px solid currentColor;border-bottom:2px solid currentColor;transform:rotate(45deg) translateY(-2px);transition:transform .18s ease}
.custom-select.is-open .custom-select-chevron{transform:rotate(225deg) translate(-2px,-1px)}
.custom-select-menu{position:absolute;z-index:1000;top:calc(100% + 6px);left:0;right:0;max-height:250px;overflow:auto;padding:5px;border:1px solid var(--select-border);border-radius:8px;background:var(--select-surface);color:var(--select-ink);box-shadow:0 10px 24px rgba(0,0,0,.45);opacity:0;transform:translateY(-6px) scale(.98);transform-origin:top center;transition:opacity 160ms ease,transform 160ms ease}
.custom-select-menu[hidden]{display:none}
.custom-select.is-open .custom-select-menu{opacity:1;transform:translateY(0) scale(1)}
.custom-select-option{padding:9px 11px;border-radius:5px;cursor:pointer;transition:background-color .18s ease,color .18s ease,padding-left .18s ease}
.custom-select-option[aria-selected=true]{background:#5ec7a2;color:#0e1714;font-weight:700}
.custom-select-option.is-active:not([aria-selected=true]){background:rgba(94,199,162,.15);color:#5ec7a2;padding-left:15px}
.custom-select-option[aria-disabled=true]{opacity:.5;cursor:not-allowed}
dialog.eco-drawer,dialog.eco-modal{padding:0;border:1px solid rgba(92,214,192,.45);border-radius:14px;background:var(--eco-surface);color:var(--eco-ink);box-shadow:0 0 24px rgba(92,214,192,.16),0 16px 40px rgba(0,0,0,.65);max-width:calc(100vw - 24px);max-height:calc(100dvh - 24px)}
dialog.eco-drawer{position:fixed;inset:0 0 0 auto;margin:0;width:min(620px,100vw);height:100dvh;max-height:100dvh;border-radius:16px 0 0 16px;transform:translateX(100%);transition:transform 220ms ease}
dialog.eco-drawer[open]{transform:translateX(0)}
dialog.eco-modal{width:min(560px,calc(100vw - 24px));margin:auto;opacity:0;transform:translateY(10px) scale(.97);transition:opacity 180ms ease,transform 180ms ease}
dialog.eco-modal[open]{opacity:1;transform:translateY(0) scale(1)}
@starting-style{dialog.eco-drawer[open]{transform:translateX(100%)}dialog.eco-modal[open]{opacity:0;transform:translateY(10px) scale(.97)}}
dialog.eco-drawer[open].is-closing{transform:translateX(100%)}
dialog.eco-modal[open].is-closing{opacity:0;transform:translateY(10px) scale(.97)}
dialog.eco-drawer::backdrop,dialog.eco-modal::backdrop{background:rgba(3,10,8,.62);backdrop-filter:blur(5px);transition:background .18s ease,backdrop-filter .18s ease}
.eco-drawer-header,.eco-modal-header{display:flex;align-items:center;justify-content:space-between;gap:14px;padding:20px 24px;border-bottom:1px solid var(--eco-border)}
.eco-drawer-header h2,.eco-modal-header h2{margin:0}
.eco-drawer-content,.eco-modal-content{padding:22px 24px;overflow:auto;max-height:calc(100dvh - 90px)}
.eco-drawer-content form{display:grid;gap:16px}
.eco-drawer-content input,.eco-drawer-content select,.eco-drawer-content textarea,.eco-popover input,.eco-popover select{background:var(--eco-input);border-color:var(--eco-border);color:var(--eco-ink)}
.eco-modal-content dl{display:grid;grid-template-columns:minmax(110px,auto) 1fr;gap:10px 16px;margin:0}
.eco-modal-content dt{color:var(--muted);font-weight:700}
.eco-modal-content dd{margin:0;overflow-wrap:anywhere}
[popover].eco-popover{position:fixed;inset:auto;margin:0;width:min(360px,calc(100vw - 24px));max-height:min(70vh,520px);overflow:auto;padding:16px;border:1px solid rgba(92,214,192,.45);border-radius:12px;background:var(--eco-surface);color:var(--eco-ink);box-shadow:0 0 24px rgba(92,214,192,.16),0 16px 40px rgba(0,0,0,.65)}
[popover].eco-popover:popover-open{animation:eco-pop-in 160ms ease both}
@keyframes eco-pop-in{from{opacity:0;transform:translateY(-6px) scale(.98)}to{opacity:1;transform:translateY(0) scale(1)}}
.eco-popover .filters,.eco-popover form{display:grid;align-items:stretch;gap:10px}
.eco-popover .filters label{min-width:0}
.eco-page-actions{display:flex;justify-content:flex-end;align-items:center;gap:10px;margin:0 0 18px}
.eco-drawer-trigger,.eco-popover-trigger{box-shadow:0 0 0 1px rgba(92,214,192,.2)}
.eco-detail-row{cursor:pointer;outline:none}
.eco-detail-row:focus-visible{outline:2px solid #5cd6c0;outline-offset:-2px;box-shadow:inset 3px 0 0 #5cd6c0,0 0 0 4px rgba(92,214,192,.25)}
.eco-kpi{cursor:pointer;transition:box-shadow .18s ease,transform .18s ease}
.eco-kpi:focus-visible{outline:2px solid #5cd6c0;box-shadow:0 0 0 4px rgba(92,214,192,.25)}
.eco-popover-trigger:focus-visible,.eco-drawer-trigger:focus-visible,.eco-modal button:focus-visible,.eco-drawer button:focus-visible,.eco-popover a:focus-visible{outline:2px solid #5cd6c0;outline-offset:2px;box-shadow:0 0 0 4px rgba(92,214,192,.25)}
.eco-row-actions-trigger{padding:6px 10px;line-height:1}
.eco-confirm-actions{display:flex;justify-content:flex-end;gap:10px;padding:0 24px 20px}
.multi-select{position:relative;min-width:0}
.multi-select summary{display:flex;align-items:center;justify-content:space-between;gap:10px;min-height:42px;padding:9px 12px;border:1px solid var(--eco-border);border-radius:7px;background:var(--eco-input);color:var(--eco-ink);cursor:pointer;list-style:none}
.multi-select summary::-webkit-details-marker{display:none}
.multi-select summary::after{content:"";width:8px;height:8px;flex:none;border-right:2px solid currentColor;border-bottom:2px solid currentColor;transform:rotate(45deg) translateY(-2px);transition:transform .18s ease}
.multi-select[open] summary{border-color:var(--eco-accent);border-radius:7px 7px 0 0}
.multi-select[open] summary::after{transform:rotate(225deg) translate(-2px,-1px)}
.multi-select summary:focus-visible{outline:2px solid var(--eco-accent);outline-offset:2px;box-shadow:0 0 0 4px rgba(92,214,192,.2)}
.multi-select-options{position:absolute;z-index:1100;top:100%;left:0;right:0;max-height:260px;overflow:auto;margin:0;padding:10px;border:1px solid var(--eco-border);border-top:0;border-radius:0 0 8px 8px;background:var(--eco-surface);color:var(--eco-ink);box-shadow:0 10px 24px rgba(0,0,0,.35)}
.multi-select-options legend{padding:0 4px;font-weight:700}
.multi-select-options label{display:flex;align-items:flex-start;gap:8px;padding:5px 3px;font-weight:500}
.multi-select-options input[type=checkbox]{display:inline-block;flex:none;width:auto;margin:4px 0 0;accent-color:var(--eco-accent)}
.eco-drawer-content .multi-select-options{position:static;max-height:180px;border-top:1px solid var(--eco-border);border-radius:0 0 8px 8px}
.editable-list{display:grid;gap:10px;margin:0;padding:12px;border:1px solid var(--eco-border);border-radius:8px}
.editable-list legend{padding:0 5px;font-weight:700}
.editable-list>div{display:grid;gap:10px}
.editable-list-row{display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:end;gap:10px}
.editable-list-row label{margin:0}
@media (hover:hover){.multi-select summary:hover{border-color:var(--eco-accent);background:var(--select-hover)}.multi-select-options label:hover{background:rgba(92,214,192,.08)}}
@media print{.multi-select{display:none!important}}
.editable-list{break-inside:avoid}
.manual-asset-details{grid-column:1/-1;padding:12px;border:1px solid var(--eco-border);border-radius:8px}
.manual-asset-details>summary{font-weight:700;cursor:pointer}
.manual-asset-details[open]>summary{margin-bottom:10px;color:var(--eco-accent)}
textarea{min-height:100px;resize:vertical}label{display:block;font-weight:600}.layout{min-height:100vh;display:grid;grid-template-columns:235px 1fr}
aside{background:var(--panel);border-right:1px solid var(--line);padding:22px 16px;display:flex;flex-direction:column;gap:12px}
.brand{font-size:20px;font-weight:800;margin:0 8px 10px}.nav a{display:block;padding:9px 11px;margin:2px 0;border-radius:7px;text-decoration:none;color:var(--ink)}
.nav a:focus-visible,.sidebar-bottom form[action='/logout'] button:focus-visible{background-color:rgba(255,255,255,.06);color:#fff;transform:translateX(3px)}
.identity{border-top:1px solid var(--line);padding:14px 8px 0;color:var(--muted);font-size:13px;margin-top:auto}.main{max-width:1450px;width:100%;padding:28px 32px;margin:0 auto}
h1{font-size:30px;margin:0 0 18px}h2{font-size:20px;margin-top:28px}.muted{color:var(--muted)}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin:18px 0}
.card,.panel{background:var(--panel);border:1px solid var(--line);border-radius:11px;padding:17px;box-shadow:var(--shadow)}.card strong{display:block;font-size:30px}.card span{color:var(--muted)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px}.actions{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:12px 0}
.table-wrap{overflow:auto;background:var(--panel);border:1px solid var(--line);border-radius:9px;margin:12px 0}table{border-collapse:collapse;width:100%;min-width:650px}th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}th{font-size:13px;color:var(--muted);background:var(--panel)}tr:last-child td{border-bottom:0}
.badge{display:inline-block;padding:3px 8px;border-radius:999px;background:var(--bg);border:1px solid var(--line);font-size:12px;font-weight:700}.badge-open,.badge-pending,.badge-overdue{color:var(--warn)}.badge-approved,.badge-active,.badge-in-service,.badge-completed{color:var(--brand)}.badge-rejected,.badge-disabled,.badge-disposed{color:var(--danger)}
.notice{padding:12px 15px;border-radius:8px;background:var(--panel);border:1px solid var(--brand);margin:12px 0}.error{border-color:var(--danger);color:var(--danger)}.empty{color:var(--muted);padding:8px}
.filters{display:flex;gap:10px;align-items:end;flex-wrap:wrap}.filters label{min-width:160px}.filters button{height:42px}
.auth-page{min-height:100vh;display:grid;place-items:center;padding:24px}
.auth{width:100%;max-width:520px;margin:0 auto;padding:25px}.auth h1{font-size:25px}.auth label{margin:14px 0}
.auth-branding{text-align:center;margin:0 0 28px}
.auth .auth-branding h1{font-size:clamp(1.7rem,5vw,2.4rem);line-height:1.15;letter-spacing:-.04em;margin:0;color:var(--brand)}
.auth-branding h1 span{display:block}
.auth-branding h1 span+span{font-size:.52em;font-weight:650;letter-spacing:.015em;color:var(--muted);margin-top:7px}
.auth-title{text-align:center;font-size:1.35rem;margin:0 0 18px}
.password-field{display:block}.password-input{position:relative;margin-top:5px}.password-input input{margin-top:0;padding-right:48px}
.password-toggle{position:absolute;right:5px;top:50%;transform:translateY(-50%);width:38px;height:38px;padding:8px;display:grid;place-items:center}
.password-toggle svg{width:20px;height:20px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.password-toggle .password-slash[hidden]{display:none}
.sidebar-bottom{display:flex;gap:8px;flex-wrap:wrap}.sidebar-bottom form{margin:0}.sidebar-bottom button{padding:6px 9px;font-size:13px}
html[data-theme=light] .sidebar-bottom form[action='/theme'] button[value='light'],
html[data-theme=dark] .sidebar-bottom form[action='/theme'] button[value='dark'],
html[data-theme=system] .sidebar-bottom form[action='/theme'] button[value='system']{background:var(--brand);color:var(--panel);border-color:var(--brand);font-weight:750}
@media (hover: hover){
button:not(.secondary):not(.danger):not(.custom-select-trigger):hover,.button:not(.secondary):not(.danger):hover{filter:brightness(1.06);box-shadow:0 0 14px rgba(92,214,192,.45);transform:translateY(-1px)}
.nav a:hover,.sidebar-bottom form[action='/logout'] button:hover{background-color:rgba(255,255,255,.06);color:#fff;transform:translateX(3px)}
.sidebar-bottom form[action='/theme'] button:hover{background-color:var(--bg);border-color:var(--brand)}
input:hover,select:hover,textarea:hover{border-color:rgba(110,203,169,.7)}
tbody tr:hover{background-color:rgba(110,203,169,.05)}
.custom-select-trigger:hover{border-color:var(--select-accent);background:var(--select-hover)}
.custom-select-option:not([aria-disabled=true]):not([aria-selected=true]):hover{background:rgba(94,199,162,.15);color:#5ec7a2;padding-left:15px}
.eco-detail-row:hover{background:rgba(92,214,192,.055);box-shadow:inset 3px 0 0 #5cd6c0}
}
button:not(.secondary):not(.danger):not(.custom-select-trigger):active,.button:not(.secondary):not(.danger):active,
.sidebar-bottom form[action='/theme'] button:active,.sidebar-bottom form[action='/logout'] button:active{transform:scale(.98)}
html[data-theme=light] .sidebar-bottom form[action='/theme'] button[value='light']:hover,
html[data-theme=dark] .sidebar-bottom form[action='/theme'] button[value='dark']:hover,
html[data-theme=system] .sidebar-bottom form[action='/theme'] button[value='system']:hover{background:var(--brand);color:var(--panel)}
.nav a:active,.sidebar-bottom form[action='/logout'] button:active{transform:scale(.98)}
code,pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--bg);padding:3px 6px;border-radius:5px}
@media(max-width:760px){.layout{grid-template-columns:1fr}aside{border-right:0;border-bottom:1px solid var(--line);padding:12px;gap:6px}.nav{display:flex;gap:4px;overflow:auto}.nav a{white-space:nowrap}.identity{margin-top:4px;padding-top:8px}.main{padding:20px 14px}h1{font-size:25px}}
@media print{*,*::before,*::after{box-shadow:none!important;transform:none!important;transition:none!important}.custom-select-menu,.custom-select-trigger,dialog,.eco-popover,.eco-popover-trigger,.eco-drawer-trigger,.eco-modal-trigger,.eco-page-actions,dialog::backdrop{display:none!important}.custom-select-source{position:static!important;width:auto!important;height:auto!important;margin:0!important;overflow:visible!important;clip:auto!important;opacity:1!important;pointer-events:auto!important;border:1px solid #888!important}aside,.actions,form,.no-print{display:none!important}.layout{display:block}.main{max-width:none;padding:0}.card,.panel{box-shadow:none}.table-wrap{overflow:visible}table{min-width:0;font-size:11px}body{background:white;color:black}}
"""

PASSWORD_TOGGLE_JS = """
document.querySelectorAll('.password-toggle').forEach((button) => {
  const input = document.getElementById(button.getAttribute('aria-controls'));
  const slash = button.querySelector('.password-slash');
  if (!input || !slash) return;

  button.addEventListener('click', () => {
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    const label = show ? 'Hide password' : 'Show password';
    button.setAttribute('aria-label', label);
    button.setAttribute('aria-pressed', String(show));
    button.title = label;
    slash.hidden = show;
  });
});
"""

CUSTOM_SELECT_JS = """
(() => {
  const enhanced = [];
  let nextId = 0;

  function closeDropdown(control) {
    if (!control.isOpen) return;
    control.isOpen = false;
    control.wrapper.classList.remove('is-open');
    control.trigger.setAttribute('aria-expanded', 'false');
    control.trigger.removeAttribute('aria-activedescendant');
    window.clearTimeout(control.closeTimer);
    control.closeTimer = window.setTimeout(() => {
      if (!control.isOpen) control.menu.hidden = true;
    }, 170);
  }

  function closeOthers(current) {
    enhanced.forEach((control) => {
      if (control !== current) closeDropdown(control);
    });
  }

  function setActive(control, index) {
    const enabled = control.options
      .map((option, optionIndex) => option.disabled ? -1 : optionIndex)
      .filter((optionIndex) => optionIndex >= 0);
    if (!enabled.length) return;
    let active = index;
    if (!enabled.includes(active)) active = enabled[0];
    control.activeIndex = active;
    control.items.forEach((item, itemIndex) => item.classList.toggle('is-active', itemIndex === active));
    const activeItem = control.items[active];
    control.trigger.setAttribute('aria-activedescendant', activeItem.id);
    activeItem.scrollIntoView({block: 'nearest'});
  }

  function openDropdown(control) {
    closeOthers(control);
    if (control.isOpen) return;
    control.isOpen = true;
    window.clearTimeout(control.closeTimer);
    control.menu.hidden = false;
    control.trigger.setAttribute('aria-expanded', 'true');
    window.requestAnimationFrame(() => {
      if (control.isOpen) control.wrapper.classList.add('is-open');
    });
    const selectedIndex = control.options.findIndex((option) => option.value === control.select.value);
    setActive(control, selectedIndex);
  }

  function syncSelection(control) {
    const selected = control.options[control.select.selectedIndex];
    control.trigger.firstChild.textContent = selected ? selected.textContent : '';
    control.items.forEach((item, index) => {
      item.setAttribute('aria-selected', String(index === control.select.selectedIndex));
    });
  }

  function choose(control, index) {
    const option = control.options[index];
    if (!option || option.disabled) return;
    control.select.selectedIndex = index;
    syncSelection(control);
    control.select.dispatchEvent(new Event('input', {bubbles: true}));
    control.select.dispatchEvent(new Event('change', {bubbles: true}));
    closeDropdown(control);
    control.trigger.focus();
  }

  document.querySelectorAll('select').forEach((select) => {
    const label = select.closest('label');
    const labelText = label
      ? Array.from(label.childNodes)
        .filter((node) => node.nodeType === Node.TEXT_NODE)
        .map((node) => node.textContent.trim())
        .filter(Boolean)
        .join(' ')
      : (select.getAttribute('aria-label') || select.name || 'Choose an option');
    const wrapper = document.createElement('div');
    wrapper.className = 'custom-select';
    const trigger = document.createElement('button');
    const menu = document.createElement('div');
    const listId = `custom-select-list-${++nextId}`;
    trigger.type = 'button';
    trigger.className = 'custom-select-trigger';
    trigger.setAttribute('role', 'combobox');
    trigger.setAttribute('aria-label', labelText);
    trigger.setAttribute('aria-haspopup', 'listbox');
    trigger.setAttribute('aria-expanded', 'false');
    trigger.setAttribute('aria-controls', listId);
    if (select.required) trigger.setAttribute('aria-required', 'true');
    if (select.disabled) {
      trigger.disabled = true;
      trigger.setAttribute('aria-disabled', 'true');
    }
    menu.id = listId;
    menu.className = 'custom-select-menu';
    menu.setAttribute('role', 'listbox');
    menu.hidden = true;

    const text = document.createElement('span');
    const chevron = document.createElement('span');
    chevron.className = 'custom-select-chevron';
    chevron.setAttribute('aria-hidden', 'true');
    trigger.append(text, chevron);

    const control = {
      select,
      wrapper,
      trigger,
      menu,
      options: Array.from(select.options),
      items: [],
      activeIndex: -1,
      isOpen: false,
      closeTimer: 0,
    };
    control.options.forEach((option, index) => {
      const item = document.createElement('div');
      item.id = `${listId}-option-${index}`;
      item.className = 'custom-select-option';
      item.setAttribute('role', 'option');
      item.setAttribute('aria-selected', 'false');
      if (option.disabled) item.setAttribute('aria-disabled', 'true');
      item.textContent = option.textContent;
      item.addEventListener('mouseenter', () => {
        if (!option.disabled) setActive(control, index);
      });
      item.addEventListener('click', () => choose(control, index));
      control.items.push(item);
      menu.append(item);
    });

    if (label) {
      const fieldWrapper = document.createElement('div');
      fieldWrapper.className = 'custom-select-field';
      label.parentNode.insertBefore(fieldWrapper, label);
      fieldWrapper.append(label, wrapper);
    } else {
      select.parentNode.insertBefore(wrapper, select);
    }
    wrapper.append(select, trigger, menu);
    select.classList.add('custom-select-source');
    select.setAttribute('aria-hidden', 'true');
    select.tabIndex = -1;
    select.addEventListener('change', () => syncSelection(control));
    select.addEventListener('invalid', () => trigger.focus());
    trigger.addEventListener('click', () => {
      if (select.disabled) return;
      if (control.isOpen) closeDropdown(control);
      else openDropdown(control);
    });
    trigger.addEventListener('keydown', (event) => {
      if (select.disabled) return;
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        event.preventDefault();
        if (!control.isOpen) openDropdown(control);
        const step = event.key === 'ArrowDown' ? 1 : -1;
        const start = control.activeIndex >= 0
          ? control.activeIndex
          : (event.key === 'ArrowDown' ? -1 : control.options.length);
        let next = start;
        for (let count = 0; count < control.options.length; count += 1) {
          next = (next + step + control.options.length) % control.options.length;
          if (!control.options[next].disabled) break;
        }
        setActive(control, next);
      } else if (event.key === 'Home' || event.key === 'End') {
        event.preventDefault();
        if (!control.isOpen) openDropdown(control);
        const enabled = control.options
          .map((option, index) => option.disabled ? -1 : index)
          .filter((index) => index >= 0);
        if (enabled.length) setActive(control, event.key === 'Home' ? enabled[0] : enabled[enabled.length - 1]);
      } else if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        if (control.isOpen) choose(control, control.activeIndex);
        else openDropdown(control);
      } else if (event.key === 'Escape') {
        event.preventDefault();
        closeDropdown(control);
      } else if (event.key === 'Tab') {
        closeDropdown(control);
      }
    });
    syncSelection(control);
    enhanced.push(control);
  });

  document.addEventListener('pointerdown', (event) => {
    enhanced.forEach((control) => {
      if (control.isOpen && !control.wrapper.contains(event.target)) closeDropdown(control);
    });
  });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') enhanced.forEach(closeDropdown);
  });
})();
"""


ECO_POPOUT_JS = """
(() => {
  const detailDialog = document.getElementById('eco-detail-modal');
  const confirmDialog = document.getElementById('eco-confirm-modal');
  const pendingForms = new WeakSet();
  const closeTimers = new WeakMap();
  let pendingConfirmation = null;
  let lastFocus = null;

  function showDialog(dialog) {
    if (!dialog || dialog.open) return;
    lastFocus = document.activeElement;
    dialog.showModal();
  }

  function closeDialog(dialog) {
    if (!dialog || !dialog.open || dialog.classList.contains('is-closing')) return;
    dialog.classList.add('is-closing');
    const timer = window.setTimeout(() => {
      if (dialog.open) dialog.close();
      dialog.classList.remove('is-closing');
      closeTimers.delete(dialog);
    }, 190);
    closeTimers.set(dialog, timer);
  }

  document.querySelectorAll('dialog.eco-drawer, dialog.eco-modal').forEach((dialog) => {
    dialog.addEventListener('cancel', (event) => {
      event.preventDefault();
      closeDialog(dialog);
    });
    dialog.addEventListener('click', (event) => {
      if (event.target === dialog) closeDialog(dialog);
    });
    dialog.addEventListener('close', () => {
      window.clearTimeout(closeTimers.get(dialog));
      dialog.classList.remove('is-closing');
      if (lastFocus && document.contains(lastFocus)) lastFocus.focus();
    });
  });

  document.querySelectorAll('[data-eco-autoshow]').forEach(showDialog);

  document.addEventListener('click', (event) => {
    if (event.target.closest('[data-eco-print]')) {
      window.print();
      return;
    }

    const openButton = event.target.closest('[data-eco-open]');
    if (openButton) {
      const dialog = document.getElementById(openButton.dataset.ecoOpen);
      if (dialog instanceof HTMLDialogElement) {
        lastFocus = openButton;
        dialog.showModal();
      }
      return;
    }

    const closeButton = event.target.closest('[data-eco-close]');
    if (closeButton) {
      closeDialog(closeButton.closest('dialog'));
      return;
    }

    const row = event.target.closest('tr[data-eco-detail]');
    if (row && !event.target.closest('a,button,input,select,textarea,form,[role=combobox]')) {
      const headers = Array.from(row.closest('table').querySelectorAll('thead th'));
      const cells = Array.from(row.children).filter((cell) => cell.tagName === 'TD');
      const heading = cells[0]?.innerText.trim() || 'Record details';
      const entries = cells.map((cell, index) => [
        headers[index]?.innerText.trim() || `Field ${index + 1}`,
        cell.innerText.trim(),
      ]).filter((entry) => entry[1]);
      showDetails(heading, entries);
      return;
    }

    const summary = event.target.closest('[data-eco-summary]');
    if (summary) {
      showDetails(summary.dataset.ecoTitle || 'Summary', [['Details', summary.dataset.ecoSummary]]);
    }
  });

  document.addEventListener('keydown', (event) => {
    if ((event.key === 'Enter' || event.key === ' ') &&
        event.target.matches('tr[data-eco-detail], [data-eco-summary]')) {
      event.preventDefault();
      event.target.click();
    }
  });

  function showDetails(title, entries) {
    if (!detailDialog) return;
    detailDialog.querySelector('#eco-detail-title').textContent = title;
    const list = detailDialog.querySelector('#eco-detail-list');
    list.replaceChildren();
    entries.forEach(([label, value]) => {
      const term = document.createElement('dt');
      const description = document.createElement('dd');
      term.textContent = label;
      description.textContent = value;
      list.append(term, description);
    });
    showDialog(detailDialog);
  }

  let actionMenuNumber = 0;
  document.querySelectorAll('tr[data-eco-detail]').forEach((row) => {
    const actions = Array.from(row.querySelectorAll('td form, td a'))
      .filter((element) => element.tagName === 'FORM' || !element.closest('form'));
    if (!actions.length) return;
    const cell = row.querySelector('td:last-child');
    if (!cell) return;
    const id = `eco-row-actions-${++actionMenuNumber}`;
    const trigger = document.createElement('button');
    const panel = document.createElement('div');
    trigger.type = 'button';
    trigger.className = 'secondary eco-popover-trigger eco-row-actions-trigger';
    trigger.textContent = 'Actions ▾';
    trigger.setAttribute('aria-label', 'Open row actions');
    trigger.setAttribute('aria-controls', id);
    trigger.setAttribute('aria-expanded', 'false');
    trigger.setAttribute('popovertarget', id);
    panel.id = id;
    panel.setAttribute('popover', '');
    panel.className = 'eco-popover';
    actions.forEach((action) => panel.append(action));
    cell.append(trigger, panel);
  });

  function positionPopover(panel, trigger) {
    if (!panel.matches(':popover-open') || !trigger) return;
    const rect = trigger.getBoundingClientRect();
    const width = panel.offsetWidth;
    const height = panel.offsetHeight;
    const edge = 12;
    let left = Math.min(Math.max(edge, rect.left), window.innerWidth - width - edge);
    let top = rect.bottom + 8;
    if (top + height > window.innerHeight - edge) top = Math.max(edge, rect.top - height - 8);
    panel.style.left = `${left}px`;
    panel.style.top = `${top}px`;
  }

  document.querySelectorAll('[popover].eco-popover').forEach((panel) => {
    const trigger = Array.from(document.querySelectorAll('[popovertarget]'))
      .find((button) => button.getAttribute('popovertarget') === panel.id);
    panel.addEventListener('toggle', (event) => {
      if (trigger) trigger.setAttribute('aria-expanded', String(event.newState === 'open'));
      if (event.newState === 'open') window.requestAnimationFrame(() => positionPopover(panel, trigger));
    });
    window.addEventListener('resize', () => positionPopover(panel, trigger));
    window.addEventListener('scroll', () => positionPopover(panel, trigger), true);
  });

  document.addEventListener('submit', (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || pendingForms.has(form)) {
      pendingForms.delete(form);
      return;
    }
    let message = form.dataset.ecoConfirm || '';
    if (form.dataset.ecoConfirmDeactivate === 'true') {
      const status = form.querySelector('[name=status]');
      if (form.dataset.currentStatus !== 'Active' || status?.value !== 'Disabled') return;
      message = 'Disable this active user account? The user will be signed out.';
    }
    if (form.dataset.ecoConfirmRequestClose === 'true') {
      const status = form.querySelector('[name=status]');
      if (status?.value === 'Closed' && form.dataset.currentStatus !== 'Closed') {
        message = 'Close this request? It will remain in history and can be reopened.';
      }
    }
    if (form.dataset.ecoApproval === 'true' && event.submitter?.name === 'decision') {
      message = `${event.submitter.value} this disposal request?`;
    }
    if (!message || !confirmDialog) return;
    event.preventDefault();
    pendingConfirmation = {form, submitter: event.submitter};
    confirmDialog.querySelector('#eco-confirm-message').textContent = message;
    showDialog(confirmDialog);
  });

  document.querySelectorAll('[data-eco-confirm-accept]').forEach((button) => {
    button.addEventListener('click', () => {
      const pending = pendingConfirmation;
      pendingConfirmation = null;
      closeDialog(confirmDialog);
      if (!pending) return;
      pendingForms.add(pending.form);
      if (pending.form.requestSubmit) pending.form.requestSubmit(pending.submitter);
      else pending.form.submit();
    });
  });

  document.querySelectorAll('[data-eco-confirm-cancel]').forEach((button) => {
    button.addEventListener('click', () => {
      pendingConfirmation = null;
      closeDialog(confirmDialog);
    });
  });

  document.querySelectorAll('.multi-select').forEach((control) => {
    const summary = control.querySelector('[data-multi-select-summary]');
    const placeholder = summary?.dataset.placeholder || 'Select options';
    const updateSummary = () => {
      const count = control.querySelectorAll('input[type=checkbox]:checked').length;
      summary.textContent = `${placeholder}: ${count ? `${count} selected` : 'Choose...'}`;
    };
    control.addEventListener('change', updateSummary);
    control.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && control.open) {
        control.open = false;
        summary.focus();
      }
    });
    updateSummary();
  });
  document.querySelectorAll('[data-editable-list]').forEach((list) => {
    const items = list.querySelector('[data-editable-items]');
    const template = list.querySelector('[data-editable-template]');
    if (!items || !template) return;
    list.addEventListener('click', (event) => {
      const addButton = event.target.closest('[data-editable-add]');
      if (addButton) {
        const row = template.content.firstElementChild.cloneNode(true);
        items.append(row);
        row.querySelector('input')?.focus();
        return;
      }
      const removeButton = event.target.closest('[data-editable-remove]');
      if (removeButton) {
        const row = removeButton.closest('.editable-list-row');
        row?.remove();
      }
    });
  });
  document.querySelectorAll('[data-manual-asset-select]').forEach((select) => {
    const details = select.form?.querySelector('[data-manual-asset-fields]');
    if (!details) return;
    const syncManualAssetFields = () => {
      details.open = select.value === 'other';
    };
    select.addEventListener('change', syncManualAssetFields);
    syncManualAssetFields();
  });
  document.addEventListener('pointerdown', (event) => {
    document.querySelectorAll('.multi-select[open]').forEach((control) => {
      if (!control.contains(event.target)) control.open = false;
    });
  });
})();
"""


class App(BaseHTTPRequestHandler):
    server_version = "GoodEarth-EcoTechOps/2"

    def log_message(self, fmt, *args):
        super().log_message(fmt, *args)

    def send(self, body, code=200, ctype="text/html; charset=utf-8", headers=()):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        defaults = (
            ("Content-Type", ctype),
            ("Content-Length", str(len(data))),
            ("X-Frame-Options", "DENY"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "same-origin"),
            ("Cache-Control", "no-store"),
            ("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'"),
        )
        response_headers = list(headers)
        if getattr(self, "_session_refresh", None) and not any(
            key.lower() == "set-cookie" and value.startswith("itops_session=")
            for key, value in response_headers
        ):
            response_headers.extend(self._session_refresh)
        for key, value in defaults + tuple(response_headers):
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, target, headers=()):
        self.send("", 303, headers=(("Location", target),) + tuple(headers))

    def cookie_headers(self, name, value, max_age=None, secure=False, http_only=True):
        parts = [f"{name}={value}", "Path=/", "SameSite=Strict"]
        if max_age is not None:
            parts.append(f"Max-Age={max_age}")
        if http_only:
            parts.append("HttpOnly")
        if secure:
            parts.append("Secure")
        return [("Set-Cookie", "; ".join(parts))]

    def secure_cookie(self):
        configured = os.environ.get("ITOPS_COOKIE_SECURE", "").strip().lower()
        if configured in ("1", "true", "yes"):
            return True
        if configured in ("0", "false", "no"):
            return False
        host = urllib.parse.urlsplit("//" + self.headers.get("Host", "")).hostname
        if host in ("localhost", "127.0.0.1", "::1"):
            return False
        return bool(os.environ.get("CODESPACE_NAME"))

    def parse_cookies(self):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except CookieError:
            return {}
        return {key: morsel.value for key, morsel in cookie.items()}

    def current_user(self):
        token = self.parse_cookies().get("itops_session", "")
        if not token or len(token) > 256:
            return None
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        rows = q(
            "SELECT s.csrf,s.expires_at,u.* FROM sessions s JOIN users u ON u.id=s.user_id "
            "WHERE s.token_hash=?",
            (token_hash,),
        )
        if not rows:
            return None
        row = rows[0]
        if row["expires_at"] < time.time() or row["status"] != "Active":
            run("DELETE FROM sessions WHERE token_hash=?", (token_hash,))
            return None
        run("UPDATE sessions SET expires_at=? WHERE token_hash=?", (time.time() + SESSION_SECONDS, token_hash))
        self._session_refresh = self.cookie_headers("itops_session", token, SESSION_SECONDS, self.secure_cookie())
        user = dict(row)
        user["csrf"] = row["csrf"]
        user["token_hash"] = token_hash
        return user

    def create_session(self, user_id):
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        run(
            "INSERT INTO sessions(token_hash,user_id,csrf,expires_at,created_at) VALUES(?,?,?,?,?)",
            (hashlib.sha256(token.encode()).hexdigest(), user_id, csrf, time.time() + SESSION_SECONDS, now_text()),
        )
        return token

    def page(self, title, body, user=None, code=200, message="", headers=()):
        if not message:
            message = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("message", [""])[-1]
        organization = q("SELECT value FROM settings WHERE key='organization'")
        org_name = organization[0]["value"] if organization else "GoodEarth EcoTechOps"
        password_script = "<script src='/show-password.js' defer></script>" if "class='password-toggle" in body else ""
        role = user["role"] if user else ""
        nav_items = []
        if user:
            nav_items.append(("/", "Dashboard"))
            if role in ("Admin", "IT Engineer"):
                nav_items += [("/assets", "Assets"), ("/ewaste", "E-waste"), ("/tasks", "Maintenance")]
            if role == "Manager":
                nav_items.append(("/ewaste", "Disposal approvals"))
            if role in ("Admin", "IT Engineer", "Manager"):
                nav_items += [("/report", "Reports")]
            if role in ("Admin", "IT Engineer", "Department User"):
                nav_items.append(("/requests", "Requests"))
            if role == "Admin":
                nav_items += [
                    ("/admin/users", "Users"), ("/admin/settings", "Settings"),
                    ("/admin/notifications", "Notifications"), ("/admin/backups", "Backups"),
                    ("/admin/audit", "Audit log"),
                ]
            nav = "".join(f"<a href='{e(path)}'>{e(label)}</a>" for path, label in nav_items)
            identity = (
                f"<div class='identity'>{e(user['full_name'])}<br>{e(role)}"
                f"{' | ' + e(user['department']) if user['department'] else ''}</div>"
                f"<div class='sidebar-bottom'><form method='post' action='/theme'>{csrf_input(user)}"
                f"<button class='secondary' name='theme' value='light'>Light</button>"
                f"<button class='secondary' name='theme' value='dark'>Dark</button>"
                f"<button class='secondary' name='theme' value='system'>System</button></form>"
                f"<form method='post' action='/logout'>{csrf_input(user)}<button class='secondary'>Log out</button></form></div>"
            )
            shell = f"<div class='layout'><aside><div class='brand'>{e(org_name)}</div><nav class='nav'>{nav}</nav>{identity}</aside><main class='main'>"
            global_popouts = (
                "<dialog class='eco-modal' id='eco-detail-modal' aria-labelledby='eco-detail-title'>"
                "<div class='eco-modal-header'><h2 id='eco-detail-title'>Record details</h2>"
                "<button type='button' class='secondary' data-eco-close aria-label='Close details'>Close</button></div>"
                "<div class='eco-modal-content'><dl id='eco-detail-list'></dl></div></dialog>"
                "<dialog class='eco-modal' id='eco-confirm-modal' aria-labelledby='eco-confirm-title'>"
                "<div class='eco-modal-header'><h2 id='eco-confirm-title'>Please confirm</h2></div>"
                "<div class='eco-modal-content'><p id='eco-confirm-message'></p></div>"
                "<div class='eco-confirm-actions'><button type='button' class='secondary' data-eco-confirm-cancel>Cancel</button>"
                "<button type='button' data-eco-confirm-accept>Confirm</button></div></dialog>"
            )
            closing = (
                password_script + "<script src='/custom-select.js' defer></script>"
                + "<script src='/eco-popouts.js' defer></script>"
                + global_popouts + "</main></div></body></html>"
            )
        else:
            shell = "<main class='auth panel'>"
            closing = password_script + "<script src='/custom-select.js' defer></script></main></body></html>"
        body_class = "" if user else " class='auth-page'"
        if not user and urllib.parse.urlsplit(self.path).path == "/login":
            heading = (
                "<header class='auth-branding'><h1><span>GoodEarth</span>"
                "<span>E-waste and IT Maintenance</span></h1></header>"
                f"<h2 class='auth-title'>{e(title)}</h2>"
            )
        else:
            heading = f"<h1>{e(title)}</h1>"
        notice = f"<div class='notice'>{e(message)}</div>" if message else ""
        html = (
            "<!doctype html><html lang='en' data-theme='"
            + e(self.parse_cookies().get("itops_theme", "system"))
            + "'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            + f"<title>{e(title)} - {e(org_name)}</title><style>{CSS}</style></head><body{body_class}>"
            + shell + heading + notice + body + closing
        )
        self.send(html, code, headers=headers)

    def fail(self, message, user=None, code=400, title="Could not save"):
        destination = "/admin/users" if user and user["role"] == "Admin" else "/"
        self.page(title, f"<div class='notice error'>{e(message)}</div><p><a href='{destination}'>Return</a></p>", user, code)

    def parse_form(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("Invalid request length.") from None
        if size < 0 or size > MAX_REQUEST_BYTES:
            raise ValueError("Form is too large (maximum 6 MB).")
        body = self.rfile.read(size)
        content_type = self.headers.get("Content-Type", "")
        if content_type.lower().startswith("application/x-www-form-urlencoded"):
            parsed = urllib.parse.parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
            fields = {}
            for key, values in parsed.items():
                if key.endswith("[]"):
                    fields[key[:-2]] = [value.strip() for value in values]
                else:
                    fields[key] = values[-1].strip()
            return fields, {}
        if content_type.lower().startswith("multipart/form-data"):
            message = email.parser.BytesParser(policy=email.policy.default).parsebytes(
                b"Content-Type: " + content_type.encode("ascii", "replace") + b"\r\nMIME-Version: 1.0\r\n\r\n" + body
            )
            fields, files = {}, {}
            for part in message.iter_parts():
                key = part.get_param("name", header="content-disposition")
                if not key:
                    continue
                filename = part.get_filename()
                data = part.get_payload(decode=True) or b""
                if filename is not None:
                    files[key] = (filename, data, part.get_content_type())
                else:
                    charset = part.get_content_charset() or "utf-8"
                    value = data.decode(charset, "replace").strip()
                    if key.endswith("[]"):
                        fields.setdefault(key[:-2], []).append(value)
                    else:
                        fields[key] = value
            return fields, files
        if not body:
            return {}, {}
        raise ValueError("Unsupported form encoding.")

    def origin_ok(self):
        origin = self.headers.get("Origin")
        if not origin:
            return True
        host = self.headers.get("Host", "")
        return urllib.parse.urlsplit(origin).netloc.lower() == host.lower()

    def allowed(self, user, roles):
        return user is not None and (not roles or user["role"] in roles)

    def route_roles(self, path, method):
        if path == "/ewaste":
            return ("Admin", "IT Engineer", "Manager") if method == "GET" else ("Admin", "IT Engineer")
        if path in ("/", "/password", "/logout", "/theme"):
            return ()
        if path in ("/assets", "/asset/save", "/asset/delete", "/asset/archive", "/assets/import", "/assets/import-template.csv"):
            return ("Admin", "IT Engineer")
        if path in ("/ewaste/new", "/ewaste/save", "/ewaste/transition"):
            return ("Admin", "IT Engineer")
        if path in ("/ewaste/approve",):
            return ("Admin", "Manager")
        if path in ("/tasks", "/task/save", "/task/archive", "/done", "/maintenance/plan", "/maintenance/plan/cancel"):
            return ("Admin", "IT Engineer")
        if path in ("/report", "/export"):
            return ("Admin", "IT Engineer", "Manager")
        if path in ("/requests", "/request/fault", "/request/pickup"):
            return ("Admin", "IT Engineer", "Department User")
        if path in ("/request/update", "/request/convert"):
            return ("Admin", "IT Engineer")
        if path.startswith("/certificate/"):
            return ("Admin", "IT Engineer", "Manager")
        if path.startswith("/asset-file/"):
            return ("Admin", "IT Engineer")
        if path.startswith("/admin/") or path.startswith("/backup/"):
            return ("Admin",)
        return None

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/show-password.js":
            return self.send(PASSWORD_TOGGLE_JS, ctype="text/javascript; charset=utf-8")
        if path == "/custom-select.js":
            return self.send(CUSTOM_SELECT_JS, ctype="text/javascript; charset=utf-8")
        if path == "/eco-popouts.js":
            return self.send(ECO_POPOUT_JS, ctype="text/javascript; charset=utf-8")
        args = {k: v[-1] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).items()}
        user = self.current_user()
        if path in ("/login", "/register"):
            return self.get_public(path, user)
        if user is None:
            return self.redirect("/login")
        if user["must_change_password"] and path not in ("/password", "/logout"):
            return self.redirect("/password")
        roles = self.route_roles(path, "GET")
        if roles is None:
            return self.page("Not found", "<p>This page does not exist.</p>", user, 404)
        if not self.allowed(user, roles):
            return self.page("Access denied", "<p>Your role cannot access this page.</p>", user, 403)
        message = args.get("message", "")
        if path == "/":
            return self.dashboard(user)
        if path == "/password":
            return self.password_page(user)
        if path == "/assets":
            return self.assets_page(user, args)
        if path == "/assets/import-template.csv":
            return self.asset_import_template(user)
        if path in ("/ewaste", "/ewaste/new"):
            return self.ewaste_page(user, args)
        if path == "/tasks":
            return self.tasks_page(user, args)
        if path == "/report":
            return self.report_page(user, args)
        if path == "/export":
            return self.export_report(user, args)
        if path == "/requests":
            return self.requests_page(user, args)
        if path == "/request/fault":
            return self.request_form(user, "fault")
        if path == "/request/pickup":
            return self.request_form(user, "pickup")
        if path.startswith("/certificate/"):
            return self.certificate_download(user, path.rsplit("/", 1)[-1])
        if path.startswith("/asset-file/"):
            return self.asset_file_download(user, path.rsplit("/", 1)[-1])
        if path == "/admin/users":
            return self.users_page(user)
        if path == "/admin/settings":
            return self.settings_page(user)
        if path == "/admin/notifications":
            return self.notifications_page(user)
        if path == "/admin/audit":
            return self.audit_page(user, args)
        if path == "/admin/backups":
            return self.backups_page(user)
        if path == "/backup/download":
            return self.backup_download(user, args.get("name", ""))
        return self.page("Not found", "<p>This page does not exist.</p>", user, 404)

    def get_public(self, path, user):
        if user and not user["must_change_password"]:
            return self.redirect("/")
        csrf = self.parse_cookies().get("itops_anon_csrf", "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", csrf):
            csrf = secrets.token_urlsafe(32)
        csrf_field = f"<input type='hidden' name='csrf' value='{e(csrf)}'>"
        csrf_cookie = self.cookie_headers("itops_anon_csrf", csrf, 900, self.secure_cookie())
        if path == "/login":
            body = (
                "<p class='muted'>Sign in to your GoodEarth EcoTechOps workspace.</p>"
                + form_start("/login", None)
                + csrf_field
                + field("username", "Username", required=True)
                + field("password", "Password", "password", required=True)
                + "<button>Sign in</button></form><p><a href='/register'>Request an account</a></p>"
            )
            return self.page("Sign in", body, code=200, headers=csrf_cookie)
        body = (
            "<p class='muted'>New accounts remain inactive until an Admin approves your account and role.</p>"
            + form_start("/register", None)
            + csrf_field
            + field("username", "Username", required=True, extra=" minlength='2' maxlength='40' pattern='[A-Za-z0-9][A-Za-z0-9_.-]{1,39}'")
            + field("full_name", "Full name", required=True)
            + field("email", "Email for due notifications", "email")
            + field("department", "Department", required=True, choices=self.departments())
            + field("password", "Password", "password", required=True, extra=" minlength='12' autocomplete='new-password'")
            + field("confirm", "Confirm password", "password", required=True, extra=" minlength='12' autocomplete='new-password'")
            + "<button>Request account</button></form><p><a href='/login'>Back to sign in</a></p>"
        )
        return self.page("Request an account", body, headers=csrf_cookie)

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        user = self.current_user()
        if path in ("/login", "/register"):
            if not self.origin_ok():
                return self.send("Cross-site request blocked.", 403, "text/plain; charset=utf-8")
            try:
                fields, _ = self.parse_form()
                csrf = self.parse_cookies().get("itops_anon_csrf", "")
                if not csrf or not hmac.compare_digest(fields.get("csrf", ""), csrf):
                    return self.send("Invalid or expired form token. Reload the page and try again.", 403, "text/plain; charset=utf-8")
                return self.post_public(path, fields)
            except ValueError as err:
                return self.fail(str(err), title="Could not submit")
        if user is None:
            return self.redirect("/login")
        if user["must_change_password"] and path not in ("/password", "/logout", "/theme"):
            return self.redirect("/password")
        roles = self.route_roles(path, "POST")
        if roles is None:
            return self.page("Not found", "<p>This page does not exist.</p>", user, 404)
        if not self.allowed(user, roles):
            return self.page("Access denied", "<p>Your role cannot perform this action.</p>", user, 403)
        try:
            fields, files = self.parse_form()
            if not hmac.compare_digest(fields.get("csrf", ""), user["csrf"]):
                return self.send("Invalid or expired form token. Reload the page and try again.", 403, "text/plain; charset=utf-8")
            return self.post_private(path, fields, files, user)
        except ValueError as err:
            return self.fail(str(err), user)

    def post_public(self, path, fields):
        if path == "/register":
            username = fields.get("username", "").strip().lower()
            full_name = fields.get("full_name", "").strip()
            email_address = fields.get("email", "").strip()
            department = fields.get("department", "").strip()
            password = fields.get("password", "")
            if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{1,39}", username):
                raise ValueError("Username must be 2-40 characters using letters, numbers, dot, underscore, or hyphen.")
            if not full_name or len(full_name) > 100 or not department or len(department) > 100:
                raise ValueError("Enter a full name and department (100 characters maximum).")
            if email_address and (len(email_address) > 254 or not valid_email(email_address)):
                raise ValueError("Enter a valid notification email address.")
            validate_password(password)
            if not hmac.compare_digest(password, fields.get("confirm", "")):
                raise ValueError("Passwords do not match.")
            salt, digest = make_password_hash(password)
            try:
                run(
                    "INSERT INTO users(username,password_hash,salt,full_name,department,role,status,created_at,email) "
                    "VALUES(?,?,?,?,?,'Department User','Pending',?,?)",
                    (username, digest, salt, full_name, department, now_text(), email_address),
                )
            except sqlite3.IntegrityError:
                raise ValueError("That username is already registered.") from None
            rows = q("SELECT id FROM users WHERE username=?", (username,))
            add_audit(rows[0]["id"], username, "register", "user", rows[0]["id"], {"status": "Pending"})
            return self.page("Request submitted", "<p>Your account is awaiting Admin approval. You can sign in once it is approved.</p><p><a href='/login'>Return to sign in</a></p>")
        username = fields.get("username", "").strip().lower() or "(empty)"
        password = fields.get("password", "")
        failures = q("SELECT failures,locked_until FROM auth_failures WHERE username=?", (username,))
        if failures and failures[0]["locked_until"] > time.time():
            return self.page("Sign in unavailable", "<p>Too many failed sign-in attempts. Try again in 15 minutes.</p>", code=429)
        rows = q("SELECT * FROM users WHERE username=?", (username,))
        valid = bool(rows and rows[0]["status"] == "Active" and password_matches(password, rows[0]["salt"], rows[0]["password_hash"]))
        if not valid:
            run(
                "INSERT INTO auth_failures(username,failures,locked_until) VALUES(?,1,0) "
                "ON CONFLICT(username) DO UPDATE SET failures=auth_failures.failures+1,"
                "locked_until=CASE WHEN auth_failures.failures+1>=5 THEN ? ELSE auth_failures.locked_until END",
                (username, time.time() + LOCK_SECONDS),
            )
            current_failures = q("SELECT failures,locked_until FROM auth_failures WHERE username=?", (username,))[0]
            if current_failures["locked_until"] > time.time():
                return self.page("Sign in unavailable", "<p>Too many failed sign-in attempts. Try again in 15 minutes.</p>", code=429)
            return self.page("Sign in failed", "<p>Invalid credentials or account not approved.</p><p><a href='/login'>Try again</a></p>", code=401)
        run("DELETE FROM auth_failures WHERE username=?", (username,))
        user = rows[0]
        token = self.create_session(user["id"])
        add_audit(user["id"], user["username"], "login", "user", user["id"], {})
        target = "/password" if user["must_change_password"] else "/"
        return self.redirect(
            target,
            self.cookie_headers("itops_session", token, SESSION_SECONDS, self.secure_cookie()),
        )

    def post_private(self, path, fields, files, user):
        if path == "/logout":
            run("DELETE FROM sessions WHERE token_hash=?", (user["token_hash"],))
            add_audit(user["id"], user["username"], "logout", "user", user["id"], {})
            return self.redirect("/login", self.cookie_headers("itops_session", "", 0, self.secure_cookie()))
        if path == "/theme":
            theme = fields.get("theme", "system")
            if theme not in ("light", "dark", "system"):
                raise ValueError("Choose light, dark, or system theme.")
            return self.redirect(
                "/",
                self.cookie_headers("itops_theme", theme, 31536000, self.secure_cookie(), http_only=False),
            )
        if path == "/password":
            old = fields.get("current_password", "")
            new = fields.get("new_password", "")
            validate_password(new)
            if not hmac.compare_digest(new, fields.get("confirm", "")):
                raise ValueError("New passwords do not match.")
            if not password_matches(old, user["salt"], user["password_hash"]):
                raise ValueError("Current password is incorrect.")
            if hmac.compare_digest(old, new):
                raise ValueError("Choose a password different from your current password.")
            salt, digest = make_password_hash(new)
            run("UPDATE users SET password_hash=?,salt=?,must_change_password=0 WHERE id=?", (digest, salt, user["id"]))
            run("DELETE FROM sessions WHERE user_id=?", (user["id"],))
            token = self.create_session(user["id"])
            add_audit(user["id"], user["username"], "change-password", "user", user["id"], {})
            return self.redirect("/", self.cookie_headers("itops_session", token, SESSION_SECONDS, self.secure_cookie()))
        if path == "/asset/save":
            return self.save_asset(fields, files, user)
        if path == "/assets/import":
            return self.import_assets(files.get("inventory_file"), user)
        if path in ("/asset/delete", "/asset/archive"):
            return self.archive_asset(fields, user, "archive" if path == "/asset/delete" else "")
        if path == "/ewaste/save":
            return self.save_ewaste(fields, files, user)
        if path == "/ewaste/transition":
            return self.transition_ewaste(fields, files, user)
        if path == "/ewaste/approve":
            return self.decide_ewaste(fields, user)
        if path == "/task/save":
            return self.save_task(fields, user)
        if path == "/task/archive":
            return self.archive_task(fields, user)
        if path == "/done":
            return self.complete_task(fields, user)
        if path == "/maintenance/plan":
            return self.create_maintenance_plan(fields, user)
        if path == "/maintenance/plan/cancel":
            return self.cancel_maintenance_plan(fields, user)
        if path == "/request/fault":
            return self.save_request(fields, user, "fault")
        if path == "/request/pickup":
            return self.save_request(fields, user, "pickup")
        if path == "/request/update":
            return self.update_request(fields, user)
        if path == "/request/convert":
            return self.convert_pickup(fields, user)
        if path == "/admin/users":
            return self.update_user(fields, user)
        if path == "/admin/user-create":
            return self.create_user(fields, user)
        if path == "/admin/user-reset":
            return self.reset_user_password(fields, user)
        if path == "/admin/settings":
            return self.save_settings(fields, user)
        if path == "/admin/notifications/retry":
            return self.retry_notification(fields, user)
        if path == "/admin/backup":
            backup_database()
            add_audit(user["id"], user["username"], "create-backup", "backup", "", {})
            return self.redirect("/admin/backups?message=Backup+created")
        return self.page("Not found", "<p>This action does not exist.</p>", user, 404)

    @staticmethod
    def positive_id(value, label="Record"):
        try:
            ident = int(value)
        except (TypeError, ValueError):
            raise ValueError(f"Select a valid {label.lower()}.") from None
        if ident < 1:
            raise ValueError(f"Select a valid {label.lower()}.")
        return ident

    def active_assets(self, user=None):
        if user and user["role"] == "Department User":
            return q(
                "SELECT id,asset_tag,name FROM assets WHERE department=? AND COALESCE(archived_at,'')='' ORDER BY asset_tag",
                (user["department"],),
            )
        return q("SELECT id,asset_tag,name FROM assets WHERE COALESCE(archived_at,'')='' ORDER BY asset_tag")

    @staticmethod
    def departments():
        rows = q("SELECT value FROM settings WHERE key='departments'")
        values = rows[0]["value"].splitlines() if rows else ["IT"]
        return tuple(dict.fromkeys(value.strip() for value in values if value.strip()))

    def maintenance_departments(self):
        values = list(self.departments())
        for row in q(
            "SELECT department AS value FROM users "
            "UNION SELECT department FROM assets "
            "UNION SELECT department FROM ewaste "
            "UNION SELECT department FROM fault_requests "
            "UNION SELECT department FROM pickup_requests"
        ):
            if row["value"]:
                values.append(row["value"].strip())
        for row in q(
            "SELECT departments AS value FROM task "
            "UNION SELECT departments FROM log "
            "UNION SELECT departments FROM maintenance_plans"
        ):
            values.extend(stored_list(row["value"]))
        return tuple(dict.fromkeys(value for value in values if value))

    @staticmethod
    def maintenance_user_choices(active_only=True):
        condition = "WHERE status='Active' " if active_only else ""
        rows = q(
            "SELECT id,username,full_name,status FROM users " + condition + "ORDER BY full_name,username"
        )
        return [
            (str(row["id"]), f"{row['full_name']} ({row['username']})" +
             ("" if row["status"] == "Active" else f" - {row['status']}"))
            for row in rows
        ]

    @staticmethod
    def maintenance_locations():
        return [
            row["location"] for row in q(
                "SELECT DISTINCT location FROM assets WHERE TRIM(location)!='' ORDER BY location"
            )
        ]

    @staticmethod
    def checkbox_values(fields, name, choices, label, required=False):
        raw = fields.get(name, [])
        if isinstance(raw, str):
            raw = [raw] if raw else []
        if not isinstance(raw, list):
            raise ValueError(f"Choose valid {label.lower()}.")
        allowed = {str(value) for value, _label in choices}
        selected = list(dict.fromkeys(str(value) for value in raw if str(value)))
        if any(value not in allowed for value in selected):
            raise ValueError(f"Choose {label.lower()} from the listed options.")
        if required and not selected:
            raise ValueError(f"Select at least one {label.lower()}.")
        return selected

    def display_user_ids(self, values):
        identifiers = stored_list(values)
        if not identifiers:
            return ""
        numeric_ids = [value for value in identifiers if value.isdigit()]
        rows = q(
            "SELECT id,full_name,username FROM users WHERE id IN ("
            + ",".join("?" for _ in numeric_ids) + ")",
            tuple(int(value) for value in numeric_ids),
        ) if numeric_ids else []
        names = {str(row["id"]): f"{row['full_name']} ({row['username']})" for row in rows}
        return ", ".join(names.get(value, value) for value in identifiers)

    @staticmethod
    def display_values(values):
        return ", ".join(stored_list(values))

    def validate_maintenance_selections(self, fields, allow_inactive=False, extra_departments=(), extra_locations=()):
        user_choices = self.maintenance_user_choices(active_only=not allow_inactive)
        assignees = self.checkbox_values(fields, "assignees", user_choices, "users")
        departments = tuple(dict.fromkeys(self.maintenance_departments() + tuple(extra_departments)))
        department_choices = [(value, value) for value in departments]
        selected_departments = self.checkbox_values(fields, "departments", department_choices, "departments")
        locations = tuple(dict.fromkeys(tuple(self.maintenance_locations()) + tuple(extra_locations)))
        location_choices = [(value, value) for value in locations]
        selected_locations = self.checkbox_values(fields, "locations", location_choices, "locations")
        return assignees, selected_departments, selected_locations

    def password_page(self, user):
        body = (
            "<p>A password reset requires a one-time temporary password. Set a new password to continue.</p>"
            + form_start("/password", user)
            + field("current_password", "Current or temporary password", "password", required=True, extra=" autocomplete='current-password'")
            + field("new_password", "New password (at least 12 characters)", "password", required=True, extra=" minlength='12' autocomplete='new-password'")
            + field("confirm", "Confirm new password", "password", required=True, extra=" minlength='12' autocomplete='new-password'")
            + "<button>Change password</button></form>"
        )
        return self.page("Change password", body, user)

    def dashboard(self, user):
        role = user["role"]
        if role == "Department User":
            faults = q("SELECT * FROM fault_requests WHERE department=? ORDER BY created_at DESC LIMIT 10", (user["department"],))
            pickups = q("SELECT * FROM pickup_requests WHERE department=? ORDER BY created_at DESC LIMIT 10", (user["department"],))
            body = (
                "<div class='cards'>"
                + eco_kpi(
                    len([r for r in faults if r["status"] == "Open"]), "Open faults",
                    "; ".join(row["title"] for row in faults if row["status"] == "Open") or "No open faults.",
                )
                + eco_kpi(
                    len([r for r in pickups if r["status"] == "Pending"]), "Pending pickups",
                    "; ".join(row["item"] for row in pickups if row["status"] == "Pending") or "No pending pickups.",
                )
                + "</div>"
                "<div class='actions'><a class='button' href='/request/fault'>Report a fault</a>"
                "<a class='button secondary' href='/request/pickup'>Request e-waste pickup</a></div>"
                "<h2>Department requests</h2>" + self.request_tables(user, faults, pickups)
            )
            return self.page("Department dashboard", body, user)

        due = q(
            "SELECT * FROM task WHERE active='Yes' AND COALESCE(archived_at,'')='' "
            "AND next_due<=? ORDER BY next_due",
            (str(dt.date.today() + dt.timedelta(days=7)),),
        )
        pending = q("SELECT * FROM ewaste WHERE status!='Disposed' ORDER BY entry_date")
        approvals = q("SELECT * FROM ewaste WHERE approval_status='Pending' ORDER BY entry_date")
        open_faults = q("SELECT COUNT(*) AS n FROM fault_requests WHERE status='Open'")[0]["n"]
        pickup_count = q("SELECT COUNT(*) AS n FROM pickup_requests WHERE status='Pending'")[0]["n"]
        overdue_count = sum(1 for row in due if row["next_due"] < str(dt.date.today()))
        upcoming_count = len(due) - overdue_count
        maintenance_alert = ""
        if due:
            review_link = (
                " <a href='/tasks'>Review maintenance schedule</a>"
                if role in ("Admin", "IT Engineer") else ""
            )
            maintenance_alert = (
                "<div class='notice' role='status'><strong>Maintenance attention:</strong> "
                + f"{overdue_count} overdue; {upcoming_count} due within 7 days."
                + review_link + "</div>"
            )
        role_extras = ""
        if role in ("Admin", "Manager"):
            details = "; ".join(
                f"{row['asset_id'] or 'Unlinked'}: {row['reason']}" for row in approvals
            ) or "No disposal approvals are pending."
            role_extras = eco_kpi(len(approvals), "Disposal approvals pending", details)
        due_details = "; ".join(f"{row['title']} (due {row['next_due']})" for row in due) or "No maintenance is due this week."
        ewaste_details = "; ".join(f"{row['reason']} ({row['status']})" for row in pending[:8]) or "No e-waste awaiting disposal."
        if role in ("Admin", "IT Engineer"):
            fault_details = "; ".join(row["title"] for row in q("SELECT title FROM fault_requests WHERE status='Open' ORDER BY created_at DESC LIMIT 8")) or "No open fault reports."
            pickup_details = "; ".join(row["item"] for row in q("SELECT item FROM pickup_requests WHERE status='Pending' ORDER BY created_at DESC LIMIT 8")) or "No pending pickup requests."
        else:
            fault_details = f"{open_faults} fault reports are open."
            pickup_details = f"{pickup_count} pickups are pending."
        body = (
            maintenance_alert + "<div class='cards'>"
            + eco_kpi(len(due), "Maintenance due this week", due_details)
            + eco_kpi(len(pending), "E-waste not yet disposed", ewaste_details)
            + eco_kpi(open_faults, "Open fault reports", fault_details)
            + eco_kpi(pickup_count, "Pickup requests pending", pickup_details)
            + role_extras
            + "</div>"
            "<h2>Maintenance due / overdue</h2>" + self.task_table(due, user)
        )
        if role in ("Admin", "IT Engineer"):
            body += "<h2>Recent e-waste</h2>" + self.ewaste_table(pending, user)
        if role in ("Admin", "Manager"):
            body += "<h2>Pending disposal decisions</h2>" + self.approval_table(approvals, user)
        return self.page("Dashboard", body, user)

    def assets_page(self, user, args):
        record_state = args.get("record", "active")
        if record_state not in ("active", "archived", "all"):
            return self.fail("Choose active, archived, or all inventory records.", user, title="Asset inventory")
        rows = q(
            "SELECT * FROM assets WHERE (?='' OR asset_tag LIKE ? OR name LIKE ? OR serial LIKE ? "
            "OR department LIKE ?) AND (?='' OR status=?) AND "
            "(?='all' OR (?='archived' AND COALESCE(archived_at,'')!='') "
            "OR (?='active' AND COALESCE(archived_at,'')='')) ORDER BY asset_tag",
            (
                args.get("q", ""), *(f"%{args.get('q','')}%" for _ in range(4)),
                args.get("status", ""), args.get("status", ""),
                record_state, record_state, record_state,
            ),
        )
        edit = None
        if args.get("id"):
            found = q("SELECT * FROM assets WHERE id=?", (args["id"],))
            edit = found[0] if found else None
        drawer_title = "Edit asset" if edit else "Add asset"
        drawer = eco_drawer("asset-editor", drawer_title, self.asset_form(user, edit), bool(edit))
        action = (
            "<div class='eco-page-actions'>"
            + (
                "<a class='button secondary' href='/assets'>Back to inventory</a>"
                if edit else
                "<button type='button' class='eco-drawer-trigger' data-eco-open='asset-editor'>+ Add Asset</button>"
            )
            + "</div>"
        )
        filters = (
            "<form class='filters' method='get'><label>Search<input name='q' value='" + e(args.get("q", ""))
            + "' placeholder='Tag, name, serial, department'></label>"
            + field("status", "Status", value=args.get("status", ""), choices=("",) + ASSET_STATUSES)
            + field(
                "record", "Inventory records", value=record_state,
                choices=(("active", "Active"), ("archived", "Archived"), ("all", "All")),
            )
            + "<button>Filter</button></form>"
        )
        body = (
            "<section class='panel'><h2>Import assets from CSV</h2>"
            + "<p class='muted'>Use the <a href='/assets/import-template.csv'>CSV template</a>. Required columns: asset_tag and either name or asset_type. If name is omitted, asset_type becomes the asset name and category. The importer also recognizes asset_code, assigned_user, serial_no, os, and ram headers; an id column is ignored. A CSV status of 'Checked' is treated as 'In service'. Duplicate tags are imported with a unique numeric suffix, and imports are all-or-nothing.</p>"
            + form_start("/assets/import", user, "multipart/form-data")
            + field("inventory_file", "CSV inventory file (max 5 MB)", "file", required=True, extra=" accept='.csv,text/csv'")
            + "<button>Import assets</button></form></section>"
            + action + drawer
            + "<div class='eco-page-actions'>" + eco_popover("asset-filters", "Filters", filters) + "</div>"
            + "<h2>Inventory</h2>" + self.asset_table(rows, user)
        )
        if edit:
            asset_id = edit["id"]
            history = q(
                "SELECT 'Schedule' AS kind,title AS description,next_due AS when_date,active AS state FROM task WHERE asset_id=? "
                "UNION ALL SELECT 'Maintenance',t.title || ' - ' || l.result,l.done_on,l.done_by "
                "FROM log l JOIN task t ON t.id=l.task_id WHERE t.asset_id=? "
                "UNION ALL SELECT 'E-waste',reason,entry_date,status FROM ewaste WHERE asset_id=? "
                "ORDER BY when_date DESC",
                (asset_id, asset_id, asset_id),
            )
            body += "<h2>Asset history</h2>" + table(
                ["Type", "Record", "Date", "Status"],
                [[e(row["kind"]), e(row["description"]), e(row["when_date"]), e(row["state"])] for row in history],
            )
            transfers = q(
                "SELECT * FROM asset_transfer_events WHERE asset_id=? ORDER BY occurred_at DESC,id DESC",
                (asset_id,),
            )
            body += "<h2>Asset transfer history</h2>" + table(
                ["When (UTC)", "Field", "From", "To", "Changed by", "Reason"],
                [[
                    e(row["occurred_at"]), e(row["field_name"]), e(row["from_value"]),
                    e(row["to_value"]), e(row["actor_name"]), e(row["reason"]),
                ] for row in transfers],
            )
        return self.page("Asset inventory", body, user)

    def asset_import_template(self, user):
        output = io.StringIO(newline="")
        csv.writer(output).writerow(ASSET_IMPORT_COLUMNS)
        return self.send(
            output.getvalue(),
            ctype="text/csv; charset=utf-8",
            headers=(("Content-Disposition", "attachment; filename=asset-inventory-template.csv"),),
        )

    def import_assets(self, uploaded, user):
        if not uploaded or not uploaded[1]:
            raise ValueError("Choose a CSV inventory file to import.")
        original, data, _content_type = uploaded
        if os.path.splitext(os.path.basename(original))[1].lower() != ".csv":
            raise ValueError("Inventory import must be a CSV file.")
        if len(data) > MAX_ASSET_FILE_BYTES:
            raise ValueError("Inventory CSV must be 5 MB or smaller.")
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise ValueError("Inventory CSV must use UTF-8 encoding.") from None

        try:
            reader = csv.DictReader(io.StringIO(text, newline=""))
            if not reader.fieldnames:
                raise ValueError("Inventory CSV must include a header row.")
            aliases = {"asset_name": "name", "serial_number": "serial"}
            aliases.update({
                "asset_code": "asset_tag",
                "asset_type": "category",
                "assigned_user": "assigned_to",
                "serial_no": "serial",
                "os": "operating_system",
                "ram": "memory",
                "id": None,
            })
            normalized = [
                aliases.get(
                    re.sub(r"[\s-]+", "_", header.strip().lower()),
                    re.sub(r"[\s-]+", "_", header.strip().lower()),
                )
                for header in reader.fieldnames
            ]
            mapped_columns = [column for column in normalized if column is not None]
            if len(set(mapped_columns)) != len(mapped_columns):
                raise ValueError("Inventory CSV contains duplicate column names.")
            unknown = sorted(set(mapped_columns) - set(ASSET_IMPORT_COLUMNS))
            if unknown:
                raise ValueError(f"Inventory CSV contains unsupported columns: {', '.join(unknown)}.")
            missing = {"asset_tag"} - set(mapped_columns)
            if not ({"name", "category"} & set(mapped_columns)):
                missing.add("name or asset_type")
            if missing:
                raise ValueError(f"Inventory CSV is missing required columns: {', '.join(sorted(missing))}.")

            imported = []
            seen_tags = set()
            lengths = {
                "asset_tag": 80, "name": 150, "category": 100, "serial": 100,
                "department": 100, "location": 150, "assigned_to": 100, "manufacturer": 100,
                "model": 100, "operating_system": 100, "processor": 150, "memory": 50,
                "storage": 100, "condition": 50, "cost": 50, "purchase_date": 30,
            }
            for line_number, raw in enumerate(reader, start=2):
                if None in raw:
                    raise ValueError(f"CSV row {line_number} has more values than the header.")
                row = {
                    normalized[index]: (value or "").strip()
                    for index, value in enumerate(raw.values())
                    if normalized[index] is not None
                }
                if not any(row.values()):
                    continue
                tag = row.get("asset_tag", "")
                name = row.get("name", "") or row.get("category", "")
                if not tag or not name:
                    raise ValueError(f"CSV row {line_number} requires an asset tag and either a name or asset type.")
                for column, maximum in lengths.items():
                    if len(row.get(column, "")) > maximum:
                        raise ValueError(f"CSV row {line_number} has a {column.replace('_', ' ')} longer than {maximum} characters.")
                seen_tags.add(tag)
                raw_status = row.get("status", "")
                status_key = re.sub(r"[\s_-]+", " ", raw_status.casefold()).strip()
                status_options = {
                    re.sub(r"[\s_-]+", " ", option.casefold()).strip(): option
                    for option in ASSET_STATUSES
                }
                status = (
                    status_options.get(status_key) or ASSET_IMPORT_STATUS_ALIASES.get(status_key)
                    if raw_status else "In service"
                )
                if status is None:
                    accepted = ", ".join(ASSET_STATUSES)
                    raise ValueError(
                        f"CSV row {line_number} has invalid asset status '{raw_status[:80]}'. "
                        f"Choose one of: {accepted}."
                    )
                imported.append((line_number, (
                    tag, name, row.get("category", ""), row.get("serial", ""),
                    row.get("department", ""), row.get("location", ""), status,
                    row.get("assigned_to", ""), row.get("manufacturer", ""), row.get("model", ""),
                    row.get("operating_system", ""), row.get("processor", ""), row.get("memory", ""),
                    row.get("storage", ""), row.get("condition", ""), row.get("cost", ""),
                    row.get("purchase_date", ""),
                )))
                if len(imported) > MAX_ASSET_IMPORT_ROWS:
                    raise ValueError(f"Inventory CSV cannot contain more than {MAX_ASSET_IMPORT_ROWS} assets.")
        except csv.Error as err:
            raise ValueError(f"Could not read inventory CSV: {err}") from None
        if not imported:
            raise ValueError("Inventory CSV does not contain any asset rows.")

        now = now_text()
        with closing(connect()) as con, con:
            con.execute("BEGIN IMMEDIATE")
            used_tags = {row["asset_tag"] for row in con.execute("SELECT asset_tag FROM assets")}
            prepared = []
            renamed_tags = []
            for line_number, values in imported:
                tag = values[0]
                if tag in used_tags:
                    suffix = 2
                    while True:
                        suffix_text = f"-{suffix}"
                        candidate = f"{tag[:80 - len(suffix_text)]}{suffix_text}"
                        if candidate not in used_tags:
                            break
                        suffix += 1
                    values = (candidate,) + values[1:]
                    renamed_tags.append({"row": line_number, "from": tag, "to": candidate})
                used_tags.add(values[0])
                prepared.append(values + (now, now))
            con.executemany(
                "INSERT INTO assets(asset_tag,name,category,serial,department,location,status,assigned_to,"
                "manufacturer,model,operating_system,processor,memory,storage,condition,cost,purchase_date,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                prepared,
            )
            con.execute(
                "INSERT INTO audit_log(actor_id,actor_name,action,entity,entity_id,details,created_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (
                    user["id"], user["username"], "import", "asset", "",
                    json.dumps({"count": len(imported), "renamed_tags": renamed_tags}, ensure_ascii=False), now,
                ),
            )
        message = f"{len(imported)} assets imported"
        if renamed_tags:
            message += f"; {len(renamed_tags)} duplicate tags renamed with numeric suffixes"
        return self.redirect(f"/assets?message={urllib.parse.quote_plus(message)}")

    def asset_form(self, user, row=None):
        data = dict(row) if row else {}
        department_values = list(self.departments())
        current_department = data.get("department", "")
        if current_department and current_department not in department_values:
            department_values.append(current_department)
        department_choices = [("", "Choose a department...")] + [
            (value, value) for value in department_values
        ]
        user_choices = [("", "Choose a user...")]
        user_choices.extend(
            (
                f"{full_name} ({username})",
                f"{full_name} ({username}) - {status}",
            )
            for _ident, username, full_name, status in q(
                "SELECT id,username,full_name,status FROM users ORDER BY full_name,username"
            )
        )
        current_assignee = data.get("assigned_to", "")
        if current_assignee and current_assignee not in {value for value, _label in user_choices}:
            user_choices.append((current_assignee, f"{current_assignee} (current assignment)"))
        body = form_start("/asset/save", user, "multipart/form-data")
        if row:
            body += f"<input type='hidden' name='id' value='{row['id']}'>"
        body += (
            "<div class='grid'>"
            + field("asset_tag", "Asset tag", value=data.get("asset_tag", ""), required=True)
            + field("name", "Asset name", value=data.get("name", ""), required=True)
            + field("category", "Category", value=data.get("category", ""))
            + field("serial", "Serial number", value=data.get("serial", ""))
            + field(
                "department", "Department", value=current_department,
                choices=department_choices,
            )
            + field("location", "Location", value=data.get("location", ""))
            + field("status", "Status", value=data.get("status", "In service"), choices=ASSET_STATUSES)
            + field(
                "assigned_to", "Assigned to", value=current_assignee,
                choices=user_choices,
            )
            + (
                field("transfer_reason", "Reason for assignment or location change", extra=" maxlength='500'")
                if row else ""
            )
            + field("manufacturer", "Manufacturer", value=data.get("manufacturer", ""))
            + field("model", "Model", value=data.get("model", ""))
            + field("operating_system", "Operating system", value=data.get("operating_system", ""))
            + field("processor", "Processor", value=data.get("processor", ""))
            + field("memory", "RAM", value=data.get("memory", ""))
            + field("storage", "Storage", value=data.get("storage", ""))
            + field("condition", "Condition", value=data.get("condition", ""))
            + field("cost", "Cost", value=data.get("cost", ""))
            + field("purchase_date", "Purchase date", value=data.get("purchase_date", ""))
            + field("attachment", "Upload asset document (PDF, image, Office document, TXT, or CSV; max 5 MB)", "file")
            + "</div>"
            + (f"<p>Current file: <a href='/asset-file/{e(data['attachment_file'])}'>{e(data['attachment_name'] or 'Download attachment')}</a></p>" if data.get("attachment_file") else "")
            + f"<button>{'Save asset' if row else 'Add asset'}</button></form>"
        )
        return body

    def asset_table(self, rows, user):
        out = []
        for row in rows:
            archived = bool(row["archived_at"])
            action = (
                form_start("/asset/archive", user)
                + f"<input type='hidden' name='id' value='{row['id']}'>"
                + f"<input type='hidden' name='action' value='{'restore' if archived else 'archive'}'>"
                + (
                    "<button class='secondary' data-eco-confirm='Restore this asset to active inventory?'>Restore</button>"
                    if archived else
                    "<button class='danger' data-eco-confirm='Archive this asset? Its inventory and history will be retained.'>Archive</button>"
                )
                + "</form>"
            )
            out.append([
                f"<a href='/assets?id={row['id']}{'&amp;record=archived' if archived else ''}'>{e(row['asset_tag'])}</a>",
                e(row["name"]), e(row["category"]),
                e(row["department"]), e(row["location"]),
                status_badge("Archived") if archived else status_badge(row["status"]), action,
            ])
        return table(["Tag", "Asset", "Category", "Department", "Location", "Status", "Action"], out)

    def save_asset(self, fields, files, user):
        tag, name = fields.get("asset_tag", "").strip(), fields.get("name", "").strip()
        if not tag or len(tag) > 80 or not name or len(name) > 150:
            raise ValueError("Asset tag and name are required (80 and 150 characters maximum).")
        status = fields.get("status", "")
        if status not in ASSET_STATUSES:
            raise ValueError("Select a valid asset status.")
        asset_id = self.positive_id(fields["id"], "Asset") if fields.get("id") else None
        if q("SELECT id FROM assets WHERE asset_tag=? AND id!=COALESCE(?,0)", (tag, asset_id)):
            raise ValueError("That asset tag is already in use.")
        existing = q("SELECT * FROM assets WHERE id=?", (asset_id,)) if asset_id else []
        if asset_id and not existing:
            raise ValueError("Asset was not found.")
        uploaded = files.get("attachment", ("", b"", ""))
        upload_data = uploaded[1]
        if upload_data:
            extension = os.path.splitext(os.path.basename(uploaded[0]))[1].lower()
            if extension not in ASSET_FILE_EXTENSIONS:
                raise ValueError("Asset file must be a PDF, PNG, JPEG, Office document, TXT, or CSV file.")
            if len(upload_data) > MAX_ASSET_FILE_BYTES:
                raise ValueError("Asset file must be 5 MB or smaller.")
        names = (
            "asset_tag", "name", "category", "serial", "department", "location", "status", "assigned_to",
            "manufacturer", "model", "operating_system", "processor", "memory", "storage", "condition", "cost",
            "purchase_date",
        )
        values = (
            tag, name, fields.get("category", "")[:100], fields.get("serial", "")[:100],
            fields.get("department", "")[:100], fields.get("location", "")[:150], status,
            fields.get("assigned_to", "")[:100],
            fields.get("manufacturer", "")[:100], fields.get("model", "")[:100],
            fields.get("operating_system", "")[:100], fields.get("processor", "")[:150],
            fields.get("memory", "")[:50], fields.get("storage", "")[:100],
            fields.get("condition", "")[:50], fields.get("cost", "")[:50],
            fields.get("purchase_date", "")[:30],
        )
        changed_fields = (
            ("assigned_to", existing[0]["assigned_to"], values[7]),
            ("location", existing[0]["location"], values[5]),
        ) if existing else ()
        transfer_reason = fields.get("transfer_reason", "").strip()[:500]
        if any(before != after for _name, before, after in changed_fields) and not transfer_reason:
            raise ValueError("Enter a reason for changing an asset assignment or location.")
        if fields.get("id"):
            old_attachment = existing[0]["attachment_file"]
            run(
                "UPDATE assets SET asset_tag=?,name=?,category=?,serial=?,department=?,location=?,status=?,assigned_to=?,"
                "manufacturer=?,model=?,operating_system=?,processor=?,memory=?,storage=?,condition=?,cost=?,purchase_date=?,"
                "updated_at=? WHERE id=?",
                values + (now_text(), asset_id),
            )
            action = "update"
            details = {"changes": field_changes(existing[0], dict(zip(names, values)))}
        else:
            asset_id, _ = run(
                "INSERT INTO assets(asset_tag,name,category,serial,department,location,status,assigned_to,"
                "manufacturer,model,operating_system,processor,memory,storage,condition,cost,purchase_date,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                values + (now_text(), now_text()),
            )
            old_attachment = ""
            action = "create"
            details = dict(zip(names, values))
        if existing:
            for field_name, before, after in changed_fields:
                if before != after:
                    record_asset_transfer(asset_id, field_name, before, after, user, transfer_reason)
        else:
            for field_name, after in (("assigned_to", values[7]), ("location", values[5])):
                if after:
                    record_asset_transfer(
                        asset_id, field_name, "", after, user, "Initial inventory entry",
                    )
        if upload_data:
            stored_name, original_name = self.save_asset_file(uploaded)
            run(
                "UPDATE assets SET attachment_file=?,attachment_name=?,updated_at=? WHERE id=?",
                (stored_name, original_name, now_text(), asset_id),
            )
            if old_attachment and old_attachment != stored_name:
                old_path = os.path.join(DATA, "asset-files", old_attachment)
                if os.path.isfile(old_path):
                    os.remove(old_path)
            details["attachment_uploaded"] = True
        add_audit(user["id"], user["username"], action, "asset", asset_id, details)
        return self.redirect("/assets?message=Asset+saved")

    def archive_asset(self, fields, user, default_action=""):
        asset_id = self.positive_id(fields.get("id"), "Asset")
        action = default_action or fields.get("action", "")
        if action not in ("archive", "restore"):
            raise ValueError("Choose whether to archive or restore this asset.")
        rows = q("SELECT archived_at FROM assets WHERE id=?", (asset_id,))
        if not rows:
            raise ValueError("Asset was not found.")
        archived = bool(rows[0]["archived_at"])
        if action == "archive" and archived:
            raise ValueError("This asset is already archived.")
        if action == "restore" and not archived:
            raise ValueError("This asset is already active.")
        archived_at = now_text() if action == "archive" else ""
        run("UPDATE assets SET archived_at=?,updated_at=? WHERE id=?", (archived_at, now_text(), asset_id))
        add_audit(
            user["id"], user["username"], action, "asset", asset_id,
            {"archived_at": archived_at},
        )
        message = "Asset+archived" if action == "archive" else "Asset+restored"
        return self.redirect(f"/assets?message={message}")

    def save_asset_file(self, uploaded):
        original, data, _content_type = uploaded
        extension = os.path.splitext(os.path.basename(original))[1].lower()
        stored_name = f"{uuid.uuid4().hex}{extension}"
        path = os.path.join(DATA, "asset-files", stored_name)
        with open(path, "xb") as target:
            target.write(data)
        original_name = re.sub(r"[\x00-\x1f\x7f]", "", os.path.basename(original)).strip()
        return stored_name, original_name[:180] or f"asset-file{extension}"

    def asset_file_download(self, user, filename):
        if not re.fullmatch(r"[a-f0-9]{32}\.(?:pdf|png|jpg|jpeg|doc|docx|xls|xlsx|txt|csv)", filename):
            return self.page("Not found", "<p>Asset file was not found.</p>", user, 404)
        rows = q("SELECT attachment_name FROM assets WHERE attachment_file=?", (filename,))
        path = os.path.join(DATA, "asset-files", filename)
        if not rows or not os.path.isfile(path):
            return self.page("Not found", "<p>Asset file was not found.</p>", user, 404)
        with open(path, "rb") as source:
            data = source.read(MAX_ASSET_FILE_BYTES + 1)
        if len(data) > MAX_ASSET_FILE_BYTES:
            return self.page("File unavailable", "<p>Asset file exceeds the download limit.</p>", user, 500)
        original_name = rows[0]["attachment_name"] or "asset-file"
        disposition_name = urllib.parse.quote(original_name, safe="")
        return self.send(
            data,
            200,
            "application/octet-stream",
            (("Content-Disposition", f"attachment; filename*=UTF-8''{disposition_name}"),),
        )

    def ewaste_page(self, user, args):
        assets = self.active_assets(user)
        row = None
        if args.get("id"):
            found = q("SELECT * FROM ewaste WHERE id=?", (args["id"],))
            row = found[0] if found else None
        can_edit = user["role"] in ("Admin", "IT Engineer")
        body = ""
        if can_edit and not row:
            body = (
                "<div class='eco-page-actions'><button type='button' class='eco-drawer-trigger' "
                "data-eco-open='ewaste-editor'>+ New Disposal Request</button></div>"
                + eco_drawer("ewaste-editor", "New disposal request", self.ewaste_form(user, None, assets))
            )
        elif can_edit and row and row["approval_status"] == "Approved":
            drawer_content = (
                f"<p>Approval: {status_badge(row['approval_status'])} | Disposal status: {status_badge(row['status'])}</p>"
                + self.transition_form(user, row)
                + (f"<p>Certificate: <a href='/certificate/{e(row['certificate_file'])}'>Download certificate</a></p>" if row["certificate_file"] else "")
            )
            body = eco_drawer("ewaste-editor", "Update disposal", drawer_content, True)
        elif can_edit and row and row["status"] == "Collected":
            body = eco_drawer("ewaste-editor", "Edit disposal request", self.ewaste_form(user, row, assets), True)
        elif row:
            body = f"<p>Disposal status: {status_badge(row['status'])} | Approval: {status_badge(row['approval_status'])}</p>"
        rows = q(
            "SELECT e.*,a.asset_tag AS linked_tag,a.name AS linked_name FROM ewaste e "
            "LEFT JOIN assets a ON a.id=e.asset_id WHERE (?='' OR e.status=?) "
            "AND (?='' OR e.approval_status=?) AND (?='' OR e.reason LIKE ? OR e.asset_tag LIKE ? OR a.name LIKE ?) "
            "ORDER BY e.entry_date DESC",
            (args.get("status", ""), args.get("status", ""), args.get("approval", ""), args.get("approval", ""),
             args.get("q", ""), *(f"%{args.get('q','')}%" for _ in range(3))),
        )
        filters = (
            "<form class='filters' method='get'><label>Search<input name='q' value='" + e(args.get("q", "")) + "'></label>"
            + field("status", "Disposal status", value=args.get("status", ""), choices=("",) + EWASTE_STATUSES)
            + field("approval", "Approval", value=args.get("approval", ""), choices=("", "Pending", "Approved", "Rejected"))
            + "<button>Filter</button></form>"
        )
        body += (
            "<div class='eco-page-actions'>" + eco_popover("ewaste-filters", "Filters", filters) + "</div>"
            + "<h2>E-waste register</h2>" + self.ewaste_table(rows, user)
        )
        if user["role"] in ("Admin", "Manager"):
            pending = q("SELECT * FROM ewaste WHERE approval_status='Pending' ORDER BY entry_date")
            body += "<h2>Approval queue</h2>" + self.approval_table(pending, user)
        return self.page("E-waste register", body, user)

    def ewaste_form(self, user, row, assets):
        data = dict(row) if row else {}
        asset_choices = option_rows(assets, "Choose an inventory asset...")
        asset_choices.append(("other", "Other asset (manual entry)"))
        manual_asset = not data.get("asset_id") and row is not None
        body = form_start("/ewaste/save", user)
        if row:
            body += f"<input type='hidden' name='id' value='{row['id']}'>"
        body += "<div class='grid'>" + field(
            "asset_id", "Linked asset", value=data.get("asset_id") or ("other" if manual_asset else ""),
            required=True, choices=asset_choices, extra=" data-manual-asset-select",
        )
        body += (
            "<details class='manual-asset-details' data-manual-asset-fields"
            + (" open" if manual_asset else "")
            + "><summary>Manual asset details</summary>"
            "<p class='muted'>Choose “Other asset (manual entry)” above to add equipment not in inventory.</p>"
            "<div class='grid'>"
            + field("manual_asset_tag", "Asset tag / identifier", value=data.get("asset_tag", ""))
            + field("manual_item", "Asset name / item", value=data.get("item", ""))
            + field("manual_serial", "Serial number", value=data.get("serial", ""))
            + field("manual_department", "Department", value=data.get("department", ""))
            + field("manual_location", "Location", value=data.get("location", ""))
            + "</div></details>"
        )
        body += (
            field("reason", "Reason for disposal", value=data.get("reason", ""), required=True)
            + field("data_bearing", "Contains data?", value=data.get("data_bearing", "Yes"), choices=("Yes", "No"))
            + field("entry_date", "Date collected", "date", data.get("entry_date", str(dt.date.today())), True)
            + field("recycler", "Registered recycler", value=data.get("recycler", ""))
            + "</div><p class='muted'>New disposal requests require Manager approval before any wipe or disposal action.</p>"
            + "<button>Submit disposal for approval</button></form>"
        )
        if row:
            body += (
                f"<p>Approval: {status_badge(row['approval_status'])} | Disposal status: {status_badge(row['status'])}</p>"
                + self.transition_form(user, row)
                + (f"<p>Certificate: <a href='/certificate/{e(row['certificate_file'])}'>Download certificate</a></p>" if row["certificate_file"] else "")
            )
        return body

    def save_ewaste(self, fields, files, user):
        date = fields.get("entry_date", "")
        try:
            dt.date.fromisoformat(date)
        except ValueError:
            raise ValueError("Enter a valid collection date.") from None
        manual_asset = fields.get("asset_id", "").strip() == "other"
        if manual_asset:
            asset_id = None
            asset_tag = fields.get("manual_asset_tag", "").strip()
            item = fields.get("manual_item", "").strip()
            serial = fields.get("manual_serial", "").strip()
            department = fields.get("manual_department", "").strip()
            location = fields.get("manual_location", "").strip()
            if not asset_tag or not item:
                raise ValueError("Enter an asset tag and name for the manual asset.")
            if len(asset_tag) > 80 or len(item) > 150 or len(serial) > 100:
                raise ValueError("Manual asset tag, name, or serial number is too long.")
            if len(department) > 100 or len(location) > 150:
                raise ValueError("Manual asset department or location is too long.")
        else:
            asset_id = self.positive_id(fields.get("asset_id"), "Asset") if fields.get("asset_id") else None
            if not asset_id:
                raise ValueError("Choose an inventory asset or select manual entry.")
            asset = q("SELECT * FROM assets WHERE id=?", (asset_id,))
            if not asset:
                raise ValueError("Select an asset that exists in the inventory.")
            asset_tag = asset[0]["asset_tag"]
            item = asset[0]["category"] or asset[0]["name"]
            serial = asset[0]["serial"]
            department = asset[0]["department"]
            location = asset[0]["location"]
        if fields.get("data_bearing") not in ("Yes", "No"):
            raise ValueError("Choose whether the asset contains data.")
        reason = fields.get("reason", "").strip()
        if not reason:
            raise ValueError("A disposal reason is required.")
        if fields.get("id"):
            ewaste_id = self.positive_id(fields["id"], "E-waste record")
            existing = q("SELECT * FROM ewaste WHERE id=?", (ewaste_id,))
            if not existing:
                raise ValueError("E-waste record was not found.")
            if existing[0]["approval_status"] == "Approved" or existing[0]["status"] != "Collected":
                raise ValueError("Approved or processed disposals cannot be edited.")
            updates = {
                "asset_id": asset_id,
                "asset_tag": asset_tag,
                "item": item,
                "serial": serial,
                "department": department,
                "reason": reason[:500],
                "location": location,
                "data_bearing": fields["data_bearing"],
                "recycler": fields.get("recycler", "")[:150],
                "entry_date": date,
            }
            run(
                "UPDATE ewaste SET asset_id=?,asset_tag=?,item=?,serial=?,department=?,reason=?,location=?,"
                "data_bearing=?,recycler=?,entry_date=?,approval_status='Pending',approved_by=NULL,approved_at=NULL,"
                "approval_comment='' WHERE id=?",
                (
                    *(updates[key] for key in ("asset_id", "asset_tag", "item", "serial", "department",
                                               "reason", "location", "data_bearing", "recycler", "entry_date")),
                    ewaste_id,
                ),
            )
            action = "update"
            details = {"changes": field_changes(existing[0], updates)}
        else:
            ewaste_id, _ = run(
                "INSERT INTO ewaste(asset_id,asset_tag,item,serial,department,reason,location,data_bearing,status,"
                "wipe_method,recycler,certificate,entry_date,approval_status,created_by) "
                "VALUES(?,?,?,?,?,?,?,?,'Collected','','','',?,'Pending',?)",
                (asset_id, asset_tag, item, serial, department,
                 reason[:500], location, fields["data_bearing"], date, user["id"]),
            )
            action = "create"
            details = {
                "asset_id": asset_id,
                "reason": reason[:500],
                "data_bearing": fields["data_bearing"],
                "approval_status": "Pending",
            }
        add_audit(user["id"], user["username"], action, "ewaste", ewaste_id, details)
        return self.redirect("/ewaste?message=Disposal+submitted+for+approval")

    def transition_form(self, user, row):
        if row["approval_status"] != "Approved" or row["status"] == "Disposed":
            return "<p class='muted'>Status changes are available only after approval and before final disposal.</p>"
        body = form_start("/ewaste/transition", user) + f"<input type='hidden' name='id' value='{row['id']}'>"
        body += (
            "<div class='grid'>"
            + field("status", "Advance status", value="Data wiped", choices=("Data wiped", "Sent to recycler", "Disposed"))
            + field("wipe_method", "Wipe / destruction method", value=row["wipe_method"], required=row["data_bearing"] == "Yes")
            + "</div>"
        )
        if row["approval_status"] == "Approved":
            body += self.file_input("certificate", "Recycler certificate (PDF, PNG or JPEG; max 5 MB)")
        body += "<button>Update disposal status</button></form>"
        return body

    @staticmethod
    def file_input(name, label):
        return f"<label>{e(label)}<input type='file' name='{e(name)}' accept='.pdf,.png,.jpg,.jpeg'></label>"

    def transition_ewaste(self, fields, files, user):
        ewaste_id = self.positive_id(fields.get("id"), "E-waste record")
        rows = q("SELECT * FROM ewaste WHERE id=?", (ewaste_id,))
        if not rows:
            raise ValueError("E-waste record was not found.")
        row = rows[0]
        status = fields.get("status", "")
        allowed = {"Collected": {"Data wiped"}, "Data wiped": {"Sent to recycler"}, "Sent to recycler": {"Disposed"}}
        if row["data_bearing"] != "Yes":
            allowed["Collected"] = {"Sent to recycler"}
        if row["approval_status"] != "Approved":
            raise ValueError("Manager approval is required before wiping or disposal.")
        if status not in allowed.get(row["status"], set()):
            raise ValueError("That disposal status transition is not allowed.")
        wipe = fields.get("wipe_method", "").strip()
        if row["data_bearing"] == "Yes" and status in ("Data wiped", "Sent to recycler", "Disposed") and not (wipe or row["wipe_method"]):
            raise ValueError("Enter the wipe or destruction method before proceeding.")
        filename = row["certificate_file"]
        if files.get("certificate", ("", b"", ""))[1]:
            filename = self.save_certificate(files["certificate"])
        run(
            "UPDATE ewaste SET status=?,wipe_method=?,certificate_file=? WHERE id=?",
            (status, wipe or row["wipe_method"], filename, ewaste_id),
        )
        add_audit(user["id"], user["username"], "transition", "ewaste", ewaste_id, {"from": row["status"], "to": status, "certificate": bool(filename)})
        return self.redirect("/ewaste?message=E-waste+status+updated")

    def save_certificate(self, uploaded):
        original, data, _content_type = uploaded
        extension = os.path.splitext(os.path.basename(original))[1].lower()
        if extension not in CERTIFICATE_EXTENSIONS:
            raise ValueError("Certificate must be a PDF, PNG, or JPEG file.")
        if len(data) > MAX_CERTIFICATE_BYTES:
            raise ValueError("Certificate file must be 5 MB or smaller.")
        name = f"{uuid.uuid4().hex}{extension}"
        path = os.path.join(DATA, "certificates", name)
        with open(path, "xb") as target:
            target.write(data)
        return name

    def certificate_download(self, user, filename):
        if not re.fullmatch(r"[a-f0-9]{32}\.(?:pdf|png|jpg|jpeg)", filename):
            return self.page("Not found", "<p>Certificate was not found.</p>", user, 404)
        rows = q("SELECT id FROM ewaste WHERE certificate_file=?", (filename,))
        path = os.path.join(DATA, "certificates", filename)
        if not rows or not os.path.isfile(path):
            return self.page("Not found", "<p>Certificate was not found.</p>", user, 404)
        ctype = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        with open(path, "rb") as source:
            data = source.read(MAX_CERTIFICATE_BYTES + 1)
        if len(data) > MAX_CERTIFICATE_BYTES:
            return self.page("File unavailable", "<p>Certificate exceeds the download limit.</p>", user, 500)
        return self.send(data, 200, ctype, (("Content-Disposition", f"attachment; filename=certificate{os.path.splitext(filename)[1]}"),))

    def decide_ewaste(self, fields, user):
        ident = self.positive_id(fields.get("id"), "E-waste record")
        decision = fields.get("decision", "")
        if decision not in ("Approved", "Rejected"):
            raise ValueError("Choose approve or reject.")
        rows = q("SELECT * FROM ewaste WHERE id=?", (ident,))
        if not rows or rows[0]["approval_status"] != "Pending":
            raise ValueError("This disposal is not awaiting a decision.")
        comment = fields.get("comment", "").strip()[:500]
        run(
            "UPDATE ewaste SET approval_status=?,approved_by=?,approved_at=?,approval_comment=? WHERE id=?",
            (decision, user["id"], now_text(), comment, ident),
        )
        add_audit(user["id"], user["username"], decision.lower(), "ewaste", ident, {"comment": comment})
        return self.redirect("/ewaste?message=Disposal+decision+recorded")

    def approval_table(self, rows, user):
        output = []
        for row in rows:
            action = ""
            if user["role"] in ("Admin", "Manager"):
                action = (
                    form_start("/ewaste/approve", user).replace(
                        "<form ", "<form data-eco-approval='true' ", 1
                    )
                    + f"<input type='hidden' name='id' value='{row['id']}'>"
                    + "<input name='comment' maxlength='500' placeholder='Decision note'>"
                    + "<div class='actions'><button name='decision' value='Approved'>Approve</button>"
                    + "<button class='danger' name='decision' value='Rejected'>Reject</button></div></form>"
                )
            output.append([e(row["asset_tag"]), e(row["item"]), e(row["reason"]), e(row["department"]), action or "Pending"])
        return table(["Asset tag", "Item", "Reason", "Department", "Decision"], output)

    def ewaste_table(self, rows, user):
        output = []
        for row in rows:
            asset = row["linked_tag"] if "linked_tag" in row.keys() else row["asset_tag"]
            item = row["linked_name"] if "linked_name" in row.keys() else row["item"]
            action = f"<a href='/ewaste?id={row['id']}'>Open</a>" if user["role"] in ("Admin", "IT Engineer") else ""
            cert = f" | <a href='/certificate/{e(row['certificate_file'])}'>Certificate</a>" if row["certificate_file"] else ""
            output.append([
                e(asset), e(item), e(row["department"]), status_badge(row["status"]),
                status_badge(row["approval_status"]), e(row["entry_date"]), action + cert,
            ])
        return table(["Asset", "Item", "Department", "Status", "Approval", "Collected", "Action"], output)

    def tasks_page(self, user, args):
        record_state = args.get("record", "active")
        if record_state not in ("active", "archived", "all"):
            return self.fail("Choose active, archived, or all maintenance tasks.", user, title="Scheduled maintenance")
        assets = self.active_assets(user)
        assignee_choices = self.maintenance_user_choices(active_only=False)
        department_choices = [(value, value) for value in self.maintenance_departments()]
        location_choices = [(value, value) for value in self.maintenance_locations()]
        edit = None
        if args.get("id"):
            found = q("SELECT * FROM task WHERE id=?", (args["id"],))
            edit = found[0] if found else None
            if edit and edit["asset_id"] and not any(row["id"] == edit["asset_id"] for row in assets):
                linked = q("SELECT id,asset_tag,name FROM assets WHERE id=?", (edit["asset_id"],))
                assets.extend(linked)
            if edit:
                edit_asset_ids = stored_list(edit["asset_ids"])
                if not edit_asset_ids and edit["asset_id"]:
                    edit_asset_ids = [str(edit["asset_id"])]
                for asset_id in edit_asset_ids:
                    if not any(row["id"] == int(asset_id) for row in assets):
                        linked = q("SELECT id,asset_tag,name FROM assets WHERE id=?", (int(asset_id),))
                        assets.extend(linked)
        form = form_start("/task/save", user)
        if edit:
            form += f"<input type='hidden' name='id' value='{edit['id']}'>"
        category_choices = TASK_CATEGORIES
        category_required = True
        if edit and not edit["category"]:
            category_choices = (("", "Choose a category..."),) + TASK_CATEGORIES
            category_required = False
        asset_choices = [(str(row["id"]), f"{row['asset_tag']} - {row['name']}") for row in assets]
        selected_asset_ids = (
            stored_list(edit["asset_ids"]) if edit else ()
        )
        if edit and not selected_asset_ids and edit["asset_id"]:
            selected_asset_ids = [str(edit["asset_id"])]
        form += (
            "<div class='grid'>"
            + checkbox_group("asset_ids", "Linked asset", asset_choices, selected_asset_ids, True)
            + field("title", "Maintenance task", value=edit["title"] if edit else "", required=True)
            + field(
                "category", "Task category", value=edit["category"] if edit else "",
                required=category_required, choices=category_choices,
            )
            + field(
                "notes", "Notes (required for Other issue)", "textarea",
                value=edit["notes"] if edit else "",
            )
            + field("every_days", "Repeat every (days)", "number", edit["every_days"] if edit else "30", True, extra=" min='1'")
            + field("next_due", "Next due", "date", edit["next_due"] if edit else str(dt.date.today()), True)
            + field("owner", "Assigned to", value=edit["owner"] if edit else "")
            + checkbox_group(
                "assignees", "Assigned users", assignee_choices,
                stored_list(edit["assignees"]) if edit else (),
            )
            + checkbox_group(
                "departments", "Departments", department_choices,
                stored_list(edit["departments"]) if edit else (),
            )
            + checkbox_group(
                "locations", "Locations", location_choices,
                stored_list(edit["locations"]) if edit else (),
            )
            + field("active", "Active", value=edit["active"] if edit else "Yes", choices=("Yes", "No"))
            + "</div><button>Save task</button></form>"
        )
        task_drawer = eco_drawer(
            "task-editor", "Edit maintenance task" if edit else "Log maintenance",
            form, bool(edit) or args.get("newtask") == "1",
        )
        task_action = (
            "<div class='eco-page-actions'>"
            + (
                "<a class='button secondary' href='/tasks'>Back to schedule</a>"
                if edit else
                "<button type='button' class='eco-drawer-trigger' data-eco-open='task-editor'>+ Log Maintenance</button>"
                "<button type='button' class='eco-drawer-trigger' data-eco-open='maintenance-plan-editor'>Log Maintenance Planner</button>"
            )
            + "</div>"
        )
        plan_tasks = q(
            "SELECT id,title,asset,next_due FROM task "
            "WHERE active='Yes' AND COALESCE(archived_at,'')='' ORDER BY title"
        )
        plan_task_choices = [("", "Choose a maintenance task...")] + [
            (str(row["id"]), f"{row['title']} - {row['asset']} (due {row['next_due']})")
            for row in plan_tasks
        ]
        plan_task_help = (
            "<p class='muted'>No active maintenance tasks are available yet. "
            "<a href='/tasks?newtask=1'>Add a maintenance task</a> to continue.</p>"
            if not plan_tasks else
            "<p class='muted'><a href='/tasks?newtask=1'>+ Add a maintenance task</a></p>"
        )
        plan_form = (
            form_start("/maintenance/plan", user)
            + field("task_id", "Maintenance task", value="", choices=plan_task_choices, required=True)
            + plan_task_help
            + field(
                "category", "Task category", value="",
                choices=(("", "Choose a category..."),) + TASK_CATEGORIES, required=True,
            )
            + field("scheduled_for", "Planned date", "date", str(dt.date.today()), True)
            + checkbox_group("departments", "Departments", department_choices)
            + checkbox_group("locations", "Locations", location_choices)
            + checkbox_group("assignees", "Assigned users", assignee_choices)
            + field("notes", "Plan notes", "textarea")
            + "<button>Save maintenance plan</button></form>"
        )
        plan_drawer = eco_drawer("maintenance-plan-editor", "Plan maintenance", plan_form)
        rows = q(
            "SELECT t.*,a.asset_tag AS linked_tag,a.name AS linked_name FROM task t "
            "LEFT JOIN assets a ON a.id=t.asset_id WHERE (?='' OR t.title LIKE ? OR t.asset LIKE ? OR a.name LIKE ?) "
            "AND (?='' OR t.active=?) AND (?=0 OR t.next_due<=?) AND "
            "(?='all' OR (?='archived' AND COALESCE(t.archived_at,'')!='') "
            "OR (?='active' AND COALESCE(t.archived_at,'')='')) ORDER BY t.next_due",
            (args.get("q", ""), *(f"%{args.get('q','')}%" for _ in range(3)),
             args.get("active", ""), args.get("active", ""),
             1 if args.get("overdue") == "1" else 0, str(dt.date.today()),
             record_state, record_state, record_state),
        )
        filters = (
            "<form class='filters' method='get'><label>Search<input name='q' value='" + e(args.get("q", "")) + "'></label>"
            + field("active", "Active", value=args.get("active", ""), choices=("", "Yes", "No"))
            + field(
                "record", "Maintenance records", value=record_state,
                choices=(("active", "Active"), ("archived", "Archived"), ("all", "All")),
            )
            + "<label><input type='checkbox' name='overdue' value='1'" + (" checked" if args.get("overdue") == "1" else "") + "> Overdue only</label>"
            + "<button>Filter</button></form>"
        )
        start = str(dt.date.today().replace(day=1))
        end = str(dt.date.today())
        export_form = (
            "<form method='get' action='/export'><input type='hidden' name='type' value='maintenance'>"
            + field("from", "From", "date", start, True)
            + field("to", "To", "date", end, True)
            + "<button>Download maintenance log CSV</button></form>"
        )
        plans = q(
            "SELECT p.*,t.title AS task_title,t.asset AS asset_name,t.active AS task_active,"
            "t.archived_at AS task_archived_at FROM maintenance_plans p "
            "JOIN task t ON t.id=p.task_id ORDER BY CASE p.status WHEN 'Planned' THEN 0 ELSE 1 END,p.scheduled_for"
        )
        plan_rows = []
        for plan in plans:
            action = e(plan["status"])
            if plan["status"] == "Planned":
                action = (
                    f"<a href='/tasks?plan={plan['id']}'>Log maintenance</a>"
                    + form_start("/maintenance/plan/cancel", user)
                    + f"<input type='hidden' name='id' value='{plan['id']}'>"
                    + "<input type='hidden' name='action' value='cancel'>"
                    + "<button class='danger' data-eco-confirm='Cancel this maintenance plan? The plan will remain in history.'>Cancel plan</button></form>"
                )
            elif plan["status"] == "Cancelled" and plan["task_active"] == "Yes" and not plan["task_archived_at"]:
                action = (
                    form_start("/maintenance/plan/cancel", user)
                    + f"<input type='hidden' name='id' value='{plan['id']}'>"
                    + "<input type='hidden' name='action' value='restore'>"
                    + "<button class='secondary' data-eco-confirm='Restore this cancelled maintenance plan?'>Restore plan</button></form>"
                )
            plan_rows.append([
                e(plan["scheduled_for"]), e(plan["task_title"]), e(plan["category"]), e(plan["asset_name"]),
                e(self.display_values(plan["departments"])),
                e(self.display_values(plan["locations"])),
                e(self.display_user_ids(plan["assignees"])), action,
            ])
        plan_log_drawer = ""
        if args.get("plan"):
            plan_id = self.positive_id(args["plan"], "Maintenance plan")
            planned = q(
                "SELECT p.id AS plan_id,p.task_id,p.scheduled_for,p.assignees AS plan_assignees,"
                "p.departments AS plan_departments,p.locations AS plan_locations,p.notes AS plan_notes,"
                "p.status AS plan_status,t.* FROM maintenance_plans p "
                "JOIN task t ON t.id=p.task_id WHERE p.id=?",
                (plan_id,),
            )
            if not planned:
                return self.page("Maintenance plan not found", "<p>This plan does not exist.</p>", user, 404)
            plan = planned[0]
            if plan["plan_status"] == "Planned":
                plan_log_drawer = eco_drawer(
                    "planned-maintenance-log",
                    f"Log planned maintenance: {plan['title']}",
                    self.maintenance_log_form(user, plan, plan),
                    True,
                )
            elif plan["plan_status"] == "Cancelled":
                plan_log_drawer = "<p class='notice'>This maintenance plan was cancelled and cannot be logged.</p>"
            else:
                plan_log_drawer = "<p class='notice'>This maintenance plan has already been completed.</p>"
        body = (
            task_action + task_drawer + plan_drawer + plan_log_drawer
            + "<div class='eco-page-actions'>"
            + eco_popover("task-filters", "Filters", filters)
            + eco_popover("maintenance-log-export", "Export logs", export_form)
            + "</div>"
            + "<h2>Maintenance schedule</h2>" + self.task_table(rows, user)
            + "<h2>Planned maintenance</h2>"
            + table([
                "Planned date", "Task", "Task category", "Asset", "Departments",
                "Locations", "Assigned users", "Action",
            ], plan_rows)
        )
        return self.page("Scheduled maintenance", body, user)

    def task_table(self, rows, user):
        output = []
        today = dt.date.today()
        for row in rows:
            due = row["next_due"] or ""
            try:
                d = dt.date.fromisoformat(due)
                display = f"<span class='badge {'overdue' if d < today else ''}'>{e(due)}</span>"
                if d < today:
                    display += f" <strong class='muted'>{(today-d).days} days overdue</strong>"
            except ValueError:
                display = e(due)
            asset_ids = stored_list(row["asset_ids"]) if "asset_ids" in row.keys() else []
            if not asset_ids and row["asset_id"]:
                asset_ids = [str(row["asset_id"])]
            if asset_ids:
                linked_assets = q(
                    "SELECT asset_tag,name FROM assets WHERE id IN ("
                    + ",".join("?" for _ in asset_ids) + ")",
                    tuple(int(asset_id) for asset_id in asset_ids),
                )
                asset = ", ".join(
                    f"{asset['asset_tag']} - {asset['name']}" for asset in linked_assets
                ) or row["asset"]
            else:
                asset = row["linked_tag"] if "linked_tag" in row.keys() else row["asset"]
            archived = bool(row["archived_at"])
            task_action = ""
            if user["role"] in ("Admin", "IT Engineer"):
                task_action = (
                    f"<a href='/tasks?id={row['id']}{'&amp;record=archived' if archived else ''}'>Edit</a>"
                    + form_start("/task/archive", user)
                    + f"<input type='hidden' name='id' value='{row['id']}'>"
                    + f"<input type='hidden' name='action' value='{'restore' if archived else 'archive'}'>"
                    + (
                        "<button class='secondary' data-eco-confirm='Restore this maintenance task?'>Restore</button>"
                        if archived else
                        "<button class='danger' data-eco-confirm='Archive this task? Its completion history will be retained.'>Archive</button>"
                    )
                    + "</form>"
                )
            done = ""
            if row["active"] == "Yes" and not archived and user["role"] in ("Admin", "IT Engineer"):
                done = self.maintenance_log_form(user, row)
            output.append([
                e(row["category"]), e(row["title"]) + (f" {status_badge('Archived')}" if archived else ""), e(row["notes"]), e(asset),
                e(row["every_days"]) + " d", display, e(row["owner"]),
                e(self.display_user_ids(row["assignees"])),
                e(self.display_values(row["departments"])),
                e(self.display_values(row["locations"])), task_action, done,
            ])
        return table([
            "Category", "Task", "Notes", "Asset", "Repeats", "Next due", "Owner",
            "Assigned users", "Departments", "Locations", "Actions", "Record completion",
        ], output)

    def maintenance_log_form(self, user, task, plan=None):
        assignee_values = stored_list(plan["plan_assignees"]) if plan else stored_list(task["assignees"])
        department_values = stored_list(plan["plan_departments"]) if plan else stored_list(task["departments"])
        location_values = stored_list(plan["plan_locations"]) if plan else stored_list(task["locations"])
        user_choices = self.maintenance_user_choices(active_only=False)
        user_choices.extend(
            (value, self.display_user_ids(json.dumps([value])))
            for value in assignee_values
            if value not in {choice[0] for choice in user_choices}
        )
        departments = tuple(dict.fromkeys(self.departments() + tuple(department_values)))
        locations = tuple(dict.fromkeys(tuple(self.maintenance_locations()) + tuple(location_values)))
        body = form_start("/done", user) + f"<input type='hidden' name='id' value='{task['id']}'>"
        if plan:
            body += f"<input type='hidden' name='plan_id' value='{plan['plan_id']}'>"
        body += (
            "<div class='grid'>"
            + field(
                "done_on", "Completed on", "date",
                plan["scheduled_for"] if plan else str(dt.date.today()), True,
            )
            + field("done_by", "Lead / recorded by", value=task["owner"] or user["full_name"], required=True)
            + field("result", "Result", value="Completed", choices=("Completed", "Issue found"))
            + "</div>"
            + checkbox_group("assignees", "Users involved", user_choices, assignee_values)
            + checkbox_group(
                "departments", "Departments involved",
                [(value, value) for value in departments], department_values,
            )
            + checkbox_group(
                "locations", "Locations involved",
                [(value, value) for value in locations], location_values,
            )
            + checkbox_group(
                "checklist", "Completion checklist (optional)",
                [(item, item) for item in MAINTENANCE_CHECKLIST],
            )
            + field("notes", "Notes", "textarea", value=plan["plan_notes"] if plan else "")
            + "<button>Record maintenance</button></form>"
        )
        return body

    def save_task(self, fields, user):
        title = fields.get("title", "").strip()
        if not title:
            raise ValueError("Task title is required.")
        ident = self.positive_id(fields["id"], "Task") if fields.get("id") else None
        existing = q("SELECT * FROM task WHERE id=?", (ident,)) if ident else []
        if ident and not existing:
            raise ValueError("Maintenance task was not found.")
        category = fields.get("category", "").strip()
        if category not in TASK_CATEGORIES and (category or not (existing and not existing[0]["category"])):
            raise ValueError("Select a valid maintenance task category.")
        notes = fields.get("notes", "").strip()
        if category == "Other issue" and not notes:
            raise ValueError("Add a note describing the other maintenance issue.")
        try:
            days = int(fields.get("every_days", ""))
            due = dt.date.fromisoformat(fields.get("next_due", ""))
        except ValueError:
            raise ValueError("Enter a valid repeat interval and due date.") from None
        if days < 1 or days > 3650:
            raise ValueError("Repeat interval must be between 1 and 3650 days.")
        active = fields.get("active", "")
        if active not in ("Yes", "No"):
            raise ValueError("Select whether this task is active.")
        asset_rows = self.active_assets(user)
        asset_choices = [(str(row["id"]), f"{row['asset_tag']} - {row['name']}") for row in asset_rows]
        if ident:
            for asset_id in stored_list(existing[0]["asset_ids"]):
                if not any(str(row["id"]) == asset_id for row in asset_rows):
                    linked = q("SELECT id,asset_tag,name FROM assets WHERE id=?", (int(asset_id),))
                    asset_choices.extend((str(row["id"]), f"{row['asset_tag']} - {row['name']}") for row in linked)
        asset_ids = self.checkbox_values(fields, "asset_ids", asset_choices, "linked assets")
        if not asset_ids and fields.get("asset_id"):
            legacy_asset_id = str(self.positive_id(fields.get("asset_id"), "Asset"))
            asset_ids = [legacy_asset_id]
        if not asset_ids:
            raise ValueError("Select at least one linked asset.")
        allowed_asset_ids = {str(value) for value, _label in asset_choices}
        if any(asset_id not in allowed_asset_ids for asset_id in asset_ids):
            raise ValueError("Choose linked assets from the listed options.")

        assets = q(
            "SELECT id,asset_tag,name,archived_at FROM assets WHERE id IN ("
            + ",".join("?" for _ in asset_ids) + ")",
            tuple(int(asset_id) for asset_id in asset_ids),
        )
        assets_by_id = {str(asset["id"]): asset for asset in assets}
        if len(assets) != len(asset_ids):
            raise ValueError("Select assets that exist in the inventory.")
        for asset_id in asset_ids:
            asset = assets_by_id[asset_id]
            if asset["archived_at"] and (
                not existing or str(existing[0]["asset_id"]) != asset_id
            ):
                raise ValueError("Archived assets cannot be linked to a new maintenance task.")
        primary_asset_id = int(asset_ids[0])
        asset_id = primary_asset_id
        asset_text = ", ".join(
            assets_by_id[asset_id]["name"] for asset_id in asset_ids
        )
        if not asset_text:
            raise ValueError("Select an asset from the inventory.")
        assignees, departments, locations = self.validate_maintenance_selections(fields, allow_inactive=True)
        values = (
            title[:200], asset_text[:200], str(days), str(due), fields.get("owner", "")[:100],
            active, asset_id, category, notes[:2000],
            json.dumps(assignees), json.dumps(departments), json.dumps(locations),
            json.dumps(asset_ids),
        )
        names = (
            "title", "asset", "every_days", "next_due", "owner", "active", "asset_id",
            "category", "notes", "assignees", "departments", "locations", "asset_ids",
        )
        if ident:
            run(
                "UPDATE task SET title=?,asset=?,every_days=?,next_due=?,owner=?,active=?,asset_id=?,category=?,notes=?,"
                "assignees=?,departments=?,locations=?,asset_ids=? "
                "WHERE id=?",
                values + (ident,),
            )
            action = "update"
            details = {"changes": field_changes(existing[0], dict(zip(names, values)))}
        else:
            ident, _ = run(
                "INSERT INTO task(title,asset,every_days,next_due,owner,active,asset_id,category,notes,"
                "assignees,departments,locations,asset_ids) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                values,
            )
            action = "create"
            details = dict(zip(names, values))
        add_audit(user["id"], user["username"], action, "task", ident, details)
        return self.redirect("/tasks?message=Maintenance+task+saved")

    def archive_task(self, fields, user):
        task_id = self.positive_id(fields.get("id"), "Maintenance task")
        action = fields.get("action", "")
        if action not in ("archive", "restore"):
            raise ValueError("Choose whether to archive or restore this task.")
        rows = q("SELECT archived_at FROM task WHERE id=?", (task_id,))
        if not rows:
            raise ValueError("Maintenance task was not found.")
        archived = bool(rows[0]["archived_at"])
        if action == "archive" and archived:
            raise ValueError("This maintenance task is already archived.")
        if action == "restore" and not archived:
            raise ValueError("This maintenance task is already active.")
        if action == "archive" and q(
            "SELECT id FROM maintenance_plans WHERE task_id=? AND status='Planned' LIMIT 1",
            (task_id,),
        ):
            raise ValueError("Cancel planned work before archiving this maintenance task.")
        archived_at = now_text() if action == "archive" else ""
        run("UPDATE task SET archived_at=? WHERE id=?", (archived_at, task_id))
        add_audit(
            user["id"], user["username"], action, "maintenance-task", task_id,
            {"archived_at": archived_at},
        )
        message = "Maintenance+task+archived" if action == "archive" else "Maintenance+task+restored"
        return self.redirect(f"/tasks?message={message}")

    def create_maintenance_plan(self, fields, user):
        task_id = self.positive_id(fields.get("task_id"), "Maintenance task")
        tasks = q("SELECT id,title,active,archived_at FROM task WHERE id=?", (task_id,))
        if not tasks or tasks[0]["active"] != "Yes" or tasks[0]["archived_at"]:
            raise ValueError("Choose an active maintenance task.")
        category = fields.get("category", "").strip()
        if category not in TASK_CATEGORIES:
            raise ValueError("Select a valid maintenance task category.")
        try:
            scheduled_for = dt.date.fromisoformat(fields.get("scheduled_for", ""))
        except ValueError:
            raise ValueError("Enter a valid planned maintenance date.") from None
        assignees, departments, locations = self.validate_maintenance_selections(fields, allow_inactive=True)
        if not departments:
            raise ValueError("Select at least one department for the maintenance plan.")
        notes = fields.get("notes", "").strip()
        if category == "Other issue" and not notes:
            raise ValueError("Add a note describing the other maintenance issue.")
        if len(notes) > 2000:
            raise ValueError("Plan notes must be 2000 characters or fewer.")
        plan_id, _ = run(
            "INSERT INTO maintenance_plans(task_id,category,scheduled_for,assignees,departments,locations,notes,status,created_by,created_at) "
            "VALUES(?,?,?,?,?,?,?,'Planned',?,?)",
            (
                task_id, category, str(scheduled_for), json.dumps(assignees), json.dumps(departments),
                json.dumps(locations), notes, user["id"], now_text(),
            ),
        )
        add_audit(
            user["id"], user["username"], "create", "maintenance-plan", plan_id,
            {"task_id": task_id, "task": tasks[0]["title"], "category": category,
             "scheduled_for": str(scheduled_for),
             "departments": departments, "locations": locations, "assignees": assignees},
        )
        return self.redirect("/tasks?message=Maintenance+plan+scheduled")

    def cancel_maintenance_plan(self, fields, user):
        plan_id = self.positive_id(fields.get("id"), "Maintenance plan")
        action = fields.get("action", "cancel")
        if action not in ("cancel", "restore"):
            raise ValueError("Choose whether to cancel or restore this maintenance plan.")
        plans = q(
            "SELECT p.status,t.active,t.archived_at FROM maintenance_plans p "
            "JOIN task t ON t.id=p.task_id WHERE p.id=?",
            (plan_id,),
        )
        if not plans:
            raise ValueError("Maintenance plan was not found.")
        expected = "Planned" if action == "cancel" else "Cancelled"
        target = "Cancelled" if action == "cancel" else "Planned"
        if plans[0]["status"] != expected:
            raise ValueError("This maintenance plan is no longer in the expected state.")
        if action == "restore" and (plans[0]["active"] != "Yes" or plans[0]["archived_at"]):
            raise ValueError("Restore or activate the maintenance task before restoring this plan.")
        run(
            "UPDATE maintenance_plans SET status=? WHERE id=? AND status=?",
            (target, plan_id, expected),
        )
        add_audit(
            user["id"], user["username"], action, "maintenance-plan", plan_id,
            {"from": expected, "to": target},
        )
        message = "Maintenance+plan+cancelled" if action == "cancel" else "Maintenance+plan+restored"
        return self.redirect(f"/tasks?message={message}")

    def complete_task(self, fields, user):
        task_id = self.positive_id(fields.get("id"), "Task")
        rows = q("SELECT * FROM task WHERE id=?", (task_id,))
        if not rows:
            raise ValueError("Maintenance task was not found.")
        task = rows[0]
        if task["archived_at"]:
            raise ValueError("Archived maintenance tasks cannot receive new completion records.")
        plan = None
        plan_id = None
        extra_departments, extra_locations = (), ()
        if fields.get("plan_id"):
            plan_id = self.positive_id(fields.get("plan_id"), "Maintenance plan")
            plans = q("SELECT * FROM maintenance_plans WHERE id=?", (plan_id,))
            if not plans or plans[0]["task_id"] != task_id or plans[0]["status"] != "Planned":
                raise ValueError("This maintenance plan is not available for logging.")
            plan = plans[0]
            extra_departments = stored_list(plan["departments"])
            extra_locations = stored_list(plan["locations"])
        try:
            done = dt.date.fromisoformat(fields.get("done_on", ""))
            interval = int(task["every_days"])
        except ValueError:
            raise ValueError("Enter a valid completion date.") from None
        result = fields.get("result", "")
        if result not in ("Completed", "Issue found"):
            raise ValueError("Select a valid result.")
        assignees, departments, locations = self.validate_maintenance_selections(
            fields, allow_inactive=True, extra_departments=extra_departments,
            extra_locations=extra_locations,
        )
        checklist = self.checkbox_values(
            fields, "checklist",
            [(item, item) for item in MAINTENANCE_CHECKLIST],
            "checklist items",
        )
        with closing(connect()) as con, con:
            cursor = con.execute(
                "INSERT INTO log(task_id,done_on,done_by,result,notes,created_by,assignees,departments,locations,plan_id,checklist) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    task_id, str(done), fields.get("done_by", "")[:100], result,
                    fields.get("notes", "")[:1000], user["id"], json.dumps(assignees),
                    json.dumps(departments), json.dumps(locations), plan_id,
                    json.dumps(checklist),
                ),
            )
            log_id = cursor.lastrowid
            con.execute(
                "UPDATE task SET next_due=? WHERE id=?",
                (str(done + dt.timedelta(days=interval)), task_id),
            )
            if plan_id:
                con.execute(
                    "UPDATE maintenance_plans SET status='Completed' WHERE id=? AND status='Planned'",
                    (plan_id,),
                )
                if con.total_changes < 3:
                    raise ValueError("This maintenance plan has already been completed.")
        add_audit(
            user["id"], user["username"], "complete", "maintenance", log_id,
            {"task_id": task_id, "result": result, "plan_id": plan_id,
             "assignees": assignees, "departments": departments, "locations": locations,
             "checklist": checklist},
        )
        return self.redirect("/tasks?message=Maintenance+completion+recorded")

    def request_form(self, user, kind):
        body, title = self.request_form_markup(user, kind)
        drawer = eco_drawer("request-editor", title, body, True)
        return self.page(title, drawer, user)

    def request_form_markup(self, user, kind):
        assets = option_rows(self.active_assets(user))
        if kind == "fault":
            body = form_start("/request/fault", user)
            body += (
                "<div class='grid'>" + field("title", "Brief summary", required=True)
                + field("asset_id", "Related asset", value="", choices=assets)
                + field("location", "Location")
                + field("description", "Describe the fault", "textarea", required=True)
                + "</div><button>Submit fault report</button></form>"
            )
            title = "Report a fault"
        else:
            body = form_start("/request/pickup", user)
            body += (
                "<div class='grid'>" + field("item", "Item type", required=True)
                + field("asset_id", "Related asset", value="", choices=assets)
                + field("location", "Pickup location", required=True)
                + field("description", "Item and pickup details", "textarea", required=True)
                + "</div><button>Request pickup</button></form>"
            )
            title = "Request e-waste pickup"
        return body, title

    def save_request(self, fields, user, kind):
        title = fields.get("title", "").strip()[:160]
        description = fields.get("description", "").strip()
        if (kind == "fault" and not title) or not description:
            raise ValueError("A summary and description are required.")
        item = fields.get("item", "").strip()[:120]
        if kind == "pickup" and not item:
            raise ValueError("Enter the item type.")
        asset_id = self.positive_id(fields.get("asset_id"), "Asset") if fields.get("asset_id") else None
        if asset_id:
            asset = q("SELECT department,archived_at FROM assets WHERE id=?", (asset_id,))
            if (
                not asset or asset[0]["archived_at"]
                or (user["role"] == "Department User" and asset[0]["department"] != user["department"])
            ):
                raise ValueError("Select an active inventory asset from your department.")
        location = fields.get("location", "").strip()[:150]
        created_at = now_text()
        if kind == "fault":
            try:
                due_days = int(setting_value("fault_due_days", "3"))
            except ValueError:
                raise ValueError("Fault due-day settings are invalid; ask an Admin to review Settings.") from None
            due_on = str(dt.date.today() + dt.timedelta(days=due_days))
            ident, _ = run(
                "INSERT INTO fault_requests(requester_id,department,asset_id,title,description,location,due_on,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (user["id"], user["department"], asset_id, title, description[:2000], location,
                 due_on, created_at, created_at),
            )
        else:
            ident, _ = run(
                "INSERT INTO pickup_requests(requester_id,department,asset_id,item,description,location,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (user["id"], user["department"], asset_id, item, description[:2000], location, created_at, created_at),
            )
        add_audit(
            user["id"], user["username"], "create", f"{kind}-request", ident,
            {"department": user["department"], "summary": title if kind == "fault" else item,
             "asset_id": asset_id, "due_on": due_on if kind == "fault" else None},
        )
        return self.redirect("/requests?message=Request+submitted")

    def requests_page(self, user, args):
        record_state = args.get("record", "active")
        if record_state not in ("active", "closed", "all"):
            return self.fail("Choose active, closed, or all requests.", user, title="Requests")
        request_filter = (
            "(?='all' OR (?='closed' AND status='Closed') "
            "OR (?='active' AND status!='Closed'))"
        )
        if user["role"] == "Department User":
            faults = q(
                "SELECT * FROM fault_requests WHERE department=? AND " + request_filter + " ORDER BY created_at DESC",
                (user["department"], record_state, record_state, record_state),
            )
            pickups = q(
                "SELECT * FROM pickup_requests WHERE department=? AND " + request_filter + " ORDER BY created_at DESC",
                (user["department"], record_state, record_state, record_state),
            )
        else:
            faults = q(
                "SELECT * FROM fault_requests WHERE " + request_filter + " ORDER BY created_at DESC",
                (record_state, record_state, record_state),
            )
            pickups = q(
                "SELECT * FROM pickup_requests WHERE " + request_filter + " ORDER BY created_at DESC",
                (record_state, record_state, record_state),
            )
        links = eco_popover(
            "request-create-options", "New Request",
            "<a class='button' href='/request/fault'>Report a fault</a>"
            "<a class='button secondary' href='/request/pickup'>Request e-waste pickup</a>",
        )
        filters = (
            "<form method='get' class='filters'>"
            + field(
                "record", "Request records", value=record_state,
                choices=(("active", "Active"), ("closed", "Closed"), ("all", "All")),
            )
            + "<button>Filter</button></form>"
        )
        return self.page(
            "Requests",
            "<div class='eco-page-actions'>" + links
            + eco_popover("request-filters", "Filters", filters)
            + "</div>" + self.request_tables(user, faults, pickups),
            user,
        )

    def request_tables(self, user, faults, pickups):
        fault_rows = []
        for row in faults:
            actions = self.request_status_form(user, "fault", row["id"], row["status"]) if user["role"] in ("Admin", "IT Engineer") else status_badge(row["status"])
            fault_rows.append([
                e(row["created_at"][:10]), e(row["department"]), e(row["title"]),
                e(row["description"]), e(row["location"]), e(row["due_on"]),
                status_badge(row["status"]), actions,
            ])
        pickup_rows = []
        for row in pickups:
            actions = ""
            if user["role"] in ("Admin", "IT Engineer"):
                actions = (
                    self.request_status_form(user, "pickup", row["id"], row["status"])
                    + (f"<form method='post' action='/request/convert'>{csrf_input(user)}<input type='hidden' name='id' value='{row['id']}'><button class='secondary'>Start disposal record</button></form>" if row["status"] == "Pending" else "")
                )
            else:
                actions = status_badge(row["status"])
            pickup_rows.append([e(row["created_at"][:10]), e(row["department"]), e(row["item"]), e(row["description"]), e(row["location"]), status_badge(row["status"]), actions])
        return "<h2>Fault reports</h2>" + table(["Date", "Department", "Summary", "Description", "Location", "Due", "Status", "Action"], fault_rows) + "<h2>Pickup requests</h2>" + table(["Date", "Department", "Item", "Description", "Location", "Status", "Action"], pickup_rows)

    def request_status_form(self, user, kind, ident, current):
        choices = ("Open", "In progress", "Resolved", "Closed") if kind == "fault" else ("Pending", "Scheduled", "Collected", "Closed")
        return (
            form_start("/request/update", user).replace(
                "<form ",
                "<form data-eco-confirm-request-close='true' data-current-status='" + e(current) + "' ",
                1,
            )
            + f"<input type='hidden' name='kind' value='{kind}'><input type='hidden' name='id' value='{ident}'>"
            + field("status", "Status", value=current, choices=choices)
            + "<button class='secondary'>Update</button></form>"
        )

    def update_request(self, fields, user):
        kind = fields.get("kind", "")
        if kind not in ("fault", "pickup"):
            raise ValueError("Unknown request type.")
        ident = self.positive_id(fields.get("id"), "Request")
        if kind == "fault":
            status = fields.get("status", "")
            if status not in ("Open", "In progress", "Resolved", "Closed"):
                raise ValueError("Choose a valid fault status.")
            _, changed = run("UPDATE fault_requests SET status=?,updated_at=? WHERE id=?", (status, now_text(), ident))
        else:
            status = fields.get("status", "")
            if status not in ("Pending", "Scheduled", "Collected", "Closed"):
                raise ValueError("Choose a valid pickup status.")
            _, changed = run("UPDATE pickup_requests SET status=?,updated_at=? WHERE id=?", (status, now_text(), ident))
        if not changed:
            raise ValueError("Request was not found.")
        add_audit(user["id"], user["username"], "update-status", f"{kind}-request", ident, {"status": status})
        return self.redirect("/requests?message=Request+updated")

    def convert_pickup(self, fields, user):
        ident = self.positive_id(fields.get("id"), "Pickup request")
        rows = q("SELECT * FROM pickup_requests WHERE id=?", (ident,))
        if not rows or rows[0]["status"] != "Pending":
            raise ValueError("Only a pending pickup request can start a disposal record.")
        pickup = rows[0]
        asset = q("SELECT * FROM assets WHERE id=?", (pickup["asset_id"],)) if pickup["asset_id"] else []
        ewaste_id, _ = run(
            "INSERT INTO ewaste(asset_id,asset_tag,item,serial,department,reason,location,data_bearing,status,"
            "wipe_method,recycler,certificate,entry_date,approval_status,created_by) "
            "VALUES(?,?,?,?,?,?,?,?,'Collected','','','',?,'Pending',?)",
            (pickup["asset_id"], asset[0]["asset_tag"] if asset else "", pickup["item"],
             asset[0]["serial"] if asset else "", pickup["department"], pickup["description"],
             pickup["location"], "Yes", str(dt.date.today()), user["id"]),
        )
        run("UPDATE pickup_requests SET status='Scheduled',updated_at=? WHERE id=?", (now_text(), ident))
        add_audit(user["id"], user["username"], "convert", "pickup-request", ident, {"ewaste_id": ewaste_id})
        return self.redirect("/ewaste?message=Disposal+record+created+for+approval")

    def report_period(self, args):
        today = dt.date.today()
        start = args.get("from", str(today.replace(day=1)))
        end = args.get("to", str(today))
        try:
            first, last = dt.date.fromisoformat(start), dt.date.fromisoformat(end)
        except ValueError:
            raise ValueError("Choose valid report dates.") from None
        if first > last:
            raise ValueError("The start date must be on or before the end date.")
        return str(first), str(last)

    def report_page(self, user, args):
        try:
            start, end = self.report_period(args)
        except ValueError as err:
            return self.fail(str(err), user, title="Reports")
        logs = q(
            "SELECT l.done_on,t.title,t.asset,l.done_by,l.assignees,l.departments,l.locations,l.result,l.notes,l.checklist FROM log l "
            "JOIN task t ON t.id=l.task_id WHERE l.done_on BETWEEN ? AND ? ORDER BY l.done_on DESC",
            (start, end),
        )
        log_rows = [
            [
                e(row["done_on"]), e(row["title"]), e(row["asset"]), e(row["done_by"]),
                e(self.display_user_ids(row["assignees"])), e(self.display_values(row["departments"])),
                e(self.display_values(row["locations"])), e(row["result"]), e(row["notes"]),
                e(self.display_values(row["checklist"])),
            ]
            for row in logs
        ]
        waste = q("SELECT * FROM ewaste WHERE entry_date BETWEEN ? AND ? ORDER BY entry_date DESC", (start, end))
        filters = (
            "<form class='filters' method='get'>" + field("from", "From", "date", start, True)
            + field("to", "To", "date", end, True) + "<button>Show report</button></form>"
        )
        export_options = (
            f"<a href='/export?type=maintenance&amp;from={e(start)}&amp;to={e(end)}'>Maintenance CSV</a>"
            f"<a href='/export?type=transfers&amp;from={e(start)}&amp;to={e(end)}'>Asset transfers CSV</a>"
            f"<a href='/export?type=ewaste&amp;from={e(start)}&amp;to={e(end)}'>E-waste CSV</a>"
            "<button type='button' class='secondary' data-eco-print>Print / Save PDF</button>"
        )
        body = (
            "<div class='eco-page-actions'>"
            + eco_popover("report-period", "Report period", filters)
            + eco_popover("report-export", "Export", export_options)
            + "</div>"
            + "<p class='muted no-print'>For a print-friendly copy, use your browser's Print command.</p>"
            + f"<p class='muted'>Period: {e(start)} to {e(end)}</p>"
            + "<h2>Maintenance completions</h2>"
            + table(
                ["Date", "Task", "Asset", "Lead", "Users", "Departments", "Locations", "Result", "Notes", "Checklist"],
                log_rows,
            )
            + "<h2>E-waste collected</h2>"
            + table(["Asset tag", "Item", "Department", "Status", "Approval", "Date"], [
                [e(r["asset_tag"]), e(r["item"]), e(r["department"]), status_badge(r["status"]),
                 status_badge(r["approval_status"]), e(r["entry_date"])] for r in waste
            ])
        )
        return self.page("Reports", body, user)

    def export_report(self, user, args):
        try:
            start, end = self.report_period(args)
        except ValueError as err:
            return self.fail(str(err), user, title="Reports")
        if args.get("type") == "transfers":
            rows = q(
                "SELECT substr(occurred_at,1,10),asset_id,field_name,from_value,to_value,actor_name,reason "
                "FROM asset_transfer_events WHERE substr(occurred_at,1,10) BETWEEN ? AND ? "
                "ORDER BY occurred_at",
                (start, end),
            )
            header = ["Date", "Asset ID", "Field", "From", "To", "Changed by", "Reason"]
            filename = "asset-transfers.csv"
        elif args.get("type") == "ewaste":
            rows = q(
                "SELECT asset_tag,item,serial,department,reason,location,data_bearing,status,wipe_method,recycler,certificate,entry_date "
                "FROM ewaste WHERE entry_date BETWEEN ? AND ? ORDER BY entry_date",
                (start, end),
            )
            header = ["Asset tag", "Item", "Serial number", "Department", "Reason", "Location", "Data bearing", "Status", "Wipe method", "Recycler", "Certificate", "Date collected"]
            filename = "ewaste.csv"
        else:
            rows = q(
                "SELECT l.done_on,t.title,t.asset,l.done_by,l.assignees,l.departments,l.locations,l.result,l.notes,l.checklist FROM log l "
                "JOIN task t ON t.id=l.task_id WHERE l.done_on BETWEEN ? AND ? ORDER BY l.done_on",
                (start, end),
            )
            header = ["Date", "Task", "Asset", "Lead", "Users", "Departments", "Locations", "Result", "Notes", "Checklist"]
            filename = "maintenance.csv"
        out = io.StringIO(newline="")
        writer = csv.writer(out)
        writer.writerow(header)
        for row in rows:
            values = list(row)
            if args.get("type") == "maintenance":
                values[4] = self.display_user_ids(values[4])
                values[5] = self.display_values(values[5])
                values[6] = self.display_values(values[6])
                values[9] = self.display_values(values[9])
            writer.writerow(["'" + str(cell) if cell and str(cell)[0] in "=+-@" else cell for cell in values])
        return self.send(
            out.getvalue(), 200, "text/csv; charset=utf-8",
            (("Content-Disposition", f"attachment; filename={filename}"),),
        )

    def users_page(self, user):
        rows = q("SELECT * FROM users ORDER BY CASE status WHEN 'Pending' THEN 0 ELSE 1 END,username")
        departments = list(self.maintenance_departments())
        create_form = (
            form_start("/admin/user-create", user)
            + "<div class='grid'>"
            + field("username", "Username", required=True, extra=" maxlength='40' pattern='[a-z0-9][a-z0-9_.-]{1,39}'")
            + field("full_name", "Name", required=True, extra=" maxlength='100'")
            + field("email", "Email for notifications", "email")
            + field(
                "department", "Department", required=True,
                choices=[("", "Choose a department...")] + [(value, value) for value in departments],
            )
            + field("role", "Role", value="Department User", choices=ROLES, required=True)
            + field("status", "Account status", value="Pending", choices=("Pending", "Active", "Disabled"))
            + "</div><p class='muted'>A temporary password will be shown once; the new user must change it at first sign-in.</p>"
            + "<button>Add user</button></form>"
        )
        create_drawer = eco_drawer("user-create-editor", "Add user", create_form)
        output = []
        for row in rows:
            choices = tuple(dict.fromkeys(departments + ([row["department"]] if row["department"] else [])))
            edit_start = form_start("/admin/users", user).replace(
                "<form ",
                f"<form data-eco-confirm-deactivate='true' data-current-status='{e(row['status'])}' ",
                1,
            )
            edit = (
                edit_start + f"<input type='hidden' name='id' value='{row['id']}'>"
                + field("full_name", "Name", value=row["full_name"], required=True)
                + field("email", "Email for notifications", "email", value=row["email"])
                + field("department", "Department", value=row["department"], choices=choices)
                + field("role", "Role", value=row["role"], choices=ROLES)
                + field("status", "Account status", value=row["status"], choices=("Pending", "Active", "Disabled"))
                + "<button>Save / approve</button></form>"
            )
            reset = (
                form_start("/admin/user-reset", user) + f"<input type='hidden' name='id' value='{row['id']}'>"
                + "<button class='secondary'>Issue temporary password</button></form>"
            )
            lifecycle = ""
            if row["status"] == "Active":
                lifecycle = (
                    form_start("/admin/users", user).replace(
                        "<form ",
                        "<form data-eco-confirm-deactivate='true' data-current-status='Active' ",
                        1,
                    )
                    + f"<input type='hidden' name='id' value='{row['id']}'>"
                    + f"<input type='hidden' name='full_name' value='{e(row['full_name'])}'>"
                    + f"<input type='hidden' name='email' value='{e(row['email'])}'>"
                    + f"<input type='hidden' name='department' value='{e(row['department'])}'>"
                    + f"<input type='hidden' name='role' value='{e(row['role'])}'>"
                    + "<input type='hidden' name='status' value='Disabled'>"
                    + "<button class='danger'>Disable user</button></form>"
                )
            elif row["status"] == "Pending":
                lifecycle = (
                    form_start("/admin/users", user)
                    + f"<input type='hidden' name='id' value='{row['id']}'>"
                    + f"<input type='hidden' name='full_name' value='{e(row['full_name'])}'>"
                    + f"<input type='hidden' name='email' value='{e(row['email'])}'>"
                    + f"<input type='hidden' name='department' value='{e(row['department'])}'>"
                    + f"<input type='hidden' name='role' value='{e(row['role'])}'>"
                    + "<input type='hidden' name='status' value='Disabled'>"
                    + "<button class='danger' data-eco-confirm='Dismiss this pending account? It will be retained as disabled.'>Dismiss request</button></form>"
                )
            elif row["status"] == "Disabled":
                lifecycle = (
                    form_start("/admin/users", user)
                    + f"<input type='hidden' name='id' value='{row['id']}'>"
                    + f"<input type='hidden' name='full_name' value='{e(row['full_name'])}'>"
                    + f"<input type='hidden' name='email' value='{e(row['email'])}'>"
                    + f"<input type='hidden' name='department' value='{e(row['department'])}'>"
                    + f"<input type='hidden' name='role' value='{e(row['role'])}'>"
                    + "<input type='hidden' name='status' value='Active'>"
                    + "<button class='secondary'>Reactivate user</button></form>"
                )
            output.append([
                e(row["username"]), e(row["full_name"]), e(row["email"]), e(row["department"]),
                e(row["role"]), status_badge(row["status"]), edit + reset + lifecycle,
            ])
        body = (
            "<div class='eco-page-actions'><button type='button' class='eco-drawer-trigger' "
            "data-eco-open='user-create-editor'>+ Add User</button></div>"
            + create_drawer
            + "<p>Pending registrations become active only after an Admin assigns a role and saves them.</p>"
            + table(["Username", "Name", "Email", "Department", "Role", "Status", "Admin actions"], output)
        )
        return self.page("User accounts", body, user)

    def create_user(self, fields, actor):
        username = fields.get("username", "").strip().lower()
        full_name = fields.get("full_name", "").strip()
        email_address = fields.get("email", "").strip()
        department = fields.get("department", "").strip()
        role, status = fields.get("role", ""), fields.get("status", "")
        if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{1,39}", username):
            raise ValueError("Use a 2-40 character username with letters, numbers, dot, underscore, or hyphen.")
        if not full_name or len(full_name) > 100:
            raise ValueError("Enter a full name (100 characters maximum).")
        if email_address and (len(email_address) > 254 or not valid_email(email_address)):
            raise ValueError("Enter a valid notification email address.")
        if not department or len(department) > 100 or department not in self.maintenance_departments():
            raise ValueError("Choose a department from the available department list.")
        if role not in ROLES or status not in ("Pending", "Active", "Disabled"):
            raise ValueError("Choose a valid role and account status.")
        temporary = secrets.token_urlsafe(18)
        salt, digest = make_password_hash(temporary)
        try:
            ident, _ = run(
                "INSERT INTO users(username,password_hash,salt,full_name,department,role,status,"
                "must_change_password,created_at,approved_by,email) VALUES(?,?,?,?,?,?,?,1,?,?,?)",
                (username, digest, salt, full_name, department, role, status, now_text(),
                 actor["id"] if status == "Active" else None, email_address),
            )
        except sqlite3.IntegrityError:
            raise ValueError("That username is already registered.") from None
        add_audit(
            actor["id"], actor["username"], "create", "user", ident,
            {"username": username, "department": department, "role": role, "status": status, "email": email_address},
        )
        body = (
            f"<p>Account <strong>{e(username)}</strong> was added with status {e(status)}.</p>"
            "<p>Show this temporary password to the user. It will not be displayed again:</p>"
            f"<p><code>{e(temporary)}</code></p><p><a class='button' href='/admin/users'>Back to users</a></p>"
        )
        return self.page("User added", body, actor)

    def update_user(self, fields, actor):
        ident = self.positive_id(fields.get("id"), "User")
        rows = q("SELECT * FROM users WHERE id=?", (ident,))
        if not rows:
            raise ValueError("User was not found.")
        target = rows[0]
        full_name = fields.get("full_name", "").strip()
        email_address = fields.get("email", target["email"]).strip()
        department = fields.get("department", "").strip()
        role, status = fields.get("role", ""), fields.get("status", "")
        if not full_name or role not in ROLES or status not in ("Pending", "Active", "Disabled"):
            raise ValueError("Enter a full name and choose a valid role and account status.")
        if email_address and (len(email_address) > 254 or not valid_email(email_address)):
            raise ValueError("Enter a valid notification email address.")
        if role == "Department User" and status == "Active" and not department:
            raise ValueError("Department Users need an assigned department before activation.")
        if department and department not in self.maintenance_departments():
            raise ValueError("Choose a department from the available department list.")
        if target["role"] == "Admin" and target["status"] == "Active" and (role != "Admin" or status != "Active"):
            others = q("SELECT COUNT(*) AS n FROM users WHERE role='Admin' AND status='Active' AND id!=?", (ident,))[0]["n"]
            if not others:
                raise ValueError("The last active Admin cannot be demoted or disabled.")
        updates = {
            "full_name": full_name[:100], "email": email_address,
            "department": department[:100], "role": role, "status": status,
        }
        run(
            "UPDATE users SET full_name=?,email=?,department=?,role=?,status=?,approved_by=? WHERE id=?",
            (updates["full_name"], updates["email"], updates["department"], role, status,
             actor["id"] if status == "Active" else target["approved_by"], ident),
        )
        if status != "Active":
            run("DELETE FROM sessions WHERE user_id=?", (ident,))
        else:
            run("DELETE FROM auth_failures WHERE username=?", (target["username"],))
        add_audit(
            actor["id"], actor["username"], "update-user", "user", ident,
            {"username": target["username"], "changes": field_changes(target, updates)},
        )
        return self.redirect("/admin/users?message=Account+updated")

    def reset_user_password(self, fields, actor):
        ident = self.positive_id(fields.get("id"), "User")
        rows = q("SELECT * FROM users WHERE id=?", (ident,))
        if not rows:
            raise ValueError("User was not found.")
        temporary = secrets.token_urlsafe(18)
        salt, digest = make_password_hash(temporary)
        run(
            "UPDATE users SET password_hash=?,salt=?,must_change_password=1,failed_attempts=0,locked_until=0 WHERE id=?",
            (digest, salt, ident),
        )
        run("DELETE FROM sessions WHERE user_id=?", (ident,))
        run("DELETE FROM auth_failures WHERE username=?", (rows[0]["username"],))
        add_audit(actor["id"], actor["username"], "reset-password", "user", ident, {})
        body = f"<p>Give this one-time temporary password to <strong>{e(rows[0]['username'])}</strong>. It will not be shown again.</p><p><code>{e(temporary)}</code></p>"
        headers = ()
        if ident == actor["id"]:
            body += "<p>Your Admin session has been revoked. Sign in with the temporary password and change it.</p>"
            headers = self.cookie_headers("itops_session", "", 0, self.secure_cookie())
        return self.page("Temporary password issued", body, actor, headers=headers)

    def settings_page(self, user):
        settings = {row["key"]: row["value"] for row in q("SELECT key,value FROM settings")}
        settings_form = (
            form_start("/admin/settings", user)
            + field("organization", "Organization name", value=settings.get("organization", "GoodEarth EcoTechOps"), required=True)
            + editable_list(
                "departments", "Department",
                [value for value in settings.get("departments", "IT").splitlines() if value.strip()],
            )
            + field(
                "reminder_lead_days", "Reminder lead days (comma-separated)",
                value=settings.get("reminder_lead_days", "30,14,7,0"), required=True,
            )
            + field("task_escalation_days", "Escalate overdue maintenance after (days)", "number",
                    settings.get("task_escalation_days", "3"), True, extra=" min='1' max='365'")
            + field("fault_due_days", "Fault request due after (days)", "number",
                    settings.get("fault_due_days", "3"), True, extra=" min='1' max='365'")
            + field("fault_escalation_days", "Escalate overdue faults after (days)", "number",
                    settings.get("fault_escalation_days", "3"), True, extra=" min='1' max='365'")
            + "<p class='muted'>SMTP is configured through ITOPS_SMTP_HOST, ITOPS_SMTP_FROM, and optional ITOPS_SMTP_USER / ITOPS_SMTP_PASSWORD. Set ITOPS_NOTIFICATION_ADMIN for an additional admin recipient.</p>"
            + "<button>Save settings</button></form>"
        )
        body = (
            "<div class='eco-page-actions'><button type='button' class='eco-drawer-trigger' "
            "data-eco-open='settings-editor'>Edit settings</button></div>"
            + eco_drawer("settings-editor", "Organization settings", settings_form)
            + "<p class='muted'>Departments configure the shared organization list; each account's department is assigned or confirmed during Admin approval.</p>"
        )
        return self.page("Settings", body, user)

    def save_settings(self, fields, user):
        organization = fields.get("organization", "").strip()
        raw_departments = fields.get("departments", "")
        if isinstance(raw_departments, list):
            departments = [part.strip() for part in raw_departments if part.strip()]
        else:
            departments = [part.strip() for part in raw_departments.splitlines() if part.strip()]
        if not organization or len(organization) > 100 or not departments or len(departments) > 100:
            raise ValueError("Enter an organization name and at least one department.")
        if any(len(part) > 100 for part in departments):
            raise ValueError("Department names must be 100 characters or fewer.")
        try:
            raw_leads = fields.get("reminder_lead_days", setting_value("reminder_lead_days", "30,14,7,0"))
            leads = sorted({int(part.strip()) for part in raw_leads.split(",")})
            thresholds = {
                key: int(fields.get(key, setting_value(key, "3")))
                for key in ("task_escalation_days", "fault_due_days", "fault_escalation_days")
            }
        except ValueError:
            raise ValueError("Enter valid whole-number reminder and escalation days.") from None
        if not leads or 0 not in leads or any(value < 0 or value > 365 for value in leads):
            raise ValueError("Reminder lead days must include 0 and stay between 0 and 365.")
        if any(value < 1 or value > 365 for value in thresholds.values()):
            raise ValueError("Escalation and fault due days must be between 1 and 365.")
        department_value = "\n".join(dict.fromkeys(departments))
        old = {row["key"]: row["value"] for row in q("SELECT key,value FROM settings")}
        updates = {
            "organization": organization,
            "departments": department_value,
            "reminder_lead_days": ",".join(str(value) for value in leads),
            **{key: str(value) for key, value in thresholds.items()},
        }
        with closing(connect()) as con, con:
            con.executemany(
                "INSERT INTO settings(key,value) VALUES(?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                updates.items(),
            )
        add_audit(
            user["id"], user["username"], "update", "settings", "organization",
            {"changes": field_changes(old, updates)},
        )
        return self.redirect("/admin/settings?message=Settings+saved")

    def audit_page(self, user, args):
        action = args.get("action", "")
        rows = q(
            "SELECT * FROM audit_log WHERE (?='' OR action LIKE ? OR entity LIKE ? OR actor_name LIKE ?) "
            "ORDER BY id DESC LIMIT 500",
            (action, f"%{action}%", f"%{action}%", f"%{action}%"),
        )
        output = [
            [e(row["created_at"]), e(row["actor_name"]), e(row["action"]), e(row["entity"]), e(row["entity_id"]), e(row["details"])]
            for row in rows
        ]
        filters = "<form class='filters'><label>Search<input name='action' value='" + e(action) + "' placeholder='Actor, action, record'></label><button>Search</button></form>"
        body = (
            "<div class='eco-page-actions'>" + eco_popover("audit-filters", "Filters", filters) + "</div>"
            + table(["When (UTC)", "Actor", "Action", "Record type", "Record ID", "Details"], output)
        )
        return self.page("Audit log", body, user)

    def notifications_page(self, user):
        rows = q("SELECT * FROM notification_outbox ORDER BY created_at DESC,id DESC LIMIT 500")
        output = []
        for row in rows:
            retry = ""
            if row["status"] in ("Outbox", "Failed"):
                retry = (
                    form_start("/admin/notifications/retry", user)
                    + f"<input type='hidden' name='id' value='{row['id']}'>"
                    + "<button class='secondary'>Retry</button></form>"
                )
            output.append([
                e(row["created_at"]), e(row["item_type"]), e(row["item_id"]),
                e(row["due_date"]), e(row["lead_time"]), e(row["recipient"]),
                e(row["subject"]), e(row["body"]), status_badge(row["status"]), e(row["error"]), retry,
            ])
        body = (
            "<p>Scheduled reminders are sent by running <code>python3 app.py notify-due</code>. "
            "Without SMTP configuration, notifications stay here in the outbox.</p>"
            + table(
                [
                    "Created (UTC)", "Item", "ID", "Due", "Lead days", "Recipient",
                    "Subject", "Message", "Status", "Error", "Action",
                ],
                output,
            )
        )
        return self.page("Notification outbox", body, user)

    def retry_notification(self, fields, user):
        notification_id = self.positive_id(fields.get("id"), "Notification")
        rows = q("SELECT status FROM notification_outbox WHERE id=?", (notification_id,))
        if not rows:
            raise ValueError("Notification was not found.")
        if rows[0]["status"] not in ("Outbox", "Failed"):
            raise ValueError("Only outbox or failed notifications can be retried.")
        result = deliver_notification(notification_id)
        add_audit(
            user["id"], user["username"], "retry-notification", "notification", notification_id,
            {"result": result},
        )
        return self.redirect("/admin/notifications?message=Notification+retry+processed")

    def backups_page(self, user):
        names = list_backups()
        copies = {
            row["backup_name"]: row
            for row in q("SELECT * FROM backup_copies")
        }
        rows = [
            [
                e(name), e(str(os.path.getsize(os.path.join(DATA, "backups", name)))),
                e(copies[name]["status"] if name in copies else "Not recorded"),
                e(copies[name]["checksum"] if name in copies else ""),
                f"<a href='/backup/download?name={urllib.parse.quote(name)}'>Download</a>",
            ]
            for name in names
        ]
        body = (
            "<div class='eco-page-actions'>"
            + eco_popover(
                "backup-actions", "Export / Actions",
                form_start("/admin/backup", user).replace(
                    "<form ", "<form data-eco-confirm='Create a new database backup now? ' ", 1
                )
                + "<button>Create SQLite backup now</button></form>"
                + "<button type='button' class='secondary' data-eco-print>Print / Save PDF</button>",
            )
            + "</div>"
            + "<p>Backups contain the entire database, including account password hashes. Keep downloaded copies private. Set ITOPS_BACKUP_TARGET to an existing mounted directory to keep an off-site copy.</p>"
            + table(["Backup", "Bytes", "Off-site status", "SHA-256", "Action"], rows)
        )
        return self.page("Backups", body, user)

    def backup_download(self, user, name):
        if name not in list_backups():
            return self.page("Not found", "<p>Backup was not found.</p>", user, 404)
        path = os.path.join(DATA, "backups", name)
        with open(path, "rb") as source:
            data = source.read()
        content_type = "application/zip" if name.endswith(".zip") else "application/vnd.sqlite3"
        return self.send(
            data, 200, content_type,
            (("Content-Disposition", f"attachment; filename={name}"),),
        )


def main(argv):
    setup()
    if argv == ["backup"]:
        path = backup_database()
        add_audit(None, "system", "create-backup", "backup", os.path.basename(path), {"path": path})
        print(path)
        return 0
    if argv == ["notify-due"]:
        counts = run_due_notifications()
        print(json.dumps(counts, sort_keys=True))
        return 1 if counts.get("Failed", 0) else 0
    if argv == ["restore-test"]:
        report_path, passed = restore_test()
        print(f"{'PASS' if passed else 'FAIL'}: {report_path}")
        return 0 if passed else 1
    if argv[:1] == ["bootstrap-admin"]:
        bootstrap_admin()
        return 0
    if argv[:1] == ["reset-admin"]:
        username = argv[1] if len(argv) > 1 else "admin"
        if len(argv) > 2:
            raise SystemExit("Usage: python3 app.py reset-admin [username]")
        temporary = create_or_reset_admin(username)
        print(f"Admin account {username!r} reset. This one-time password must be changed after login:")
        print(temporary)
        return 0
    if argv and argv != ["serve"]:
        raise SystemExit(
            "Usage: python3 app.py [serve|backup|notify-due|restore-test|bootstrap-admin|reset-admin [username]]"
        )
    server = ThreadingHTTPServer((HOST, PORT), App)
    server.daemon_threads = True
    print(f"GoodEarth EcoTechOps listening on {HOST}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping GoodEarth EcoTechOps.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
