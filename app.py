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
import sqlite3
import sys
import time
import urllib.parse
import uuid
import zipfile
from contextlib import closing
from html import escape
from http.cookies import CookieError, SimpleCookie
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
PBKDF2_ROUNDS = 310_000
ROLES = ("Admin", "IT Engineer", "Manager", "Department User")
EWASTE_STATUSES = ("Collected", "Data wiped", "Sent to recycler", "Disposed")
ASSET_STATUSES = ("In service", "In repair", "Retired", "Disposed")
CERTIFICATE_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg"}
ASSET_FILE_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".csv"}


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


def table_exists(con, name):
    return con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def ensure_column(con, table, column, declaration):
    columns = {row["name"] for row in con.execute(f"PRAGMA table_info({table})")}
    if column not in columns:
        con.execute(f"ALTER TABLE {table} ADD COLUMN {column} {declaration}")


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
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.write(database_copy, "itops.db")
            certificate_dir = os.path.join(DATA, "certificates")
            for root, _dirs, files in os.walk(certificate_dir):
                for filename in files:
                    full_path = os.path.join(root, filename)
                    relative = os.path.relpath(full_path, certificate_dir)
                    archive.write(full_path, os.path.join("certificates", relative))
            asset_files_dir = os.path.join(DATA, "asset-files")
            for root, _dirs, files in os.walk(asset_files_dir):
                for filename in files:
                    full_path = os.path.join(root, filename)
                    relative = os.path.relpath(full_path, asset_files_dir)
                    archive.write(full_path, os.path.join("asset-files", relative))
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
    return path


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
        ensure_column(con, "task", "asset_id", "INTEGER")
        ensure_column(con, "log", "created_by", "INTEGER")
        con.execute("CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at)")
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


def field(name, label, kind="text", value="", required=False, choices=(), extra=""):
    req = " required" if required else ""
    val = e(value)
    if choices:
        options = ""
        for choice in choices:
            option_value, label_text = choice if isinstance(choice, tuple) else (choice, choice)
            selected = " selected" if str(option_value) == str(value) else ""
            options += f"<option value='{e(option_value)}'{selected}>{e(label_text)}</option>"
        control = f"<select id='{e(name)}' name='{e(name)}'{req}>{options}</select>"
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


def table(headers, rows):
    if not rows:
        return "<p class='empty'>No records found.</p>"
    head = "".join(f"<th>{e(item)}</th>" for item in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f"<div class='table-wrap'><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"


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
:root{color-scheme:light dark;--bg:#f4f7f6;--panel:#fff;--ink:#172a27;--muted:#60716d;--line:#d8e2df;--brand:#087766;--danger:#a92d2d;--warn:#946200;--shadow:0 6px 24px #1232}
@media(prefers-color-scheme:dark){:root{--bg:#101b19;--panel:#192724;--ink:#e6efec;--muted:#a5b7b2;--line:#344640;--brand:#60c8b3;--danger:#ff8c82;--warn:#ffd174;--shadow:0 6px 24px #0005}}
html[data-theme=light]{color-scheme:light;--bg:#f4f7f6;--panel:#fff;--ink:#172a27;--muted:#60716d;--line:#d8e2df;--brand:#087766;--danger:#a92d2d;--warn:#946200}
html[data-theme=dark]{color-scheme:dark;--bg:#101b19;--panel:#192724;--ink:#e6efec;--muted:#a5b7b2;--line:#344640;--brand:#60c8b3;--danger:#ff8c82;--warn:#ffd174}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,sans-serif}
a{color:var(--brand)}button,.button{border:0;border-radius:7px;background:var(--brand);color:#fff;padding:10px 15px;font:inherit;font-weight:650;text-decoration:none;cursor:pointer}
button.secondary,.button.secondary{background:var(--panel);color:var(--ink);border:1px solid var(--line)}button.danger{background:var(--danger);color:#fff}
input,select,textarea{display:block;width:100%;margin-top:5px;border:1px solid var(--line);border-radius:7px;padding:10px;background:var(--panel);color:var(--ink);font:inherit}
textarea{min-height:100px;resize:vertical}label{display:block;font-weight:600}.layout{min-height:100vh;display:grid;grid-template-columns:235px 1fr}
aside{background:var(--panel);border-right:1px solid var(--line);padding:22px 16px;display:flex;flex-direction:column;gap:12px}
.brand{font-size:20px;font-weight:800;margin:0 8px 10px}.nav a{display:block;padding:9px 11px;margin:2px 0;border-radius:7px;text-decoration:none;color:var(--ink)}.nav a:hover,.nav a:focus{background:var(--bg)}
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
code,pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--bg);padding:3px 6px;border-radius:5px}
@media(max-width:760px){.layout{grid-template-columns:1fr}aside{border-right:0;border-bottom:1px solid var(--line);padding:12px;gap:6px}.nav{display:flex;gap:4px;overflow:auto}.nav a{white-space:nowrap}.identity{margin-top:4px;padding-top:8px}.main{padding:20px 14px}h1{font-size:25px}}
@media print{aside,.actions,form,.no-print{display:none!important}.layout{display:block}.main{max-width:none;padding:0}.card,.panel{box-shadow:none}.table-wrap{overflow:visible}table{min-width:0;font-size:11px}body{background:white;color:black}}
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
        return bool(os.environ.get("CODESPACE_NAME") or os.environ.get("ITOPS_COOKIE_SECURE") == "1")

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
                nav_items += [("/admin/users", "Users"), ("/admin/settings", "Settings"), ("/admin/backups", "Backups"), ("/admin/audit", "Audit log")]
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
            closing = password_script + "</main></div></body></html>"
        else:
            shell = "<main class='auth panel'>"
            closing = password_script + "</main></body></html>"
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
            return {key: values[-1].strip() for key, values in parsed.items()}, {}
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
                    fields[key] = data.decode(charset, "replace").strip()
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
        if path in ("/assets", "/asset/save", "/asset/delete"):
            return ("Admin", "IT Engineer")
        if path in ("/ewaste/new", "/ewaste/save", "/ewaste/transition"):
            return ("Admin", "IT Engineer")
        if path in ("/ewaste/approve",):
            return ("Admin", "Manager")
        if path in ("/tasks", "/task/save", "/done"):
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
        if path in ("/ewaste", "/ewaste/new"):
            return self.ewaste_page(user, args)
        if path == "/tasks":
            return self.tasks_page(user, args)
        if path == "/report":
            return self.report_page(user, args)
        if path == "/export":
            return self.export_report(user, args)
        if path == "/requests":
            return self.requests_page(user)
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
            department = fields.get("department", "").strip()
            password = fields.get("password", "")
            if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{1,39}", username):
                raise ValueError("Username must be 2-40 characters using letters, numbers, dot, underscore, or hyphen.")
            if not full_name or len(full_name) > 100 or not department or len(department) > 100:
                raise ValueError("Enter a full name and department (100 characters maximum).")
            validate_password(password)
            if not hmac.compare_digest(password, fields.get("confirm", "")):
                raise ValueError("Passwords do not match.")
            salt, digest = make_password_hash(password)
            try:
                run(
                    "INSERT INTO users(username,password_hash,salt,full_name,department,role,status,created_at) "
                    "VALUES(?,?,?,?,?,'Department User','Pending',?)",
                    (username, digest, salt, full_name, department, now_text()),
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
        if path == "/asset/delete":
            asset_id = self.positive_id(fields.get("id"), "Asset")
            linked = q("SELECT id FROM ewaste WHERE asset_id=? UNION SELECT id FROM task WHERE asset_id=? LIMIT 1", (asset_id, asset_id))
            if linked:
                raise ValueError("Assets linked to e-waste or maintenance history cannot be deleted. Change their status instead.")
            asset = q("SELECT attachment_file FROM assets WHERE id=?", (asset_id,))
            run("DELETE FROM assets WHERE id=?", (asset_id,))
            if asset and asset[0]["attachment_file"]:
                path = os.path.join(DATA, "asset-files", asset[0]["attachment_file"])
                if os.path.isfile(path):
                    os.remove(path)
            add_audit(user["id"], user["username"], "delete", "asset", asset_id, {})
            return self.redirect("/assets?message=Asset+deleted")
        if path == "/ewaste/save":
            return self.save_ewaste(fields, files, user)
        if path == "/ewaste/transition":
            return self.transition_ewaste(fields, files, user)
        if path == "/ewaste/approve":
            return self.decide_ewaste(fields, user)
        if path == "/task/save":
            return self.save_task(fields, user)
        if path == "/done":
            return self.complete_task(fields, user)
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
        if path == "/admin/user-reset":
            return self.reset_user_password(fields, user)
        if path == "/admin/settings":
            return self.save_settings(fields, user)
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
            return q("SELECT id,asset_tag,name FROM assets WHERE department=? ORDER BY asset_tag", (user["department"],))
        return q("SELECT id,asset_tag,name FROM assets ORDER BY asset_tag")

    @staticmethod
    def departments():
        rows = q("SELECT value FROM settings WHERE key='departments'")
        values = rows[0]["value"].splitlines() if rows else ["IT"]
        return tuple(dict.fromkeys(value.strip() for value in values if value.strip()))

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
                f"<div class='cards'><div class='card'><strong>{len([r for r in faults if r['status']=='Open'])}</strong><span>Open faults</span></div>"
                f"<div class='card'><strong>{len([r for r in pickups if r['status']=='Pending'])}</strong><span>Pending pickups</span></div></div>"
                "<div class='actions'><a class='button' href='/request/fault'>Report a fault</a>"
                "<a class='button secondary' href='/request/pickup'>Request e-waste pickup</a></div>"
                "<h2>Department requests</h2>" + self.request_tables(user, faults, pickups)
            )
            return self.page("Department dashboard", body, user)

        due = q("SELECT * FROM task WHERE active='Yes' AND next_due<=? ORDER BY next_due", (str(dt.date.today() + dt.timedelta(days=7)),))
        pending = q("SELECT * FROM ewaste WHERE status!='Disposed' ORDER BY entry_date")
        approvals = q("SELECT * FROM ewaste WHERE approval_status='Pending' ORDER BY entry_date")
        open_faults = q("SELECT COUNT(*) AS n FROM fault_requests WHERE status='Open'")[0]["n"]
        pickup_count = q("SELECT COUNT(*) AS n FROM pickup_requests WHERE status='Pending'")[0]["n"]
        role_extras = ""
        if role in ("Admin", "Manager"):
            role_extras = f"<div class='card'><strong>{len(approvals)}</strong><span>Disposal approvals pending</span></div>"
        body = (
            f"<div class='cards'><div class='card'><strong>{len(due)}</strong><span>Maintenance due this week</span></div>"
            f"<div class='card'><strong>{len(pending)}</strong><span>E-waste not yet disposed</span></div>"
            f"<div class='card'><strong>{open_faults}</strong><span>Open fault reports</span></div>"
            f"<div class='card'><strong>{pickup_count}</strong><span>Pickup requests pending</span></div>{role_extras}</div>"
            "<h2>Maintenance due / overdue</h2>" + self.task_table(due, user)
        )
        if role in ("Admin", "IT Engineer"):
            body += "<h2>Recent e-waste</h2>" + self.ewaste_table(pending, user)
        if role in ("Admin", "Manager"):
            body += "<h2>Pending disposal decisions</h2>" + self.approval_table(approvals, user)
        return self.page("Dashboard", body, user)

    def assets_page(self, user, args):
        rows = q(
            "SELECT * FROM assets WHERE (?='' OR asset_tag LIKE ? OR name LIKE ? OR serial LIKE ? "
            "OR department LIKE ?) AND (?='' OR status=?) ORDER BY asset_tag",
            (args.get("q", ""), *(f"%{args.get('q','')}%" for _ in range(4)), args.get("status", ""), args.get("status", "")),
        )
        edit = None
        if args.get("id"):
            found = q("SELECT * FROM assets WHERE id=?", (args["id"],))
            edit = found[0] if found else None
        body = self.asset_form(user, edit) + (
            "<form class='filters' method='get'><label>Search<input name='q' value='" + e(args.get("q", "")) + "' placeholder='Tag, name, serial, department'></label>"
            + field("status", "Status", value=args.get("status", ""), choices=("",) + ASSET_STATUSES)
            + "<button>Filter</button></form><h2>Inventory</h2>" + self.asset_table(rows)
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
        return self.page("Asset inventory", body, user)

    def asset_form(self, user, row=None):
        data = dict(row) if row else {}
        body = form_start("/asset/save", user, "multipart/form-data")
        if row:
            body += f"<input type='hidden' name='id' value='{row['id']}'>"
        body += (
            "<div class='grid'>"
            + field("asset_tag", "Asset tag", value=data.get("asset_tag", ""), required=True)
            + field("name", "Asset name", value=data.get("name", ""), required=True)
            + field("category", "Category", value=data.get("category", ""))
            + field("serial", "Serial number", value=data.get("serial", ""))
            + field("department", "Department", value=data.get("department", ""))
            + field("location", "Location", value=data.get("location", ""))
            + field("status", "Status", value=data.get("status", "In service"), choices=ASSET_STATUSES)
            + field("assigned_to", "Assigned to", value=data.get("assigned_to", ""))
            + field("attachment", "Upload asset document (PDF, image, Office document, TXT, or CSV; max 5 MB)", "file")
            + "</div>"
            + (f"<p>Current file: <a href='/asset-file/{e(data['attachment_file'])}'>{e(data['attachment_name'] or 'Download attachment')}</a></p>" if data.get("attachment_file") else "")
            + f"<button>{'Save asset' if row else 'Add asset'}</button></form>"
        )
        return body

    def asset_table(self, rows):
        out = []
        for row in rows:
            out.append([
                f"<a href='/assets?id={row['id']}'>{e(row['asset_tag'])}</a>", e(row["name"]), e(row["category"]),
                e(row["department"]), e(row["location"]), status_badge(row["status"]),
            ])
        return table(["Tag", "Asset", "Category", "Department", "Location", "Status"], out)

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
        uploaded = files.get("attachment", ("", b"", ""))
        upload_data = uploaded[1]
        if upload_data:
            extension = os.path.splitext(os.path.basename(uploaded[0]))[1].lower()
            if extension not in ASSET_FILE_EXTENSIONS:
                raise ValueError("Asset file must be a PDF, PNG, JPEG, Office document, TXT, or CSV file.")
            if len(upload_data) > MAX_ASSET_FILE_BYTES:
                raise ValueError("Asset file must be 5 MB or smaller.")
        names = ("asset_tag", "name", "category", "serial", "department", "location", "status", "assigned_to")
        values = (
            tag, name, fields.get("category", "")[:100], fields.get("serial", "")[:100],
            fields.get("department", "")[:100], fields.get("location", "")[:150], status,
            fields.get("assigned_to", "")[:100],
        )
        if fields.get("id"):
            existing = q("SELECT * FROM assets WHERE id=?", (asset_id,))
            if not existing:
                raise ValueError("Asset was not found.")
            old_attachment = existing[0]["attachment_file"]
            run(
                "UPDATE assets SET asset_tag=?,name=?,category=?,serial=?,department=?,location=?,status=?,assigned_to=?,updated_at=? WHERE id=?",
                values + (now_text(), asset_id),
            )
            action = "update"
            details = {"changes": field_changes(existing[0], dict(zip(names, values)))}
        else:
            asset_id, _ = run(
                "INSERT INTO assets(asset_tag,name,category,serial,department,location,status,assigned_to,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?)",
                values + (now_text(), now_text()),
            )
            old_attachment = ""
            action = "create"
            details = dict(zip(names, values))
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
            body = self.ewaste_form(user, None, assets)
        elif can_edit and row and row["approval_status"] == "Approved":
            body = (
                f"<p>Approval: {status_badge(row['approval_status'])} | Disposal status: {status_badge(row['status'])}</p>"
                + self.transition_form(user, row)
                + (f"<p>Certificate: <a href='/certificate/{e(row['certificate_file'])}'>Download certificate</a></p>" if row["certificate_file"] else "")
            )
        elif can_edit and row and row["status"] == "Collected":
            body = self.ewaste_form(user, row, assets)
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
        body += (
            "<form class='filters' method='get'><label>Search<input name='q' value='" + e(args.get("q", "")) + "'></label>"
            + field("status", "Disposal status", value=args.get("status", ""), choices=("",) + EWASTE_STATUSES)
            + field("approval", "Approval", value=args.get("approval", ""), choices=("", "Pending", "Approved", "Rejected"))
            + "<button>Filter</button></form><h2>E-waste register</h2>" + self.ewaste_table(rows, user)
        )
        if user["role"] in ("Admin", "Manager"):
            pending = q("SELECT * FROM ewaste WHERE approval_status='Pending' ORDER BY entry_date")
            body += "<h2>Approval queue</h2>" + self.approval_table(pending, user)
        return self.page("E-waste register", body, user)

    def ewaste_form(self, user, row, assets):
        data = dict(row) if row else {}
        body = form_start("/ewaste/save", user)
        if row:
            body += f"<input type='hidden' name='id' value='{row['id']}'>"
        body += "<div class='grid'>" + field(
            "asset_id", "Linked asset", value=data.get("asset_id", ""), required=True, choices=option_rows(assets)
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
        asset_id = self.positive_id(fields.get("asset_id"), "Asset") if fields.get("asset_id") else None
        if not asset_id:
            raise ValueError("Choose an asset from the inventory.")
        asset = q("SELECT * FROM assets WHERE id=?", (asset_id,)) if asset_id else []
        if asset_id and not asset:
            raise ValueError("Select an asset that exists in the inventory.")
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
                "asset_tag": asset[0]["asset_tag"] if asset else existing[0]["asset_tag"],
                "item": (asset[0]["category"] or asset[0]["name"]) if asset else existing[0]["item"],
                "serial": asset[0]["serial"] if asset else existing[0]["serial"],
                "department": asset[0]["department"] if asset else existing[0]["department"],
                "reason": reason[:500],
                "location": asset[0]["location"] if asset else existing[0]["location"],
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
                (asset_id, asset[0]["asset_tag"] if asset else "", asset[0]["category"] or asset[0]["name"] if asset else "",
                 asset[0]["serial"] if asset else "", asset[0]["department"] if asset else "",
                 reason[:500], asset[0]["location"] if asset else "", fields["data_bearing"], date, user["id"]),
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
                    form_start("/ewaste/approve", user)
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
        assets = self.active_assets(user)
        edit = None
        if args.get("id"):
            found = q("SELECT * FROM task WHERE id=?", (args["id"],))
            edit = found[0] if found else None
        form = form_start("/task/save", user)
        if edit:
            form += f"<input type='hidden' name='id' value='{edit['id']}'>"
        form += (
            "<div class='grid'>"
            + field("asset_id", "Linked asset", value=edit["asset_id"] if edit else "", required=True, choices=option_rows(assets))
            + field("title", "Maintenance task", value=edit["title"] if edit else "", required=True)
            + field("every_days", "Repeat every (days)", "number", edit["every_days"] if edit else "30", True, extra=" min='1'")
            + field("next_due", "Next due", "date", edit["next_due"] if edit else str(dt.date.today()), True)
            + field("owner", "Assigned to", value=edit["owner"] if edit else "")
            + field("active", "Active", value=edit["active"] if edit else "Yes", choices=("Yes", "No"))
            + "</div><button>Save task</button></form>"
        )
        rows = q(
            "SELECT t.*,a.asset_tag AS linked_tag,a.name AS linked_name FROM task t "
            "LEFT JOIN assets a ON a.id=t.asset_id WHERE (?='' OR t.title LIKE ? OR t.asset LIKE ? OR a.name LIKE ?) "
            "AND (?='' OR t.active=?) AND (?=0 OR t.next_due<=?) ORDER BY t.next_due",
            (args.get("q", ""), *(f"%{args.get('q','')}%" for _ in range(3)),
             args.get("active", ""), args.get("active", ""),
             1 if args.get("overdue") == "1" else 0, str(dt.date.today())),
        )
        body = (
            form + "<form class='filters' method='get'><label>Search<input name='q' value='" + e(args.get("q", "")) + "'></label>"
            + field("active", "Active", value=args.get("active", ""), choices=("", "Yes", "No"))
            + "<label><input type='checkbox' name='overdue' value='1'" + (" checked" if args.get("overdue") == "1" else "") + "> Overdue only</label>"
            + "<button>Filter</button></form><h2>Maintenance schedule</h2>" + self.task_table(rows, user)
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
            asset = row["linked_tag"] if "linked_tag" in row.keys() else row["asset"]
            task_action = f"<a href='/tasks?id={row['id']}'>Edit</a>" if user["role"] in ("Admin", "IT Engineer") else ""
            done = ""
            if row["active"] == "Yes" and user["role"] in ("Admin", "IT Engineer"):
                done = (
                    form_start("/done", user) + f"<input type='hidden' name='id' value='{row['id']}'>"
                    + field("done_on", "Done on", "date", str(today), True)
                    + field("done_by", "Done by", value=row["owner"] or user["full_name"], required=True)
                    + field("result", "Result", value="Completed", choices=("Completed", "Issue found"))
                    + field("notes", "Notes") + "<button>Record completion</button></form>"
                )
            output.append([e(row["title"]), e(asset), e(row["every_days"]) + " d", display, e(row["owner"]), task_action, done])
        return table(["Task", "Asset", "Repeats", "Next due", "Owner", "Edit", "Record completion"], output)

    def save_task(self, fields, user):
        title = fields.get("title", "").strip()
        if not title:
            raise ValueError("Task title is required.")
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
        asset_id = self.positive_id(fields.get("asset_id"), "Asset") if fields.get("asset_id") else None
        asset = q("SELECT * FROM assets WHERE id=?", (asset_id,)) if asset_id else []
        if asset_id and not asset:
            raise ValueError("Select an asset that exists in the inventory.")
        asset_text = asset[0]["name"] if asset else fields.get("asset", "").strip()
        if not asset_text:
            raise ValueError("Select an asset from the inventory.")
        values = (title[:200], asset_text[:200], str(days), str(due), fields.get("owner", "")[:100], active, asset_id)
        names = ("title", "asset", "every_days", "next_due", "owner", "active", "asset_id")
        if fields.get("id"):
            ident = self.positive_id(fields["id"], "Task")
            existing = q("SELECT * FROM task WHERE id=?", (ident,))
            if not existing:
                raise ValueError("Maintenance task was not found.")
            run("UPDATE task SET title=?,asset=?,every_days=?,next_due=?,owner=?,active=?,asset_id=? WHERE id=?", values + (ident,))
            action = "update"
            details = {"changes": field_changes(existing[0], dict(zip(names, values)))}
        else:
            ident, _ = run(
                "INSERT INTO task(title,asset,every_days,next_due,owner,active,asset_id) VALUES(?,?,?,?,?,?,?)",
                values,
            )
            action = "create"
            details = dict(zip(names, values))
        add_audit(user["id"], user["username"], action, "task", ident, details)
        return self.redirect("/tasks?message=Maintenance+task+saved")

    def complete_task(self, fields, user):
        task_id = self.positive_id(fields.get("id"), "Task")
        rows = q("SELECT * FROM task WHERE id=?", (task_id,))
        if not rows:
            raise ValueError("Maintenance task was not found.")
        task = rows[0]
        try:
            done = dt.date.fromisoformat(fields.get("done_on", ""))
            interval = int(task["every_days"])
        except ValueError:
            raise ValueError("Enter a valid completion date.") from None
        result = fields.get("result", "")
        if result not in ("Completed", "Issue found"):
            raise ValueError("Select a valid result.")
        log_id, _ = run(
            "INSERT INTO log(task_id,done_on,done_by,result,notes,created_by) VALUES(?,?,?,?,?,?)",
            (task_id, str(done), fields.get("done_by", "")[:100], result, fields.get("notes", "")[:1000], user["id"]),
        )
        run("UPDATE task SET next_due=? WHERE id=?", (str(done + dt.timedelta(days=interval)), task_id))
        add_audit(user["id"], user["username"], "complete", "maintenance", log_id, {"task_id": task_id, "result": result})
        return self.redirect("/tasks?message=Maintenance+completion+recorded")

    def request_form(self, user, kind):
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
        return self.page(title, body, user)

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
            asset = q("SELECT department FROM assets WHERE id=?", (asset_id,))
            if not asset or (user["role"] == "Department User" and asset[0]["department"] != user["department"]):
                raise ValueError("Select an asset from your department.")
        location = fields.get("location", "").strip()[:150]
        if kind == "fault":
            ident, _ = run(
                "INSERT INTO fault_requests(requester_id,department,asset_id,title,description,location,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (user["id"], user["department"], asset_id, title, description[:2000], location, now_text(), now_text()),
            )
        else:
            ident, _ = run(
                "INSERT INTO pickup_requests(requester_id,department,asset_id,item,description,location,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (user["id"], user["department"], asset_id, item, description[:2000], location, now_text(), now_text()),
            )
        add_audit(
            user["id"], user["username"], "create", f"{kind}-request", ident,
            {"department": user["department"], "summary": title if kind == "fault" else item, "asset_id": asset_id},
        )
        return self.redirect("/requests?message=Request+submitted")

    def requests_page(self, user):
        if user["role"] == "Department User":
            faults = q("SELECT * FROM fault_requests WHERE department=? ORDER BY created_at DESC", (user["department"],))
            pickups = q("SELECT * FROM pickup_requests WHERE department=? ORDER BY created_at DESC", (user["department"],))
            links = (
                "<div class='actions'><a class='button' href='/request/fault'>Report a fault</a>"
                "<a class='button secondary' href='/request/pickup'>Request e-waste pickup</a></div>"
            )
        else:
            faults = q("SELECT * FROM fault_requests ORDER BY created_at DESC")
            pickups = q("SELECT * FROM pickup_requests ORDER BY created_at DESC")
            links = ""
        return self.page("Requests", links + self.request_tables(user, faults, pickups), user)

    def request_tables(self, user, faults, pickups):
        fault_rows = []
        for row in faults:
            actions = self.request_status_form(user, "fault", row["id"], row["status"]) if user["role"] in ("Admin", "IT Engineer") else status_badge(row["status"])
            fault_rows.append([e(row["created_at"][:10]), e(row["department"]), e(row["title"]), e(row["description"]), e(row["location"]), status_badge(row["status"]), actions])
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
        return "<h2>Fault reports</h2>" + table(["Date", "Department", "Summary", "Description", "Location", "Status", "Action"], fault_rows) + "<h2>Pickup requests</h2>" + table(["Date", "Department", "Item", "Description", "Location", "Status", "Action"], pickup_rows)

    def request_status_form(self, user, kind, ident, current):
        choices = ("Open", "In progress", "Resolved", "Closed") if kind == "fault" else ("Pending", "Scheduled", "Collected", "Closed")
        return (
            form_start("/request/update", user)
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
            "SELECT l.done_on,t.title,t.asset,l.done_by,l.result,l.notes FROM log l "
            "JOIN task t ON t.id=l.task_id WHERE l.done_on BETWEEN ? AND ? ORDER BY l.done_on DESC",
            (start, end),
        )
        waste = q("SELECT * FROM ewaste WHERE entry_date BETWEEN ? AND ? ORDER BY entry_date DESC", (start, end))
        body = (
            "<form class='filters' method='get'>" + field("from", "From", "date", start, True)
            + field("to", "To", "date", end, True) + "<button>Show report</button></form>"
            + "<p class='muted no-print'>For a print-friendly copy, use your browser's Print command.</p>"
            + f"<p class='muted'>Period: {e(start)} to {e(end)}</p>"
            + f"<p><a href='/export?type=maintenance&amp;from={e(start)}&amp;to={e(end)}'>Download maintenance CSV</a></p>"
            + "<h2>Maintenance completions</h2>"
            + table(["Date", "Task", "Asset", "Done by", "Result", "Notes"], [[e(c) for c in row] for row in logs])
            + f"<p><a href='/export?type=ewaste&amp;from={e(start)}&amp;to={e(end)}'>Download e-waste CSV</a></p>"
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
        if args.get("type") == "ewaste":
            rows = q(
                "SELECT asset_tag,item,serial,department,reason,location,data_bearing,status,wipe_method,recycler,certificate,entry_date "
                "FROM ewaste WHERE entry_date BETWEEN ? AND ? ORDER BY entry_date",
                (start, end),
            )
            header = ["Asset tag", "Item", "Serial number", "Department", "Reason", "Location", "Data bearing", "Status", "Wipe method", "Recycler", "Certificate", "Date collected"]
            filename = "ewaste.csv"
        else:
            rows = q(
                "SELECT l.done_on,t.title,t.asset,l.done_by,l.result,l.notes FROM log l "
                "JOIN task t ON t.id=l.task_id WHERE l.done_on BETWEEN ? AND ? ORDER BY l.done_on",
                (start, end),
            )
            header = ["Date", "Task", "Asset", "Done by", "Result", "Notes"]
            filename = "maintenance.csv"
        out = io.StringIO(newline="")
        writer = csv.writer(out)
        writer.writerow(header)
        for row in rows:
            writer.writerow(["'" + str(cell) if cell and str(cell)[0] in "=+-@" else cell for cell in row])
        return self.send(
            out.getvalue(), 200, "text/csv; charset=utf-8",
            (("Content-Disposition", f"attachment; filename={filename}"),),
        )

    def users_page(self, user):
        rows = q("SELECT * FROM users ORDER BY CASE status WHEN 'Pending' THEN 0 ELSE 1 END,username")
        departments = list(self.departments())
        output = []
        for row in rows:
            choices = tuple(dict.fromkeys(departments + ([row["department"]] if row["department"] else [])))
            edit = (
                form_start("/admin/users", user) + f"<input type='hidden' name='id' value='{row['id']}'>"
                + field("full_name", "Name", value=row["full_name"], required=True)
                + field("department", "Department", value=row["department"], choices=choices)
                + field("role", "Role", value=row["role"], choices=ROLES)
                + field("status", "Account status", value=row["status"], choices=("Pending", "Active", "Disabled"))
                + "<button>Save / approve</button></form>"
            )
            reset = (
                form_start("/admin/user-reset", user) + f"<input type='hidden' name='id' value='{row['id']}'>"
                + "<button class='secondary'>Issue temporary password</button></form>"
            )
            output.append([e(row["username"]), e(row["full_name"]), e(row["department"]), e(row["role"]), status_badge(row["status"]), edit + reset])
        return self.page("User accounts", "<p>Pending registrations become active only after an Admin assigns a role and saves them.</p>" + table(["Username", "Name", "Department", "Role", "Status", "Admin actions"], output), user)

    def update_user(self, fields, actor):
        ident = self.positive_id(fields.get("id"), "User")
        rows = q("SELECT * FROM users WHERE id=?", (ident,))
        if not rows:
            raise ValueError("User was not found.")
        target = rows[0]
        full_name = fields.get("full_name", "").strip()
        department = fields.get("department", "").strip()
        role, status = fields.get("role", ""), fields.get("status", "")
        if not full_name or role not in ROLES or status not in ("Pending", "Active", "Disabled"):
            raise ValueError("Enter a full name and choose a valid role and account status.")
        if role == "Department User" and status == "Active" and not department:
            raise ValueError("Department Users need an assigned department before activation.")
        if department and department != target["department"] and department not in self.departments():
            raise ValueError("Choose a department from the configured list.")
        if target["role"] == "Admin" and target["status"] == "Active" and (role != "Admin" or status != "Active"):
            others = q("SELECT COUNT(*) AS n FROM users WHERE role='Admin' AND status='Active' AND id!=?", (ident,))[0]["n"]
            if not others:
                raise ValueError("The last active Admin cannot be demoted or disabled.")
        updates = {"full_name": full_name[:100], "department": department[:100], "role": role, "status": status}
        run(
            "UPDATE users SET full_name=?,department=?,role=?,status=?,approved_by=? WHERE id=?",
            (updates["full_name"], updates["department"], role, status, actor["id"] if status == "Active" else target["approved_by"], ident),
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
        body = (
            form_start("/admin/settings", user)
            + field("organization", "Organization name", value=settings.get("organization", "GoodEarth EcoTechOps"), required=True)
            + field("departments", "Departments (one per line)", "textarea", settings.get("departments", "IT"), required=True)
            + "<button>Save settings</button></form><p class='muted'>Departments configure the shared organization list; each account's department is assigned or confirmed during Admin approval.</p>"
        )
        return self.page("Settings", body, user)

    def save_settings(self, fields, user):
        organization = fields.get("organization", "").strip()
        departments = [part.strip() for part in fields.get("departments", "").splitlines() if part.strip()]
        if not organization or len(organization) > 100 or not departments or len(departments) > 100:
            raise ValueError("Enter an organization name and at least one department.")
        if any(len(part) > 100 for part in departments):
            raise ValueError("Department names must be 100 characters or fewer.")
        department_value = "\n".join(dict.fromkeys(departments))
        old = {row["key"]: row["value"] for row in q("SELECT key,value FROM settings")}
        run("INSERT INTO settings(key,value) VALUES('organization',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (organization,))
        run("INSERT INTO settings(key,value) VALUES('departments',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (department_value,))
        add_audit(
            user["id"], user["username"], "update", "settings", "organization",
            {"changes": field_changes(old, {"organization": organization, "departments": department_value})},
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
        body = "<form class='filters'><label>Search<input name='action' value='" + e(action) + "' placeholder='Actor, action, record'></label><button>Search</button></form>"
        return self.page("Audit log", body + table(["When (UTC)", "Actor", "Action", "Record type", "Record ID", "Details"], output), user)

    def backups_page(self, user):
        names = list_backups()
        rows = [
            [e(name), e(str(os.path.getsize(os.path.join(DATA, "backups", name)))), f"<a href='/backup/download?name={urllib.parse.quote(name)}'>Download</a>"]
            for name in names
        ]
        body = (
            form_start("/admin/backup", user) + "<button>Create SQLite backup now</button></form>"
            + "<p>Backups contain the entire database, including account password hashes. Keep downloaded copies private.</p>"
            + table(["Backup", "Bytes", "Action"], rows)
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
        print(backup_database())
        return 0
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
        raise SystemExit("Usage: python3 app.py [serve|backup|bootstrap-admin|reset-admin [username]]")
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
