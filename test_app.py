import hashlib
import http.client
import os
import re
import secrets
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.parse
import zipfile
from contextlib import closing
from http.server import ThreadingHTTPServer

import app


class ITOpsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original_data, self.original_db = app.DATA, app.DB
        self.original_rounds = app.PBKDF2_ROUNDS
        app.DATA = self.temp.name
        app.DB = os.path.join(self.temp.name, "itops.db")
        app.PBKDF2_ROUNDS = 100
        app.setup()
        self.tokens = {}
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), app.App)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        app.DATA, app.DB = self.original_data, self.original_db
        app.PBKDF2_ROUNDS = self.original_rounds
        self.temp.cleanup()

    def add_user(self, username, role, department="IT", status="Active", must_change=0):
        salt, digest = app.make_password_hash("correct-horse-battery")
        user_id, _ = app.run(
            "INSERT INTO users(username,password_hash,salt,full_name,department,role,status,must_change_password,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (username, digest, salt, username.title(), department, role, status, must_change, app.now_text()),
        )
        token, csrf = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        app.run(
            "INSERT INTO sessions(token_hash,user_id,csrf,expires_at,created_at) VALUES(?,?,?,?,?)",
            (hashlib.sha256(token.encode()).hexdigest(), user_id, csrf, time.time() + 1800, app.now_text()),
        )
        self.tokens[username] = (token, csrf)
        return user_id

    def request(self, path, method="GET", user=None, fields=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        request_headers = dict(headers or {})
        body = None
        if fields is not None:
            body = urllib.parse.urlencode(fields)
            request_headers["Content-Type"] = "application/x-www-form-urlencoded"
        if user:
            request_headers["Cookie"] = f"itops_session={self.tokens[user][0]}"
        conn.request(method, path, body=body, headers=request_headers)
        response = conn.getresponse()
        result = response.status, dict(response.getheaders()), response.read().decode("utf-8", "replace")
        conn.close()
        return result

    def anonymous_post(self, path, fields):
        _, headers, page = self.request(path)
        csrf = re.search(r"name='csrf' value='([^']+)'", page).group(1)
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        return self.request(path, "POST", fields={**fields, "csrf": csrf}, headers={"Cookie": cookie})

    def test_recycler_certificate_upload_and_download(self):
        self.add_user("engineer", "IT Engineer")
        ewaste_id, _ = app.run(
            "INSERT INTO ewaste(asset_tag,item,department,reason,data_bearing,status,wipe_method,entry_date,approval_status) "
            "VALUES('LT-2','Laptop','IT','Retired','Yes','Data wiped','Secure erase','2026-01-01','Approved')",
        )
        boundary = "form-boundary-123"

        def part(name, value, filename=None, content_type=None):
            disposition = f'form-data; name="{name}"'
            if filename:
                disposition += f'; filename="{filename}"'
            headers = f"--{boundary}\r\nContent-Disposition: {disposition}\r\n"
            if content_type:
                headers += f"Content-Type: {content_type}\r\n"
            return (headers + "\r\n").encode() + value + b"\r\n"

        body = (
            part("csrf", self.tokens["engineer"][1].encode())
            + part("id", str(ewaste_id).encode())
            + part("status", b"Sent to recycler")
            + part("wipe_method", b"Secure erase")
            + part("certificate", b"%PDF-1.4 test", "recycler.pdf", "application/pdf")
            + f"--{boundary}--\r\n".encode()
        )
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        conn.request(
            "POST", "/ewaste/transition", body=body,
            headers={
                "Cookie": f"itops_session={self.tokens['engineer'][0]}",
                "Content-Type": f"multipart/form-data; boundary={boundary}",
            },
        )
        response = conn.getresponse()
        status, response_body = response.status, response.read()
        conn.close()
        self.assertEqual(status, 303, response_body.decode("utf-8", "replace"))
        row = app.q("SELECT * FROM ewaste WHERE id=?", (ewaste_id,))[0]
        self.assertEqual(row["status"], "Sent to recycler")
        certificate = row["certificate_file"]
        self.assertTrue(certificate.endswith(".pdf"))
        status, _, downloaded = self.request(f"/certificate/{certificate}", user="engineer")
        self.assertEqual(status, 200)
        self.assertIn("%PDF-1.4 test", downloaded)

    def test_asset_upload_download_and_linked_asset_dropdown(self):
        self.add_user("engineer", "IT Engineer")
        boundary = "asset-form-boundary"

        def part(name, value, filename=None, content_type=None):
            disposition = f'form-data; name="{name}"'
            if filename:
                disposition += f'; filename="{filename}"'
            headers = f"--{boundary}\r\nContent-Disposition: {disposition}\r\n"
            if content_type:
                headers += f"Content-Type: {content_type}\r\n"
            return (headers + "\r\n").encode() + value + b"\r\n"

        body = b"".join([
            part("csrf", self.tokens["engineer"][1].encode()),
            part("asset_tag", b"LT-UP-1"),
            part("name", b"Uploaded laptop"),
            part("status", b"In service"),
            part("attachment", b"%PDF-1.4 asset spec", "asset spec.pdf", "application/pdf"),
            f"--{boundary}--\r\n".encode(),
        ])
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        conn.request(
            "POST", "/asset/save", body=body,
            headers={
                "Cookie": f"itops_session={self.tokens['engineer'][0]}",
                "Content-Type": f"multipart/form-data; boundary={boundary}",
            },
        )
        response = conn.getresponse()
        status = response.status
        conn.close()
        self.assertEqual(status, 303)

        asset = app.q("SELECT * FROM assets WHERE asset_tag='LT-UP-1'")[0]
        self.assertTrue(asset["attachment_file"].endswith(".pdf"))
        status, _, inventory = self.request(f"/assets?id={asset['id']}", user="engineer")
        self.assertEqual(status, 200)
        self.assertIn(f"/asset-file/{asset['attachment_file']}", inventory)
        self.assertIn("asset spec.pdf", inventory)
        status, headers, downloaded = self.request(f"/asset-file/{asset['attachment_file']}", user="engineer")
        self.assertEqual(status, 200)
        self.assertIn("filename*=UTF-8''asset%20spec.pdf", headers["Content-Disposition"])
        self.assertIn("%PDF-1.4 asset spec", downloaded)
        status, _, ewaste_form = self.request("/ewaste/new", user="engineer")
        self.assertEqual(status, 200)
        self.assertIn(f"<option value='{asset['id']}'>LT-UP-1 - Uploaded laptop</option>", ewaste_form)

    def test_registration_is_pending_and_password_is_hashed(self):
        status, _, _ = self.anonymous_post(
            "/register", {
                "username": "new.person", "full_name": "New Person", "department": "IT",
                "password": "a-strong-password", "confirm": "a-strong-password",
            },
        )
        self.assertEqual(status, 200)
        row = app.q("SELECT * FROM users WHERE username='new.person'")[0]
        self.assertEqual((row["status"], row["role"]), ("Pending", "Department User"))
        self.assertNotEqual(row["password_hash"], "a-strong-password")
        self.assertTrue(app.password_matches("a-strong-password", row["salt"], row["password_hash"]))

    def test_anonymous_forms_require_csrf_token(self):
        status, _, _ = self.request(
            "/register", "POST",
            fields={
                "username": "attacker", "full_name": "Attacker", "department": "IT",
                "password": "a-strong-password", "confirm": "a-strong-password",
            },
        )
        self.assertEqual(status, 403)
        self.assertFalse(app.q("SELECT id FROM users WHERE username='attacker'"))

    def test_password_fields_include_accessible_show_hide_control(self):
        status, _, body = self.request("/login")
        self.assertEqual(status, 200)
        self.assertIn("class='password-toggle secondary'", body)
        self.assertIn("aria-label='Show password'", body)
        self.assertIn("<script src='/show-password.js' defer></script>", body)

        status, headers, script = self.request("/show-password.js")
        self.assertEqual(status, 200)
        self.assertIn("text/javascript", headers["Content-Type"])
        self.assertIn("input.type = show ? 'text' : 'password'", script)

        _, _, registration = self.request("/register")
        self.assertEqual(registration.count("class='password-toggle secondary'"), 2)

        self.add_user("admin", "Admin", must_change=1)
        status, _, change_password = self.request("/password", user="admin")
        self.assertEqual(status, 200)
        self.assertEqual(change_password.count("class='password-toggle secondary'"), 3)

    def test_public_auth_pages_center_content(self):
        for path in ("/login", "/register"):
            status, _, body = self.request(path)
            self.assertEqual(status, 200)
            self.assertIn("<body class='auth-page'>", body)
            self.assertIn("place-items:center", body)
            if path == "/login":
                self.assertIn("<span>GoodEarth</span><span>E-waste and IT Maintenance</span>", body)
                self.assertIn("class='auth-branding'", body)

    def test_default_organization_name_is_goodearth(self):
        organization = app.q("SELECT value FROM settings WHERE key='organization'")[0]["value"]
        self.assertEqual(organization, "GoodEarth EcoTechOps")

    def test_server_enforces_roles_and_department_scope(self):
        self.add_user("finance", "Department User", "Finance")
        self.add_user("manager", "Manager")
        app.run(
            "INSERT INTO fault_requests(requester_id,department,title,description,created_at,updated_at) VALUES(?,?,?,?,?,?)",
            (1, "Finance", "Finance fault", "Visible text", app.now_text(), app.now_text()),
        )
        app.run(
            "INSERT INTO fault_requests(requester_id,department,title,description,created_at,updated_at) VALUES(?,?,?,?,?,?)",
            (1, "HR", "HR secret", "Must stay hidden", app.now_text(), app.now_text()),
        )
        status, _, body = self.request("/requests", user="finance")
        self.assertEqual(status, 200)
        self.assertIn("Finance fault", body)
        self.assertNotIn("HR secret", body)
        status, _, _ = self.request("/assets", user="finance")
        self.assertEqual(status, 403)
        self.assertEqual(self.request("/ewaste", user="manager")[0], 200)
        self.assertEqual(self.request("/tasks", user="manager")[0], 403)

    def test_department_user_cannot_attach_another_departments_asset(self):
        self.add_user("finance", "Department User", "Finance")
        asset_id, _ = app.run(
            "INSERT INTO assets(asset_tag,name,department,created_at,updated_at) VALUES('HR-1','HR laptop','HR',?,?)",
            (app.now_text(), app.now_text()),
        )
        status, _, _ = self.request(
            "/request/fault", "POST", "finance",
            {"csrf": self.tokens["finance"][1], "title": "Broken laptop", "description": "Screen is blank",
             "asset_id": asset_id},
        )
        self.assertEqual(status, 400)
        self.assertEqual(app.q("SELECT COUNT(*) AS n FROM fault_requests")[0]["n"], 0)
        status, _, _ = self.request(
            "/request/fault", "POST", "finance",
            {"csrf": self.tokens["finance"][1], "title": "Broken laptop", "description": "Screen is blank"},
        )
        self.assertEqual(status, 303)
        self.assertEqual(app.q("SELECT department FROM fault_requests")[0]["department"], "Finance")

    def test_csrf_required_and_manager_approval_precedes_wipe(self):
        self.add_user("engineer", "IT Engineer")
        self.add_user("manager", "Manager")
        ewaste_id, _ = app.run(
            "INSERT INTO ewaste(asset_tag,item,department,reason,data_bearing,status,entry_date,approval_status) "
            "VALUES('LT-1','Laptop','IT','Retired','Yes','Collected','2026-01-01','Pending')",
        )
        status, _, _ = self.request(
            "/ewaste/transition", "POST", "engineer",
            {"id": ewaste_id, "status": "Data wiped", "wipe_method": "Secure erase"},
        )
        self.assertEqual(status, 403)
        status, _, _ = self.request(
            "/ewaste/transition", "POST", "engineer",
            {"csrf": self.tokens["engineer"][1], "id": ewaste_id,
             "status": "Data wiped", "wipe_method": "Secure erase"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(app.q("SELECT status FROM ewaste WHERE id=?", (ewaste_id,))[0]["status"], "Collected")
        status, _, _ = self.request(
            "/ewaste/approve", "POST", "manager",
            {"csrf": self.tokens["manager"][1], "id": ewaste_id, "decision": "Approved"},
        )
        self.assertEqual(status, 303)
        status, _, _ = self.request(
            "/ewaste/transition", "POST", "engineer",
            {"csrf": self.tokens["engineer"][1], "id": ewaste_id,
             "status": "Data wiped", "wipe_method": "Secure erase"},
        )
        self.assertEqual(status, 303)
        self.assertEqual(app.q("SELECT status FROM ewaste WHERE id=?", (ewaste_id,))[0]["status"], "Data wiped")

    def test_lockout_after_five_failed_logins(self):
        self.add_user("locked-user", "IT Engineer")
        statuses = [
            self.anonymous_post("/login", {"username": "locked-user", "password": "wrong"})[0]
            for _ in range(5)
        ]
        self.assertEqual(statuses, [401, 401, 401, 401, 429])
        self.assertEqual(
            self.anonymous_post("/login", {"username": "locked-user", "password": "correct-horse-battery"})[0],
            429,
        )

    def test_temporary_admin_password_is_hashed_and_forces_change(self):
        temporary = app.create_or_reset_admin("admin")
        admin = app.q("SELECT * FROM users WHERE username='admin'")[0]
        self.assertTrue(admin["must_change_password"])
        self.assertNotEqual(admin["password_hash"], temporary)
        self.assertTrue(app.password_matches(temporary, admin["salt"], admin["password_hash"]))

    def test_temporary_password_requires_change_before_app_access(self):
        temporary = app.create_or_reset_admin("admin")
        status, headers, _ = self.anonymous_post("/login", {"username": "admin", "password": temporary})
        self.assertEqual(status, 303)
        self.assertEqual(headers["Location"], "/password")
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        token = cookie.split("=", 1)[1]
        csrf = app.q("SELECT csrf FROM sessions WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))[0]["csrf"]
        status, _, _ = self.request(
            "/password", "POST",
            fields={
                "csrf": csrf, "current_password": temporary,
                "new_password": "a-different-strong-password",
                "confirm": "a-different-strong-password",
            },
            headers={"Cookie": cookie},
        )
        self.assertEqual(status, 303)
        user = app.q("SELECT * FROM users WHERE username='admin'")[0]
        self.assertFalse(user["must_change_password"])
        self.assertTrue(app.password_matches("a-different-strong-password", user["salt"], user["password_hash"]))

    def test_migration_preserves_legacy_rows_and_creates_backup(self):
        legacy_dir = os.path.join(self.temp.name, "legacy")
        os.makedirs(legacy_dir)
        old_data, old_db = app.DATA, app.DB
        app.DATA, app.DB = legacy_dir, os.path.join(legacy_dir, "itops.db")
        with closing(sqlite3.connect(app.DB)) as con, con:
            con.execute("CREATE TABLE ewaste(id INTEGER PRIMARY KEY,asset_tag TEXT,item TEXT,serial TEXT,department TEXT,reason TEXT,location TEXT,data_bearing TEXT,status TEXT,wipe_method TEXT,recycler TEXT,certificate TEXT,entry_date TEXT)")
            con.execute("CREATE TABLE task(id INTEGER PRIMARY KEY,title TEXT,asset TEXT,every_days TEXT,next_due TEXT,owner TEXT,active TEXT)")
            con.execute("CREATE TABLE log(id INTEGER PRIMARY KEY,task_id INTEGER,done_on TEXT,done_by TEXT,result TEXT,notes TEXT)")
            con.execute("INSERT INTO ewaste VALUES(1,'LT-1','Laptop','S1','Finance','Retired','HQ','Yes','Disposed','Wipe','Recycler','CERT-1','2025-01-01')")
            con.execute("INSERT INTO task VALUES(2,'Patch','LT-1','30','2025-02-01','Ops','Yes')")
            con.execute("INSERT INTO log VALUES(3,2,'2025-01-01','Ops','Completed','OK')")
        try:
            app.setup()
            waste = app.q("SELECT * FROM ewaste WHERE id=1")[0]
            task = app.q("SELECT * FROM task WHERE id=2")[0]
            log = app.q("SELECT * FROM log WHERE id=3")[0]
            self.assertEqual((waste["status"], waste["certificate"], waste["approval_status"]), ("Disposed", "CERT-1", "Approved"))
            self.assertIsNotNone(waste["asset_id"])
            self.assertIsNotNone(task["asset_id"])
            self.assertEqual(log["notes"], "OK")
            self.assertTrue(any(name.startswith("itops-pre-upgrade-") for name in app.list_backups()))
        finally:
            app.DATA, app.DB = old_data, old_db

    def test_backup_archive_includes_database_and_certificate_files(self):
        os.makedirs(os.path.join(app.DATA, "certificates"), exist_ok=True)
        with open(os.path.join(app.DATA, "certificates", "test.pdf"), "wb") as target:
            target.write(b"certificate")
        os.makedirs(os.path.join(app.DATA, "asset-files"), exist_ok=True)
        with open(os.path.join(app.DATA, "asset-files", "test.pdf"), "wb") as target:
            target.write(b"asset attachment")
        archive_path = app.backup_database()
        self.assertTrue(archive_path.endswith(".zip"))
        with zipfile.ZipFile(archive_path) as archive:
            self.assertIn("itops.db", archive.namelist())
            self.assertIn("certificates/test.pdf", archive.namelist())
            self.assertIn("asset-files/test.pdf", archive.namelist())


if __name__ == "__main__":
    unittest.main()
