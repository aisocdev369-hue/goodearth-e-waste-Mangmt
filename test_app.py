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
from unittest.mock import patch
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
            body = urllib.parse.urlencode(fields, doseq=True)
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
        self.assertIn("<option value='other'>Other asset (manual entry)</option>", ewaste_form)

    def test_asset_archive_is_reversible_and_retains_inventory_record(self):
        self.add_user("engineer", "IT Engineer")
        asset_id, _ = app.run(
            "INSERT INTO assets(asset_tag,name,created_at,updated_at) VALUES(?,?,?,?)",
            ("LT-ARCHIVE", "Archive test laptop", app.now_text(), app.now_text()),
        )
        csrf = self.tokens["engineer"][1]
        status, _, inventory = self.request("/assets", user="engineer")
        self.assertEqual(status, 200)
        self.assertIn("Archive", inventory)

        status, _, result = self.request(
            "/asset/delete", "POST", "engineer",
            {"csrf": csrf, "id": asset_id},
        )
        self.assertEqual(status, 303, result)
        archived = app.q("SELECT archived_at FROM assets WHERE id=?", (asset_id,))[0]
        self.assertTrue(archived["archived_at"])
        self.assertEqual(app.q("SELECT COUNT(*) AS n FROM assets WHERE id=?", (asset_id,))[0]["n"], 1)
        self.assertNotIn("LT-ARCHIVE", self.request("/assets", user="engineer")[2])
        status, _, archived_page = self.request("/assets?record=archived", user="engineer")
        self.assertEqual(status, 200)
        self.assertIn("LT-ARCHIVE", archived_page)
        self.assertIn("Restore", archived_page)
        self.assertNotIn("LT-ARCHIVE", self.request("/request/fault", user="engineer")[2])

        status, _, result = self.request(
            "/asset/archive", "POST", "engineer",
            {"csrf": csrf, "id": asset_id, "action": "restore"},
        )
        self.assertEqual(status, 303, result)
        self.assertEqual(app.q("SELECT archived_at FROM assets WHERE id=?", (asset_id,))[0]["archived_at"], "")
        self.assertIn("LT-ARCHIVE", self.request("/assets", user="engineer")[2])

    def test_settings_department_list_supports_dynamic_add_and_remove(self):
        self.add_user("admin", "Admin")
        status, _, page = self.request("/admin/settings", user="admin")
        self.assertEqual(status, 200)
        self.assertIn("data-editable-list", page)
        self.assertIn("data-editable-add", page)
        self.assertIn("data-editable-remove", page)
        self.assertIn("name='departments[]'", page)

        fields = {
            "csrf": self.tokens["admin"][1], "organization": "GoodEarth",
            "departments[]": ["IT", "Finance"],
        }
        status, _, result = self.request("/admin/settings", "POST", "admin", fields)
        self.assertEqual(status, 303, result)
        self.assertEqual(app.App.departments(), ("IT", "Finance"))

        fields["departments[]"] = ["IT"]
        status, _, result = self.request("/admin/settings", "POST", "admin", fields)
        self.assertEqual(status, 303, result)
        self.assertEqual(app.App.departments(), ("IT",))

    def test_admin_can_add_disable_and_reactivate_user_accounts(self):
        self.add_user("admin", "Admin")
        pending_id = self.add_user("pending", "Department User", status="Pending")
        csrf = self.tokens["admin"][1]
        status, _, page = self.request("/admin/users", user="admin")
        self.assertEqual(status, 200)
        self.assertIn("data-eco-open='user-create-editor'", page)
        self.assertIn("+ Add User", page)
        self.assertIn("Dismiss request", page)
        status, _, result = self.request(
            "/admin/users", "POST", "admin",
            {
                "csrf": csrf, "id": pending_id, "full_name": "Pending",
                "department": "IT", "role": "Department User", "status": "Disabled",
            },
        )
        self.assertEqual(status, 303, result)
        self.assertEqual(app.q("SELECT status FROM users WHERE id=?", (pending_id,))[0]["status"], "Disabled")

        status, _, created = self.request(
            "/admin/user-create", "POST", "admin",
            {
                "csrf": csrf, "username": "new.operator", "full_name": "New Operator",
                "department": "IT", "role": "Department User", "status": "Active",
            },
        )
        self.assertEqual(status, 200)
        self.assertIn("temporary password", created)
        account = app.q("SELECT * FROM users WHERE username='new.operator'")[0]
        self.assertEqual((account["status"], account["must_change_password"]), ("Active", 1))
        self.assertNotIn(account["password_hash"], created)

        status, _, disabled = self.request(
            "/admin/users", "POST", "admin",
            {
                "csrf": csrf, "id": account["id"], "full_name": account["full_name"],
                "department": account["department"], "role": account["role"], "status": "Disabled",
            },
        )
        self.assertEqual(status, 303, disabled)
        self.assertEqual(app.q("SELECT status FROM users WHERE id=?", (account["id"],))[0]["status"], "Disabled")

        status, _, reactivated = self.request(
            "/admin/users", "POST", "admin",
            {
                "csrf": csrf, "id": account["id"], "full_name": account["full_name"],
                "department": account["department"], "role": account["role"], "status": "Active",
            },
        )
        self.assertEqual(status, 303, reactivated)
        self.assertEqual(app.q("SELECT status FROM users WHERE id=?", (account["id"],))[0]["status"], "Active")

    def test_manual_asset_can_be_submitted_for_disposal_without_inventory_record(self):
        self.add_user("engineer", "IT Engineer")
        status, _, form = self.request("/ewaste/new", user="engineer")
        self.assertEqual(status, 200)
        self.assertIn("data-manual-asset-select", form)
        self.assertIn("data-manual-asset-fields", form)

        fields = {
            "csrf": self.tokens["engineer"][1], "asset_id": "other",
            "manual_asset_tag": "", "manual_item": "",
            "reason": "Retired equipment not in inventory", "data_bearing": "No",
            "entry_date": str(app.dt.date.today()),
        }
        status, _, error = self.request("/ewaste/save", "POST", "engineer", fields)
        self.assertEqual(status, 400)
        self.assertIn("Enter an asset tag and name for the manual asset.", error)

        fields.update({
            "manual_asset_tag": "OTHER-001", "manual_item": "Meeting room projector",
            "manual_serial": "PRJ-001", "manual_department": "Facilities",
            "manual_location": "Conference room", "reason": "End of service life",
        })
        status, _, result = self.request("/ewaste/save", "POST", "engineer", fields)
        self.assertEqual(status, 303, result)
        disposal = app.q("SELECT * FROM ewaste WHERE asset_tag='OTHER-001'")[0]
        self.assertIsNone(disposal["asset_id"])
        self.assertEqual(
            (disposal["item"], disposal["serial"], disposal["department"], disposal["location"]),
            ("Meeting room projector", "PRJ-001", "Facilities", "Conference room"),
        )
        self.assertEqual(app.q("SELECT COUNT(*) AS n FROM assets")[0]["n"], 0)

        status, _, edit = self.request(f"/ewaste?id={disposal['id']}", user="engineer")
        self.assertEqual(status, 200)
        self.assertIn("<option value='other' selected>Other asset (manual entry)</option>", edit)
        self.assertIn("id='manual_asset_tag' name='manual_asset_tag' type='text' value='OTHER-001'", edit)
        fields.update({"id": disposal["id"], "manual_item": "Updated projector name"})
        status, _, result = self.request("/ewaste/save", "POST", "engineer", fields)
        self.assertEqual(status, 303, result)
        updated = app.q("SELECT item FROM ewaste WHERE id=?", (disposal["id"],))[0]
        self.assertEqual(updated["item"], "Updated projector name")

    def test_asset_inventory_csv_import(self):
        self.add_user("engineer", "IT Engineer")
        status, _, inventory = self.request("/assets", user="engineer")
        self.assertEqual(status, 200)
        self.assertIn("Import assets from CSV", inventory)
        self.assertLess(inventory.index("Import assets from CSV"), inventory.index("<form method='post' action='/asset/save'"))

        status, headers, template = self.request("/assets/import-template.csv", user="engineer")
        self.assertEqual(status, 200)
        self.assertIn("text/csv", headers["Content-Type"])
        self.assertIn("asset_tag,name,category,serial,department,location,status,assigned_to", template)

        boundary = "asset-import-boundary"
        csv_data = (
            "id,asset_code,asset_type,serial_no,department,location,status,assigned_user,"
            "condition,cost,manufacturer,model,os,processor,purchase_date,ram,storage\n"
            "101,LT-CSV-1,Laptop,SN-1,IT,Office,Checked,Alex,Good,1200,Acme,Model X,"
            "Linux,Core i5,2025-01-02,16 GB,512 GB\n"
            "102,MN-CSV-2,Monitor,SN-2,Finance,Floor 2,recycled,Sam,Fair,300,DisplayCo,"
            "Wide 2,Windows 11,Ryzen 5,2024-06-15,8 GB,1 TB\n"
        ).encode()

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
            + part("inventory_file", csv_data, "assets.csv", "text/csv")
            + f"--{boundary}--\r\n".encode()
        )
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        conn.request(
            "POST", "/assets/import", body=body,
            headers={
                "Cookie": f"itops_session={self.tokens['engineer'][0]}",
                "Content-Type": f"multipart/form-data; boundary={boundary}",
            },
        )
        response = conn.getresponse()
        status, location = response.status, response.getheader("Location")
        conn.close()
        self.assertEqual(status, 303)
        self.assertIn("2+assets+imported", location)
        rows = app.q(
            "SELECT asset_tag,name,category,serial,department,status,assigned_to,condition,cost,"
            "manufacturer,model,operating_system,processor,purchase_date,memory,storage "
            "FROM assets ORDER BY asset_tag"
        )
        self.assertEqual(
            [tuple(row) for row in rows],
            [
                ("LT-CSV-1", "Laptop", "Laptop", "SN-1", "IT", "In service", "Alex", "Good", "1200",
                 "Acme", "Model X", "Linux", "Core i5", "2025-01-02", "16 GB", "512 GB"),
                ("MN-CSV-2", "Monitor", "Monitor", "SN-2", "Finance", "Recycled", "Sam", "Fair", "300",
                 "DisplayCo", "Wide 2", "Windows 11", "Ryzen 5", "2024-06-15", "8 GB", "1 TB"),
            ],
        )
        self.assertNotIn(101, {row["id"] for row in app.q("SELECT id FROM assets")})

    def test_asset_inventory_csv_import_renames_existing_and_repeated_tags(self):
        self.add_user("engineer", "IT Engineer")
        app.run(
            "INSERT INTO assets(asset_tag,name,created_at,updated_at) VALUES('LT-EXIST','Existing',?,?)",
            (app.now_text(), app.now_text()),
        )
        app.run(
            "INSERT INTO assets(asset_tag,name,created_at,updated_at) VALUES('LT-EXIST-2','Existing suffix',?,?)",
            (app.now_text(), app.now_text()),
        )
        boundary = "asset-import-boundary"
        csv_data = (
            b"asset_tag,name\n"
            b"LT-NEW,New laptop\n"
            b"LT-EXIST,Existing tag import\n"
            b"LT-EXIST,Repeated import tag\n"
            b"LT-NEW,Repeated new tag\n"
        )
        body = (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n"
            f"{self.tokens['engineer'][1]}\r\n".encode()
            + f"--{boundary}\r\nContent-Disposition: form-data; name=\"inventory_file\"; filename=\"assets.csv\"\r\n"
              "Content-Type: text/csv\r\n\r\n".encode()
            + csv_data
            + f"\r\n--{boundary}--\r\n".encode()
        )
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        conn.request(
            "POST", "/assets/import", body=body,
            headers={
                "Cookie": f"itops_session={self.tokens['engineer'][0]}",
                "Content-Type": f"multipart/form-data; boundary={boundary}",
            },
        )
        response = conn.getresponse()
        status, location = response.status, response.getheader("Location")
        conn.close()
        self.assertEqual(status, 303)
        self.assertIn("4+assets+imported", location)
        self.assertIn("3+duplicate+tags+renamed", location)
        rows = app.q("SELECT asset_tag,name FROM assets ORDER BY asset_tag")
        self.assertEqual(
            {row["asset_tag"]: row["name"] for row in rows},
            {
                "LT-EXIST": "Existing",
                "LT-EXIST-2": "Existing suffix",
                "LT-NEW": "New laptop",
                "LT-EXIST-3": "Existing tag import",
                "LT-EXIST-4": "Repeated import tag",
                "LT-NEW-2": "Repeated new tag",
            },
        )
        audit = app.q("SELECT details FROM audit_log WHERE action='import'")[0]
        self.assertIn('"from": "LT-EXIST", "to": "LT-EXIST-3"', audit["details"])

    def test_maintenance_task_category_options_and_other_issue_note(self):
        self.add_user("engineer", "IT Engineer")
        asset_id, _ = app.run(
            "INSERT INTO assets(asset_tag,name,created_at,updated_at) VALUES('LT-TASK','Task laptop',?,?)",
            (app.now_text(), app.now_text()),
        )
        second_asset_id, _ = app.run(
            "INSERT INTO assets(asset_tag,name,created_at,updated_at) VALUES('LT-TASK-2','Second task laptop',?,?)",
            (app.now_text(), app.now_text()),
        )
        status, _, page = self.request("/tasks", user="engineer")
        self.assertEqual(status, 200)
        self.assertIn("Linked asset", page)
        self.assertIn("name='asset_ids[]'", page)
        for label in (
            "Software (OS) &amp; Application upgrade",
            "Network &amp; WiFi",
            "Hardware &amp; Spare Parts replacements",
            "Other issue",
        ):
            self.assertIn(label, page)
        self.assertIn("Notes (required for Other issue)", page)

        fields = {
            "csrf": self.tokens["engineer"][1], "asset_ids[]": [str(asset_id), str(second_asset_id)], "title": "Investigate device",
            "category": "Other issue", "notes": "", "every_days": "30",
            "next_due": "2026-12-30", "owner": "Alex", "active": "Yes",
        }
        status, _, error = self.request("/task/save", "POST", "engineer", fields)
        self.assertEqual(status, 400)
        self.assertIn("Add a note describing the other maintenance issue.", error)
        self.assertEqual(app.q("SELECT COUNT(*) AS n FROM task")[0]["n"], 0)

        fields["notes"] = "Investigate an unclassified application error"
        status, _, _ = self.request("/task/save", "POST", "engineer", fields)
        self.assertEqual(status, 303)
        task = app.q("SELECT category,notes FROM task")[0]
        self.assertEqual(
            (task["category"], task["notes"]),
            ("Other issue", "Investigate an unclassified application error"),
        )
        selected_task = app.q("SELECT asset_id,asset_ids FROM task")[0]
        self.assertEqual(selected_task["asset_id"], asset_id)
        self.assertEqual(
            app.stored_list(selected_task["asset_ids"]),
            [str(asset_id), str(second_asset_id)],
        )

    def test_dashboard_shows_upcoming_and_overdue_maintenance_alerts(self):
        self.add_user("engineer", "IT Engineer")
        today = app.dt.date.today()
        for title, due in (
            ("Overdue inspection", today - app.dt.timedelta(days=1)),
            ("Upcoming inspection", today + app.dt.timedelta(days=3)),
        ):
            app.run(
                "INSERT INTO task(title,asset,every_days,next_due,owner,active) VALUES(?,?,?,?,?,'Yes')",
                (title, "LT-ALERT", "30", str(due), "Operations"),
            )

        status, _, dashboard = self.request("/", user="engineer")
        self.assertEqual(status, 200)
        self.assertIn("Maintenance attention:", dashboard)
        self.assertIn("1 overdue; 1 due within 7 days.", dashboard)
        self.assertIn("Review maintenance schedule", dashboard)

    def test_maintenance_assignments_planner_logging_and_csv_export(self):
        self.add_user("engineer", "IT Engineer")
        alice_id = self.add_user("alice", "Department User", "IT")
        bob_id = self.add_user("bob", "IT Engineer")
        finance_id = self.add_user("finance", "Department User", "Finance")
        self.add_user("pending-user", "Department User", "IT", status="Pending")
        app.run("UPDATE settings SET value='IT\nFacilities' WHERE key='departments'")
        asset_id, _ = app.run(
            "INSERT INTO assets(asset_tag,name,department,location,created_at,updated_at) VALUES(?,?,?,?,?,?)",
            ("LT-PLAN", "Planner laptop", "IT", "HQ", app.now_text(), app.now_text()),
        )
        app.run(
            "INSERT INTO assets(asset_tag,name,department,location,created_at,updated_at) VALUES(?,?,?,?,?,?)",
            ("LT-PLAN-2", "Second planner laptop", "Facilities", "Warehouse", app.now_text(), app.now_text()),
        )
        app.run(
            "INSERT INTO assets(asset_tag,name,department,location,created_at,updated_at) VALUES(?,?,?,?,?,?)",
            ("LT-PLAN-3", "Sales laptop", "Sales", "Sales office", app.now_text(), app.now_text()),
        )
        csrf = self.tokens["engineer"][1]
        status, _, page = self.request("/tasks", user="engineer")
        self.assertEqual(status, 200)
        self.assertIn("Log Maintenance Planner", page)
        self.assertIn("<label for='category'>Task category", page)
        self.assertIn("name='assignees[]'", page)
        self.assertIn("name='departments[]'", page)
        self.assertIn("name='locations[]'", page)
        self.assertIn("class='multi-select'", page)
        self.assertIn("data-placeholder='Assigned users'", page)
        self.assertIn("data-placeholder='Departments'", page)
        self.assertIn("data-placeholder='Locations'", page)
        self.assertIn("No active maintenance tasks are available yet.", page)
        self.assertIn("href='/tasks?newtask=1'>Add a maintenance task</a>", page)
        self.assertIn("value='Finance'>Finance</label>", page)
        self.assertIn("value='Sales'>Sales</label>", page)
        self.assertIn("Finance (finance)", page)
        self.assertIn("Log Maintenance Planner", page)
        self.assertIn("action='/export'", page)
        _, _, new_task_page = self.request("/tasks?newtask=1", user="engineer")
        self.assertIn("id='task-editor'", new_task_page)
        self.assertIn("data-eco-autoshow", new_task_page)
        _, _, inventory = self.request("/assets", user="engineer")
        self.assertIn("Alice (alice) - Active", inventory)
        self.assertIn("Pending-User (pending-user) - Pending", inventory)
        self.assertIn("value='Facilities'>Facilities</option>", inventory)

        task_fields = {
            "csrf": csrf, "asset_id": asset_id, "title": "Quarterly inspection",
            "category": "Hardware & Spare Parts replacements", "notes": "",
            "every_days": "30", "next_due": str(app.dt.date.today()), "owner": "Operations",
            "active": "Yes", "assignees[]": [str(alice_id), str(bob_id)],
            "departments[]": ["IT", "Facilities"], "locations[]": ["HQ", "Warehouse"],
        }
        status, _, result = self.request("/task/save", "POST", "engineer", task_fields)
        self.assertEqual(status, 303, result)
        task = app.q("SELECT * FROM task WHERE title='Quarterly inspection'")[0]
        self.assertEqual(app.stored_list(task["assignees"]), [str(alice_id), str(bob_id)])
        self.assertEqual(app.stored_list(task["departments"]), ["IT", "Facilities"])
        self.assertEqual(app.stored_list(task["locations"]), ["HQ", "Warehouse"])
        _, _, planner_with_task = self.request("/tasks", user="engineer")
        self.assertIn(
            f"<option value='{task['id']}'>Quarterly inspection - {task['asset']} (due {task['next_due']})</option>",
            planner_with_task,
        )

        plan_fields = {
            "csrf": csrf, "task_id": task["id"],
            "category": "Network & WiFi",
            "scheduled_for": str(app.dt.date.today()),
            "assignees[]": [str(alice_id), str(bob_id)],
            "departments[]": ["IT", "Facilities", "Finance", "Sales"], "locations[]": ["HQ", "Warehouse"],
            "notes": "Coordinate both sites",
        }
        missing_department = dict(plan_fields)
        missing_department.pop("departments[]")
        status, _, error = self.request("/maintenance/plan", "POST", "engineer", missing_department)
        self.assertEqual(status, 400)
        self.assertIn("Select at least one department", error)
        self.assertEqual(app.q("SELECT COUNT(*) AS n FROM maintenance_plans")[0]["n"], 0)

        other_without_notes = dict(plan_fields)
        other_without_notes["category"] = "Other issue"
        other_without_notes["notes"] = ""
        status, _, error = self.request("/maintenance/plan", "POST", "engineer", other_without_notes)
        self.assertEqual(status, 400)
        self.assertIn("Add a note describing the other maintenance issue", error)
        self.assertEqual(app.q("SELECT COUNT(*) AS n FROM maintenance_plans")[0]["n"], 0)

        status, _, result = self.request("/maintenance/plan", "POST", "engineer", plan_fields)
        self.assertEqual(status, 303, result)
        plan = app.q("SELECT * FROM maintenance_plans")[0]
        self.assertEqual(plan["status"], "Planned")
        self.assertEqual(plan["category"], "Network & WiFi")
        self.assertEqual(app.stored_list(plan["departments"]), ["IT", "Facilities", "Finance", "Sales"])

        status, _, plan_page = self.request(f"/tasks?plan={plan['id']}", user="engineer")
        self.assertEqual(status, 200)
        self.assertIn("data-eco-autoshow", plan_page)
        self.assertIn("Log planned maintenance", plan_page)
        log_fields = {
            "csrf": csrf, "id": task["id"], "plan_id": plan["id"],
            "done_on": str(app.dt.date.today()), "done_by": "Operations",
            "result": "Completed", "notes": "Completed at both sites",
            "assignees[]": [str(alice_id), str(bob_id)],
            "departments[]": ["IT", "Facilities", "Finance", "Sales"],
            "locations[]": ["HQ", "Warehouse"],
            "checklist[]": ["Work completed as planned", "Asset function verified"],
        }
        status, _, result = self.request("/done", "POST", "engineer", log_fields)
        self.assertEqual(status, 303, result)
        logged = app.q("SELECT * FROM log WHERE plan_id=?", (plan["id"],))[0]
        self.assertEqual(app.stored_list(logged["assignees"]), [str(alice_id), str(bob_id)])
        self.assertEqual(app.stored_list(logged["departments"]), ["IT", "Facilities", "Finance", "Sales"])
        self.assertEqual(app.stored_list(logged["locations"]), ["HQ", "Warehouse"])
        self.assertEqual(
            app.stored_list(logged["checklist"]),
            ["Work completed as planned", "Asset function verified"],
        )
        self.assertEqual(app.q("SELECT status FROM maintenance_plans WHERE id=?", (plan["id"],))[0]["status"], "Completed")

        status, _, result = self.request("/maintenance/plan", "POST", "engineer", plan_fields)
        self.assertEqual(status, 303, result)
        cancellable = app.q("SELECT * FROM maintenance_plans WHERE status='Planned'")[0]
        status, _, result = self.request(
            "/task/archive", "POST", "engineer",
            {"csrf": csrf, "id": task["id"], "action": "archive"},
        )
        self.assertEqual(status, 400)
        self.assertIn("Cancel planned work", result)

        status, _, result = self.request(
            "/maintenance/plan/cancel", "POST", "engineer",
            {"csrf": csrf, "id": cancellable["id"], "action": "cancel"},
        )
        self.assertEqual(status, 303, result)
        self.assertEqual(
            app.q("SELECT status FROM maintenance_plans WHERE id=?", (cancellable["id"],))[0]["status"],
            "Cancelled",
        )
        status, _, result = self.request(
            "/maintenance/plan/cancel", "POST", "engineer",
            {"csrf": csrf, "id": cancellable["id"], "action": "restore"},
        )
        self.assertEqual(status, 303, result)
        status, _, result = self.request(
            "/maintenance/plan/cancel", "POST", "engineer",
            {"csrf": csrf, "id": cancellable["id"], "action": "cancel"},
        )
        self.assertEqual(status, 303, result)

        status, _, result = self.request(
            "/task/archive", "POST", "engineer",
            {"csrf": csrf, "id": task["id"], "action": "archive"},
        )
        self.assertEqual(status, 303, result)
        self.assertTrue(app.q("SELECT archived_at FROM task WHERE id=?", (task["id"],))[0]["archived_at"])
        archived_tasks = self.request("/tasks?record=archived", user="engineer")[2]
        self.assertIn("Quarterly inspection", archived_tasks)
        self.assertIn("Restore", archived_tasks)
        status, _, result = self.request(
            "/task/archive", "POST", "engineer",
            {"csrf": csrf, "id": task["id"], "action": "restore"},
        )
        self.assertEqual(status, 303, result)
        self.assertEqual(app.q("SELECT archived_at FROM task WHERE id=?", (task["id"],))[0]["archived_at"], "")

        start = str(app.dt.date.today().replace(day=1))
        end = str(app.dt.date.today())
        status, headers, csv_report = self.request(
            f"/export?type=maintenance&from={start}&to={end}", user="engineer",
        )
        self.assertEqual(status, 200)
        self.assertIn("text/csv", headers["Content-Type"])
        self.assertIn("Departments", csv_report)
        self.assertIn("Checklist", csv_report)
        self.assertIn("Work completed as planned", csv_report)
        self.assertIn("Facilities", csv_report)
        self.assertIn("Warehouse", csv_report)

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

    def test_inline_css_micro_interactions(self):
        status, _, page = self.request("/login")
        self.assertEqual(status, 200)
        for rule in (
            "@media (hover: hover)",
            "box-shadow:0 0 14px rgba(92,214,192,.45)",
            "transform:translateY(-1px)",
            "transform:scale(.98)",
            "transform:translateX(3px)",
            "rgba(110,203,169,.05)",
            "0 0 0 2px rgba(110,203,169,.25)",
            "--select-surface:#1c2623",
            "--select-border:#2e3d38",
            "--select-ink:#e6ecea",
            "--select-accent:#5ec7a2",
            "translateY(-6px) scale(.98)",
            "0 10px 24px rgba(0,0,0,.45)",
            "rgba(94,199,162,.15)",
            "background:#5ec7a2;color:#0e1714",
            "@media print{*,*::before,*::after{box-shadow:none!important;transform:none!important;transition:none!important}",
        ):
            self.assertIn(rule, page)
        self.assertIn("<script src='/custom-select.js' defer></script>", page)

    def test_global_popout_layout_and_page_integrations(self):
        self.add_user("admin", "Admin")
        for path in (
            "/", "/assets", "/ewaste", "/tasks", "/requests", "/report",
            "/admin/users", "/admin/settings", "/admin/backups", "/admin/audit",
        ):
            with self.subTest(path=path):
                status, _, page = self.request(path, user="admin")
                self.assertEqual(status, 200)
                self.assertIn("<script src='/eco-popouts.js' defer></script>", page)
                self.assertIn("id='eco-detail-modal'", page)
                self.assertIn("id='eco-confirm-modal'", page)

        _, _, assets = self.request("/assets", user="admin")
        self.assertIn("data-eco-open='asset-editor'", assets)
        self.assertIn("popovertarget='asset-filters'", assets)
        _, _, tasks = self.request("/tasks", user="admin")
        self.assertIn("data-eco-open='task-editor'", tasks)
        self.assertIn("popovertarget='task-filters'", tasks)
        _, _, ewaste = self.request("/ewaste", user="admin")
        self.assertIn("data-eco-open='ewaste-editor'", ewaste)
        self.assertIn("popovertarget='ewaste-filters'", ewaste)
        _, _, users = self.request("/admin/users", user="admin")
        self.assertIn("data-eco-detail", users)
        self.assertIn("data-eco-confirm-deactivate='true'", users)
        _, _, settings = self.request("/admin/settings", user="admin")
        self.assertIn("data-eco-open='settings-editor'", settings)
        _, headers, script = self.request("/eco-popouts.js", user="admin")
        self.assertEqual(headers["Content-Type"], "text/javascript; charset=utf-8")
        for behavior in (
            "showModal()", "data-eco-close", "dialog.addEventListener", "popover-open",
            "getBoundingClientRect()", "window.innerWidth", "data-eco-summary",
            "data-eco-confirm-accept", "requestSubmit",
        ):
            self.assertIn(behavior, script)

        status, headers, script = self.request("/custom-select.js")
        self.assertEqual(status, 200)
        self.assertIn("text/javascript", headers["Content-Type"])
        for behavior in (
            "role', 'combobox'",
            "aria-haspopup', 'listbox'",
            "aria-expanded",
            "aria-selected",
            "ArrowDown",
            "ArrowUp",
            "Escape",
            "pointerdown",
            "closeOthers(control)",
        ):
            self.assertIn(behavior, script)

        self.add_user("engineer", "IT Engineer")
        status, _, ewaste_page = self.request("/ewaste", user="engineer")
        self.assertEqual(status, 200)
        self.assertIn("name='asset_id'", ewaste_page)
        self.assertIn("name='data_bearing'", ewaste_page)
        self.assertIn("name='status'", ewaste_page)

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

    def test_closed_requests_are_soft_removed_and_can_be_reopened(self):
        self.add_user("engineer", "IT Engineer")
        csrf = self.tokens["engineer"][1]
        status, _, result = self.request(
            "/request/fault", "POST", "engineer",
            {"csrf": csrf, "title": "Printer offline", "description": "Printer will not connect."},
        )
        self.assertEqual(status, 303, result)
        request_id = app.q("SELECT id FROM fault_requests")[0]["id"]
        self.assertIn("Printer offline", self.request("/requests", user="engineer")[2])

        status, _, result = self.request(
            "/request/update", "POST", "engineer",
            {"csrf": csrf, "kind": "fault", "id": request_id, "status": "Closed"},
        )
        self.assertEqual(status, 303, result)
        self.assertNotIn("Printer offline", self.request("/requests", user="engineer")[2])
        status, _, closed = self.request("/requests?record=closed", user="engineer")
        self.assertEqual(status, 200)
        self.assertIn("Printer offline", closed)

        status, _, result = self.request(
            "/request/update", "POST", "engineer",
            {"csrf": csrf, "kind": "fault", "id": request_id, "status": "Open"},
        )
        self.assertEqual(status, 303, result)
        self.assertIn("Printer offline", self.request("/requests", user="engineer")[2])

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

    def test_csrf_cookies_support_loopback_http_and_remain_secure_elsewhere(self):
        with patch.dict(os.environ, {"CODESPACE_NAME": "test-codespace"}, clear=False):
            os.environ.pop("ITOPS_COOKIE_SECURE", None)
            status, headers, _ = self.request("/login")
            self.assertEqual(status, 200)
            self.assertNotIn("Secure", headers["Set-Cookie"])

            status, headers, _ = self.request(
                "/login", headers={"Host": "goodearth.example"},
            )
            self.assertEqual(status, 200)
            self.assertIn("Secure", headers["Set-Cookie"])

            with patch.dict(os.environ, {"ITOPS_COOKIE_SECURE": "0"}):
                status, headers, _ = self.request(
                    "/login", headers={"Host": "goodearth.example"},
                )
                self.assertEqual(status, 200)
                self.assertNotIn("Secure", headers["Set-Cookie"])

    def test_public_csrf_token_remains_valid_across_login_and_register_tabs(self):
        status, login_headers, login_page = self.request("/login")
        self.assertEqual(status, 200)
        cookie = login_headers["Set-Cookie"].split(";", 1)[0]
        login_token = re.search(r"name='csrf' value='([^']+)'", login_page).group(1)

        status, register_headers, _ = self.request(
            "/register", headers={"Cookie": cookie},
        )
        self.assertEqual(status, 200)
        register_cookie = register_headers["Set-Cookie"].split(";", 1)[0]
        self.assertEqual(register_cookie, cookie)

        status, _, response = self.request(
            "/login", "POST",
            fields={"csrf": login_token, "username": "not-a-user", "password": "wrong"},
            headers={"Cookie": cookie},
        )
        self.assertEqual(status, 401)
        self.assertNotIn("Invalid or expired form token", response)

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
            self.assertEqual((task["category"], task["notes"]), ("", ""))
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
            self.assertIn("manifest.json", archive.namelist())

    def test_feature_migration_is_numbered_and_idempotent(self):
        app.setup()
        app.setup()
        versions = app.q("SELECT version,name FROM schema_migrations")
        self.assertEqual([(row["version"], row["name"]) for row in versions], [
            (1, "notifications-transfers-backups"),
        ])
        columns = {row["name"] for row in app.q("PRAGMA table_info(users)")}
        self.assertIn("email", columns)
        self.assertIn("due_on", {row["name"] for row in app.q("PRAGMA table_info(fault_requests)")})

    def test_invalid_asset_csv_row_reports_line_and_import_is_atomic(self):
        self.add_user("engineer", "IT Engineer")
        boundary = "bad-asset-import"
        csv_data = b"asset_tag,name\nLT-VALID,Valid laptop\nLT-INVALID,\n"
        body = (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n"
            f"{self.tokens['engineer'][1]}\r\n".encode()
            + f"--{boundary}\r\nContent-Disposition: form-data; name=\"inventory_file\"; filename=\"assets.csv\"\r\n"
              "Content-Type: text/csv\r\n\r\n".encode()
            + csv_data
            + f"\r\n--{boundary}--\r\n".encode()
        )
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        conn.request(
            "POST", "/assets/import", body=body,
            headers={
                "Cookie": f"itops_session={self.tokens['engineer'][0]}",
                "Content-Type": f"multipart/form-data; boundary={boundary}",
            },
        )
        response = conn.getresponse()
        status, result = response.status, response.read().decode("utf-8", "replace")
        conn.close()
        self.assertEqual(status, 400)
        self.assertIn("CSV row 3", result)
        self.assertEqual(app.q("SELECT COUNT(*) AS n FROM assets")[0]["n"], 0)

    def test_asset_transfer_reason_history_append_only_and_csv_export(self):
        self.add_user("engineer", "IT Engineer")
        asset_id, _ = app.run(
            "INSERT INTO assets(asset_tag,name,department,location,assigned_to,created_at,updated_at) "
            "VALUES('LT-MOVE','Transfer laptop','IT','HQ','tech',?,?)",
            (app.now_text(), app.now_text()),
        )
        fields = {
            "csrf": self.tokens["engineer"][1], "id": str(asset_id),
            "asset_tag": "LT-MOVE", "name": "Transfer laptop", "category": "Laptop",
            "serial": "", "department": "IT", "location": "Warehouse",
            "status": "In service", "assigned_to": "new owner",
        }
        status, _, error = self.request("/asset/save", "POST", "engineer", fields)
        self.assertEqual(status, 400)
        self.assertIn("reason", error.lower())
        self.assertEqual(app.q("SELECT COUNT(*) AS n FROM asset_transfer_events")[0]["n"], 0)

        fields["transfer_reason"] = "Moved to the warehouse"
        status, _, result = self.request("/asset/save", "POST", "engineer", fields)
        self.assertEqual(status, 303, result)
        events = app.q("SELECT * FROM asset_transfer_events WHERE asset_id=? ORDER BY field_name", (asset_id,))
        self.assertEqual([row["field_name"] for row in events], ["assigned_to", "location"])
        self.assertTrue(all(row["reason"] == "Moved to the warehouse" for row in events))
        _, _, page = self.request(f"/assets?id={asset_id}", user="engineer")
        self.assertIn("Asset transfer history", page)
        self.assertIn("Moved to the warehouse", page)
        start = str(app.dt.date.today().replace(day=1))
        end = str(app.dt.date.today())
        status, _, report = self.request(
            f"/export?type=transfers&from={start}&to={end}", user="engineer",
        )
        self.assertEqual(status, 200)
        self.assertIn("Moved to the warehouse", report)
        with self.assertRaises(sqlite3.IntegrityError):
            app.run("DELETE FROM asset_transfer_events WHERE id=?", (events[0]["id"],))

    def test_due_notifications_send_once_and_fallback_to_admin_outbox(self):
        self.add_user("admin", "Admin")
        owner_id = self.add_user("tech", "IT Engineer")
        app.run("UPDATE users SET email='tech@example.test' WHERE id=?", (owner_id,))
        due = str(app.dt.date.today() + app.dt.timedelta(days=7))
        task_id, _ = app.run(
            "INSERT INTO task(title,asset,every_days,next_due,owner,active) VALUES(?,?,?,?,?,'Yes')",
            ("Patch cycle", "LT-NOTIFY", "30", due, "tech"),
        )
        smtp_env = {
            "ITOPS_SMTP_HOST": "smtp.example.test",
            "ITOPS_SMTP_FROM": "alerts@example.test",
            "ITOPS_SMTP_PORT": "25",
            "ITOPS_SMTP_STARTTLS": "0",
            "ITOPS_SMTP_USER": "",
            "ITOPS_SMTP_PASSWORD": "",
        }
        with patch.dict(os.environ, smtp_env):
            with patch("app.smtplib.SMTP") as smtp:
                server = smtp.return_value.__enter__.return_value
                server.send_message.return_value = {}
                first = app.run_due_notifications()
                second = app.run_due_notifications()
                self.assertEqual(first["Sent"], 1)
                self.assertEqual(second["Duplicate"], 1)
                self.assertEqual(server.send_message.call_count, 1)
        notification = app.q(
            "SELECT * FROM notification_outbox WHERE item_type='maintenance-task' AND item_id=?",
            (task_id,),
        )[0]
        self.assertEqual(notification["status"], "Sent")
        self.assertEqual(notification["recipient"], "tech@example.test")

        app.run(
            "INSERT INTO task(title,asset,every_days,next_due,owner,active) VALUES(?,?,?,?,?,'Yes')",
            ("Unconfigured mail", "LT-OUTBOX", "30", due, "tech"),
        )
        with patch.dict(os.environ, {
            "ITOPS_SMTP_HOST": "", "ITOPS_SMTP_FROM": "",
            "ITOPS_NOTIFICATION_ADMIN": "",
        }):
            app.run_due_notifications()
            app.run_due_notifications()
        rows = app.q(
            "SELECT id FROM notification_outbox WHERE item_type='maintenance-task' AND subject LIKE '%Unconfigured mail%'"
        )
        self.assertEqual(len(rows), 1)
        status, _, outbox = self.request("/admin/notifications", user="admin")
        self.assertEqual(status, 200)
        self.assertIn("Unconfigured mail", outbox)
        self.assertEqual(self.request("/admin/notifications", user="tech")[0], 403)

    def test_task_and_fault_escalations_queue_owner_before_admin(self):
        self.add_user("admin", "Admin")
        owner_id = self.add_user("tech", "IT Engineer")
        app.run("UPDATE users SET email='tech@example.test' WHERE id=?", (owner_id,))
        app.run("UPDATE users SET email='admin@example.test' WHERE username='admin'")
        due = str(app.dt.date.today() - app.dt.timedelta(days=4))
        task_id, _ = app.run(
            "INSERT INTO task(title,asset,every_days,next_due,owner,active) VALUES(?,?,?,?,?,'Yes')",
            ("Overdue maintenance", "LT-LATE", "30", due, "tech"),
        )
        fault_id, _ = app.run(
            "INSERT INTO fault_requests(requester_id,department,title,description,due_on,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?)",
            (owner_id, "IT", "Overdue fault", "Device not working", due, app.now_text(), app.now_text()),
        )
        with patch.dict(os.environ, {
            "ITOPS_SMTP_HOST": "", "ITOPS_SMTP_FROM": "",
            "ITOPS_NOTIFICATION_ADMIN": "",
        }):
            app.run_due_notifications()
        rows = app.q(
            "SELECT item_type,item_id,recipient FROM notification_outbox "
            "WHERE item_type LIKE '%-escalation-%' ORDER BY id"
        )
        self.assertEqual(
            [(row["item_type"], row["item_id"]) for row in rows],
            [
                ("task-escalation-owner", task_id), ("task-escalation-admin", task_id),
                ("fault-escalation-owner", fault_id), ("fault-escalation-admin", fault_id),
            ],
        )
        self.assertEqual(
            [row["recipient"] for row in rows],
            ["tech@example.test", "admin@example.test", "tech@example.test", "admin@example.test"],
        )

    def test_offsite_backup_checksum_and_restore_test_report(self):
        target = os.path.join(self.temp.name, "offsite")
        os.mkdir(target)
        with patch.dict(os.environ, {"ITOPS_BACKUP_TARGET": target}):
            archive_path = app.backup_database()
        copy = app.q("SELECT * FROM backup_copies WHERE backup_name=?", (os.path.basename(archive_path),))[0]
        self.assertEqual(copy["status"], "Copied")
        copied_path = os.path.join(target, os.path.basename(archive_path))
        self.assertEqual(app.sha256_file(copied_path), copy["checksum"])

        report_path, passed = app.restore_test()
        self.assertTrue(passed)
        with open(report_path, encoding="utf-8") as source:
            report = app.json.load(source)
        self.assertTrue(report["checks"]["table_counts"] == "passed")
        self.assertEqual(report["checks"]["database_integrity"], "ok")

        with patch("app.list_backups", return_value=[]):
            failed_report, passed = app.restore_test()
        self.assertFalse(passed)
        with open(failed_report, encoding="utf-8") as source:
            report = app.json.load(source)
        self.assertIn("No ZIP backup", report["errors"][0])

        missing_manifest = os.path.join(app.DATA, "backups", "itops-99999999T999999Z.zip")
        with zipfile.ZipFile(missing_manifest, "w") as archive:
            archive.writestr("itops.db", b"not a valid database")
        with patch("app.list_backups", return_value=[os.path.basename(missing_manifest)]):
            failed_report, passed = app.restore_test()
        self.assertFalse(passed)
        with open(failed_report, encoding="utf-8") as source:
            report = app.json.load(source)
        self.assertIn("manifest is missing", report["errors"][0])

        missing_target = os.path.join(self.temp.name, "missing-mount")
        with patch.dict(os.environ, {"ITOPS_BACKUP_TARGET": missing_target}):
            failed_copy = app.backup_database()
        failure = app.q(
            "SELECT status,error FROM backup_copies WHERE backup_name=?",
            (os.path.basename(failed_copy),),
        )[0]
        self.assertEqual(failure["status"], "Failed")
        self.assertIn("existing directory", failure["error"])


if __name__ == "__main__":
    unittest.main()
