import base64
import json
import os
import pickle
import tempfile
import unittest
from pathlib import Path

ADMIN_PASSWORD = "correct-horse-battery"
os.environ["ADMIN_PASSWORD"] = ADMIN_PASSWORD


class SecurityTestCase(unittest.TestCase):
    def setUp(self):
        self._cwd = os.getcwd()
        self._tmp = tempfile.TemporaryDirectory()
        os.chdir(self._tmp.name)
        import run  # noqa: F401  (imports create the app with security headers)
        from flask_webgoat import create_app

        self.app = create_app()
        self.app.after_request(run.add_security_headers)
        self.client = self.app.test_client()

    def tearDown(self):
        os.chdir(self._cwd)
        self._tmp.cleanup()

    def login_admin(self):
        res = self.client.post(
            "/login", data={"username": "admin", "password": ADMIN_PASSWORD}
        )
        self.assertEqual(res.status_code, 200)

    def test_login_rejects_sql_injection(self):
        res = self.client.post(
            "/login", data={"username": "admin' --", "password": "x"}
        )
        self.assertEqual(res.status_code, 400)
        res = self.client.post(
            "/login", data={"username": "x", "password": "' OR '1'='1"}
        )
        self.assertEqual(res.status_code, 400)

    def test_old_hardcoded_admin_password_rejected(self):
        res = self.client.post(
            "/login", data={"username": "admin", "password": "maximumentropy"}
        )
        self.assertEqual(res.status_code, 400)

    def test_passwords_are_hashed(self):
        from flask_webgoat import query_db

        stored = query_db("SELECT password FROM user WHERE username = 'admin'", (), True)
        self.assertNotEqual(stored[0], ADMIN_PASSWORD)

    def test_create_user_sql_injection_is_stored_literally(self):
        self.login_admin()
        evil = "eve', 'pw', 0); --"
        res = self.client.post(
            "/create_user",
            data={"username": evil, "password": "longenough", "access_level": "5"},
        )
        self.assertEqual(res.status_code, 200, res.get_json())
        from flask_webgoat import query_db

        rows = query_db("SELECT username, access_level FROM user WHERE id > 1")
        self.assertEqual(rows, [(evil, 5)])

    def test_create_user_requires_admin(self):
        res = self.client.post(
            "/create_user",
            data={"username": "u", "password": "longenough", "access_level": "0"},
        )
        self.assertEqual(res.status_code, 401)

    def test_open_redirect_blocked(self):
        for url in [
            "https://evil.example",
            "//evil.example",
            "/\\evil.example",
            "/\t/evil.example",
            "javascript:alert(1)",
        ]:
            res = self.client.get(
                "/login_and_redirect",
                query_string={"username": "x", "password": "y", "url": url},
            )
            self.assertEqual(res.status_code, 400, url)
        res = self.client.get(
            "/login_and_redirect",
            query_string={"username": "x", "password": "y", "url": "/search?query=a"},
        )
        self.assertEqual(res.status_code, 302)
        self.assertEqual(res.headers["Location"], "/search?query=a")

    def test_message_rejects_directory_traversal(self):
        self.login_admin()
        res = self.client.post(
            "/message", data={"filename": "../../pwned", "text": "x"}
        )
        self.assertEqual(res.status_code, 400)
        self.assertFalse(Path("pwned.txt").exists())
        res = self.client.post("/message", data={"filename": "note", "text": "hi"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(Path("data/1/note.txt").read_text(encoding="utf-8"), "hi")

    def test_grep_processes_no_command_injection(self):
        res = self.client.get("/grep_processes", query_string={"name": "python"})
        self.assertEqual(res.status_code, 401)
        self.login_admin()
        res = self.client.get(
            "/grep_processes", query_string={"name": "x; touch injected"}
        )
        self.assertEqual(res.status_code, 200)
        self.assertFalse(Path("injected").exists())

    def test_deserialization_does_not_unpickle(self):
        self.login_admin()

        class Exploit:
            def __reduce__(self):
                return (open, ("unpickled", "w"))

        payload = base64.urlsafe_b64encode(pickle.dumps(Exploit())).decode()
        res = self.client.post("/deserialized_descr", data={"pickled": payload})
        self.assertEqual(res.status_code, 400)
        self.assertFalse(Path("unpickled").exists())

        payload = base64.urlsafe_b64encode(json.dumps({"a": 1}).encode()).decode()
        res = self.client.post("/deserialized_descr", data={"pickled": payload})
        self.assertEqual(res.get_json(), {"success": True, "description": "{'a': 1}"})

    def test_search_escapes_html(self):
        res = self.client.get("/search", query_string={"query": "<script>x</script>"})
        self.assertIn(b"&lt;script&gt;", res.data)
        self.assertNotIn(b"<script>x", res.data)

    def test_security_headers(self):
        res = self.client.get("/status")
        self.assertNotIn("Access-Control-Allow-Origin", res.headers)
        self.assertNotIn("unsafe-inline", res.headers["Content-Security-Policy"])
        self.assertEqual(res.headers["X-Content-Type-Options"], "nosniff")


if __name__ == "__main__":
    unittest.main()
