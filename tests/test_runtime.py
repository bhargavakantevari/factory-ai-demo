import contextlib
import importlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from flask_webgoat import query_db


class RuntimeCompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        old_cwd = os.getcwd()
        os.chdir(self.directory.name)
        self.addCleanup(os.chdir, old_cwd)
        self.output = contextlib.redirect_stdout(io.StringIO())
        self.output.__enter__()
        self.addCleanup(self.output.__exit__, None, None, None)
        # The factory recreates a relative database; never run it in the checkout.
        import run

        self.app = importlib.reload(run).app
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def login(self):
        username, password = query_db(
            "SELECT username, password FROM user WHERE id = ?", (1,), one=True
        )
        response = self.client.post(
            "/login", data={"username": username, "password": password}
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"success": True})

    def test_health_routes_and_headers(self):
        for path in ("/status", "/ping"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.get_json(), {"success": True})
                self.assertIn("Content-Security-Policy", response.headers)

    def test_login_validation_and_session(self):
        self.assertEqual(self.client.post("/login").status_code, 400)
        self.assertEqual(
            self.client.post(
                "/login", data={"username": "missing", "password": "invalid"}
            ).status_code,
            400,
        )
        self.login()
        with self.client.session_transaction() as session:
            self.assertEqual(session["user_info"][0], 1)

    def test_create_user_and_existing_role_guards(self):
        self.assertIn("error", self.client.post("/create_user").get_json())
        self.login()
        response = self.client.post(
            "/create_user",
            data={"username": "compatibility-user", "password": "test-only", "access_level": 2},
        )
        self.assertEqual(response.get_json(), {"success": True})
        self.assertEqual(
            query_db(
                "SELECT access_level FROM user WHERE username = ?",
                ("compatibility-user",),
                one=True,
            ),
            (2,),
        )
        with self.client.session_transaction() as session:
            session["user_info"] = (2, "compatibility-user", 2)
        self.assertIn("error", self.client.post("/create_user").get_json())
        with self.client.session_transaction() as session:
            session["user_info"] = (2, "compatibility-user", 3)
        self.assertIn("error", self.client.post("/message").get_json())

    def test_search_parameterization_and_html_escaping(self):
        self.assertIn(b"please provide", self.client.get("/search").data)
        payload = '<script>alert("test")</script>'
        query_db(
            "INSERT INTO user (username, password, access_level) VALUES (?, ?, ?)",
            (payload, "test-only", 2),
            commit=True,
        )
        response = self.client.get("/search", query_string={"query": payload})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"<script>", response.data)
        self.assertIn(b"&lt;script&gt;", response.data)
        response = self.client.get(
            "/search", query_string={"query": "' OR 1=1 --"}
        )
        self.assertIn(b"Found 0 results", response.data)

    def test_message_normal_write(self):
        self.login()
        Path("data").mkdir()
        response = self.client.post(
            "/message", data={"filename": "compatibility", "text": "hello"}
        )
        self.assertEqual(response.get_json(), {"success": True})
        self.assertEqual(Path("data/1/compatibility.txt").read_text(), "hello")

    def test_process_response_without_running_commands(self):
        with patch("flask_webgoat.actions.subprocess.run") as run_process:
            run_process.return_value.stdout = b"python\n"
            response = self.client.get("/grep_processes", query_string={"name": "python"})
        self.assertEqual(response.get_json()["names"], ["python", ""])

    def test_benign_description(self):
        response = self.client.post("/deserialized_descr", data={"pickled": "Ti4="})
        self.assertEqual(response.get_json(), {"success": True, "description": "None"})

    def test_redirect_login_contract(self):
        response = self.client.get(
            "/login_and_redirect",
            query_string={"username": "missing", "password": "invalid", "url": "/status"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/status")


if __name__ == "__main__":
    unittest.main()
