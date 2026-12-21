import base64
import contextlib
import importlib
import io
import os
import pickle
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from flask import render_template

from flask_webgoat import query_db


class DependencyCompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.previous_directory = os.getcwd()
        os.chdir(self.directory.name)
        self.addCleanup(self.directory.cleanup)
        self.addCleanup(os.chdir, self.previous_directory)
        self.output = contextlib.redirect_stdout(io.StringIO())
        self.output.__enter__()
        self.addCleanup(self.output.__exit__, None, None, None)
        # Importing run creates the database, so isolate even the real entry point.
        self.app = importlib.reload(importlib.import_module("run")).app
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
        self.assertEqual(response.json, {"success": True})

    def test_status_and_entry_point_headers(self):
        for path in ("/status", "/ping"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.json, {"success": True})
                self.assertIn("Content-Security-Policy", response.headers)

    def test_login_validation_and_session_round_trip(self):
        self.assertEqual(self.client.post("/login").status_code, 400)
        response = self.client.post(
            "/login", data={"username": "missing", "password": "not-a-password"}
        )
        self.assertEqual(response.status_code, 400)
        self.login()
        response = self.client.post(
            "/create_user",
            data={"username": "reader", "password": "test-password", "access_level": "3"},
        )
        self.assertEqual(response.json, {"success": True})
        self.assertEqual(
            query_db("SELECT access_level FROM user WHERE username = ?", ("reader",)),
            [(3,)],
        )

    def test_authorization_checks(self):
        for path in ("/create_user", "/message"):
            with self.subTest(path=path):
                self.assertIn("error", self.client.post(path).json)
        with self.client.session_transaction() as session:
            session["user_info"] = (2, "reader", 3)
        for path in ("/create_user", "/message"):
            with self.subTest(path=path):
                self.assertIn("error", self.client.post(path).json)

    def test_message_normal_filename(self):
        self.login()
        Path("data").mkdir()
        response = self.client.post(
            "/message", data={"filename": "note", "text": "hello"}
        )
        self.assertEqual(response.json, {"success": True})
        self.assertEqual(Path("data/1/note.txt").read_text(), "hello")

    def test_search_parameterization_and_html_escaping(self):
        self.assertEqual(self.client.get("/search").status_code, 200)
        for value in ("%", "'", "<script>alert(1)</script>"):
            with self.subTest(value=value):
                response = self.client.get("/search", query_string={"query": value})
                self.assertEqual(response.status_code, 200)
                self.assertNotIn(b"<script>", response.data)
        with self.app.app_context():
            for template, context in (
                ("error.html", {"message": "<script>alert(1)</script>"}),
                ("search.html", {
                    "query": "test", "num_results": 1,
                    "results": [("<script>alert(1)</script>", 3)],
                }),
            ):
                rendered = render_template(template, **context)
                self.assertNotIn("<script>", rendered)
                self.assertIn("&lt;script&gt;", rendered)

    def test_auxiliary_route_compatibility(self):
        self.assertEqual(self.client.get("/login_and_redirect").status_code, 400)
        username, password = query_db(
            "SELECT username, password FROM user WHERE id = ?", (1,), one=True
        )
        response = self.client.get("/login_and_redirect", query_string={
            "username": username, "password": password, "url": "/status",
        })
        self.assertEqual(response.json, {"success": True})
        with patch("flask_webgoat.actions.subprocess.run") as run:
            run.return_value = SimpleNamespace(stdout=b"python\n")
            response = self.client.get("/grep_processes", query_string={"name": "python"})
            self.assertEqual(response.json["names"], ["python", ""])
        response = self.client.post("/deserialized_descr", data={
            "pickled": base64.urlsafe_b64encode(pickle.dumps("training example")).decode(),
        })
        self.assertEqual(response.json, {
            "success": True, "description": "training example",
        })


if __name__ == "__main__":
    unittest.main()
