from urllib.parse import urlsplit

from flask import Blueprint, request, jsonify, session, redirect
from werkzeug.security import check_password_hash

from . import query_db

bp = Blueprint("auth", __name__)


def authenticate(username, password):
    query = "SELECT id, username, password, access_level FROM user WHERE username = ?"
    row = query_db(query, (username,), True)
    if row is None or not check_password_hash(row[2], password):
        return None
    return (row[0], row[1], row[3])


def start_session(user_info):
    session.clear()
    session["user_info"] = user_info


def is_safe_redirect_url(url):
    """Accept only same-origin relative paths such as ``/search?query=a``."""
    if any(ord(char) < 0x20 or char == "\\" for char in url):
        return False
    if not url.startswith("/") or url.startswith("//"):
        return False
    parts = urlsplit(url)
    return not parts.scheme and not parts.netloc


@bp.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")
    password = request.form.get("password")
    if username is None or password is None:
        return (
            jsonify({"error": "username and password parameter have to be provided"}),
            400,
        )

    user_info = authenticate(username, password)
    if user_info is None:
        return jsonify({"bad_login": True}), 400
    start_session(user_info)
    return jsonify({"success": True})


@bp.route("/login_and_redirect")
def login_and_redirect():
    username = request.args.get("username")
    password = request.args.get("password")
    url = request.args.get("url")
    if username is None or password is None or url is None:
        return (
            jsonify(
                {"error": "username, password, and url parameters have to be provided"}
            ),
            400,
        )

    user_info = authenticate(username, password)
    if user_info is None:
        if not is_safe_redirect_url(url):
            return jsonify({"error": "url must be a relative path on this site"}), 400
        return redirect(url)
    start_session(user_info)
    return jsonify({"success": True})
