import sqlite3

from flask import Blueprint, jsonify, request
from werkzeug.security import generate_password_hash

from . import query_db
from .authz import ADMIN_ACCESS_LEVEL, require_access_level

bp = Blueprint("users", __name__)

MIN_PASSWORD_LENGTH = 8


@bp.route("/create_user", methods=["POST"])
@require_access_level(ADMIN_ACCESS_LEVEL)
def create_user():
    username = request.form.get("username")
    password = request.form.get("password")
    access_level = request.form.get("access_level")
    if username is None or password is None or access_level is None:
        return (
            jsonify(
                {
                    "error": "username, password and access_level parameters have to be provided"
                }
            ),
            400,
        )
    if len(password) < MIN_PASSWORD_LENGTH:
        return (
            jsonify(
                {
                    "error": f"the password needs to be at least {MIN_PASSWORD_LENGTH} characters long"
                }
            ),
            400,
        )
    try:
        access_level = int(access_level)
    except ValueError:
        return jsonify({"error": "access_level must be an integer"}), 400
    if access_level < ADMIN_ACCESS_LEVEL:
        return jsonify({"error": "access_level must not be negative"}), 400

    query = "INSERT INTO user (username, password, access_level) VALUES (?, ?, ?)"

    try:
        query_db(
            query,
            (username, generate_password_hash(password), access_level),
            False,
            True,
        )
        return jsonify({"success": True})
    except sqlite3.Error as err:
        return jsonify({"error": "could not create user: " + str(err)}), 400
