import base64
import binascii
import json
import re
import subprocess
from pathlib import Path

from flask import Blueprint, request, jsonify, session

from .authz import ADMIN_ACCESS_LEVEL, require_access_level

bp = Blueprint("actions", __name__)

DATA_DIR = Path("data")
FILENAME_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,64}")


@bp.route("/message", methods=["POST"])
@require_access_level(2)
def log_entry():
    user_info = session["user_info"]
    filename_param = request.form.get("filename")
    if filename_param is None:
        return jsonify({"error": "filename parameter is required"}), 400
    if not FILENAME_PATTERN.fullmatch(filename_param):
        return (
            jsonify(
                {"error": "filename may only contain letters, digits, '_' and '-'"}
            ),
            400,
        )
    text_param = request.form.get("text")
    if text_param is None:
        return jsonify({"error": "text parameter is required"}), 400

    user_dir_path = DATA_DIR / str(int(user_info[0]))
    user_dir_path.mkdir(parents=True, exist_ok=True)

    path = user_dir_path / (filename_param + ".txt")
    with path.open("w", encoding="utf-8") as open_file:
        open_file.write(text_param)
    return jsonify({"success": True})


@bp.route("/grep_processes")
@require_access_level(ADMIN_ACCESS_LEVEL)
def grep_processes():
    name = request.args.get("name")
    if not name:
        return jsonify({"error": "name parameter is required"}), 400
    res = subprocess.run(
        ["ps", "aux"], capture_output=True, text=True, check=False
    )
    if not res.stdout:
        return jsonify({"error": "no stdout returned"})
    names = []
    for line in res.stdout.splitlines()[1:]:
        if name in line:
            fields = line.split(None, 10)
            if len(fields) == 11:
                names.append(fields[10].split()[0])
    return jsonify({"success": True, "names": names})


@bp.route("/deserialized_descr", methods=["POST"])
@require_access_level(2)
def deserialized_descr():
    # The parameter keeps its historical name, but the payload is now
    # base64-encoded JSON: unpickling client data allows code execution.
    encoded = request.form.get("pickled")
    if encoded is None:
        return jsonify({"error": "pickled parameter is required"}), 400
    try:
        deserialized = json.loads(base64.urlsafe_b64decode(encoded))
    except (binascii.Error, ValueError):
        return jsonify({"error": "pickled must be base64-encoded JSON"}), 400
    return jsonify({"success": True, "description": str(deserialized)})
