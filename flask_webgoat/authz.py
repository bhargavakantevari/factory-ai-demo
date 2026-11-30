from functools import wraps

from flask import jsonify, session

ADMIN_ACCESS_LEVEL = 0


def require_access_level(max_level):
    """Allow the request only for a logged-in user whose access level is at
    most ``max_level`` (lower numbers are more privileged)."""

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user_info = session.get("user_info")
            if user_info is None:
                return jsonify({"error": "no user_info found in session"}), 401
            if user_info[2] > max_level:
                return (
                    jsonify(
                        {
                            "error": f"access level of {max_level} or lower is required for this action"
                        }
                    ),
                    403,
                )
            return view(*args, **kwargs)

        return wrapped

    return decorator
