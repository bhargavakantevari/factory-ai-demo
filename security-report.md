# Security Audit Report: flask-webgoat

**Scope:** all application code (`flask_webgoat/`, `run.py`), templates, `requirements.txt`, and CI configuration (`azure-pipelines.yml`, `.github/workflows/main.yml`).

**Note on the project:** flask-webgoat started as a *deliberately vulnerable* training app. This audit treats it like a production service. Every finding below has been fixed in this change set. If the project should stay a training target, do not merge the code fixes. The dependency updates are still worth taking.

## Summary

| # | Finding | Severity | Location | Status |
|---|---------|----------|----------|--------|
| 1 | Vulnerable dependencies (37 advisories in Flask, Jinja2, Werkzeug) | High | `requirements.txt` | Fixed |
| 2 | Hardcoded Flask `secret_key` (lets anyone forge admin sessions) | Critical | `flask_webgoat/__init__.py` | Fixed |
| 3 | Hardcoded admin credentials stored in plaintext | High | `flask_webgoat/__init__.py` | Fixed |
| 4 | SQL injection in login (authentication bypass) | Critical | `flask_webgoat/auth.py` `/login` | Fixed |
| 5 | SQL injection in user creation | High | `flask_webgoat/users.py` `/create_user` | Fixed |
| 6 | OS command injection (remote code execution) | Critical | `flask_webgoat/actions.py` `/grep_processes` | Fixed |
| 7 | Insecure deserialization with `pickle` (remote code execution) | Critical | `flask_webgoat/actions.py` `/deserialized_descr` | Fixed |
| 8 | Directory traversal / arbitrary file write | High | `flask_webgoat/actions.py` `/message` | Fixed |
| 9 | Missing authentication on sensitive endpoints | High | `/grep_processes`, `/deserialized_descr` | Fixed |
| 10 | Open redirect | Medium | `flask_webgoat/auth.py` `/login_and_redirect` | Fixed |
| 11 | SQL queries, including credentials, printed to stdout | Medium | `flask_webgoat/__init__.py` `query_db` | Fixed |
| 12 | CORS `Access-Control-Allow-Origin: *` and weak CSP (`'unsafe-inline'`) | Medium | `run.py` | Fixed |
| 13 | Weak password policy (3 characters) and unvalidated `access_level` | Low | `flask_webgoat/users.py` | Fixed |
| 14 | Session cookie hardening and session fixation | Low | `flask_webgoat/__init__.py`, `auth.py` | Fixed |
| 15 | Error handlers crash (`str + Exception` raises `TypeError`) | Low | `users.py`, `ui.py` | Fixed |
| 16 | Credentials sent in GET query string | Low | `/login_and_redirect` | Open (needs API change) |
| 17 | No CSRF protection or login rate limiting | Low | all POST endpoints | Open (design change) |
| 18 | CI supply chain: unpinned downloads run without verification | Low | `azure-pipelines.yml`, `.github/workflows/main.yml` | Open (recommendation) |

XSS: no exploitable XSS was found. Jinja2 autoescaping is on for the `.html` templates, and the reflected `query` value on `/search` is escaped. This was verified with a `<script>` payload, which is rendered as `&lt;script&gt;`. The Jinja2 upgrade also removes the `xmlattr` HTML attribute injection advisories (CVE-2024-22195, CVE-2024-34064).

---

## 1. Dependency vulnerabilities

The project has no `package.json`. It is a Python project, so `requirements.txt` was audited with `pip-audit` against the PyPI/OSV advisory database.

**Before:** 37 advisory matches (18 unique) in 3 packages.

| Package | Old | New | Advisories fixed |
|---------|-----|-----|------------------|
| Flask | 0.12.5 | **3.1.3** | CVE-2019-1010083 (DoS), CVE-2023-30861 (session cookie cached by proxies), CVE-2026-27205 (missing `Vary: Cookie`) |
| Jinja2 | 2.8 | **3.1.6** | CVE-2016-10745, CVE-2019-10906, CVE-2024-56326, CVE-2025-27516 (sandbox escapes); CVE-2020-28493 (ReDoS); CVE-2024-22195, CVE-2024-34064 (`xmlattr` attribute injection) |
| Werkzeug | 0.16.1 | **3.1.9** | CVE-2022-29361 (request smuggling), CVE-2023-23934 (nameless cookies), CVE-2023-25577 (multipart DoS), CVE-2023-46136 (multipart DoS), CVE-2024-34069 (debugger RCE), CVE-2024-49766, CVE-2025-66221, CVE-2026-21860, CVE-2026-27199, CVE-2026-102598 (`safe_join` path issues) |
| MarkupSafe | 1.1.1 | 3.0.4 | none (required by Jinja2 3.x) |
| itsdangerous | 1.1.0 | 2.2.0 | none (required by Flask 3.x) |
| click | 7.1.2 | 8.5.1 | none (required by Flask 3.x) |
| blinker | n/a | 1.9.0 | new dependency of Flask 3.x |

**After:** `pip-audit -r requirements.txt` reports `No known vulnerabilities found`, both for the pinned set and with transitive resolution. `pip check` reports no broken requirements.

## 2. Hardcoded secret key (Critical)

`app.secret_key` was a string literal committed to the repository. Flask stores the session, including `user_info` with the access level, in a cookie signed with this key. Anyone with the source could sign a cookie with `access_level = 0` and become admin without logging in.

**Fix:** the key is read from `FLASK_SECRET_KEY`. If the variable is unset, a random 256-bit key is generated per process with `secrets.token_hex(32)`. Set `FLASK_SECRET_KEY` in production so sessions survive restarts and are shared across workers.

**Action required:** the old key is in git history. Treat it as compromised and never reuse it.

## 3. Hardcoded admin credentials and plaintext passwords (High)

The admin account was seeded with the password `maximumentropy`, and all passwords were stored in plaintext.

**Fix:** the admin password comes from `ADMIN_PASSWORD`. If it is unset, a random password is generated and printed once at startup. All passwords are now stored with `werkzeug.security.generate_password_hash` and checked with `check_password_hash`. `username` is now `UNIQUE`.

No other secrets or API keys were found. The CI files reference secrets only through secret stores (`$(SHIFTLEFT_*)`, `${{ secrets.* }}`). `bandit` and a manual search for secret, password, token, and key patterns were used.

## 4–5. SQL injection (Critical / High)

- `/login` built `... WHERE username = '%s' AND password = '%s'` with string formatting. `username=admin' --` logged in as admin with any password.
- `/create_user` built an `INSERT` the same way.

**Fix:** both queries use bound parameters (`?`). Login now looks the user up by username and verifies the hash. Tests confirm that `admin' --` and `' OR '1'='1` are rejected, and that an injection payload used as a username is stored literally. All other queries (`/search`, `/login_and_redirect`) were already parameterized.

## 6. Command injection / RCE (Critical)

`/grep_processes` ran `"ps aux | grep " + name + ...` with `shell=True` and no authentication, so `name=x; <any command>` ran arbitrary commands.

**Fix:** the endpoint runs `["ps", "aux"]` without a shell and filters the output in Python. It also requires an admin session. The remaining `bandit` notes (B404, B603, B607) are low severity and refer to this fixed argument list, which contains no user input.

## 7. Insecure deserialization (Critical)

`/deserialized_descr` called `pickle.loads` on base64 data from the client, which allows arbitrary code execution. It also had no authentication.

**Fix:** the payload is parsed as base64-encoded **JSON**. Malformed input returns `400`. The endpoint requires a logged-in user. The form field keeps its name `pickled`, but clients must now send JSON instead of a pickle. A test confirms that a malicious pickle payload is rejected and does not run.

## 8. Directory traversal (High)

`/message` wrote to `"data/" + user_id + "/" + filename + ".txt"` with an unchecked `filename`, so `../../anything` wrote files outside the data directory.

**Fix:** `filename` must match `[A-Za-z0-9_-]{1,64}`. The path is built with `pathlib`, and the per-user directory is created with `parents=True` (the old code crashed if `data/` did not exist).

## 9. Authentication and authorization review (High)

Findings:
- Authorization checks were copied by hand into each view, and two sensitive endpoints (`/grep_processes`, `/deserialized_descr`) had none.
- Denied requests returned HTTP 200 with an error body.
- The session trust model depended on the leaked secret key (finding 2).

**Fix:** a new `flask_webgoat/authz.py` provides a `require_access_level(max_level)` decorator. It returns `401` with no session and `403` when the access level is too low. Lower levels are more privileged, and `0` is admin.

| Endpoint | Requirement |
|----------|-------------|
| `POST /create_user` | admin (level 0) |
| `GET /grep_processes` | admin (level 0) |
| `POST /message` | level ≤ 2 |
| `POST /deserialized_descr` | level ≤ 2 |
| `/login`, `/login_and_redirect`, `/search`, `/status`, `/ping` | public |

Login now clears the old session before storing the new identity, which prevents session fixation.

## 10. Open redirect (Medium)

`/login_and_redirect` redirected to any `url` parameter.

**Fix:** only same-site relative paths are accepted. They must start with a single `/` and contain no scheme, host, backslash, or control characters. Absolute URLs, `//host`, `/\host`, `/\t/host`, and `javascript:` return `400`.

## 11. Sensitive data exposure in logs (Medium)

`conn.set_trace_callback(print)` printed every SQL statement, including plaintext passwords from the injectable login query, to stdout.

**Fix:** the trace callback was removed.

## 12. Security misconfiguration (Medium)

`run.py` sent `Access-Control-Allow-Origin: *` and `script-src 'self' 'unsafe-inline'`.

**Fix:** the CORS header was removed, so the browser default same-origin policy applies. New headers:
`Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.

## 13–15. Other fixes (Low)

- The minimum password length was raised from 3 to 8. The response code changed from `402` to `400`.
- `access_level` must be a non-negative integer. A bad value used to cause an unhandled `ValueError` (HTTP 500).
- Session cookies are `HttpOnly` and `SameSite=Lax`. They are also `Secure` when `SESSION_COOKIE_SECURE=1`. This is opt-in so local HTTP development keeps working; enable it behind HTTPS.
- The error paths in `users.py` and `ui.py` concatenated an exception to a string, which raised `TypeError`. They now use `str(err)`.

## Open items and recommendations

16. **Credentials in the URL:** `/login_and_redirect` takes the username and password as GET parameters, so they end up in server logs, proxy logs, and browser history. Move it to POST.
17. **CSRF and brute force:** add CSRF tokens (for example Flask-WTF) for any browser-facing form posts, and rate-limit `/login` (for example Flask-Limiter).
18. **CI supply chain:** `azure-pipelines.yml` downloads and runs `sl-latest` and a LinuxKit release without checksum verification, and `.github/workflows/main.yml` pipes `curl … | sh`. Pin versions and verify hashes. Pin `actions/checkout` to a commit SHA.
19. **Dependency hygiene:** consider `pip-compile --generate-hashes` and a scheduled `pip-audit` step in CI.

## Verification

- `pip-audit -r requirements.txt` found 37 advisory matches before the update and `No known vulnerabilities found` after it.
- `bandit -r flask_webgoat run.py` found 1 High (B602 `shell=True`), 3 Medium (pickle, 2× SQL string building), and 3 Low before. After, it finds only 3 Low informational notes on the fixed `ps` call.
- New regression tests in `tests/test_security.py` cover findings 3–12 and XSS escaping. `python -m unittest discover -s tests -v` ran 11 tests, all passing.
- A manual smoke test of `flask run` with Flask 3.1.3 showed the following: SQLi login was rejected, admin login and `/grep_processes` worked, an external redirect returned 400, `<script>` was escaped on `/search`, no SQL was logged, and the new security headers and cookie flags were present.
