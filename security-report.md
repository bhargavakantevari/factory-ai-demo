# Security Audit Report: flask-webgoat

- **Date:** 2026-12-15
- **Scope:** Full project, `master` branch (every tracked file reviewed)
- **Mode:** Connected (vulnerability data from the PyPI JSON API, which publishes OSV/GHSA advisories per release)
- **Context:** The README states this is a *deliberately vulnerable* training application. The application-code findings below are real and exploitable. They were documented with recommended fixes but **not** patched in code, because removing them would defeat the project's purpose. Only the dependency upgrades were applied.

## Summary

| Area | Result |
| --- | --- |
| `package.json` | Not present. This is a Python project; `requirements.txt` was audited instead. |
| Vulnerable dependencies | 4 of 6 pinned packages had known advisories (Flask, Jinja2, Werkzeug, plus outdated click/itsdangerous/MarkupSafe). **All upgraded** to releases with no known advisories. |
| Hardcoded secrets | 2 findings: Flask `secret_key` and the admin password. |
| Authentication / authorization | 5 findings: SQLi login bypass, session forgery, unauthenticated RCE endpoints, open redirect, no CSRF protection. |
| SQL injection | 2 findings (`auth.py`, `users.py`). |
| XSS | None exploitable. Jinja2 autoescaping is active for the `.html` templates (verified). |

| Severity | Count |
| --- | --- |
| CRITICAL (P0) | 5 |
| HIGH (P1) | 3 |
| MEDIUM (P2) | 3 |
| LOW (P3) | 2 |

## 1. Dependency vulnerabilities (fixed)

| Package | Old | New | Advisories fixed by the upgrade |
| --- | --- | --- | --- |
| Flask | 0.12.5 | **3.1.3** | CVE-2019-1010083 (DoS via JSON decoding), CVE-2023-30861 (session response cached for other clients), CVE-2026-27205 (missing `Vary: Cookie`) |
| Jinja2 | 2.8 | **3.1.6** | CVE-2016-10745, CVE-2019-10906, CVE-2024-56326, CVE-2025-27516 (sandbox escapes), CVE-2020-28493 (ReDoS), CVE-2024-22195, CVE-2024-34064 (`xmlattr` attribute injection) |
| Werkzeug | 0.16.1 | **3.1.9** | CVE-2022-29361 (request smuggling, disputed), CVE-2023-23934 (nameless cookies), CVE-2023-25577 (multipart DoS), CVE-2023-46136 (multipart DoS), CVE-2024-34069 (debugger RCE), CVE-2024-49766, CVE-2025-66221, CVE-2026-21860, CVE-2026-27199, CVE-2026-102598 (`safe_join` on Windows) |
| MarkupSafe | 1.1.1 | **3.0.4** | No advisories; required by Jinja2 3.x / Werkzeug 3.x |
| itsdangerous | 1.1.0 | **2.2.0** | No advisories; required by Flask 3.x |
| click | 7.1.2 | **8.1.8** | No advisories; required by Flask 3.x (8.1.8 kept instead of 8.5.x to preserve Python 3.9 support) |
| blinker | (new) | **1.9.0** | New transitive requirement of Flask 3.x, pinned explicitly |

Supply-chain checks on the new pins:

- Each target version reports **0 known vulnerabilities** on PyPI.
- All were published more than 7 days ago (newest: MarkupSafe 3.0.4 on 2026-10-02). No package is newly published.
- `blinker` is the only new package. It is the official Pallets dependency of Flask, not a typosquat.
- All dependencies remain pinned to exact versions.

**Verification:** installed the new `requirements.txt` in a clean virtualenv on Python 3.14. `pip check` reported no broken requirements. A smoke test through Flask's test client confirmed `/status`, `/login`, `/search`, and the session-protected `/create_user` still behave as before.

## 2. Findings (documented, not patched)

### [P0] [security] Remote code execution via shell injection in `/grep_processes`

`flask_webgoat/actions.py:44-48`. The unauthenticated `name` query parameter is concatenated into a command run with `shell=True`. A request such as `/grep_processes?name=x;id` runs arbitrary commands as the server user.
**Fix:** avoid the shell. Use `psutil` or `subprocess.run(["ps", "aux"])` and filter in Python. Also require authentication.

### [P0] [security] Remote code execution via `pickle.loads` in `/deserialized_descr`

`flask_webgoat/actions.py:58-61`. An unauthenticated POST parameter is base64-decoded and passed to `pickle.loads`. A crafted pickle (an object whose `__reduce__` returns `os.system`) executes code on load.
**Fix:** never unpickle untrusted data. Use `json.loads` with schema validation.

### [P0] [security] SQL injection in `/login` allows authentication bypass

`flask_webgoat/auth.py:18-22`. Username and password are formatted into the SQL string. Verified: `username=admin' --` with any password returns `{"success": true}` and creates an admin session (`access_level` 0).
**Fix:** use a parameterized query, as `/login_and_redirect` already does:
`query_db("SELECT ... WHERE username = ? AND password = ?", (username, password), True)`.

### [P0] [security] Hardcoded Flask `secret_key` allows session forgery

`flask_webgoat/__init__.py:22`. The session-signing key is committed to source. Anyone with repository access can sign a cookie with `user_info = (1, "admin", 0)` and gain admin rights on any deployment, bypassing `/create_user` and `/message` authorization.
**Fix:** load the key from the environment (`app.secret_key = os.environ["SECRET_KEY"]`), generate it with `secrets.token_hex(32)`, and rotate the exposed value.

### [P0] [security] Hardcoded admin credentials stored in plaintext

`flask_webgoat/__init__.py:33-35`. The admin account is seeded with a fixed password, which is stored and compared in plaintext. Anyone who reads the source can log in as admin.
**Fix:** take the initial admin password from configuration, and store a salted hash (`werkzeug.security.generate_password_hash` / `check_password_hash`).

### [P1] [security] SQL injection in `/create_user`

`flask_webgoat/users.py:38-44`. `username` and `password` are formatted into an `INSERT`. Exploiting it requires an admin session, but that is trivially obtained through the two P0 findings above. It allows arbitrary SQL against the user table.
**Fix:** `query_db("INSERT INTO user (username, password, access_level) VALUES (?, ?, ?)", (username, hashed_pw, int(access_level)), commit=True)`.

### [P1] [security] Path traversal arbitrary file write in `/message`

`flask_webgoat/actions.py:32-36`. `filename` is joined to `data/<id>/` without validation. `filename=../../flask_webgoat/templates/x` writes attacker-controlled content anywhere the process can write (with a `.txt` suffix). Any session with `access_level <= 2` can do this, including the default level of newly created users.
**Fix:** use `werkzeug.utils.secure_filename`, or resolve the path and reject it unless it is inside the user directory (`path.resolve().is_relative_to(user_dir_path.resolve())`).

### [P1] [security] Passwords and all SQL statements written to stdout

`flask_webgoat/__init__.py:13`. `conn.set_trace_callback(print)` logs every expanded SQL statement. Verified: login prints the submitted password in clear text, and so does user creation. Anyone with log access sees all credentials.
**Fix:** remove the trace callback, or use a logger that redacts parameters and runs only in development.

### [P2] [security] Open redirect in `/login_and_redirect`

`flask_webgoat/auth.py:44-46`. On a failed login, the user is redirected to the unvalidated `url` parameter. This enables phishing links that start at the trusted domain.
**Fix:** allow only relative paths or an allow-list of hosts (check that `urlparse(url).netloc` is empty).

### [P2] [security] No CSRF protection on state-changing POST endpoints

`/create_user` and `/message` rely only on the session cookie. A third-party page can submit a form on behalf of a logged-in admin to create accounts or write files.
**Fix:** add `Flask-WTF` `CSRFProtect`, and set `SESSION_COOKIE_SAMESITE="Lax"`, `SESSION_COOKIE_SECURE=True`, and `SESSION_COOKIE_HTTPONLY=True`.

### [P2] [security] No rate limiting on login endpoints

`/login` and `/login_and_redirect` accept unlimited attempts, and `/create_user` accepts 3-character passwords. Online brute force is practical.
**Fix:** add `Flask-Limiter` on the auth routes, and raise the minimum password length.

### [P3] [security] Wildcard CORS and weak CSP

`run.py:7-10`. `Access-Control-Allow-Origin: *` lets any origin read unauthenticated responses (browsers still block credentialed reads with a wildcard). The CSP allows `'unsafe-inline'` scripts, which removes its XSS protection.
**Fix:** restrict CORS to known origins, and drop `'unsafe-inline'`.

### [P3] [security] CI downloads tools without integrity checks

`.github/workflows/main.yml:16` pipes `https://app.factory.ai/cli` into `sh`. `azure-pipelines.yml` downloads `sl-latest` and a LinuxKit release zip without checksum verification. A compromised CDN would get code execution in CI with access to repository secrets.
**Fix:** pin versions and verify checksums or signatures before executing.

## 3. XSS review (no exploitable findings)

- `templates/search.html` renders `{{ query }}` and `{{ result }}`, and `templates/error.html` renders `{{ message }}`. Flask enables Jinja2 autoescaping for `.html` templates. Verified: `/search?query=<script>alert(1)</script>` returns `&lt;script&gt;...`.
- No `|safe`, `Markup()`, or `autoescape false` usage exists anywhere.
- JSON endpoints return `application/json` through `jsonify`.

## 4. Files reviewed

`run.py`, `requirements.txt`, `azure-pipelines.yml`, `.github/workflows/main.yml`, `README.md`, `flask_webgoat/__init__.py`, `flask_webgoat/actions.py`, `flask_webgoat/auth.py`, `flask_webgoat/users.py`, `flask_webgoat/ui.py`, `flask_webgoat/status.py`, `flask_webgoat/templates/base.html`, `flask_webgoat/templates/error.html`, `flask_webgoat/templates/search.html`. `LICENSE` contains no code.

## 5. Changes made

- `requirements.txt`: upgraded all dependencies to versions with no known advisories, and pinned `blinker`.
- `security-report.md`: this report.
