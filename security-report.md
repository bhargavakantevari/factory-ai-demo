# Security Audit Report

- Repository: `flask-webgoat` (branch `master`, commit `25b11cd`)
- Date: 2026-12-07
- Scope: full project. All source, template, CI, and manifest files were reviewed:
  `flask_webgoat/{__init__,actions,auth,status,ui,users}.py`, `flask_webgoat/templates/*.html`,
  `run.py`, `requirements.txt`, `.github/workflows/main.yml`, `azure-pipelines.yml`, `README.md`.

> **Context:** the README describes this project as a *deliberately vulnerable* Flask application
> used for security training. The code vulnerabilities below are intentional, so this audit
> documents them with fixes but does not patch them, because patching would remove the training
> material. Only the dependency pins were changed. Apply the code fixes if this code is ever
> deployed anywhere reachable.

## Summary

| # | Severity | Finding | Location | Status |
|---|----------|---------|----------|--------|
| 1 | CRITICAL | 37 known vulnerabilities (21 unique advisories) in pinned dependencies | `requirements.txt` | **Fixed** |
| 2 | CRITICAL | OS command injection (unauthenticated RCE) | `flask_webgoat/actions.py:44` | Documented |
| 3 | CRITICAL | Insecure deserialization with `pickle.loads` (unauthenticated RCE) | `flask_webgoat/actions.py:61` | Documented |
| 4 | CRITICAL | SQL injection in login (authentication bypass, admin takeover) | `flask_webgoat/auth.py:18` | Documented |
| 5 | CRITICAL | Hardcoded Flask `secret_key` (session forgery) | `flask_webgoat/__init__.py:22` | Documented |
| 6 | HIGH | Hardcoded admin credentials stored in plaintext | `flask_webgoat/__init__.py:33-35` | Documented |
| 7 | HIGH | SQL injection in user creation | `flask_webgoat/users.py:38` | Documented |
| 8 | HIGH | Path traversal in file write | `flask_webgoat/actions.py:32-34` | Documented |
| 9 | MEDIUM | Open redirect on failed login | `flask_webgoat/auth.py:46` | Documented |
| 10 | MEDIUM | SQL statements, including passwords, logged to stdout | `flask_webgoat/__init__.py:13` | Documented |
| 11 | MEDIUM | Credentials accepted in GET query string | `flask_webgoat/auth.py:29-33` | Documented |
| 12 | LOW | Permissive CORS and weak CSP headers | `run.py:8-10` | Documented |

No `package.json` exists in this repository; it is a Python project, so `requirements.txt` was
audited as the dependency manifest. No XSS was found: Jinja2 autoescaping is active for the
`.html` templates, and a `<script>` payload sent to `/search` was returned escaped.

Findings 2, 3, 4, 8, 9, and 12 were confirmed locally with the Flask test client against the
upgraded dependency stack.

---

## 1. Vulnerable dependencies — Fixed

**Method:** `pip-audit` (PyPI/OSV advisory data) against `requirements.txt`.

**Before:** 37 vulnerability entries (21 unique advisories) across Flask, Jinja2, and Werkzeug.

| Package | Old | New | Advisories fixed (CVE) |
|---------|-----|-----|------------------------|
| Flask | 0.12.5 | **3.1.3** | CVE-2019-1010083 (DoS), CVE-2023-30861 (session data cached by proxies), CVE-2026-27205 (missing `Vary: Cookie`) |
| Jinja2 | 2.8 | **3.1.6** | CVE-2016-10745, CVE-2019-10906, CVE-2024-56326, CVE-2025-27516 (sandbox escapes), CVE-2020-28493 (ReDoS), CVE-2024-22195, CVE-2024-34064 (`xmlattr` attribute injection) |
| Werkzeug | 0.16.1 | **3.1.9** | CVE-2022-29361 (request smuggling), CVE-2023-23934 (nameless cookies), CVE-2023-25577 (multipart DoS), CVE-2023-46136 (multipart DoS), CVE-2024-34069 (debugger RCE), CVE-2024-49766, CVE-2025-66221, CVE-2026-21860, CVE-2026-27199, CVE-2026-102598 (`safe_join` on Windows) |
| MarkupSafe | 1.1.1 | **3.0.4** | none (required by Jinja2 3.x) |
| itsdangerous | 1.1.0 | **2.2.0** | none (required by Flask 3.x) |
| click | 7.1.2 | **8.5.1** | none (required by Flask 3.x) |
| blinker | — | **1.9.0** | new pin; required dependency of Flask 3.x |

**After:** `pip-audit -r requirements.txt` reports `No known vulnerabilities found`;
`pip check` reports `No broken requirements found`.

**Supply chain checks:**
- All pins are exact (`==`).
- The only new package, `blinker`, is an official Pallets project. Its 1.9.0 release was
  published 2024-11-08, well over 7 days ago. No typosquat concern.
- The most recent bumped release (click 8.5.1) was published 2026-11-06, more than 7 days ago.
- Pins are not hash-locked. Consider `pip-compile --generate-hashes` for integrity checking.

**Compatibility:** the app was installed on the new stack and exercised through `/status`,
`/login`, `/search`, and `/create_user`. All responded as before. No code changes were needed.

---

## 2. [P0] OS command injection in `/grep_processes` — CRITICAL (CWE-78, OWASP A03)

`flask_webgoat/actions.py:44-48`

```python
res = subprocess.run(["ps aux | grep " + name + " | awk '{print $11}'"], shell=True, ...)
```

The unauthenticated `name` query parameter is concatenated into a shell command. Example:
`/grep_processes?name=x;%20touch%20/tmp/pwn%20%23` runs `touch` on the server (confirmed).
Impact: full remote code execution as the app user.

**Fix:** never use `shell=True` with user input. Filter in Python instead:

```python
out = subprocess.run(["ps", "-eo", "comm"], capture_output=True, text=True).stdout
names = [line for line in out.splitlines() if name in line]
```

Also require authentication for this endpoint.

## 3. [P0] Insecure deserialization in `/deserialized_descr` — CRITICAL (CWE-502, OWASP A08)

`flask_webgoat/actions.py:58-61`

`pickle.loads` runs on a base64 blob from an unauthenticated form field. A crafted pickle whose
`__reduce__` returns `os.system` executes arbitrary commands (confirmed).

**Fix:** never unpickle untrusted data. Accept JSON (`json.loads`) and validate it against an
expected schema.

## 4. [P0] SQL injection in `/login` — CRITICAL (CWE-89, OWASP A03/A07)

`flask_webgoat/auth.py:18-22`

Username and password are interpolated with `%`. `username=admin' --` logs in as admin with any
password, and `password=' UNION SELECT 1,'x',0 --` creates a session with access level 0 (admin)
for a user that does not exist (both confirmed).

**Fix:** use parameters, as `login_and_redirect` already does:

```python
query = "SELECT id, username, access_level FROM user WHERE username = ? AND password = ?"
result = query_db(query, (username, password), True)
```

Better still, store password hashes (see finding 6) and compare them with
`werkzeug.security.check_password_hash`.

## 5. [P0] Hardcoded Flask `secret_key` — CRITICAL (CWE-798, OWASP A02/A07)

`flask_webgoat/__init__.py:22`

The session-signing key is a literal string in source control. Anyone with the repository can
sign their own session cookie with `user_info = (1, "admin", 0)` and gain admin access to every
authorization check (`/create_user`, `/message`) without logging in. The value is not
reproduced in this report.

**Fix:** load the key from the environment and fail closed:

```python
app.secret_key = os.environ["FLASK_SECRET_KEY"]  # e.g. generated with secrets.token_hex(32)
```

Rotate the key, because the current value is public.

## 6. [P1] Hardcoded admin credentials stored in plaintext — HIGH (CWE-798, CWE-256)

`flask_webgoat/__init__.py:33-35`

The admin account is created at startup with a fixed username and password in source code.
All passwords, including those created via `/create_user`, are stored in plaintext.

**Fix:** read the initial admin password from the environment (or generate one and print it
once), and store `werkzeug.security.generate_password_hash(password)` instead of the password.
Raise the minimum password length in `users.py:31` (currently 3 characters).

## 7. [P1] SQL injection in `/create_user` — HIGH (CWE-89, OWASP A03)

`flask_webgoat/users.py:38-44`

`username` and `password` are interpolated into an `INSERT`. This requires an admin session,
but admin sessions are trivially obtained through findings 4 and 5. An attacker can inject
additional values (for example, set any `access_level` or write arbitrary rows).

**Fix:**

```python
query = "INSERT INTO user (username, password, access_level) VALUES (?, ?, ?)"
query_db(query, (username, password_hash, int(access_level)), False, True)
```

Also, `"could not create user:" + err` (line 47) concatenates an exception to a string; use
a generic error message and log the details server-side.

## 8. [P1] Path traversal in `/message` — HIGH (CWE-22, OWASP A01)

`flask_webgoat/actions.py:32-34`

`filename` is joined into `data/<user_id>/<filename>.txt` without validation.
`filename=../../escaped` wrote `escaped.txt` outside the user's directory (confirmed). Any
session with access level ≤ 2 can create or overwrite `.txt` files anywhere the process can
write.

**Fix:** allow only a safe base name and verify the resolved path stays inside the user
directory:

```python
from werkzeug.utils import secure_filename
base = Path("data", str(user_id)).resolve()
path = (base / (secure_filename(filename_param) + ".txt")).resolve()
if not path.is_relative_to(base) or not secure_filename(filename_param):
    return jsonify({"error": "invalid filename"}), 400
```

Note also an inconsistency in the check at line 17: it permits level 2 while the error says
"access level < 2 is required".

## 9. [P2] Open redirect in `/login_and_redirect` — MEDIUM (CWE-601, OWASP A01)

`flask_webgoat/auth.py:44-46`

On a failed login the user is redirected to any `url` value, e.g.
`/login_and_redirect?username=a&password=b&url=https://evil.example` returns
`302 Location: https://evil.example` (confirmed). This enables phishing from a trusted domain.

**Fix:** only allow relative paths on the same site:

```python
from urllib.parse import urlparse
parsed = urlparse(url)
if parsed.scheme or parsed.netloc or not url.startswith("/") or url.startswith("//"):
    url = "/"
```

## 10. [P2] Sensitive data in logs — MEDIUM (CWE-532, OWASP A09)

`flask_webgoat/__init__.py:13`

`conn.set_trace_callback(print)` writes every SQL statement to stdout. During testing this
printed login attempts with cleartext passwords, e.g.
`SELECT ... WHERE username = 'admin' AND password = '...'`, and every `INSERT` from
`/create_user`.

**Fix:** remove the trace callback, or gate it behind a debug flag that is never enabled in
production and redact parameters.

## 11. [P2] Credentials in GET query string — MEDIUM (CWE-598)

`flask_webgoat/auth.py:29-33`

`/login_and_redirect` takes `username` and `password` from `request.args`. Query strings end up
in server and proxy access logs, browser history, and `Referer` headers.

**Fix:** make it a `POST` endpoint that reads `request.form`.

## 12. [P3] Permissive CORS and weak CSP — LOW (OWASP A05)

`run.py:8-10`

`Access-Control-Allow-Origin: *` is set on every response, and the CSP allows
`'unsafe-inline'` scripts. Because the wildcard is not combined with
`Access-Control-Allow-Credentials`, browsers do not send the session cookie on cross-origin
reads, so the direct impact is limited to unauthenticated endpoints. `'unsafe-inline'` removes
most of the CSP's XSS protection.

**Fix:** remove the wildcard or replace it with an explicit allow-list of trusted origins, and
drop `'unsafe-inline'` (use nonces or hashes if inline scripts are needed).

---

## Authentication and authorization review

- Sessions are Flask signed cookies. Their integrity rests entirely on `secret_key`, which is
  hardcoded (finding 5), so all role checks can be bypassed.
- `/grep_processes` and `/deserialized_descr` have no authentication at all, which makes their
  RCE issues (findings 2 and 3) reachable by anyone.
- Role checks use the `access_level` cached in the session at login. Changes to a user's
  level in the database do not take effect until the user logs in again, and there is no
  logout or session expiry.
- There is no rate limiting or lockout on `/login` or `/login_and_redirect`, so passwords can
  be brute-forced.
- There is no CSRF protection on the state-changing `POST` endpoints (`/create_user`,
  `/message`). Modern browsers' default `SameSite=Lax` cookie behavior mitigates this, but
  setting `SESSION_COOKIE_SAMESITE="Lax"` explicitly and adding CSRF tokens (e.g. Flask-WTF)
  is recommended.

## XSS review

`search.html` and `error.html` render user input with `{{ ... }}`. Flask enables Jinja2
autoescaping for `.html` templates, and none of the templates use `|safe` or `Markup`. A
request to `/search?query=<script>` returned `&lt;script&gt;`. No XSS found.

## Hardcoded secrets scan

| Item | Location | Result |
|------|----------|--------|
| Flask `secret_key` literal | `flask_webgoat/__init__.py:22` | **Hardcoded** (finding 5) |
| Admin username/password | `flask_webgoat/__init__.py:33-35` | **Hardcoded** (finding 6) |
| `FACTORY_API_KEY`, `GITHUB_TOKEN` | `.github/workflows/main.yml` | Read from GitHub secrets. OK |
| `SHIFTLEFT_*` tokens | `azure-pipelines.yml` | Read from the `shiftleft-token` variable group. OK |

No API keys, tokens, or private keys were found elsewhere in the repository.

## CI/CD notes (not vulnerabilities in the app)

- `.github/workflows/main.yml` installs the Droid CLI with `curl ... | sh` and
  `azure-pipelines.yml` downloads `sl-latest` and an LCOW release zip without checksum
  verification. A compromised download source would run code in CI with access to the job's
  secrets. Pin versions and verify checksums where the vendor publishes them.
- The GitHub workflow does not declare a `permissions:` block; add the minimum it needs
  (`contents: write`, `issues: write`, `pull-requests: write`).

## Validation performed

- `pip-audit -r requirements.txt` before (37 entries, 21 unique advisories) and after
  (no known vulnerabilities).
- `pip check` on a clean virtual environment built from the new `requirements.txt`: no broken
  requirements.
- Smoke test of `/status`, `/login`, `/search`, `/create_user`, and `/ping` with the Flask test
  client on the upgraded stack.
- Local proofs of concept for findings 2, 3, 4, 8, 9, and 12, run in a temporary directory that
  was removed afterwards.
