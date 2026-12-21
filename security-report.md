# Security Audit Report: flask-webgoat

- **Branch audited:** `master` (commit `25b11cd`), full repository
- **Scope:** every tracked file (`flask_webgoat/*.py`, templates, `run.py`, `requirements.txt`, `azure-pipelines.yml`, `.github/workflows/main.yml`, `README.md`)
- **Method:** manual source review (STRIDE / OWASP Top 10), `pip-audit` against the OSV/PyPI advisory data, a pattern scan for secrets, and isolated runtime checks of each code finding with the Flask test client

> **Context.** The README states this is a *deliberately vulnerable* training app. This audit
> fixed the dependency vulnerabilities, but did **not** remove the intentional code
> vulnerabilities, because they are the purpose of the project. Each one is listed below with
> the fix a production app would need. Run this app only in an isolated environment.

## 1. Dependency vulnerabilities (fixed)

There is no `package.json`. This is a Python project, so `requirements.txt` was audited instead.

**Before:** `pip-audit` found **37 advisory entries in 3 packages** (Flask, Jinja2, Werkzeug).

| Package | Old | New | Notable advisories fixed |
| --- | --- | --- | --- |
| Flask | 0.12.5 | **3.1.3** | CVE-2019-1010083 (JSON DoS), CVE-2023-30861 and CVE-2026-27205 (session cookie cached by proxies) |
| Werkzeug | 0.16.1 | **3.1.9** | CVE-2023-25577 and CVE-2023-46136 (multipart DoS), CVE-2023-23934 (cookie parsing), CVE-2024-34069 (debugger RCE), CVE-2022-29361, plus `safe_join` Windows issues (CVE-2024-49766, CVE-2025-66221, CVE-2026-21860, CVE-2026-27199, CVE-2026-102598) |
| Jinja2 | 2.8 | **3.1.6** | CVE-2016-10745, CVE-2019-10906, CVE-2024-56326, CVE-2025-27516 (sandbox escapes), CVE-2020-28493 (ReDoS), CVE-2024-22195 and CVE-2024-34064 (`xmlattr` XSS) |
| MarkupSafe | 1.1.1 | 3.0.4 | none (required by the new Jinja2/Werkzeug) |
| itsdangerous | 1.1.0 | 2.2.0 | none (required by Flask 3.1) |
| click | 7.1.2 | 8.1.8 | none (required by Flask 3.1; 8.1.x keeps Python 3.9 support) |
| blinker | — | 1.9.0 | new required dependency of Flask 3.1 (published 2024-11-08, Pallets project) |

**After:** `pip-audit -r requirements.txt` (full resolved graph) reports **No known vulnerabilities found**.
`pip check` reports no broken requirements. The new versions require **Python 3.9 or newer** (noted in the README).

## 2. Hardcoded secrets and credentials

| Sev | Finding | Location |
| --- | --- | --- |
| **CRITICAL** | Flask `secret_key` is a hardcoded literal. Anyone with the source can sign a session cookie with `user_info = [id, name, 0]` and act as an admin (access level 0). **Verified:** a forged cookie was accepted by `/create_user`. | `flask_webgoat/__init__.py:22` |
| **HIGH** | A default admin account with a plaintext password is seeded on every start. | `flask_webgoat/__init__.py:33-35` |
| INFO | No API keys or tokens in source. CI pipelines read credentials from secret stores (`secrets.FACTORY_API_KEY`, `secrets.GITHUB_TOKEN`, Azure variable group). | `.github/workflows/main.yml`, `azure-pipelines.yml` |

**Fix:** load the key from the environment (`app.secret_key = os.environ["SECRET_KEY"]`, generated with `secrets.token_hex(32)`), and create the admin from an environment-supplied password stored as a hash.

## 3. Authentication and authorization

| Sev | Finding | Location |
| --- | --- | --- |
| **CRITICAL** | Authentication bypass through SQL injection in `/login` (see §4). **Verified:** username `' OR 1=1 -- ` logs in as admin. | `auth.py:18-22` |
| **HIGH** | Passwords are stored and compared in plaintext. | `__init__.py:30-34`, `auth.py`, `users.py` |
| **HIGH** | All database statements, including login queries with passwords, are printed to stdout by `set_trace_callback(print)`. **Verified.** | `__init__.py:13` |
| **MEDIUM** | Open redirect: a failed login in `/login_and_redirect` redirects to any user-supplied `url`. **Verified** with an external URL. The route also takes credentials in the query string, so they end up in logs and browser history. | `auth.py:29-46` |
| **MEDIUM** | `/search` needs no login and returns every username and access level (`query=%`). **Verified.** | `ui.py:9-20` |
| **MEDIUM** | No CSRF protection on state-changing POST routes, and no rate limiting or lockout on login. | `auth.py`, `users.py`, `actions.py` |
| LOW | `Access-Control-Allow-Origin: *` on every response, and CSP allows `'unsafe-inline'`. Cookies are not sent cross-origin with `*`, so impact is limited. | `run.py:8-10` |
| OK | Role checks exist on `/create_user` (level 0) and `/message` (level ≤ 2); unauthenticated and low-privilege sessions are rejected (covered by tests). They are only as strong as the session secret above. | `users.py:12-18`, `actions.py:13-18` |

**Fix:** hash passwords (`werkzeug.security.generate_password_hash` / `check_password_hash`), remove the trace callback, allow only relative redirect targets, require login for `/search`, add CSRF tokens (e.g. Flask-WTF) and login rate limiting, and restrict CORS to known origins.

## 4. Injection (SQL, command, deserialization, path) and XSS

| Sev | Finding | Location |
| --- | --- | --- |
| **CRITICAL** | Remote code execution: unauthenticated `name` parameter is concatenated into a `shell=True` command in `/grep_processes`. **Verified** (execution mocked) that input reaches the shell string. | `actions.py:40-48` |
| **CRITICAL** | Insecure deserialization: unauthenticated `/deserialized_descr` calls `pickle.loads` on request data, which allows arbitrary code execution. **Verified** (sink mocked). | `actions.py:56-61` |
| **CRITICAL** | SQL injection in `/login` through `%`-formatted query. **Verified.** | `auth.py:18-22` |
| **HIGH** | SQL injection in `/create_user` (admin-only) through `%`-formatted `INSERT`. **Verified** input is interpolated with no bound parameters. Its error handler also crashes (`str + sqlite3.Error`). | `users.py:38-47` |
| **HIGH** | Path traversal: `filename` in `/message` is joined into a path unchecked, so `../../x` writes outside the user directory. **Verified** in a temporary sandbox. | `actions.py:27-36` |
| OK | `/search` and `/login_and_redirect` use parameterized queries. | `ui.py:17`, `auth.py:42` |
| OK (XSS) | No reflected or stored XSS found. Templates use `{{ }}` with Flask autoescaping; no `|safe` or `Markup`. **Verified** that `<script>` payloads render escaped in `search.html` and `error.html`. | `templates/` |

**Fix:** use `subprocess.run(["ps", "aux"])` and filter in Python (never `shell=True` with input); replace pickle with JSON; use `?` placeholders for every query; build file paths with `werkzeug.utils.secure_filename` and confirm the resolved path stays inside the user directory.

## 5. CI/CD and supply chain

| Sev | Finding | Location |
| --- | --- | --- |
| MEDIUM | `curl -fsSL https://app.factory.ai/cli \| sh` runs an unpinned, unverified installer in a job that holds `FACTORY_API_KEY`. | `.github/workflows/main.yml:16` |
| MEDIUM | Azure pipeline downloads `sl-latest` and an LCOW release zip and runs them without checksum checks; it uses `docker.io/shiftleft/scan-slim` with no digest pin. | `azure-pipelines.yml:17-33` |
| LOW | The workflow does not declare `permissions:`, so `GITHUB_TOKEN` gets repository defaults. It only needs `contents: write`, `issues: write`, `pull-requests: write`. | `.github/workflows/main.yml` |
| OK | All Python dependencies are pinned to exact versions; no typosquatted names; all packages come from the Pallets project. |  |

## 6. Changes made in this audit

1. `requirements.txt`: upgraded Flask, Werkzeug, Jinja2, MarkupSafe, itsdangerous, click; added blinker.
2. `README.md`: documented the Python 3.9+ requirement, the isolated-use warning, and how to run the tests.
3. `tests/test_compatibility.py`: 6 tests confirming the app still works on the new dependencies (status routes, login, session round trip, role checks, `/message`, parameterized search, template escaping, and the auxiliary routes with dangerous sinks mocked).

## 7. Verification

- `pip-audit` before: 37 advisory entries in 3 packages. After: no known vulnerabilities.
- `pip check`: no broken requirements.
- `python -m unittest discover -s tests -v`: 6 tests, all pass on Python 3.14 with the new versions.
- Each verified finding above was reproduced with the Flask test client in a temporary directory; shell and pickle sinks were mocked so no payload ran.

## 8. Remaining risk

The intentional code vulnerabilities in §2–§4 (RCE, deserialization, SQL injection, path traversal, open redirect, hardcoded secret, plaintext passwords) remain by design. Do not deploy this app with real data or network exposure.
