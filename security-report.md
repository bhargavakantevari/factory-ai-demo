# Security audit

## Outcome and scope

- Audit date: 2026-12-28.
- Target: current `master` checkout, baseline commit `25b11cd`.
- **Not production-safe.** This repository explicitly describes itself as a
  deliberately vulnerable training application. Its application vulnerabilities
  remain open. Only dependency remediation, compatibility tests, and documentation
  changes were implemented; the training exercises were not silently removed.
- There is **no `package.json` or npm lockfile**. Python dependencies are declared
  in `requirements.txt`; these were audited instead.
- Read all six application Python files, `run.py`, all three HTML templates,
  `requirements.txt`, `README.md`, both CI definitions, and the license header.
  No project instruction file or threat-model file was found in the enumerated tree.
- Method: source-to-sink review, STRIDE/OWASP categories, tracked-file secret
  inspection, PyPI-backed `pip-audit` 2.10.1, Flask test-client checks, and
  disposable-storage reproductions. Connected mode was enabled.
- The multi-agent deep-review pipeline was unavailable because this session
  exposes no `Task` tool. This is a direct audit, not an independent multi-model
  jury review. No findings, credentials, or repository source were uploaded.
  Package names and versions were sent to dependency services for auditing.

## Implemented fixes

### DEP-01 — HIGH / [P1] [security] Replace vulnerable dependency versions

**Location:** original `requirements.txt:1-6`. **OWASP:** A06.

The original pins produced **37 advisory records in three packages**, representing
**20 unique CVEs** after duplicate records were collapsed by CVE. Updated the
complete Linux runtime dependency set to exact versions:

| Package | Before | After | Result |
| --- | --- | --- | --- |
| Flask | 0.12.5 | 3.1.3 | Addresses 3 unique reported CVEs |
| Jinja2 | 2.8 | 3.1.6 | Addresses 7 unique reported CVEs |
| Werkzeug | 0.16.1 | 3.1.9 | Addresses 10 unique reported CVEs |
| click | 7.1.2 | 8.1.8 | Compatible support dependency; no advisory returned before or after |
| itsdangerous | 1.1.0 | 2.2.0 | Compatible support dependency; no advisory returned before or after |
| MarkupSafe | 1.1.1 | 3.0.4 | Compatible support dependency; no advisory returned before or after |
| blinker | Not declared | 1.9.0 | Newly required by modern Flask, explicitly pinned |

The final resolver-backed audit returned **“No known vulnerabilities found”**
for all seven resolved packages. This is an advisory-database result at audit time,
not a guarantee that the packages or application are vulnerability-free.

The selected stack requires **Python 3.9 or newer** by package metadata.
Compatibility was exercised on Python **3.14.4**, not every supported interpreter
or operating system. Click 8.1.8 avoids needlessly raising the Python floor beyond
Flask's requirement. Python 3.9 is no longer a recommended deployment target;
use a supported Python release. Windows-only dependency resolution was not audited.

Blinker 1.9.0's PyPI wheel was published on 2024-11-08, outside the seven-day
new-package warning window. Its metadata identifies the Pallets ecosystem and
declares no runtime dependencies. Download counts were unavailable (`-1`);
maintainer-transfer history was not available from the version metadata and was
not verified. No suspicious lookalike package names or npm lifecycle scripts
were present in the project. Distribution source/build-script audits were not
performed. Pins have no committed artifact hashes.

Other implemented changes:

- Added eight standard-library `unittest` compatibility tests in
  `tests/test_runtime.py`; no tests previously existed in the checkout.
- Documented the Python requirement, test command, isolation warning, and
  remaining risks in `README.md`.
- Kept application behavior and CI configuration unchanged.

### Complete original advisory inventory

These are package-version matches, **not claims that every advisory is
exploitable through this application**. For example, no untrusted Jinja template
execution or `xmlattr` filter use was found, debug mode is not enabled in source,
and several Werkzeug issues require Windows. CVE-2022-29361 is disputed by the
vendor and concerns unsupported development-server configurations.

| Package | Advisory | Scanner-reported fixed releases |
| --- | --- | --- |
| Flask | [CVE-2019-1010083](https://nvd.nist.gov/vuln/detail/CVE-2019-1010083) | 1.0 |
| Flask | [CVE-2023-30861](https://nvd.nist.gov/vuln/detail/CVE-2023-30861) | 2.2.5, 2.3.2 |
| Flask | [CVE-2026-27205](https://nvd.nist.gov/vuln/detail/CVE-2026-27205) | 3.1.3 |
| Jinja2 | [CVE-2016-10745](https://nvd.nist.gov/vuln/detail/CVE-2016-10745) | 2.8.1 |
| Jinja2 | [CVE-2019-10906](https://nvd.nist.gov/vuln/detail/CVE-2019-10906) | 2.10.1 |
| Jinja2 | [CVE-2020-28493](https://nvd.nist.gov/vuln/detail/CVE-2020-28493) | 2.11.3 |
| Jinja2 | [CVE-2024-22195](https://nvd.nist.gov/vuln/detail/CVE-2024-22195) | 3.1.3 |
| Jinja2 | [CVE-2024-34064](https://nvd.nist.gov/vuln/detail/CVE-2024-34064) | 3.1.4 |
| Jinja2 | [CVE-2024-56326](https://nvd.nist.gov/vuln/detail/CVE-2024-56326) | 3.1.5 |
| Jinja2 | [CVE-2025-27516](https://nvd.nist.gov/vuln/detail/CVE-2025-27516) | 3.1.6 |
| Werkzeug | [CVE-2022-29361](https://nvd.nist.gov/vuln/detail/CVE-2022-29361) | 2.1.1 |
| Werkzeug | [CVE-2023-23934](https://nvd.nist.gov/vuln/detail/CVE-2023-23934) | 2.2.3 |
| Werkzeug | [CVE-2023-25577](https://nvd.nist.gov/vuln/detail/CVE-2023-25577) | 2.2.3 |
| Werkzeug | [CVE-2023-46136](https://nvd.nist.gov/vuln/detail/CVE-2023-46136) | 2.3.8, 3.0.1 |
| Werkzeug | [CVE-2024-34069](https://nvd.nist.gov/vuln/detail/CVE-2024-34069) | 3.0.3 |
| Werkzeug | [CVE-2024-49766](https://nvd.nist.gov/vuln/detail/CVE-2024-49766) | 3.0.6 |
| Werkzeug | [CVE-2025-66221](https://nvd.nist.gov/vuln/detail/CVE-2025-66221) | 3.1.4 |
| Werkzeug | [CVE-2026-21860](https://nvd.nist.gov/vuln/detail/CVE-2026-21860) | 3.1.5 |
| Werkzeug | [CVE-2026-27199](https://nvd.nist.gov/vuln/detail/CVE-2026-27199) | 3.1.6 |
| Werkzeug | [CVE-2026-102598](https://nvd.nist.gov/vuln/detail/CVE-2026-102598) | 3.1.9 |

## Open application findings

All locations below refer to the unchanged application source. Severity assumes
the app is reachable by an untrusted client. These are intentional-training or
associated implementation risks, not remediated findings.

### APP-01 — CRITICAL / [P0] [security] Remove shell interpretation of request input

**Location:** `flask_webgoat/actions.py:40-48`. **OWASP:** A03; CWE-78.

Anonymous `GET /grep_processes` passes `name` directly into a shell pipeline with
`shell=True`. Shell metacharacters become commands under the server account.
No authentication middleware protects the blueprint. Confirmed request-to-shell
dataflow using a mocked subprocess; no injected command was executed.
**Recommended fix:** remove the public process-list endpoint or authorize it and
filter process data in Python using fixed subprocess arguments, no shell, bounded
output, and a timeout.

### APP-02 — CRITICAL / [P0] [security] Replace untrusted pickle deserialization

**Location:** `flask_webgoat/actions.py:56-62`. **OWASP:** A08; CWE-502.

Anonymous `POST /deserialized_descr` base64-decodes a caller-controlled form field
and passes the bytes to `pickle.loads`. Pickle can execute code while loading;
base64 is not a safety boundary. Confirmed input reaches `pickle.loads` using a
mock, and separately tested a benign serialized value. No executable pickle was
constructed or run. **Recommended fix:** accept a size-bounded JSON schema instead
and remove support for untrusted pickle.

### APP-03 — CRITICAL / [P0] [security] Remove the seeded administrator credential

**Location:** `flask_webgoat/__init__.py:24-35`. **OWASP:** A05/A07; CWE-798.

Every factory invocation recreates the database and inserts the same
source-embedded administrator password. Anyone with the repository can use it to
log in with access level zero. Credential values are intentionally not repeated
here. **Recommended fix:** use an explicit one-time bootstrap process with an
operator-provided credential, store only a password hash, and rotate any reused
credential. Do not delete/reseed the live database during app startup.

### APP-04 — HIGH / [P1] [security] Externalize and rotate the session signing secret

**Location:** `flask_webgoat/__init__.py:22`. **OWASP:** A02/A07; CWE-321.

The factory assigns a fixed source-embedded session secret. Flask's client-side
session integrity depends on keeping that value secret, while privileged routes
trust identity and role values stored in that session. Source disclosure therefore
compromises this trust boundary. No session forgery or cryptographic attack was
attempted. **Recommended fix:** load a deployment-specific secret from a secret
manager or environment, fail closed if absent, rotate the old secret, invalidate
old sessions, and retrieve current authorization state server-side.

### APP-05 — CRITICAL / [P0] [security] Parameterize the login query

**Location:** `flask_webgoat/auth.py:17-25`. **OWASP:** A03/A07; CWE-89.

Anonymous form fields are interpolated into SQL in `POST /login`. Altering the
predicate permits authentication without a valid password and populates the
administrator session. A disposable-database check confirmed this bypass.
**Recommended fix:** bind username parameters and verify the stored password hash
with the framework's password-verification API.

### APP-06 — HIGH / [P1] [security] Bind all user-creation SQL parameters

**Location:** `flask_webgoat/users.py:37-44`. **OWASP:** A03; CWE-89.

`POST /create_user` checks for role zero, then interpolates caller-controlled
username and password into an `INSERT`. The integer cast on `access_level` does
not protect the other fields. An authorized caller can alter the SQL statement
or derive database values within an expression; SQLite's single-statement
execution restriction does not prevent expression injection. Confirmed by
source tracing; no destructive SQL was executed. **Recommended fix:** bind all
three values and validate role and username constraints.

### APP-07 — HIGH / [P1] [security] Confine message writes to the user's directory

**Location:** `flask_webgoat/actions.py:11-36`. **OWASP:** A01; CWE-22.

Authenticated roles zero through two can place `..` path segments in `filename`.
Concatenation and the `.txt` suffix do not confine the path. The server can
overwrite writable `.txt` files outside the user directory. A check with an
existing `data` parent confirmed a write outside that directory, entirely within
disposable storage. **Recommended fix:** use server-generated filenames, verify
resolved paths stay under a private per-user root, and prevent symlink escapes.

### APP-08 — HIGH / [P1] [security] Replace plaintext password storage

**Location:** `flask_webgoat/__init__.py:29-35`, `flask_webgoat/users.py:31-44`,
`flask_webgoat/auth.py:18-22,42-43`. **OWASP:** A02/A07; CWE-256.

Seeded and newly created passwords are stored directly in SQLite and compared
as plaintext. Database or backup access exposes reusable credentials. User
creation accepts passwords as short as three characters, and neither login
handler has application-level attempt throttling, making weak accounts practical
online targets if no external control exists. **Recommended fix:** use established
password-hashing and verification APIs, migrate/reset existing passwords, require
an appropriate password policy, and throttle both authentication entry points.

### APP-09 — HIGH / [P1] [security] Stop logging credential-bearing SQL

**Location:** `flask_webgoat/__init__.py:10-14`. **OWASP:** A09/A02; CWE-532.

Every query installs `conn.set_trace_callback(print)`. SQLite traces expanded
statements, including login passwords and inserted credentials even when values
are parameter-bound. Anyone with access to process output or centralized logs can
recover them. **Recommended fix:** remove raw SQL tracing and emit structured
authentication events without credentials or session contents. Restrict and
review retention of existing logs.

### APP-10 — MEDIUM / [P2] [security] Stop accepting credentials in GET URLs

**Location:** `flask_webgoat/auth.py:29-47`. **OWASP:** A07; CWE-598/CWE-352.

`GET /login_and_redirect` receives passwords in the query string and changes
the session on a successful login. URLs can enter access/proxy logs and browser
history; a cross-site top-level navigation can also initiate a login without a
CSRF token. **Recommended fix:** authenticate using POST bodies, enforce CSRF
protection on browser session changes, and redact historical credential URLs.
Other session-authenticated POST routes also lack explicit CSRF checks, although
cross-site POST exploitability depends on browser SameSite behavior and deployment
settings; no browser-based CSRF exploit was claimed or tested.

### APP-11 — MEDIUM / [P2] [security] Restrict failed-login redirects

**Location:** `flask_webgoat/auth.py:42-46`. **OWASP:** A01; CWE-601.

On invalid credentials, the public redirect-login route redirects to an arbitrary
supplied URL. This supports phishing through a trusted application URL. A test
confirmed an external `Location` response; the target was not fetched.
**Recommended fix:** use a fixed destination or strictly validate local relative
paths, excluding protocol-relative URLs and ambiguous encodings.

### APP-12 — HIGH / [P1] [security] Revalidate current roles on privileged requests

**Location:** `flask_webgoat/users.py:12-18`,
`flask_webgoat/actions.py:13-18`, `flask_webgoat/auth.py:25,47`.
**OWASP:** A01; CWE-863.

Login copies identity and access level into the client session; privileged
handlers never reload them from the database. An administrator whose database
role is revoked keeps create-user access with the existing session. Confirmed by
downgrading the account in disposable storage and creating a user with its prior
session. **Recommended fix:** store a minimal identity/session reference and check
the current account state and role on every protected operation.

### APP-13 — MEDIUM / [P2] [security] Restrict public account-directory disclosure

**Location:** `flask_webgoat/ui.py:9-20`, `run.py:5-10`.
**OWASP:** A01; CWE-200.

Anonymous `GET /search` returns matching usernames and access levels. A wildcard
query returns the directory, including the administrator identity. This is
additionally readable cross-origin because every response includes
`Access-Control-Allow-Origin: *`. An anonymous test confirmed directory exposure.
**Recommended fix:** require appropriate authorization and minimize returned
fields; remove wildcard CORS unless this public API behavior is deliberate.
Wildcard CORS alone does **not** let a browser read credentialed responses:
there is no `Access-Control-Allow-Credentials` header here.

## XSS review and other observations

- **No reachable application XSS was confirmed.** All HTML templates use normal
  Jinja output expressions in text contexts. No `safe` filter, autoescape override,
  inline JavaScript interpolation, `innerHTML`, or user-controlled template source
  was found. A test confirmed both a search query and a stored username containing
  script markup render escaped, not as script tags.
- `/search` uses SQL parameter binding. A SQL-looking search input returned zero
  results rather than changing the predicate. The alternate redirect login also
  binds SQL parameters, but retains the separate GET/redirect problems above.
- The CSP in `run.py:10` permits inline scripts and is not a robust mitigation
  for a future injection bug. It is not evidence of an existing XSS path.
- No literal third-party API key, cloud token, or private-key block was found in
  the reviewed files. CI token names reference GitHub secrets or Azure variables,
  not embedded token values. The application secret and seeded password are the
  hardcoded credential findings. This was a source review and targeted search,
  not an external credential-validity check or exhaustive entropy scan.
- `create_app` deletes/reseeds the relative SQLite file on startup. Apart from
  restoring the default credential, this is a data-loss and multi-worker
  deployment hazard, not a demonstrated remote database-deletion endpoint.
- Some malformed inputs cause ordinary exceptions (for example string-plus-error
  concatenation and missing fields), and `/message` needs its `data` parent to
  exist. These are not reported as proven security exploits.
- CI fetches mutable executable tooling: the Factory installer, ShiftLeft's
  latest ZIP, and an unpinned scanner image (`.github/workflows/main.yml:14-17`,
  `azure-pipelines.yml:13-14,33-34`). Consider verified/pinned distributions.
  No compromised download or malicious dependency was established.
- The existing GitHub workflow can publish the report in issues and PRs
  (`.github/workflows/main.yml:33-66`). Its content-based grep can match even a
  clean report containing the word “security”. Review disclosure policy before
  running that workflow. This audit did not run it, create issues/PRs, push
  commits, or change configured Git identity.
- No LLM integration exists in the application; OWASP LLM-specific checks are
  not applicable.

## Validation and reproducibility

Checks were run in isolated virtual environments outside the repository.
All application factories and database mutations ran with disposable working
directories so the factory's destructive initialization could not affect a
checkout database.

| Check | Result |
| --- | --- |
| Original `pip-audit -r requirements.txt --no-deps --disable-pip` | Exit 1; 37 records, 20 unique CVEs, 3 affected packages |
| Install final `requirements.txt` and `python -m pip check` | Passed; “No broken requirements found.” |
| Final resolver-backed `pip-audit -r requirements.txt` | Exit 0; “No known vulnerabilities found”; 7 packages |
| New `python -m unittest discover -s tests -v` | 8 tests passed on Python 3.14.4 |
| Additional disposable-storage security checks | Confirmed SQL login bypass, path escape, stale role, anonymous directory disclosure, external redirect |
| Dangerous-sink dataflow checks | Anonymous request input reached mocked shell and pickle sinks; no dangerous execution |
| `git diff --check` | Passed |

The eight new tests cover health routes, the configured response hook,
authentication validation and session persistence, ordinary user creation,
existing role guards, parameterized search and HTML escaping, ordinary message
writes, a mocked process response, benign deserialization, and the existing
redirect-login response. They preserve compatibility; **they are not proof that
the intentional vulnerabilities have been fixed**.

An initial one-off reproduction failed before importing the app because changing
the working directory removed the repository from Python's import path. Adding
the absolute repository path fixed that harness issue; the corrected checks
passed. No existing test suite or lint configuration was present. No browser UI,
production server, caching proxy, Windows runtime, external gateway controls, or
deployed environment was tested. Historical secret validity, registry maintainer
changes, and full dependency build provenance remain unverified.

Re-run after installing the requirements and an audit tool in an isolated
environment:

```sh
python -m pip check
python -m unittest discover -s tests -v
pip-audit -r requirements.txt
git diff --check
```

Priority before any non-training deployment: remove public code-execution
surfaces, eliminate default/embedded credentials, repair authentication SQL,
then address authorization, file confinement, password handling, logging, and
browser-session controls. Until then, keep the application isolated and disposable.
