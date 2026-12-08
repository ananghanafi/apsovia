# APSOVIA — Cyber Security System (Django + PostgreSQL)

Rebuild of the APSOVIA SOC console with Django templates and PostgreSQL. The UI is copied
1:1 from the reference artifact (see [docs/DESIGN_SPEC.md](docs/DESIGN_SPEC.md)).

## Stack
- Python 3.12+ · Django 5.2 · PostgreSQL (psycopg 3)
- Django Template Language, HTML5, the reference's own CSS (verbatim), vanilla JS
- Charts rendered server-side as SVG (exact port of the reference chart functions)

## Run
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env                  # isi kredensial PostgreSQL & secret key
createdb apsovia
.venv/bin/python manage.py migrate
.venv/bin/python manage.py createcachetable   # tabel cache lockout login (apsovia_cache)
.venv/bin/python manage.py createsuperuser   # first account: counts as Admin + SOC Lead (see Roles below)
.venv/bin/python manage.py runserver
```
Open http://127.0.0.1:8000/. Tests: `.venv/bin/python manage.py test soc`.

Konfigurasi dibaca dari file `.env` (lihat `.env.example`): `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_HOST`, `POSTGRES_PORT`,
`DJANGO_SECRET_KEY`, `DJANGO_DEBUG` (`0` in production), `DJANGO_ALLOWED_HOSTS`, `TIME_ZONE`.

## How it works
| Piece | Where |
|---|---|
| Data model (events, alerts, incidents, tasks, timeline, response actions, blocklist, IAM, firewall, DLP, vulns, risks…) | `soc/models.py` |
| Static catalogs (10 attack methods, MITRE/OWASP/ISO/NIST/CIS mappings, SLA, playbook) | `soc/catalog.py` |
| Detection engine: 10 windowed rules → alerts (dedup + severity upgrade) → auto incidents → response actions → verification | `soc/services/engine.py` |
| Pages (22) + JSON actions (`/api/act/`) + real-time tick (`/api/tick/`) | `soc/views.py` |
| Templates: base + reusable components + pages | `soc/templates/soc/` |
| Front-end controller (actions, filters, live refresh, notifications, toasts, SLA timers, theme) | `soc/static/soc/js/app.js` |

The **Live** toggle in the header drives `/api/tick/` every 1.5 s: background noise events and
random staged attacks are written to PostgreSQL, and the engine evaluates the rules, escalates
alerts, opens incidents, auto-executes low-risk responses after 8 s and verifies them after 25 s.
With Live off, the engine still processes pending events and SLA timers, but no new traffic is generated.

For production, run behind gunicorn/uvicorn with `DJANGO_DEBUG=0` (set `DJANGO_TRUSTED_PROXIES` if a reverse proxy sits in front, so per-IP limits see real client addresses), `collectstatic`, and
add authentication (the reference has none, so this build keeps the single "Analyst" persona).

## Sign-in

Every page requires a signed-in user (`soc.auth.LoginRequiredMiddleware`); `/login/` is the only public page.
Create an account with `python manage.py createsuperuser`.
After `LOGIN_MAX_ATTEMPTS` failed tries (default 5) a username is locked for `LOGIN_LOCK_MINUTES` (default 15).
Counters live in Django's cache, so use a shared cache (Redis/Memcached) when running more than one process.

## Roles and access control

Each account has a SOC role (`soc.models.Profile`) and an optional **SOC Lead** flag.
Access follows the matrix in `soc/catalog.py` (`PERM`, the same table shown on the IAM page), enforced by `soc/rbac.py`:

- Pages need read access to their resource. Without it the page returns 403, and the page is hidden from the sidebar.
- Actions on `/api/act/` need write access (RW) and return 403 otherwise. The buttons for them are disabled in the UI.
- Approving or rejecting response actions and changing the response policy also need the SOC Lead flag.
- A superuser without a profile counts as Admin + SOC Lead. Any other account without a profile counts as Viewer.

```
python manage.py soc_accounts list
python manage.py soc_accounts set <username> --role Analyst [--lead|--no-lead] [--password]
python manage.py soc_accounts demo     # one account per role, prints new passwords
```

## Before connecting real log sources

A server never generates simulated traffic: the simulator and the demo dataset exist only inside the automated tests, and no `.env` setting turns them on.
A database that was filled with demo data by an older version must be emptied before real logs arrive, so simulated alerts never mix with real ones:
stop the engine, then run `python manage.py purge_demo` (dry run) and `python manage.py purge_demo --yes`.

## MFA and account administration (IAM & MFA)

- **Sign-in MFA.** TOTP (RFC 6238) works with any authenticator app and is implemented with the standard library (`soc/mfa.py`). It has replay protection, plus 8 one-time backup codes (64 bits each) stored as SHA-256 hashes. After a correct password, users with MFA enter the 6-digit code at `/login/verify/`. Failed codes count toward the same lockout as failed passwords.
- **Enforcement.** The Zero Trust policies "MFA required for all users" and "MFA required for Admin" on the IAM page are enforced. An account that needs MFA but has none can only open **My Account** (`/account/`) until it is set up.
- **My Account.** Users set up or turn off MFA, create new backup codes, change their password (this signs out their other sessions), and see or end their own sessions.
- **IAM page (Admin).** Admins create accounts (a temporary password is shown once; the user must replace it at first sign-in before anything else opens), change role and SOC Lead, suspend or activate accounts, reset passwords and MFA, and see or end any signed-in session. Suspending an account or resetting its password signs it out immediately. Guards stop you from removing your own Admin role and from removing the last active Admin.
- **Not yet real.** The "Organization Directory" table and the Access Decision Test remain simulated until a directory (AD, Entra ID or LDAP) is integrated.
- **Forgot password** (`/login/forgot/`). An account with MFA resets its own password with an authenticator or backup code. Any other request goes to the Admins, who see it under "Password reset requests" on the IAM page. The page never reveals whether a username exists.
- **QR code** for MFA setup, made with `segno`. Admins can **delete** accounts on the IAM page, after a confirmation prompt. You cannot delete yourself or the last active Admin.

## Backups

```
scripts/backup_db.sh                 # back up now (to ~/APSOVIA-backups, 14 days kept)
scripts/restore_db.sh                # list backups
scripts/restore_db.sh <file.dump>    # restore (replaces all data, asks first)
```

To back up daily at 02:00 (the backup runs on wake if the Mac was asleep):

```
cp scripts/com.apsovia.backup.plist ~/Library/LaunchAgents/
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.apsovia.backup.plist
```

Backups contain password hashes and MFA secrets. Keep `~/APSOVIA-backups` private. It is outside the project and is never committed.

## Running: web server + engine

The SOC engine (detection, incident SLA, automatic response, verification, scans) runs as its own process. It keeps working when nobody has the console open:

```
scripts/run_dev.sh                   # engine + web server on :8080, Ctrl+C stops both
python manage.py run_engine          # engine only (one copy at a time, guarded by a PostgreSQL advisory lock)
python manage.py run_engine --once   # a single step
```

The header shows **Engine running** or **Engine offline**. Browsers only poll `/api/tick/` for status and never run the engine.

- **No demo mode on a server.** `settings.DEMO_MODE` is true only while `manage.py test` runs; there is no `.env` switch. On a server no simulated traffic is generated, attack simulation is refused, and `seed_demo` refuses to run. The traffic simulator, its **Simulator** switch and the "Demo data" labels exist only in the tests.
- **Audit log.** Each entry records the actor, client IP and target. The log is append-only: the app refuses changes and a PostgreSQL trigger blocks UPDATE and DELETE. Only `seed_demo` (which runs only inside the automated tests) may clear it, with TRUNCATE.
- **Idle sign-out.** Users are signed out after `SESSION_IDLE_MINUTES` (default 30) without activity. Background polling does not count as activity.
- **Lockout counters** live in the database cache table `apsovia_cache`, created with `python manage.py createcachetable`.
- **MFA secrets** are encrypted at rest with `MFA_ENCRYPTION_KEY` from `.env`, using Fernet. Back up this key separately, for example in a password manager. Database backups do not contain it, and without it every MFA user needs an MFA reset.

## Security additions (round 3)

- **Delayed self-service reset.** A password reset made with an authenticator or backup code takes effect after `RESET_DELAY_MINUTES` (default 60). Signing in with the current password cancels it. Admins can cancel it or approve it early under "Scheduled password resets" on the IAM page.
- **Per-user read state.** Read state for alerts and notifications is kept per user, in the `AlertRead` model. Opening an alert or notification never changes data through GET: the browser marks it read with a POST action (`nread`).
- **Audit Log page** (`/audit/`) for the roles with Audit access (Admin, Analyst). It filters by actor, IP, target, text and date, and exports CSV. Cells are guarded against spreadsheet formula injection, and every export is itself audited.
- **Browser security headers.** Content-Security-Policy with a per-request script nonce (`soc/security.py`), Permissions-Policy, and an HttpOnly CSRF cookie.
- **Encrypted backups.** `scripts/backup_db.sh` refuses to run without `BACKUP_ENCRYPTION_KEY` (set `ALLOW_UNENCRYPTED_BACKUP=1` to accept plaintext dumps on purpose). With the key set, it encrypts each dump with AES-256-GCM (`scripts/backup_crypt.py`) and keeps only the `.dump.enc` file. `scripts/restore_db.sh` decrypts it to a temporary file. Store the key in a password manager, separate from the backups.

## Security additions (round 4)

- **Engine lock.** The engine checks every step that it still holds its PostgreSQL advisory lock. If the database connection drops, it logs the loss, takes the lock back or waits for another engine, and never keeps working without the lock.
- **No simulated data outside the tests.** On a server, DDoS mitigation and vulnerability scans are refused, and a scan left running from an older demo database stops without inventing findings.
- **Failed sign-ins in the audit log.** Wrong passwords, wrong MFA or backup codes, invalid reset codes, account lockouts and IP blocks are all recorded, with the IP. Passwords are never logged.
- **Per-IP limit.** At most `LOGIN_IP_MAX_ATTEMPTS` (default 20) failed attempts are allowed per IP within `LOGIN_IP_WINDOW_MINUTES` (default 15), across all usernames. The limit covers sign-in, MFA and password reset, and blocks password spraying. Behind a reverse proxy, client IPs must come from the proxy (see "Before connecting real log sources").

## Browser tests and session clean-up

- `python manage.py test soc` also runs `soc/tests_browser.py`. That test opens every page as each of the five roles in headless Chrome and fails on any JavaScript error. It exercises a content click, the sidebar toggle, the bell, the Standards flyout and Escape. It is skipped when Chrome is not installed; set `CHROME_BIN` to point at another browser binary.
- **Session clean-up.** Once a minute the engine signs out sessions idle longer than `SESSION_IDLE_MINUTES`, for example a browser closed without signing out, and deletes expired Django sessions. Each clean-up is audited. My Account and IAM list only sessions that are still active.

## Critical incident email notifications

APSOVIA emails `NOTIFY_CRITICAL_EMAILS` when the detection engine confirms a **Critical** incident from **real, ingested log data**. The code is in `soc/notify.py`.

- **Origin tracking.** Every event, alert and incident has an `origin`: `simulated` (simulator, `seed_demo`, demo attacks) or `ingested` (a real log source). An alert counts as `ingested` only when all of its evidence events are. Only ingested Critical incidents notify, so **email is sent only for real logs**: from a registered log source (HTTP, syslog or `ingest_file`, see `docs/INGEST.md`) and with SMTP configured in `.env`.
- **Triggers.** The engine triggers an email when it creates a Critical incident, raises a correlated incident to Critical, or raises an alert linked to an incident to Critical. Incidents created by analysts and severities changed by hand never notify. High, Medium, Low and Informational never notify.
- **Deduplication.** Each email has a unique key `email:critical:<incident>`, so an incident produces at most one email.
- **Content.** Every field comes from PostgreSQL at the time of detection: Incident ID, attack type, source and destination IP, detection time, rule, affected asset, description, evidence and recommended actions. When the log source does not provide a destination IP, the email says so.
- **Delivery.** A delivery thread inside `run_engine` sends emails outside the detection loop. Rows are claimed with `SELECT … FOR UPDATE SKIP LOCKED`. A failed attempt is retried after 1, 5, 15 and 60 minutes; after the 5th failure the email is marked `failed`. History, status, attempts, timestamps and every error are stored in `NotificationLog` and shown at **Audit Log → Email notification history** (`/audit/notifications/`).
- **Timing.** This is near-real-time, not instant push. The engine checks for new events every second and the delivery thread checks its queue every second, so an email normally leaves about 1–2 s after the triggering event is stored. Arrival after that depends on the SMTP server.
- **Setup.** Set `EMAIL_HOST`, `EMAIL_PORT`, `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD`, `EMAIL_USE_TLS` and `DEFAULT_FROM_EMAIL` in `.env`; for Gmail, use smtp.gmail.com:587 with an App Password. Then run `python manage.py notify_test`. It sends a test email clearly labelled as an SMTP test, not an alert, and records it in the history.

### Email transport: Blast Gateway

Set `NOTIFY_TRANSPORT=blast` together with `BLAST_BASE_URL`, `BLAST_APP_UUID`, `BLAST_CLIENT_KEY` and `BLAST_SECRET_TOKEN` in `.env`.

- **One request per recipient.** Each recipient gets its own `POST /api/v1/notify/email-external`, and the result is recorded per recipient. A retry sends only to the recipients that failed, so no recipient ever receives an email twice.
- **Sender.** The gateway decides the sender address. APSOVIA identifies itself in the email body as "APSOVIA Security Operations Center".
- **TLS.** Certificates are always verified. Python builds from python.org on macOS ship without a CA bundle, so APSOVIA uses `NOTIFY_CA_BUNDLE`, `SSL_CERT_FILE`, certifi or the system bundle (`/etc/ssl/cert.pem`).
- **Registered IP.** The server's IP must be registered with the gateway admin.
- **Tests.** Tests never contact a real mail service: `NOTIFY_TRANSPORT` is forced to a local backend during `manage.py test`.

## Response actions: false positives, undo, expiry, device commands

- **False positive.** An alert can be marked as a false positive. A reason is required, and any pending response actions for it are withdrawn. The Detection Engine shows false positives per rule, to help tune thresholds.
- **Reopen and release.** A closed incident can be reopened with a reason; it goes back to Containment. An isolated host can be released from the incident.
- **Block expiry.** Automatic, response and incident blocks expire after `BLOCK_TTL_HOURS` (default 24). Manual blocks on Threat Intel choose 1 h, 24 h, 7 days or permanent. The engine lifts expired blocks once a minute, and each lift is audited.
- **Device commands.** Every block, unblock, isolation, release and account action creates a `DeviceCommand` (`soc/connectors.py`). With no connector the command stays "Recorded in APSOVIA only". A connector registered with `connectors.register(kind, fn)` makes new commands "queued"; `run_engine` then sends them and retries after 1, 5, 15 and 60 minutes before marking them "failed". Commands are shown in the Response Center.
- **Audit.** Incident notes, task check-offs and playbook steps are written to the audit log.

## Automation safety (observation mode, circuit breaker)

The safety gate is in `soc/guard.py`. It applies only to automatic actions; actions taken by a person are never blocked by it.

- **Observation mode.** A SOC Lead turns it on with the switch under Response Center → Automation safety. While it is on:
  - detection, alerts, incidents and proposals keep working;
  - nothing runs automatically;
  - queued device commands are held;
  - proposals that would have run are marked `would_auto`, and the card reports how many of them were later marked false positive or rejected.

  The header shows "Observation mode" while it is on.
- **Circuit breaker.** At most `AUTO_LIMIT_BLOCK_PER_HOUR` (default 20) automatic blocks or firewall rules, and `AUTO_LIMIT_ISOLATE_PER_HOUR` (default 3) automatic isolations, run per hour. When a limit is reached:
  - that kind of automatic action pauses for one hour, and new proposals need SOC Lead approval;
  - the event is audited, and `NOTIFY_ESCALATION_EMAILS` gets an email (real data only);
  - the header shows "Auto-actions paused".

  The breaker closes by itself after one hour, or a SOC Lead can choose **Resume now**.
