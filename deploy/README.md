# Deploying APSOVIA to a production server

For whoever sets up the server (Linux, e.g. Ubuntu 24.04). The development setup (`scripts/run_dev.sh`,
`runserver`) must never be exposed to a network.

```
browser ──HTTPS──> nginx :443 ──http──> gunicorn 127.0.0.1:8000 (web console)
                     │                         │
                     └─ /static/ files          └── PostgreSQL <── run_engine (detection engine)
```

## Files in this folder

| File | Goes to | Purpose |
|---|---|---|
| `production.env.example` | `/opt/apsovia/.env` (chmod 600) | Every setting, no secrets |
| `gunicorn.conf.py` | used in place | Web server: listens on 127.0.0.1 only, request size limits |
| `nginx-apsovia.conf` | `/etc/nginx/sites-available/apsovia` | HTTPS, http→https redirect, rate limit on sign-in, hides `.env`/`.git` |
| `nginx-apsovia_proxy.conf` | `/etc/nginx/apsovia_proxy.conf` | Proxy headers (overwrites X-Forwarded-For so clients cannot fake their IP) |
| `apsovia-web.service`, `apsovia-engine.service` | `/etc/systemd/system/` | Start at boot, restart on crash, sandboxed |

## Steps

1. Create a system user and install the code:
   ```
   sudo useradd --system --home /opt/apsovia --shell /usr/sbin/nologin apsovia
   sudo git clone <repo> /opt/apsovia && cd /opt/apsovia
   python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
   ```
2. Fill in `/opt/apsovia/.env` from `production.env.example`, then `chmod 600 .env`. Store
   `MFA_ENCRYPTION_KEY` and `BACKUP_ENCRYPTION_KEY` in the password manager.
3. Set up the database and check the configuration:
   ```
   .venv/bin/python manage.py migrate
   .venv/bin/python manage.py createcachetable
   .venv/bin/python manage.py collectstatic --noinput
   .venv/bin/python manage.py check --deploy
   ```
4. Install the TLS certificate (organisation certificate or Let's Encrypt) and the nginx files, then `sudo nginx -t`.
5. `sudo systemctl enable --now apsovia-web apsovia-engine`.
6. Verify:
   - `curl -I http://soc.example.co.id` returns `301` to https.
   - `curl -I https://soc.example.co.id/login/` returns `200` with a `Strict-Transport-Security` header.
   - `curl -I https://soc.example.co.id/.env` returns `403` or `404`.
7. Create the first Admin with `manage.py soc_accounts`, sign in, and set up MFA.

## Security checklist for the server (B6 step 6)

**Network**
- [ ] Firewall: only 443 (and 80 for the redirect) open to users. 22 (SSH) only from the admin network or VPN.
- [ ] PostgreSQL (5432) not reachable from outside: `listen_addresses = 'localhost'` (or the app server only) in `postgresql.conf`, and `pg_hba.conf` allows only the app user from the app host.
- [ ] gunicorn on 127.0.0.1 only (default in `gunicorn.conf.py`).

**Database**
- [ ] The app connects as `apsovia_app`, which owns the APSOVIA tables but is **not** a superuser and cannot create databases or roles. A superuser could drop the audit-log trigger.
- [ ] A separate admin role is used only for migrations and maintenance.
- [ ] `POSTGRES_SSLMODE=verify-full` if the database runs on another server.

**Files and secrets**
- [ ] `.env` is `chmod 600` and owned by `apsovia`. Nothing in `/opt/apsovia` is writable by other users.
- [ ] The backup folder is `chmod 700`, and a copy is kept off the server (another machine or storage).
- [ ] Both encryption keys are in the password manager. Without them the backups cannot be restored (proven in the B5 restore drill).
- [ ] Database starts empty (there is no demo mode on a server; the simulator and demo data exist only in the automated tests).

**System**
- [ ] Automatic security updates for the OS (`unattended-upgrades`).
- [ ] SSH: key login only, no root login, no password login.
- [ ] Time synchronised (chrony/systemd-timesyncd) and the timezone checked.
- [ ] Logs (`journalctl -u apsovia-web -u apsovia-engine`) kept and watched, and disk space monitored (about 2.3 GB per 5 million events).

**Afterwards**
- [ ] Run `scripts/loadtest.py` and `scripts/crash_test.py` on a staging copy of this server (they refuse to run against the real database).
- [ ] Independent penetration test against staging, with written permission (B6 step 7).
