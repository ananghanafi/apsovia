"""Background SOC engine: detection, incident SLA, automatic response, verification and scans.

    python manage.py run_engine              # run until stopped (Ctrl+C / SIGTERM)
    python manage.py run_engine --once       # one step (tests, cron)

Runs independently of the web server and of whether anyone has the console
open. A PostgreSQL advisory lock guarantees only one engine works at a time;
a second copy waits and takes over if the first stops.
"""
import os
import signal
import socket
import time
import traceback

from django.conf import settings
from django.core.management.base import BaseCommand
from django.db import connection
from django.utils import timezone

from soc.audit import acting
from soc.models import Setting
from soc.services import engine as E

LOCK_ID = 0x41505356  # "APSV": the advisory lock key shared by all engine copies
FLASH_KEEP = 40


def heartbeat(state, **extra):
    Setting.put("engine", {"beat": int(time.time() * 1000), "state": state, "pid": os.getpid(),
                           "host": socket.gethostname(), "demo": settings.DEMO_MODE, **extra})


def publish(flashes):
    """Keep the latest engine messages so every open console can show them (see views.tick)."""
    if not flashes:
        return
    now = int(time.time() * 1000)
    log = (Setting.get("flashlog", []) + [[now, f] for f in flashes])[-FLASH_KEEP:]
    Setting.put("flashlog", log)


_last_housekeeping = [0.0]


def housekeeping(force=False):
    """Once a minute: sign out idle sessions, drop expired sessions, lift expired IP blocks, remove old events,
    and start the daily backup when it is due."""
    if not force and time.time() - _last_housekeeping[0] < 60:
        return
    _last_housekeeping[0] = time.time()
    from soc.auth import purge_stale_sessions
    with acting("system:engine"):
        purge_stale_sessions()
        E.expire_blocks()
    E.purge_old_events()
    daily_backup()


_backup = {"thread": None}


def daily_backup(now=None):
    """Once a day from BACKUP_HOUR (local time): run scripts/backup_db.sh in a background thread, so detection is
    never held up. If the machine was off at that hour, it runs as soon as the engine is back the same day.
    A failed run is retried after an hour. Result kept in Setting "backup" and written to the audit log."""
    import subprocess
    import threading
    from datetime import datetime
    from pathlib import Path

    if not getattr(settings, "BACKUP_DAILY", False):
        return False
    now = timezone.localtime(now)
    if now.hour < settings.BACKUP_HOUR:
        return False
    st = Setting.get("backup", {})
    today = now.date().isoformat()
    if st.get("date") == today and st.get("status") in ("ok", "running"):
        return False
    if st.get("status") == "failed" and st.get("tried") and \
            (now - datetime.fromisoformat(st["tried"])).total_seconds() < 3600:
        return False
    if _backup["thread"] is not None and _backup["thread"].is_alive():
        return False
    script = Path(settings.BASE_DIR) / "scripts" / "backup_db.sh"
    Setting.put("backup", {**st, "date": today, "status": "running", "tried": now.isoformat()})

    def run():
        from django.db import connection as conn
        try:
            r = subprocess.run(["/bin/bash", str(script)], capture_output=True, text=True, timeout=3600)
            out = (r.stdout + r.stderr).strip().splitlines()
            line = next((x for x in reversed(out) if "OK:" in x or "FAILED" in x), out[-1] if out else "no output")
            ok = r.returncode == 0 and "OK:" in line
            Setting.put("backup", {"date": today, "status": "ok" if ok else "failed", "tried": now.isoformat(),
                                   "result": line[-300:]})
            with acting("system:engine"):
                E.aud(("Daily backup completed: " if ok else "Daily backup FAILED (retry in 1 hour): ") + line[-200:],
                      target="backup")
        except Exception as e:
            Setting.put("backup", {"date": today, "status": "failed", "tried": now.isoformat(), "result": str(e)[:300]})
        finally:
            if threading.current_thread().name == "apsovia-backup":
                conn.close()  # the thread's own DB connection

    _backup["thread"] = threading.Thread(target=run, name="apsovia-backup", daemon=True)
    _backup["thread"].start()
    return True


def step():
    sim = settings.DEMO_MODE and Setting.get("sim_on", True)
    with acting("system:engine"):
        flashes = E.tick(live=sim, demo=settings.DEMO_MODE)
    publish(flashes)
    housekeeping()
    return flashes


def take_lock():
    try:
        with connection.cursor() as c:
            c.execute("SELECT pg_try_advisory_lock(%s)", [LOCK_ID])
            return bool(c.fetchone()[0])
    except Exception:
        drop_broken_connection()
        return False


def holds_lock():
    """True if this database session still holds the engine lock."""
    try:
        with connection.cursor() as c:
            c.execute("SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND granted AND pid = pg_backend_pid() "
                      "AND classid = 0 AND objid = %s AND objsubid = 1", [LOCK_ID])
            return c.fetchone() is not None
    except Exception:
        drop_broken_connection()
        return False


def drop_broken_connection():
    """Close the connection only if it is actually broken (closing it also releases the lock)."""
    try:
        if connection.connection is not None and not connection.is_usable():
            connection.close()
    except Exception:
        connection.close()


def start_delivery_thread(is_active, stop, log):
    """Send queued notifications (soc/notify.py) about once a second, separately from detection,
    so a slow or unreachable SMTP server never delays the engine. Works only while this engine
    holds the lock (is_active); rows are claimed with SELECT … FOR UPDATE SKIP LOCKED."""
    import threading
    from django.db import connection as thread_conn

    def loop():
        from soc import notify
        last_release = 0.0
        while not stop["now"]:
            try:
                if is_active():
                    from soc import connectors
                    if time.time() - last_release > 60:
                        notify.release_stuck()
                        connectors.release_stuck()
                        last_release = time.time()
                    notify.deliver_due()
                    with acting("system:engine"):
                        connectors.deliver_due()
            except Exception:
                log(f"notification delivery error: {traceback.format_exc(limit=2)[-400:]}")
                try:
                    thread_conn.close()
                except Exception:
                    pass
            time.sleep(1)
        thread_conn.close()

    t = threading.Thread(target=loop, name="apsovia-notify", daemon=True)
    t.start()
    return t


class Command(BaseCommand):
    help = "Run the SOC engine in the background (detection, SLA, response, verification, scans)."

    def add_arguments(self, p):
        p.add_argument("--once", action="store_true", help="Run a single step and exit")
        p.add_argument("--interval", type=float, default=1.0, help="Seconds between steps (default 1)")

    def log(self, msg):
        self.stdout.write(f"{timezone.localtime():%Y-%m-%d %H:%M:%S} {msg}")
        self.stdout.flush()

    def catch_up(self):
        """Re-run detection over the time no engine was running (last heartbeat until now)."""
        from datetime import datetime, timedelta
        from datetime import timezone as dt_tz
        beat = Setting.get("engine", {}).get("beat")
        if not beat:
            return
        since = datetime.fromtimestamp(beat / 1000, tz=dt_tz.utc)
        if timezone.now() - since < timedelta(seconds=60):
            return
        self.log(f"No engine ran since {timezone.localtime(since):%Y-%m-%d %H:%M:%S}: checking the missed period")
        try:
            with acting("system:engine"):
                minutes, new = E.catch_up(since)
            self.log(f"Caught up {minutes} min: {new} alert(s) from the missed period")
        except Exception:
            self.stderr.write(f"catch-up failed:\n{traceback.format_exc()}")
            drop_broken_connection()

    def handle(self, once=False, interval=1.0, **o):
        if once:
            with acting("system:engine"):
                E.ensure_rules()  # a fresh database has no rule rows yet: without this, --once detects nothing
            step()
            heartbeat("once")
            return
        stop = {"now": False}

        def _stop(*_):
            stop["now"] = True
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)

        self.log(f"APSOVIA engine starting (demo mode: {'on' if settings.DEMO_MODE else 'off'}). Ctrl+C stops it.")
        with acting("system:engine"):
            if E.ensure_rules():
                self.log("Missing detection rules were recreated (enabled)")
        errors, waiting, had_lock = 0, False, False
        state = {"active": False}
        start_delivery_thread(lambda: state["active"], stop, self.log)
        try:
            while not stop["now"]:
                # Work only while holding the lock. It is checked every step, because it is
                # tied to the database connection and disappears if that connection drops.
                if not holds_lock():
                    if had_lock:
                        self.log("Engine lock lost (database connection dropped); trying to get it back")
                        had_lock = False
                    state["active"] = False
                    if not take_lock():
                        if not waiting:
                            self.log("Another engine holds the lock; waiting to take over")
                            waiting = True
                        time.sleep(5)
                        continue
                    self.log("Engine lock acquired: this engine is now the active one")
                    waiting, had_lock = False, True
                    self.catch_up()
                had_lock = True
                state["active"] = True
                t0 = time.monotonic()
                try:
                    step()
                    heartbeat("running")
                    errors = 0
                except Exception:  # keep the engine alive; report and back off
                    errors += 1
                    self.stderr.write(f"{timezone.localtime():%Y-%m-%d %H:%M:%S} engine step failed:\n{traceback.format_exc()}")
                    self.stderr.flush()
                    drop_broken_connection()
                    try:
                        heartbeat("error", error=traceback.format_exc(limit=1)[-300:])
                    except Exception:
                        drop_broken_connection()
                    time.sleep(min(30, 2 ** errors))
                time.sleep(max(0.0, interval - (time.monotonic() - t0)))
        finally:
            try:
                if holds_lock():
                    heartbeat("stopped")
                    with connection.cursor() as c:
                        c.execute("SELECT pg_advisory_unlock(%s)", [LOCK_ID])
            except Exception:
                pass
            self.log("Engine stopped.")
