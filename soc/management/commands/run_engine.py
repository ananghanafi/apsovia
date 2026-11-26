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
from django.db import close_old_connections, connection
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


def step():
    sim = settings.DEMO_MODE and Setting.get("sim_on", True)
    with acting("system:engine"):
        flashes = E.tick(live=sim, demo=settings.DEMO_MODE)
    publish(flashes)
    return flashes


class Command(BaseCommand):
    help = "Run the SOC engine in the background (detection, SLA, response, verification, scans)."

    def add_arguments(self, p):
        p.add_argument("--once", action="store_true", help="Run a single step and exit")
        p.add_argument("--interval", type=float, default=1.0, help="Seconds between steps (default 1)")

    def handle(self, once=False, interval=1.0, **o):
        if once:
            step()
            heartbeat("once")
            return
        stop = {"now": False}

        def _stop(*_):
            stop["now"] = True
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)

        self.stdout.write(f"APSOVIA engine starting (demo mode: {'on' if settings.DEMO_MODE else 'off'})")
        waited = False
        while not stop["now"]:
            with connection.cursor() as c:
                c.execute("SELECT pg_try_advisory_lock(%s)", [LOCK_ID])
                got = c.fetchone()[0]
            if got:
                break
            if not waited:
                self.stdout.write("Another engine is already running; waiting to take over…")
                waited = True
            time.sleep(5)
        if stop["now"]:
            return
        self.stdout.write(self.style.SUCCESS("Engine running. Press Ctrl+C to stop."))
        errors = 0
        try:
            while not stop["now"]:
                t0 = time.monotonic()
                try:
                    step()
                    heartbeat("running")
                    errors = 0
                except Exception:  # keep the engine alive; report and back off
                    errors += 1
                    self.stderr.write(f"{timezone.now():%H:%M:%S} engine step failed:\n{traceback.format_exc()}")
                    close_old_connections()
                    try:
                        heartbeat("error", error=traceback.format_exc(limit=1)[-300:])
                    except Exception:
                        pass
                    time.sleep(min(30, 2 ** errors))
                time.sleep(max(0.0, interval - (time.monotonic() - t0)))
        finally:
            try:
                heartbeat("stopped")
                with connection.cursor() as c:
                    c.execute("SELECT pg_advisory_unlock(%s)", [LOCK_ID])
            except Exception:
                pass
            self.stdout.write("Engine stopped.")
