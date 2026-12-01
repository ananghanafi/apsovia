"""Operational resilience test (test plan item 5). Runs ONLY against a database whose name contains "crash".

    createdb apsovia_crash
    POSTGRES_DB=apsovia_crash .venv/bin/python manage.py migrate && ... createcachetable && ... seed_demo
    POSTGRES_DB=apsovia_crash .venv/bin/python scripts/crash_test.py
    dropdb apsovia_crash

Starts real engine processes (manage.py run_engine, demo traffic on) and a real web server, then:
  1. kill -9 the engine in the middle of its work, start it again
  2. start two engines at once: only one may work
  3. cut the active engine's database connection (as if PostgreSQL restarted)
  4. kill -9 the web server: a signed-in user must still be signed in after the restart
  5. a notification left half-sent by a crash goes back to the queue
and checks the data afterwards: nothing lost, no action or alert done twice.
Notifications are forced to a local in-memory backend with no recipients, so nothing can be emailed.
"""
import os
import signal
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
SAFE_ENV = dict(os.environ, DEMO_MODE="1", NOTIFY_TRANSPORT="smtp", EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
                NOTIFY_CRITICAL_EMAILS="", NOTIFY_ESCALATION_EMAILS="", BLAST_BASE_URL="", BLAST_CLIENT_KEY="",
                BLAST_SECRET_TOKEN="", PYTHONUNBUFFERED="1")
os.environ.update(SAFE_ENV)
import django  # noqa: E402

django.setup()
from django.conf import settings  # noqa: E402
from django.db import connection  # noqa: E402

DB = settings.DATABASES["default"]["NAME"]
if "crash" not in DB:
    sys.exit(f"Refusing to run: database '{DB}' is not a crash-test database (name must contain 'crash').")
PY = str(ROOT / ".venv/bin/python")
LOG = Path(os.environ.get("CRASH_LOG_DIR", "/tmp"))
results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""), flush=True)


def engine(tag):
    f = open(LOG / f"engine-{tag}.log", "w")
    return subprocess.Popen([PY, "manage.py", "run_engine"], cwd=ROOT, env=SAFE_ENV, stdout=f, stderr=subprocess.STDOUT)


def q(sql):
    connection.close()  # always a fresh view of the data other processes wrote
    with connection.cursor() as c:
        c.execute(sql)
        return c.fetchall()


def one(sql):
    return q(sql)[0][0]


def log_of(tag):
    return (LOG / f"engine-{tag}.log").read_text()


def wait_for(cond, timeout=30):
    t = time.time()
    while time.time() - t < timeout:
        if cond():
            return True
        time.sleep(0.5)
    return False


def lock_holders():
    return one("SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND granted AND objid=1095783254")


def invariants(label):
    dup_cmd = one("SELECT count(*) FROM (SELECT response_action_id, kind FROM soc_devicecommand "
                  "WHERE response_action_id IS NOT NULL GROUP BY 1, 2 HAVING count(*) > 1) d")
    dup_alert = one("SELECT count(*) FROM (SELECT rule, ev_ids FROM soc_alert WHERE ev_ids <> '[]'::jsonb "
                    "GROUP BY 1, 2 HAVING count(*) > 1) d")
    dup_exec = one("SELECT count(*) FROM (SELECT target, count(*) FROM soc_auditlog WHERE action LIKE 'RSP-%% executed%%' "
                   "GROUP BY action, target HAVING count(*) > 1) d")
    check(f"{label}: no response action sent to a device twice", dup_cmd == 0, f"{dup_cmd} duplicates")
    check(f"{label}: no alert created twice for the same evidence", dup_alert == 0, f"{dup_alert} duplicates")
    return dup_cmd == 0 and dup_alert == 0 and dup_exec == 0


def main():
    q("SELECT 1")
    ev0 = one("SELECT count(*) FROM soc_securityevent")

    # 1. kill -9 in the middle of work
    a = engine("A")
    check("engine A takes the lock", wait_for(lambda: "lock acquired" in log_of("A")))
    time.sleep(12)
    ev_before = one("SELECT count(*) FROM soc_securityevent")
    al_before = one("SELECT count(*) FROM soc_alert")
    a.send_signal(signal.SIGKILL)
    a.wait()
    check("lock is released when the engine is killed", wait_for(lambda: lock_holders() == 0, 15))
    beat_age = time.time() - one("SELECT (value->>'beat')::bigint FROM soc_setting WHERE key='engine'") / 1000
    time.sleep(max(0, 8 - beat_age))
    beat_age = time.time() - one("SELECT (value->>'beat')::bigint FROM soc_setting WHERE key='engine'") / 1000
    check("heartbeat stops (console can show 'Engine offline')", beat_age >= 5, f"last beat {beat_age:.0f} s ago")
    check("nothing written before the kill is lost",
          one("SELECT count(*) FROM soc_securityevent") >= ev_before and one("SELECT count(*) FROM soc_alert") >= al_before,
          f"events {ev_before:,}, alerts {al_before:,} kept")
    invariants("after kill -9")

    # 2. two engines at once
    b, c = engine("B"), engine("C")
    wait_for(lambda: "lock acquired" in log_of("B") or "lock acquired" in log_of("C"))
    time.sleep(6)
    active = [t for t in "BC" if "lock acquired" in log_of(t)]
    waiting = [t for t in "BC" if "waiting to take over" in log_of(t)]
    check("two engines started: exactly one works, the other waits", len(active) == 1 and len(waiting) == 1 and lock_holders() == 1,
          f"active {active}, waiting {waiting}")

    # 3. database connection of the active engine cut (as in a PostgreSQL restart)
    act_tag = active[0] if active else "B"
    act_proc = b if act_tag == "B" else c
    other_tag, other = ("C", c) if act_tag == "B" else ("B", b)
    pid = one(f"SELECT pid FROM pg_locks WHERE locktype='advisory' AND granted AND objid=1095783254")
    q(f"SELECT pg_terminate_backend({pid})")
    ok = wait_for(lambda: lock_holders() == 1 and one("SELECT pid FROM pg_locks WHERE locktype='advisory' AND granted "
                                                       "AND objid=1095783254") != pid, 40)
    taker = act_tag if "lock lost" in log_of(act_tag) and log_of(act_tag).count("lock acquired") > 1 else \
        other_tag if "lock acquired" in log_of(other_tag) else "?"
    check("after the DB connection is cut, an engine takes over by itself", ok, f"taken over by engine {taker}")
    ev_t = one("SELECT count(*) FROM soc_securityevent")
    time.sleep(6)
    check("detection keeps running after the takeover", one("SELECT count(*) FROM soc_securityevent") > ev_t)
    check("still exactly one active engine", lock_holders() == 1)
    for p in (b, c):
        p.send_signal(signal.SIGTERM)
    for p in (b, c):
        try:
            p.wait(20)
        except subprocess.TimeoutExpired:
            p.kill()
    check("engines stop cleanly on SIGTERM (no traceback)",
          all("Engine stopped." in log_of(t) and "Traceback" not in log_of(t).split("lock lost")[-1] for t in "BC"))
    invariants("after takeover")

    # 4. web server kill -9: sessions live in the database
    from django.contrib.auth.models import User
    from django.test import Client

    from soc.models import Profile
    u = User.objects.filter(username="crash_admin").first() or User.objects.create_user("crash_admin")
    Profile.objects.get_or_create(user=u, defaults={"role": "Admin", "soc_lead": True})
    cl = Client(HTTP_HOST="127.0.0.1")
    cl.force_login(u)
    from soc.models import Setting
    Setting.put("zt", {"mfaAll": False, "mfaAdm": False})
    sid = cl.cookies[settings.SESSION_COOKIE_NAME].value

    def web():
        f = open(LOG / "web.log", "a")
        return subprocess.Popen([PY, "manage.py", "runserver", "127.0.0.1:8093", "--noreload"], cwd=ROOT, env=SAFE_ENV,
                                stdout=f, stderr=subprocess.STDOUT)

    def get_home():
        r = urllib.request.Request("http://127.0.0.1:8093/alerts/", headers={"Cookie": f"{settings.SESSION_COOKIE_NAME}={sid}"})
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status, resp.geturl()
        except Exception as e:
            return getattr(e, "code", 0), ""

    w = web()
    wait_for(lambda: get_home()[0] != 0, 20)
    s1 = get_home()
    w.send_signal(signal.SIGKILL)
    w.wait()
    w = web()
    wait_for(lambda: get_home()[0] != 0, 20)
    s2 = get_home()
    w.send_signal(signal.SIGTERM)
    w.wait(10)
    check("web server kill -9: signed-in user is still signed in after restart",
          s1[0] == 200 and s2[0] == 200 and "/login" not in s2[1], f"before {s1}, after {s2}")

    # 5. a notification half-sent when the engine died
    from datetime import timedelta

    from django.utils import timezone

    from soc import notify
    from soc.models import NotificationLog
    n = NotificationLog.objects.create(kind="critical", channel="email", dedup_key="crash-test", subject="crash test",
                                       body="x", recipients=[], status="sending", attempts=1,
                                       last_attempt=timezone.now() - timedelta(minutes=10))
    notify.release_stuck()
    n.refresh_from_db()
    check("a notification stuck in 'sending' after a crash goes back to the queue (sent once, not lost)",
          n.status == "pending", n.status)
    n.delete()

    print(f"\nEvents: {ev0:,} at start, {one('SELECT count(*) FROM soc_securityevent'):,} at the end")
    bad = [r for r in results if not r[1]]
    print(f"{len(results) - len(bad)}/{len(results)} checks passed")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
