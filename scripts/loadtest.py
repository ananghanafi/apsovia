"""Load test (test plan item 4). Runs ONLY against a separate database whose name contains "load".

    createdb apsovia_load
    POSTGRES_DB=apsovia_load DEMO_MODE=0 .venv/bin/python manage.py migrate
    POSTGRES_DB=apsovia_load DEMO_MODE=0 .venv/bin/python manage.py createcachetable
    POSTGRES_DB=apsovia_load DEMO_MODE=0 .venv/bin/python scripts/loadtest.py fill 125000     # events per day, 9 days
    POSTGRES_DB=apsovia_load DEMO_MODE=0 .venv/bin/python scripts/loadtest.py measure
    POSTGRES_DB=apsovia_load DEMO_MODE=0 .venv/bin/python scripts/loadtest.py burst 100000    # extra events in the last hour
    dropdb apsovia_load

Events are synthetic (origin "simulated", made-up IPs): normal traffic plus a share of failed logins,
firewall denies and WAF hits so the detection rules have work to do.
"""
import os
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
import django  # noqa: E402

django.setup()
from django.conf import settings  # noqa: E402
from django.db import connection  # noqa: E402

DB = settings.DATABASES["default"]["NAME"]
if "load" not in DB:
    sys.exit(f"Refusing to run: database '{DB}' is not a load-test database (name must contain 'load').")

# ev, src, sev, share  (cumulative shares are computed in SQL)
MIX = [("login_success", "IdP", "info", 30), ("dns_query", "Network", "info", 20), ("proc_start", "Endpoint", "info", 18),
       ("fw_deny", "Firewall", "low", 15), ("fw_allow", "Firewall", "info", 8), ("login_failed", "IdP", "low", 6),
       ("waf_sqli", "WAF", "med", 1), ("waf_web", "WAF", "med", 1), ("port_scan", "IDS", "med", 1)]


def insert(total, start_sql, end_sql, prefix):
    """Insert `total` events with timestamps spread evenly between two SQL timestamps."""
    cases_ev, cases_src, cases_sev, acc = [], [], [], 0
    for ev, src, sev, share in MIX:
        acc += share
        cases_ev.append(f"WHEN r < {acc} THEN '{ev}'")
        cases_src.append(f"WHEN r < {acc} THEN '{src}'")
        cases_sev.append(f"WHEN r < {acc} THEN '{sev}'")
    sql = f"""
    INSERT INTO soc_securityevent (code, t, ev, src, sev, ip, "user", host, cc, port, n, x, fl, blocked, msg, dst_ip, origin)
    SELECT '{prefix}' || g,
           s + (e - s) * (g::float / %s),
           CASE {' '.join(cases_ev)} END, CASE {' '.join(cases_src)} END, CASE {' '.join(cases_sev)} END,
           '198.18.' || (g %% 50) || '.' || (g %% 251),
           (ARRAY['andi','budi','sari','rina','dimas','ayu','admin'])[1 + g %% 7],
           (ARRAY['web-prod-01','db-core-02','mail-gw-01','fs-01','hr-pc-12'])[1 + g %% 5],
           CASE WHEN g %% 9 = 0 THEN 'CN' WHEN g %% 13 = 0 THEN 'RU' ELSE 'ID' END,
           (ARRAY[22,80,443,445,3389])[1 + g %% 5], 1, 0, '{{}}'::jsonb, false,
           'Synthetic load-test event ' || g, '', 'simulated'
    FROM (SELECT g, ((g::bigint * 7919) %% 100) AS r, {start_sql} AS s, {end_sql} AS e FROM generate_series(1, %s) g) q
    """
    with connection.cursor() as c:
        c.execute(sql, [total, total])


def fill(per_day):
    t0 = time.perf_counter()
    for d in range(9, 0, -1):  # day 9 is older than the 8-day retention: measures the cleanup too
        insert(per_day, f"now() - interval '{d} days'", f"now() - interval '{d - 1} days'", f"L{per_day}-{d}-")
        print(f"  day -{d}: {per_day:,} events", flush=True)
    with connection.cursor() as c:
        c.execute("ANALYZE soc_securityevent")
    print(f"Filled {9 * per_day:,} events in {time.perf_counter() - t0:.0f} s")


def burst(n):
    insert(n, "now() - interval '55 minutes'", "now()", f"B{int(time.time()) % 100000}-")
    with connection.cursor() as c:
        c.execute("ANALYZE soc_securityevent")
    print(f"Burst: {n:,} extra events in the last hour")


def timed(fn, runs=3):
    out = []
    for _ in range(runs):
        t = time.perf_counter()
        fn()
        out.append(time.perf_counter() - t)
    return statistics.median(out), max(out)


def measure():
    from datetime import timedelta

    from django.contrib.auth.models import User
    from django.db import transaction
    from django.test import Client
    from django.test.utils import CaptureQueriesContext

    from soc.models import Profile, SecurityEvent, Setting
    from soc.services import engine as E

    E.ensure_rules()
    n = E.now()
    total = SecurityEvent.objects.count()
    hour = SecurityEvent.objects.filter(t__gte=n - timedelta(hours=1), t__lte=n).count()
    print(f"\nEvents stored: {total:,} · last 60 min: {hour:,}")

    def engine_once():
        with transaction.atomic():
            E.run_engine(E.now())
            transaction.set_rollback(True)  # measure only; keep the data identical between runs

    def tick_once():
        with transaction.atomic():
            E.tick(live=False, demo=False)
            transaction.set_rollback(True)

    med, mx = timed(engine_once)
    print(f"Detection engine (run_engine, every 1 s): median {med:.2f} s, max {mx:.2f} s")
    med, mx = timed(tick_once)
    print(f"Full engine tick (detection + SLA + response): median {med:.2f} s, max {mx:.2f} s")
    with connection.cursor() as c:
        c.execute("BEGIN")
        t = time.perf_counter()
        c.execute("DELETE FROM soc_securityevent WHERE t < now() - interval '8 days'")
        deleted, took = c.rowcount, time.perf_counter() - t
        c.execute("ROLLBACK")
    print(f"Retention cleanup (8 days, runs inside a tick): {deleted:,} rows in {took:.2f} s (rolled back)")

    Setting.put("zt", {"mfaAll": False, "mfaAdm": False})
    u = User.objects.filter(username="loadtest").first()
    if not u:
        u = User.objects.create_user("loadtest", password=None)
        Profile.objects.create(user=u, role="Admin", soc_lead=True)
    cl = Client(HTTP_HOST="localhost")
    cl.force_login(u)
    print("\nPage                       time (median of 3)   queries")
    for p in ["/", "/flow/", "/events/", "/engine/", "/alerts/", "/cases/", "/resp/", "/verify/", "/threat/", "/fw/",
              "/siem/", "/intel/", "/mitre/", "/audit/", "/api/tick/"]:
        get = (lambda u: cl.post(u, "{}", content_type="application/json")) if p.startswith("/api/") else cl.get
        get(p)  # warm-up
        times = []
        for _ in range(3):
            with CaptureQueriesContext(connection) as q:
                t = time.perf_counter()
                r = get(p)
                times.append(time.perf_counter() - t)
        print(f"{p:<26} {statistics.median(times):6.2f} s  (HTTP {r.status_code})   {len(q.captured_queries):4d}")

    with connection.cursor() as c:
        c.execute("SELECT pg_size_pretty(pg_database_size(current_database())), "
                  "pg_size_pretty(pg_total_relation_size('soc_securityevent'))")
        db, ev = c.fetchone()
    print(f"\nDatabase size: {db} (events table incl. indexes: {ev})")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "fill":
        fill(int(sys.argv[2]))
    elif cmd == "burst":
        burst(int(sys.argv[2]))
    elif cmd == "measure":
        measure()
    else:
        sys.exit(__doc__)
