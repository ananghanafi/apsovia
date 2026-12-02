"""Remove demo / simulated data before real logs arrive.

    manage.py purge_demo            # dry run: shows what would be deleted, deletes nothing
    manage.py purge_demo --yes      # delete (needs DEMO_MODE=0, so the simulator cannot refill the tables)

Deleted: security events, alerts, incidents (timeline, tasks), response actions, device commands, notification
history, blocked IPs, and the sample firewall rules, IPS signatures, vulnerabilities, scans, DLP, encryption
inventory, IOC feed, risks, simulated directory users/sessions, hosts and static log-source rows.
Kept: console accounts and MFA, sign-in sessions, MFA policy, protected list, automation settings, detection rules
(hit counters reset), ingest sources and the audit log (append-only by design: it keeps the history of the demo
period, followed by the entry recording this purge).
Make a backup first (scripts/backup_db.sh). The only way back is restoring it.
"""
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import connection, transaction

from soc.audit import acting

# Order matters: rows that point to others are deleted first.
TABLES = [
    ("soc_alertread", "alert read marks"), ("soc_notificationlog", "notification history"),
    ("soc_devicecommand", "device commands"), ("soc_responseaction", "response actions"),
    ("soc_timelineentry", "incident timeline entries"), ("soc_incidenttask", "incident tasks"),
    ("soc_alert", "alerts"), ("soc_incident", "incidents"), ("soc_securityevent", "security events"),
    ("soc_blockedip", "blocked IPs"), ("soc_iocfeed", "IOC feed entries"), ("soc_vulnerability", "vulnerabilities"),
    ("soc_scanrun", "scan runs"), ("soc_risk", "risks"), ("soc_usersession", "simulated directory sessions"),
    ("soc_socuser", "simulated directory users"), ("soc_firewallrule", "sample firewall rules"),
    ("soc_ipssignature", "sample IPS signatures"), ("soc_host", "sample hosts"), ("soc_encryptedasset", "sample encryption inventory"),
    ("soc_dlppolicy", "sample DLP policies"), ("soc_dlpincident", "sample DLP incidents"), ("soc_logsource", "static log-source rows"),
    ("soc_playbookcheck", "playbook ticks"),
]
DEMO_SETTINGS = ["ddos", "demo_ip", "demo_t0", "flashlog", "sim_on", "breaker", "scan"]


class Command(BaseCommand):
    help = "Delete demo/simulated data (dry run unless --yes)."

    def add_arguments(self, p):
        p.add_argument("--yes", action="store_true", help="really delete")

    def handle(self, yes=False, **o):
        with connection.cursor() as c:
            counts = []
            for t, label in TABLES:
                c.execute(f"SELECT count(*) FROM {t}")
                counts.append((t, label, c.fetchone()[0]))
            c.execute("SELECT count(*) FROM soc_securityevent WHERE origin = 'ingested'")
            real = c.fetchone()[0]
        for _, label, n in counts:
            self.stdout.write(f"  {n:>8}  {label}")
        total = sum(n for *_, n in counts)
        if real:
            self.stdout.write(self.style.WARNING(f"  Note: {real} event(s) came from real log sources and would be deleted too."))
        if not yes:
            self.stdout.write(f"Dry run: {total} rows would be deleted. Nothing was changed. Run again with --yes.")
            return
        if settings.DEMO_MODE:
            raise CommandError("DEMO_MODE is on: the simulator would refill the tables. Set DEMO_MODE=0 in .env, "
                               "stop the engine, then run this again.")
        from soc.models import DetectionRule, Setting
        from soc.services.engine import aud
        with acting("system:cli"), transaction.atomic():
            with connection.cursor() as c:
                for t, _ in TABLES:
                    c.execute(f"DELETE FROM {t}")
            Setting.objects.filter(key__in=DEMO_SETTINGS).delete()
            Setting.put("scan", {"run": False, "sched": "Daily 02:00"})
            DetectionRule.objects.update(hits=0, last=None)
            aud(f"Demo data purged before go-live: {total} rows removed "
                f"({', '.join(f'{n} {label}' for _, label, n in counts if n)}). Accounts, settings and audit log kept.",
                target="database")
        self.stdout.write(self.style.SUCCESS(f"Deleted {total} rows. Accounts, MFA, settings, detection rules and the audit log were kept."))
