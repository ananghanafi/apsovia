"""UAT scenarios (test plan items 1 and 2), run against a throw-away test database.

1. Per role: the real day-to-day flows of Admin, Analyst, SOC Lead, and what Engineer / Viewer / Vendor may and may not do.
2. All 10 attack methods x 4 severity levels, end to end, started the way a user does it (Threat Incident -> Simulate):
   alert severity matches the rule condition, High/Critical create an incident, the proposed actions are right,
   actions run (approval where needed), verification passes, and the incident report can be produced.

    python manage.py test soc.tests_uat -v 2
"""
import json
import os
from datetime import timedelta

from django.contrib.auth.models import User
from django.db.models import F
from django.test import Client, TestCase, override_settings

from soc import catalog as C
from soc.models import (Alert, AuditLog, BlockedIP, Incident, Profile, ResponseAction, SecurityEvent, Setting)
from soc.services import engine as E


def mk(username, role, lead=False):
    u = User.objects.create_user(username, password="Uat-pass-123!")
    Profile.objects.create(user=u, role=role, soc_lead=lead)
    c = Client()
    c.force_login(u)
    return u, c


def act(c, **d):
    r = c.post("/api/act/", json.dumps(d), content_type="application/json")
    return r.status_code, (r.json() if r.headers.get("Content-Type", "").startswith("application/json") else {})


class Base(TestCase):
    def setUp(self):
        Setting.put("zt", {"mfaAll": False, "mfaAdm": False})
        E.ensure_rules()
        self.admin, self.ca = mk("uat_admin", "Admin", lead=True)
        self.analyst, self.cn = mk("uat_analyst", "Analyst")
        self.lead, self.cl = mk("uat_lead", "Analyst", lead=True)

    def attack(self, m, lv, c=None):
        """Start a scenario from Threat Incident like a user, then let the engine see all of its events."""
        code, out = act(c or self.ca, k="sim", m=m, lv=lv)
        self.assertEqual(code, 200, out)
        self.assertTrue(out.get("ok"), out)
        # The scenario's events are spread over the next ~3 s; move them 30 s back so the engine and the
        # analyst act after the attack, as they do in real use (not within the same millisecond).
        SecurityEvent.objects.update(t=F("t") - timedelta(seconds=30))
        n = E.now()
        E.run_engine(n)
        return n


@override_settings(DEMO_MODE=True)
class AttackEndToEnd(Base):
    """Item 2: every method at every level."""

    def reset_world(self):
        ResponseAction.objects.all().delete()
        Alert.objects.all().delete()
        Incident.objects.all().delete()
        SecurityEvent.objects.all().delete()
        BlockedIP.objects.all().delete()

    def test_all_ten_methods_at_every_level(self):
        results = []
        for m, M in enumerate(C.ATK):
            for lv in C.SEVN:
                with self.subTest(method=M["n"], level=lv):
                    self.reset_world()
                    self.attack(m, lv)
                    alerts = list(Alert.objects.filter(rule=M["rid"]))
                    self.assertTrue(alerts, f"{M['rid']} {lv}: no alert")
                    a = max(alerts, key=lambda x: C.SEVR[x.severity])
                    # 1. severity matches the rule condition for that level
                    self.assertEqual(a.severity, lv, f"{M['rid']} {lv}: alert is {a.severity} ({a.crit})")
                    self.assertTrue(a.crit, "alert explains why it got its severity")
                    # 2. incident only for High / Critical
                    if lv in ("High", "Critical"):
                        self.assertIsNotNone(a.incident, f"{M['rid']} {lv}: no incident")
                    else:
                        self.assertIsNone(a.incident, f"{M['rid']} {lv}: unexpected incident")
                    # 3. proposed actions
                    keys = [x.key for x in ResponseAction.objects.filter(alert__rule=M["rid"]).order_by("pk")]
                    want = [] if lv == "Low" else [M["rs"][0][0]] if lv == "Medium" else [r[0] for r in M["rs"]]
                    self.assertEqual(sorted(set(keys)), sorted(set(want)), f"{M['rid']} {lv}: actions")
                    for x in ResponseAction.objects.filter(alert__rule=M["rid"]):
                        spec_ = next(r for r in M["rs"] if r[0] == x.key)
                        self.assertEqual(x.needs_approval, bool(spec_[3]))
                        self.assertEqual(x.status, "Awaiting approval" if spec_[3] else "Recommended")
                    # 4. run them: analyst executes, SOC Lead approves the risky ones; then verify
                    for x in ResponseAction.objects.filter(alert__rule=M["rid"]):
                        if x.needs_approval:
                            code, _ = act(self.cn, k="apv", a=x.code)
                            self.assertEqual(code, 403, "an analyst without SOC Lead must not approve")
                            act(self.cl, k="apv", a=x.code)
                        else:
                            act(self.cn, k="exe", a=x.code)
                        x.refresh_from_db()
                        self.assertEqual(x.status, "Executed", f"{x.code} {x.key}: {x.status}")
                        act(self.cn, k="ver", a=x.code)
                        x.refresh_from_db()
                        self.assertEqual(x.status, "Verified", f"{x.code} {x.key}: {x.verify}")
                    # 5. report
                    if a.incident:
                        r = self.ca.get(f"/verify/?rep={a.incident.code}&on=1")
                        self.assertEqual(r.status_code, 200)
                        self.assertIn(a.incident.code, r.content.decode())
                    results.append((M["rid"], M["n"], lv, a.severity, a.incident.code if a.incident else "-", ",".join(keys) or "-",
                                    ",".join(sorted({x.status for x in ResponseAction.objects.filter(alert__rule=M["rid"])})) or "-"))
        self.assertEqual(len(results), 40)
        if os.environ.get("UAT_REPORT"):
            for r in results:
                print("UAT|" + "|".join(map(str, r)))

    def test_simulated_attacks_never_email(self):
        from soc.models import NotificationLog
        self.attack(0, "Critical")
        self.assertFalse(NotificationLog.objects.exists())


@override_settings(DEMO_MODE=True)
class RoleScenarios(Base):
    """Item 1: what each role does in practice."""

    def test_admin_accounts_protected_list_observation(self):
        code, out = act(self.ca, k="acct_new", nu="uat_newbie", nr="Viewer")
        self.assertTrue(out.get("ok"), out)
        u = User.objects.get(username="uat_newbie")
        self.assertTrue(u.soc.must_change_password, "new account must change the password at first sign-in")
        act(self.ca, k="acct_pwreset", a=u.pk)
        u.soc.refresh_from_db()
        self.assertTrue(u.soc.must_change_password)
        code, out = act(self.ca, k="prot_save", pips="10.0.0.0/8\n203.0.113.10", phosts="db-core-02", paccts="ceo")
        self.assertTrue(out.get("ok"), out)
        from soc import protect
        self.assertTrue(protect.ip_protected("10.1.2.3"))
        code, out = act(self.ca, k="obs_toggle")
        from soc import guard
        self.assertTrue(guard.observing())
        act(self.ca, k="obs_toggle")
        self.assertFalse(guard.observing())
        self.assertTrue(AuditLog.objects.filter(action__icontains="Protected list updated").exists())

    def test_protected_ip_is_never_blocked(self):
        act(self.ca, k="prot_save", pips="198.51.100.0/24", phosts="", paccts="")
        code, out = act(self.ca, k="blkip", a="198.51.100.7")
        self.assertFalse(BlockedIP.objects.filter(ip="198.51.100.7").exists(), out)

    def test_analyst_handles_an_incident_from_alert_to_close_and_reopen(self):
        self.attack(0, "Critical")
        a = Alert.objects.filter(rule="R-1001").order_by("-t").first()
        i = a.incident
        self.assertTrue(act(self.cn, k="ast", a=a.code, v="Investigation")[1]["ok"])
        self.assertTrue(act(self.cn, k="iack", i=i.code)[1]["ok"])
        self.assertTrue(act(self.cn, k="inote", i=i.code, inote="Checked VPN logs, source is external.")[1]["ok"])
        for stage in range(5):
            i.refresh_from_db()
            if stage == 4:
                code, out = act(self.cn, k="iadv", i=i.code)
                self.assertFalse(out.get("ok"), "closing without a PIR must be refused")
                self.assertTrue(act(self.cn, k="ipir", i=i.code, pirl="Enforce MFA on VPN.", pirrc=C.RC[1])[1]["ok"])
            for t in i.tasks.filter(phase=i.stage, done=False):
                act(self.cn, k="itask", i=i.code, a=t.order)
            code, out = act(self.cn, k="iadv", i=i.code)
            self.assertTrue(out.get("ok"), out)
        i.refresh_from_db()
        self.assertEqual(i.stage, 5)
        code, out = act(self.cn, k="ireopen", i=i.code, rr="short")
        self.assertFalse(out.get("ok"), "reopen needs a reason")
        self.assertTrue(act(self.cn, k="ireopen", i=i.code, rr="New login from same IP after closure")[1]["ok"])
        i.refresh_from_db()
        self.assertEqual((i.stage, i.reopened), (1, 1))

    def test_analyst_false_positive_withdraws_actions(self):
        self.attack(1, "High")
        a = Alert.objects.filter(rule="R-1002").first()
        self.assertFalse(act(self.cn, k="afp", a=a.code, fpr="pentest")[1].get("ok"), "reason too short")
        self.assertTrue(act(self.cn, k="afp", a=a.code, fpr="Authorised pentest by vendor X, ticket 42")[1]["ok"])
        self.assertFalse(a.actions.filter(status__in=["Recommended", "Awaiting approval"]).exists())

    def test_soc_lead_approve_reject_and_breaker(self):
        self.attack(0, "High")
        pend = list(ResponseAction.objects.filter(status="Awaiting approval"))
        self.assertGreaterEqual(len(pend), 2)
        self.assertEqual(act(self.cn, k="apv", a=pend[0].code)[0], 403)
        act(self.cl, k="apv", a=pend[0].code)
        act(self.cl, k="rej", a=pend[1].code)
        pend[0].refresh_from_db()
        pend[1].refresh_from_db()
        self.assertEqual((pend[0].status, pend[1].status), ("Executed", "Rejected"))
        from soc import guard
        guard.trip("block", ResponseAction.objects.first())
        self.assertTrue(act(self.cl, k="breaker_reset", a="block")[1]["ok"])
        self.assertFalse(guard.tripped("block"))

    def test_other_roles_only_do_what_they_may(self):
        _, ce = mk("uat_engineer", "Engineer")
        _, cv = mk("uat_viewer", "Viewer")
        _, cvend = mk("uat_vendor", "Vendor")
        self.attack(1, "High")
        a = Alert.objects.filter(rule="R-1002").first()
        x = ResponseAction.objects.filter(status="Recommended").first()
        # Engineer: firewall and vulnerabilities yes; alerts, IAM no
        self.assertEqual(act(ce, k="blkip", a="198.18.9.9")[0], 200)
        self.assertEqual(act(ce, k="exe", a=x.code)[0], 403)
        self.assertEqual(act(ce, k="acct_new", nu="x_engineer", nr="Admin")[0], 403)
        self.assertEqual(ce.get("/iam/").status_code in (302, 403), True)
        # Viewer: read dashboards and alerts, change nothing
        self.assertEqual(cv.get("/alerts/").status_code, 200)
        for k, extra in (("ast", {"a": a.code, "v": "Resolved"}), ("blkip", {"a": "198.18.9.10"}), ("sim", {"m": 0, "lv": "Low"})):
            self.assertEqual(act(cv, k=k, **extra)[0], 403, k)
        # Vendor: vulnerabilities only, read-only
        self.assertEqual(cvend.get("/vuln/").status_code, 200)
        for p in ("/", "/alerts/", "/iam/", "/audit/"):
            self.assertIn(cvend.get(p).status_code, (302, 403), p)
        self.assertEqual(act(cvend, k="scan")[0], 403)
        self.assertFalse(User.objects.filter(username="x_engineer").exists())


class EngineRobustness(Base):
    """Found in the load test: one log without the expected fields stopped the whole engine tick."""

    def test_incomplete_device_log_does_not_stop_detection(self):
        n = E.now()
        for i in range(3):  # web attack logs that do not say which kind of attack they were
            E.emit("waf_web", n - timedelta(seconds=20 - i), ip="198.18.7.7", host="web-prod-01", fl={})
        E.launch(0, "High", n - timedelta(seconds=30))  # and a brute force at the same time
        E.run_engine(n)
        self.assertTrue(Alert.objects.filter(rule="R-1003").exists(), "web rule still fires")
        self.assertTrue(Alert.objects.filter(rule="R-1001", severity="High").exists(), "other rules unaffected")

    def test_a_failing_rule_does_not_block_the_others(self):
        from unittest import mock
        def boom(w, n, ctx):
            raise RuntimeError("unexpected log")
        E.launch(0, "High", E.now() - timedelta(seconds=30))
        with mock.patch.object(E, "RULES", [boom] + E.RULES[1:]), self.assertLogs("soc.engine", "ERROR"):
            E.run_engine(E.now())
        self.assertFalse(Alert.objects.filter(rule="R-1001").exists())
        E.launch(1, "High", E.now() - timedelta(seconds=30))
        with mock.patch.object(E, "RULES", [boom] + E.RULES[1:]), self.assertLogs("soc.engine", "ERROR"):
            E.run_engine(E.now())
        self.assertTrue(Alert.objects.filter(rule="R-1002").exists())


class PerformanceFixes(Base):
    """Load-test fixes: the engine loads only what the rules read, retention runs in batches."""

    def test_rule_windows_cover_every_rule(self):
        import inspect
        import re
        src = inspect.getsource(E)
        for minutes, types in re.findall(r"w\((\d+), \{([^}]*)\}\)", src):
            for ty in re.findall(r'"(\w+)"', types):
                self.assertIn(ty, E.RULE_WINDOWS, f"{ty} is read by a rule but never loaded")
                self.assertGreaterEqual(E.RULE_WINDOWS[ty], int(minutes), f"{ty} loaded for too short a time")

    def test_travel_matches_the_all_pairs_definition(self):
        import random
        from types import SimpleNamespace as NS
        n = E.now()
        for _ in range(300):
            ls = [NS(cc=random.choice(["ID", "ID", "SG", "CN"]), t=n - timedelta(seconds=random.randrange(0, 7200)))
                  for _ in range(random.randrange(0, 6))]
            old = any(f.cc != e.cc and abs((f.t - e.t).total_seconds()) < 3600
                      for i, e in enumerate(ls) for j, f in enumerate(ls) if i != j)
            self.assertEqual(E._travel(ls), old)

    @override_settings(EVENT_RETENTION_DAYS=8)
    def test_retention_deletes_only_old_events_in_batches(self):
        n = E.now()
        for d in (1, 7, 9, 10):
            E.emit("dns_query", n - timedelta(days=d), user="andi", msg="x")
        self.assertEqual(E.purge_old_events(batch=1), 2)
        self.assertEqual(SecurityEvent.objects.count(), 2)
        self.assertFalse(SecurityEvent.objects.filter(t__lt=n - timedelta(days=8)).exists())


class DowntimeCatchUp(Base):
    """Found in the resilience test: attacks while the engine was stopped were never detected."""

    def test_attack_during_downtime_is_detected_after_restart(self):
        E.launch(1, "High", E.now() - timedelta(minutes=30))
        E.run_engine(E.now())
        self.assertFalse(Alert.objects.filter(rule="R-1002").exists(), "outside the rule window: missed without catch-up")
        minutes, new = E.catch_up(E.now() - timedelta(minutes=45))
        self.assertEqual(minutes, 45)
        self.assertTrue(Alert.objects.filter(rule="R-1002", severity="High").exists())
        self.assertTrue(AuditLog.objects.filter(action__startswith="Engine caught up 45 min").exists())
        self.assertFalse(ResponseAction.objects.filter(status="Executed").exists(), "nothing is executed for the past")

    def test_short_gap_needs_no_catch_up(self):
        self.assertEqual(E.catch_up(E.now() - timedelta(seconds=20)), (0, 0))

    def test_catch_up_is_capped(self):
        minutes, _ = E.catch_up(E.now() - timedelta(days=3), max_hours=2)
        self.assertEqual(minutes, 120)
        self.assertTrue(AuditLog.objects.filter(action__contains="older events were not re-checked").exists())


@override_settings(BACKUP_DAILY=True, BACKUP_HOUR=2)
class DailyBackup(TestCase):
    """The engine starts the encrypted backup once a day from BACKUP_HOUR, and retries a failure after an hour."""

    def run_at(self, hhmm, rc=0, line="2026-12-03 02:00:01 OK: /backups/apsovia-x.dump.enc (1M)", day=3):
        from datetime import datetime
        from unittest import mock

        from django.utils import timezone as tz

        from soc.management.commands import run_engine as R
        t = tz.make_aware(datetime(2026, 12, day, *hhmm))
        calls = []

        class SyncThread:
            def __init__(self, target, name, daemon):
                self.target = target

            def start(self):
                self.target()

            def is_alive(self):
                return False

        def fake_run(cmd, **kw):
            calls.append(cmd)
            return mock.Mock(returncode=rc, stdout=line, stderr="")
        R._backup["thread"] = None
        with mock.patch("threading.Thread", SyncThread), mock.patch("subprocess.run", fake_run):
            started = R.daily_backup(t)
        return started, calls

    def test_not_before_the_hour(self):
        self.assertEqual(self.run_at((1, 59)), (False, []))

    def test_runs_once_a_day_and_records_the_result(self):
        started, calls = self.run_at((2, 0))
        self.assertTrue(started)
        self.assertTrue(calls[0][1].replace("\\", "/").endswith("scripts/backup_db.sh"))  # path separator differs on Windows
        self.assertEqual(Setting.get("backup")["status"], "ok")
        self.assertTrue(AuditLog.objects.filter(action__startswith="Daily backup completed").exists())
        self.assertEqual(self.run_at((14, 0)), (False, []), "only once a day")
        self.assertTrue(self.run_at((2, 5), day=4)[0], "next day again")

    def test_machine_off_at_two_runs_later_the_same_day(self):
        self.assertTrue(self.run_at((9, 30))[0])

    def test_failure_is_retried_after_an_hour(self):
        started, _ = self.run_at((2, 0), rc=1, line="FAILED: pg_dump of apsovia")
        self.assertEqual(Setting.get("backup")["status"], "failed")
        self.assertTrue(AuditLog.objects.filter(action__startswith="Daily backup FAILED").exists())
        self.assertFalse(self.run_at((2, 30))[0], "not retried within the hour")
        self.assertTrue(self.run_at((3, 1))[0], "retried after an hour")

    @override_settings(BACKUP_DAILY=False)
    def test_can_be_switched_off(self):
        self.assertEqual(self.run_at((3, 0)), (False, []))
