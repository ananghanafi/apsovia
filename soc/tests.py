import json

from django.core.management import call_command
from django.test import TestCase

from soc.models import Alert, BlockedIP, Incident, ResponseAction, SecurityEvent
from soc.services import engine as E

PAGES = ["/", "/flow/", "/events/", "/engine/", "/alerts/", "/cases/", "/resp/", "/verify/", "/threat/", "/iam/",
         "/fw/", "/dlp/", "/siem/", "/vuln/", "/intel/", "/risk/", "/mitre/", "/std/0/", "/std/1/", "/std/2/",
         "/std/3/", "/ir/", "/partials/notifications/"]



def _no_mfa_policy():
    """Most tests are about other features; MFA enforcement has its own tests."""
    from soc.models import Setting
    z = Setting.get("zt", {})
    z.update(mfaAll=False, mfaAdm=False)
    Setting.put("zt", z)


from django.test import override_settings  # noqa: E402
from soc import catalog as C  # noqa: E402

class SocTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("seed_demo", verbosity=0)
        _no_mfa_policy()
        from django.contrib.auth.models import User
        cls.user = User.objects.create_superuser("admin", password="Str0ng-pass!")

    def setUp(self):
        self.client.force_login(self.user)

    def act(self, **d):
        return self.client.post("/api/act/", json.dumps(d), content_type="application/json").json()

    def test_all_pages_render(self):
        for p in PAGES:
            self.assertEqual(self.client.get(p).status_code, 200, p)

    def test_alert_status_and_scan_schedule_reject_unknown_values(self):
        code = Alert.objects.first().code
        self.assertEqual(self.act(k="ast", a=code, v="Bogus").get("flash"), "Unknown status")
        self.assertEqual(self.act(k="scs", v="whenever").get("flash"), "Unknown schedule")
        self.assertTrue(self.act(k="ast", a=code, v="Resolved")["ok"])

    def test_seed_creates_engine_alerts(self):
        self.assertTrue(Alert.objects.filter(rule__startswith="R-10").exists())
        self.assertEqual(Incident.objects.count(), 5)

    def test_bruteforce_rule_escalates_to_critical(self):
        E.launch(0, "Critical", E.now() - E.timedelta(seconds=10))
        E.run_engine(E.now())
        a = Alert.objects.filter(rule="R-1001").order_by("-t").first()
        self.assertEqual(a.severity, "Critical")
        self.assertIn("followed by a successful login", a.crit)

    def test_alert_filter_and_search(self):
        r = self.client.get("/alerts/?fs=Critical&partial=1")
        self.assertNotContains(r, '<span class="sev High">')

    def test_block_ip_action(self):
        r = self.act(k="blkip", a="203.0.113.9")
        self.assertTrue(r["ok"])
        self.assertTrue(BlockedIP.objects.filter(ip="203.0.113.9").exists())

    def test_incident_phase_gate(self):
        r = self.act(k="inew", intitle="Test", insev="High")
        code = r["redirect"].split("i=")[1]
        self.assertFalse(self.act(k="iadv", i=code)["ok"])  # triage tasks pending

    def test_approval_requires_soc_lead(self):
        x = ResponseAction.objects.filter(status="Awaiting approval").first()
        from soc.models import Profile
        p = Profile.objects.create(user=self.user, role="Analyst")
        self.assertFalse(self.act(k="apv", a=x.code)["ok"])
        p.soc_lead = True
        p.save()
        self.assertTrue(self.act(k="apv", a=x.code)["ok"])
        x.refresh_from_db()
        self.assertIn(x.status, ("Executed", "Verified", "Verification failed"))

    def test_tick_is_read_only(self):
        n = SecurityEvent.objects.count()
        r = self.client.post("/api/tick/", {"since": "0"}).json()
        self.assertIn("unread", r)
        self.assertIn("engine", r)
        self.assertEqual(SecurityEvent.objects.count(), n)  # the browser no longer drives the engine


class AuthTests(TestCase):
    def setUp(self):
        from django.contrib.auth.models import User
        from django.core.cache import cache
        cache.clear()
        User.objects.create_user("analyst", password="Str0ng-pass!")

    def test_redirects_anonymous(self):
        r = self.client.get("/alerts/")
        self.assertRedirects(r, "/login/?next=/alerts/", fetch_redirect_response=False)
        self.assertEqual(self.client.post("/api/act/").status_code, 401)

    def test_login_success_and_logout(self):
        r = self.client.post("/login/", {"username": "analyst", "password": "Str0ng-pass!", "next": "/alerts/"})
        self.assertRedirects(r, "/alerts/", fetch_redirect_response=False)
        self.client.post("/logout/")
        self.assertEqual(self.client.get("/").status_code, 302)

    def test_open_redirect_blocked(self):
        r = self.client.post("/login/", {"username": "analyst", "password": "Str0ng-pass!", "next": "https://evil.example/"})
        self.assertRedirects(r, "/", fetch_redirect_response=False)

    def test_attempts_then_lock(self):
        bad = {"username": "analyst", "password": "wrong"}
        r = self.client.post("/login/", bad)
        self.assertContains(r, "Incorrect username or password. 4 attempts left.")
        for _ in range(3):
            self.client.post("/login/", bad)
        r = self.client.post("/login/", bad)
        self.assertContains(r, "Account temporarily locked.")
        r = self.client.post("/login/", {"username": "analyst", "password": "Str0ng-pass!"})
        self.assertContains(r, "Account temporarily locked.")


class RbacTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("seed_demo", verbosity=0)
        _no_mfa_policy()
        from django.contrib.auth.models import User
        from soc.models import Profile
        cls.u = {}
        for name, role, lead in [("an", "Analyst", False), ("lead", "Analyst", True), ("vw", "Viewer", False),
                                 ("eng", "Engineer", False), ("vd", "Vendor", False)]:
            u = User.objects.create_user(name, password="x")
            Profile.objects.create(user=u, role=role, soc_lead=lead)
            cls.u[name] = u

    def as_(self, name):
        self.client.force_login(self.u[name])

    def act(self, **d):
        return self.client.post("/api/act/", json.dumps(d), content_type="application/json")

    def test_page_access_follows_matrix(self):
        self.as_("an")
        self.assertEqual(self.client.get("/alerts/").status_code, 200)
        self.assertEqual(self.client.get("/iam/").status_code, 403)
        self.as_("vw")
        self.assertEqual(self.client.get("/fw/").status_code, 403)
        self.assertEqual(self.client.get("/std/0/").status_code, 403)
        self.assertEqual(self.client.get("/vuln/").status_code, 200)
        self.as_("vd")
        self.assertRedirects(self.client.get("/"), "/vuln/", fetch_redirect_response=False)
        self.assertEqual(self.client.get("/alerts/").status_code, 403)

    def test_sidebar_hides_denied_pages(self):
        self.as_("vw")
        r = self.client.get("/alerts/")
        self.assertNotContains(r, 'data-t="iam"')
        self.assertNotContains(r, 'data-t="fw"')
        self.assertContains(r, 'data-t="vuln"')

    def test_write_actions_enforced(self):
        a = Alert.objects.first().code
        self.as_("vw")
        r = self.act(k="ast", a=a, v="Investigating")
        self.assertEqual(r.status_code, 403)
        self.assertIn("read-only", r.json()["flash"])
        self.as_("an")
        self.assertEqual(self.act(k="blkip", a="203.0.113.9").status_code, 403)
        self.assertEqual(self.act(k="mfa", a="u4").status_code, 403)
        self.as_("eng")
        self.assertNotEqual(self.act(k="blkip", v="203.0.113.9").status_code, 403)

    def test_only_soc_lead_approves(self):
        self.as_("an")
        r = self.act(k="apv", a="X")
        self.assertEqual(r.status_code, 403)
        self.assertIn("SOC Lead", r.json()["flash"])
        self.as_("lead")
        self.assertNotEqual(self.act(k="apv", a="X").status_code, 403)


class KpiTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("seed_demo", verbosity=0)
        _no_mfa_policy()
        from django.contrib.auth.models import User
        from soc.models import Profile
        cls.admin = User.objects.create_superuser("a", password="x")
        cls.vw = User.objects.create_user("v", password="x")
        Profile.objects.create(user=cls.vw, role="Viewer")

    def test_cards_link_and_explain(self):
        self.client.force_login(self.admin)
        r = self.client.get("/")
        for h in ('href="/events/?ek=blk&amp;t0=', 'href="/events/?ek=mal&amp;t0=', 'href="/vuln/"', 'href="/events/?ek=sus&amp;t0='):
            self.assertContains(r, h)
        self.assertContains(r, "open now")
        self.assertContains(r, 'title="Every event a defence stopped')

    def test_events_category_filter(self):
        from soc.views import KPI_Q
        self.client.force_login(self.admin)
        r = self.client.get("/events/?ek=mal")
        self.assertEqual(r.context["shown"], SecurityEvent.objects.filter(KPI_Q["mal"], t__lte=E.now()).count())

    def test_viewer_link_respects_rbac(self):
        self.client.force_login(self.vw)
        r = self.client.get("/")
        self.assertContains(r, 'href="/vuln/"')
        self.assertContains(r, 'href="/events/?ek=blk&amp;t0=')


class AttackChartTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("seed_demo", verbosity=0)
        _no_mfa_policy()
        from django.contrib.auth.models import User
        cls.admin = User.objects.create_superuser("a", password="x")

    def test_bars_clickable_and_drilldown(self):
        import html, re
        from soc.views import KPI_Q
        self.client.force_login(self.admin)
        r = self.client.get("/").content.decode()
        r = r[r.index('id="atk-chart"'):r.index('id="ov-chart"')]
        bars = re.findall(r'data-bar="([^"]+)"', r)
        self.assertEqual(len(bars), 42)
        d = json.loads(html.unescape(bars[-2]))
        self.assertEqual(d["total"], sum(x[2] for x in d["items"]))
        self.assertIn("trend", d)
        r = self.client.get(html.unescape(d["href"]))
        self.assertContains(r, "Time window:")
        self.assertEqual(r.context["shown"], d["total"])


class SeverityCardTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("seed_demo", verbosity=0)
        _no_mfa_policy()
        from django.contrib.auth.models import User
        cls.admin = User.objects.create_superuser("a", password="x")

    def test_levels_link_to_matching_alerts(self):
        self.client.force_login(self.admin)
        r = self.client.get("/")
        self.assertContains(r, 'href="/alerts/?fs=Critical&amp;fh=24"')
        n24 = Alert.objects.filter(t__gte=E.now() - E.timedelta(hours=24), severity="High").count()
        r = self.client.get("/alerts/?fs=High&fh=24")
        self.assertEqual(r.context["shown"], n24)
        self.assertContains(r, "last <b>24 hours</b>")


class ThreatSourceTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("seed_demo", verbosity=0)
        _no_mfa_policy()
        from django.contrib.auth.models import User
        cls.admin = User.objects.create_superuser("a", password="x")

    def test_sources_link_and_counts_match(self):
        import html, re
        self.client.force_login(self.admin)
        r = self.client.get("/")
        srcs = r.context["sources"]
        self.assertTrue(srcs)
        self.assertLessEqual(sum(s["p"] for s in srcs), 101)
        body = r.content.decode()
        self.assertIn(html.escape(srcs[0]["href"]), body)
        self.assertIn('class="mhit"', body)
        r = self.client.get(srcs[0]["href"])
        self.assertEqual(r.context["shown"], srcs[0]["c"])
        self.assertContains(r, "selected>" + srcs[0]["name"])


class OverviewTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("seed_demo", verbosity=0)
        _no_mfa_policy()
        from django.contrib.auth.models import User
        cls.admin = User.objects.create_superuser("a", password="x")

    def test_hour_points_clickable_and_match_alerts(self):
        import html, re
        self.client.force_login(self.admin)
        body = self.client.get("/").content.decode()
        i = body.index('id="ov-chart"')
        pts = re.findall(r'data-bar="([^"]+)"', body[i:i + 60000])
        self.assertEqual(len(pts), 24)
        d = max((json.loads(html.unescape(p)) for p in pts), key=lambda x: x["total"])
        self.assertEqual(d["total"], sum(x[2] for x in d["items"]))
        r = self.client.get(html.unescape(d["href"]))
        self.assertEqual(r.context["shown"], d["total"])
        self.assertContains(r, "Time window:")



class EventTotalTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("seed_demo", verbosity=0)
        _no_mfa_policy()
        from django.contrib.auth.models import User
        cls.admin = User.objects.create_superuser("a", password="x")

    def test_blocked_split_links_match(self):
        import html, re
        self.client.force_login(self.admin)
        body = self.client.get("/").content.decode()
        self.assertNotIn("Top Attack Types", body)
        self.assertIn("Total Security Events", body)
        links = dict((m[1], html.unescape(m[0])) for m in re.findall(r'<a class="lgi lgl" href="([^"]+)">.*?</i>(Blocked|Not blocked)<', body))
        nb = self.client.get(links["Blocked"]).context["shown"]
        nn = self.client.get(links["Not blocked"]).context["shown"]
        self.assertGreater(nb, 0)
        self.assertGreater(nn, 0)
        r = self.client.get(links["Blocked"])
        self.assertContains(r, 'value="1" selected')


class MfaIamTests(TestCase):
    """Real sign-in MFA and APSOVIA account administration."""

    @classmethod
    def setUpTestData(cls):
        from django.contrib.auth.models import User
        from soc.models import Profile, Setting
        Setting.put("zt", {"mfaAll": False, "mfaAdm": False})
        cls.adm = User.objects.create_user("boss", password="Adm1n-pass!")
        Profile.objects.create(user=cls.adm, role="Admin", soc_lead=True)
        cls.an = User.objects.create_user("ana", password="Ana-pass-123!")
        Profile.objects.create(user=cls.an, role="Analyst")

    def setUp(self):
        from django.core.cache import cache
        cache.clear()

    def enroll(self, client, user):
        from soc import mfa
        client.force_login(user)
        client.post("/account/", {"a": "mfa_start"})
        sec = client.session["mfa_setup"]
        client.post("/account/", {"a": "mfa_confirm", "code": mfa.code_at(sec, mfa.current_step())})
        user.soc.refresh_from_db()
        return sec

    def act(self, **d):
        return self.client.post("/api/act/", json.dumps(d), content_type="application/json")

    def test_enroll_then_login_needs_code(self):
        from soc import mfa
        sec = self.enroll(self.client, self.an)
        self.assertTrue(self.an.soc.mfa_enabled)
        self.assertEqual(len(self.an.soc.backup_codes), 8)
        self.client.logout()
        r = self.client.post("/login/", {"username": "ana", "password": "Ana-pass-123!"})
        self.assertRedirects(r, "/login/verify/", fetch_redirect_response=False)
        self.assertEqual(self.client.get("/alerts/").status_code, 302)  # not signed in yet
        r = self.client.post("/login/verify/", {"code": "000000"})
        self.assertContains(r, "Incorrect verification code")
        # a code from the step after the enrolment step (enrolment code cannot be replayed)
        code = mfa.code_at(sec, mfa.current_step() + 1)
        r = self.client.post("/login/verify/", {"code": code})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.client.get("/alerts/").status_code, 200)
        self.client.logout()
        self.client.post("/login/", {"username": "ana", "password": "Ana-pass-123!"})
        r = self.client.post("/login/verify/", {"code": code})
        self.assertContains(r, "Incorrect verification code")  # replay rejected

    def test_backup_code_works_once(self):
        from soc import mfa
        self.enroll(self.client, self.an)
        plain, hashed = mfa.new_backup_codes()
        self.an.soc.backup_codes = hashed
        self.an.soc.save()
        for expect_ok in (True, False):
            self.client.logout()
            self.client.post("/login/", {"username": "ana", "password": "Ana-pass-123!"})
            r = self.client.post("/login/verify/", {"mode": "backup", "backup_code": plain[0]})
            self.assertEqual(r.status_code == 302, expect_ok)

    def test_backup_codes_have_enough_entropy_and_legacy_codes_still_work(self):
        from soc import mfa
        plain, hashed = mfa.new_backup_codes()
        self.assertTrue(all(len(c.replace("-", "")) >= 16 for c in plain))  # >= 64 bits
        self.assertEqual(len(set(plain)), len(plain))
        self.assertEqual(mfa.use_backup_code(hashed, plain[0]), hashed[1:])
        legacy = [mfa._h("ab12-cd34")]  # codes issued before the length change
        self.assertEqual(mfa.use_backup_code(legacy, "AB12-CD34"), [])

    def test_lockout_cache_is_not_culled_after_a_few_hundred_entries(self):
        from django.conf import settings
        self.assertGreaterEqual(settings.CACHES["default"]["OPTIONS"]["MAX_ENTRIES"], 100000)

    def test_policy_forces_enrolment(self):
        from soc.models import Setting
        Setting.put("zt", {"mfaAll": True})
        self.client.post("/login/", {"username": "ana", "password": "Ana-pass-123!"})
        r = self.client.get("/alerts/")
        self.assertRedirects(r, "/account/?setup=1", fetch_redirect_response=False)
        self.assertEqual(self.act(k="ast", a="x").status_code, 403)
        self.assertContains(self.client.get("/account/?setup=1"), "Set up MFA to continue")
        Setting.put("zt", {})

    def test_admin_suspend_signs_user_out(self):
        from django.test import Client
        other = Client()
        other.post("/login/", {"username": "ana", "password": "Ana-pass-123!"})
        self.assertEqual(other.get("/alerts/").status_code, 200)
        self.client.force_login(self.adm)
        self.assertEqual(self.act(k="acct_susp", a=self.an.pk).status_code, 200)
        self.assertEqual(other.get("/alerts/").status_code, 302)
        r = self.client.logout() or Client().post("/login/", {"username": "ana", "password": "Ana-pass-123!"})
        self.assertContains(r, "suspended")

    def test_admin_end_session_and_reset_mfa(self):
        from django.test import Client
        from soc.models import LoginSession
        other = Client()
        other.post("/login/", {"username": "ana", "password": "Ana-pass-123!"})
        k = LoginSession.objects.get(user=self.an).session_key
        self.client.force_login(self.adm)
        self.assertEqual(self.act(k="acct_end", a=k).status_code, 200)
        self.assertEqual(other.get("/alerts/").status_code, 302)
        self.enroll(Client(), self.an)
        self.client.force_login(self.adm)
        self.act(k="acct_mfareset", a=self.an.pk)
        self.an.soc.refresh_from_db()
        self.assertFalse(self.an.soc.mfa_enabled)

    def test_temporary_password_must_be_changed_before_anything_else(self):
        from django.test import Client
        self.client.force_login(self.adm)
        self.assertTrue(self.act(k="acct_new", nu="temp1", nr="Engineer").json()["ok"])
        pw = self.client.session["new_acct"]["pw"]
        from django.contrib.auth.models import User
        self.assertTrue(User.objects.get(username="temp1").soc.must_change_password)
        c = Client()
        r = c.post("/login/", {"username": "temp1", "password": pw})
        self.assertRedirects(r, "/account/?change=1", fetch_redirect_response=False)
        self.assertRedirects(c.get("/alerts/"), "/account/?change=1", fetch_redirect_response=False)
        self.assertEqual(c.post("/api/act/", json.dumps({"k": "nread"}), content_type="application/json").status_code, 403)
        self.assertContains(c.get("/account/?change=1"), "Choose a new password")
        c.post("/account/", {"a": "password", "old_password": pw, "new_password1": "Fresh-pass-987!", "new_password2": "Fresh-pass-987!"})
        self.assertFalse(User.objects.get(username="temp1").soc.must_change_password)
        self.assertNotEqual(c.get("/account/").status_code, 302)
        r = c.get("/alerts/")
        self.assertFalse(r.status_code == 302 and "change=1" in r["Location"])

    def test_admin_password_reset_also_forces_a_change(self):
        self.client.force_login(self.adm)
        self.act(k="acct_pwreset", a=self.an.pk)
        self.an.soc.refresh_from_db()
        self.assertTrue(self.an.soc.must_change_password)

    def test_create_account_and_guards(self):
        self.client.force_login(self.adm)
        r = self.act(k="acct_new", nu="newbie", nr="Engineer")
        self.assertTrue(r.json()["ok"])
        pw = self.client.session["new_acct"]["pw"]
        from django.contrib.auth import authenticate
        self.assertIsNotNone(authenticate(username="newbie", password=pw))
        self.assertIn("own Admin", self.act(k="acct_role", a=self.adm.pk, v="Viewer").json()["flash"])
        self.assertIn("own account", self.act(k="acct_susp", a=self.adm.pk).json()["flash"])

    def test_non_admin_cannot_manage_accounts(self):
        self.client.force_login(self.an)
        self.assertEqual(self.act(k="acct_new", nu="x1x", nr="Admin").status_code, 403)
        self.assertEqual(self.act(k="acct_role", a=self.an.pk, v="Admin").status_code, 403)

    def test_password_change_signs_out_other_sessions(self):
        from django.test import Client
        other = Client()
        other.post("/login/", {"username": "ana", "password": "Ana-pass-123!"})
        self.client.post("/login/", {"username": "ana", "password": "Ana-pass-123!"})
        r = self.client.post("/account/", {"a": "password", "old_password": "Ana-pass-123!",
                                           "new_password1": "Tr1cky-new-pass!", "new_password2": "Tr1cky-new-pass!"})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.client.get("/alerts/").status_code, 200)
        self.assertEqual(other.get("/alerts/").status_code, 302)


class ForgotDeleteQrTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        from django.contrib.auth.models import User
        from soc.models import Profile, Setting
        Setting.put("zt", {})
        cls.adm = User.objects.create_user("boss", password="Adm1n-pass!")
        Profile.objects.create(user=cls.adm, role="Admin", soc_lead=True)
        cls.an = User.objects.create_user("ana", password="Ana-pass-123!")
        Profile.objects.create(user=cls.an, role="Analyst")

    def setUp(self):
        from django.core.cache import cache
        cache.clear()

    def act(self, **d):
        return self.client.post("/api/act/", json.dumps(d), content_type="application/json")

    def test_login_page_has_no_sso_and_links_forgot(self):
        r = self.client.get("/login/")
        self.assertNotContains(r, "SSO")
        self.assertContains(r, 'href="/login/forgot/"')

    def _schedule(self):
        from soc import mfa
        p = self.an.soc
        p.mfa_enabled, p.mfa_secret = True, mfa.new_secret()
        p.save()
        code = mfa.code_at(p.mfa_secret, mfa.current_step())
        return self.client.post("/login/forgot/", {"username": "ana", "code": code,
                                                  "new_password1": "Brand-new-pass9", "new_password2": "Brand-new-pass9"})

    def test_forgot_with_mfa_code_is_delayed(self):
        from django.contrib.auth import authenticate
        from soc.models import PendingPasswordReset
        r = self._schedule()
        self.assertContains(r, "Password reset scheduled")
        self.assertTrue(PendingPasswordReset.objects.filter(user=self.an).exists())
        self.assertIsNone(authenticate(username="ana", password="Brand-new-pass9"))  # not yet
        self.assertIsNotNone(authenticate(username="ana", password="Ana-pass-123!"))

    def test_delayed_reset_applies_after_wait(self):
        from django.contrib.auth import authenticate
        from django.utils import timezone
        from soc.models import PendingPasswordReset
        self._schedule()
        PendingPasswordReset.objects.update(ready_at=timezone.now())
        r = self.client.post("/login/", {"username": "ana", "password": "Brand-new-pass9"})
        self.assertEqual(r.status_code, 302)  # MFA step
        self.assertIsNotNone(authenticate(username="ana", password="Brand-new-pass9"))
        self.assertFalse(PendingPasswordReset.objects.exists())

    def test_login_with_current_password_cancels_reset(self):
        from soc.models import AuditLog, PendingPasswordReset
        self._schedule()
        self.client.post("/login/", {"username": "ana", "password": "Ana-pass-123!"})
        self.assertFalse(PendingPasswordReset.objects.exists())
        self.assertTrue(AuditLog.objects.filter(action__contains="cancelled").exists())

    def test_admin_can_cancel_or_approve_scheduled_reset(self):
        from django.contrib.auth import authenticate
        self._schedule()
        self.client.force_login(self.adm)
        self.assertContains(self.client.get("/iam/"), "Scheduled password resets")
        self.assertTrue(self.act(k="acct_rs_apply", a=self.an.pk).json()["ok"])
        self.assertIsNotNone(authenticate(username="ana", password="Brand-new-pass9"))

    def test_forgot_bad_code_and_weak_password(self):
        from soc import mfa
        p = self.an.soc
        p.mfa_enabled, p.mfa_secret = True, mfa.new_secret()
        p.save()
        r = self.client.post("/login/forgot/", {"username": "ana", "code": "000000", "new_password1": "x", "new_password2": "x"})
        self.assertContains(r, "not valid")
        code = mfa.code_at(p.mfa_secret, mfa.current_step())
        r = self.client.post("/login/forgot/", {"username": "ana", "code": code, "new_password1": "12345", "new_password2": "12345"})
        self.assertContains(r, "too short")

    def test_forgot_without_code_creates_request_without_revealing_user(self):
        from soc.models import PasswordResetRequest
        a = self.client.post("/login/forgot/", {"username": "ana"})
        b = self.client.post("/login/forgot/", {"username": "nobody-here"})
        self.assertContains(a, "Request sent")
        self.assertContains(b, "Request sent")
        self.assertEqual(PasswordResetRequest.objects.count(), 1)
        self.client.force_login(self.adm)
        self.assertContains(self.client.get("/iam/"), "Password reset requests")
        self.act(k="acct_pwreset", a=self.an.pk)
        self.assertEqual(PasswordResetRequest.objects.count(), 0)

    def test_delete_account_and_guards(self):
        from django.contrib.auth.models import User
        self.client.force_login(self.adm)
        self.assertContains(self.client.get("/iam/"), "data-confirm=")
        self.assertIn("own account", self.act(k="acct_del", a=self.adm.pk).json()["flash"])
        self.assertTrue(self.act(k="acct_del", a=self.an.pk).json()["ok"])
        self.assertFalse(User.objects.filter(username="ana").exists())

    def test_non_admin_cannot_delete(self):
        self.client.force_login(self.an)
        self.assertEqual(self.act(k="acct_del", a=self.adm.pk).status_code, 403)

    def test_mfa_setup_shows_qr(self):
        self.client.force_login(self.an)
        self.client.post("/account/", {"a": "mfa_start"})
        r = self.client.get("/account/")
        self.assertContains(r, 'class="acc-qr"')
        self.assertContains(r, "<svg")



class EngineWorkerTests(TestCase):
    """manage.py run_engine, demo mode and the simulator switch."""

    @classmethod
    def setUpTestData(cls):
        call_command("seed_demo", verbosity=0)
        _no_mfa_policy()
        from django.contrib.auth.models import User
        from soc.models import Profile
        cls.adm = User.objects.create_superuser("adm", password="x")
        cls.an = User.objects.create_user("an", password="x")
        Profile.objects.create(user=cls.an, role="Analyst")

    def act(self, **d):
        return self.client.post("/api/act/", json.dumps(d), content_type="application/json")

    def test_engine_step_generates_and_publishes_in_demo(self):
        from soc.models import Setting
        n = SecurityEvent.objects.count()
        call_command("run_engine", once=True)
        self.assertGreater(SecurityEvent.objects.count(), n)
        self.assertEqual(Setting.get("engine")["state"], "once")

    def test_no_simulation_when_demo_off_or_switched_off(self):
        from django.test import override_settings
        from soc.models import Setting
        n = SecurityEvent.objects.count()
        with override_settings(DEMO_MODE=False):
            call_command("run_engine", once=True)
        self.assertEqual(SecurityEvent.objects.count(), n)
        Setting.put("sim_on", False)
        call_command("run_engine", once=True)
        self.assertEqual(SecurityEvent.objects.count(), n)

    def test_engine_flashes_reach_the_console(self):
        from soc.management.commands.run_engine import publish
        import time
        since = int(time.time() * 1000) - 1
        publish(["R-1001 fired"])
        self.client.force_login(self.adm)
        r = self.client.post("/api/tick/", {"since": str(since)}).json()
        self.assertIn("R-1001 fired", r["flashes"])

    def test_engine_status_online_offline(self):
        from soc.management.commands.run_engine import heartbeat
        from soc.views import engine_status
        heartbeat("running")
        self.assertTrue(engine_status()["online"])
        heartbeat("stopped")
        self.assertFalse(engine_status()["online"])

    def test_simulator_switch_admin_only_and_demo_only(self):
        from django.test import override_settings
        from soc.models import Setting
        self.client.force_login(self.an)
        self.assertEqual(self.act(k="sim_toggle").status_code, 403)
        self.client.force_login(self.adm)
        self.assertTrue(self.act(k="sim_toggle").json()["ok"])
        self.assertFalse(Setting.get("sim_on"))
        with override_settings(DEMO_MODE=False):
            self.assertFalse(self.act(k="sim_toggle").json()["ok"])
            self.assertFalse(self.act(k="rand").json()["ok"])

    def test_seed_refused_outside_demo(self):
        from django.core.management.base import CommandError
        from django.test import override_settings
        with override_settings(DEMO_MODE=False), self.assertRaises(CommandError):
            call_command("seed_demo", verbosity=0)


class HardeningTests(TestCase):
    """Audit log, idle sign-out, lockout storage and MFA secret encryption."""

    @classmethod
    def setUpTestData(cls):
        from django.contrib.auth.models import User
        from soc.models import Profile, Setting
        Setting.put("zt", {})
        cls.adm = User.objects.create_user("boss", password="Adm1n-pass!")
        Profile.objects.create(user=cls.adm, role="Admin", soc_lead=True)
        cls.an = User.objects.create_user("ana", password="Ana-pass-123!")
        Profile.objects.create(user=cls.an, role="Analyst")

    def setUp(self):
        from django.core.cache import cache
        cache.clear()

    def test_audit_records_actor_ip_target(self):
        from soc.models import AuditLog
        self.client.force_login(self.adm)
        self.client.post("/api/act/", json.dumps({"k": "acct_susp", "a": self.an.pk}), content_type="application/json",
                         REMOTE_ADDR="10.1.2.3")
        x = AuditLog.objects.first()
        self.assertEqual((x.actor, x.ip, x.target), ("boss", "10.1.2.3", "ana"))

    def test_audit_is_append_only(self):
        from django.db import connection, transaction
        from soc.models import AuditLog
        from soc.services.engine import aud
        aud("something")
        x = AuditLog.objects.first()
        x.action = "changed"
        with self.assertRaises(PermissionError):
            x.save()
        with self.assertRaises(PermissionError):
            AuditLog.objects.all().delete()
        with self.assertRaises(Exception), transaction.atomic(), connection.cursor() as c:
            c.execute("DELETE FROM soc_auditlog")

    def test_idle_sign_out_ignores_background_polls(self):
        import time
        self.client.post("/login/", {"username": "ana", "password": "Ana-pass-123!"})
        s = self.client.session
        s["_act"] = time.time() - 29 * 60
        s.save()
        self.client.post("/api/tick/", {"since": "0"}, HTTP_X_BACKGROUND="1")  # does not count as activity
        self.assertLess(self.client.session["_act"], time.time() - 28 * 60)
        s = self.client.session
        s["_act"] = time.time() - 31 * 60
        s.save()
        r = self.client.get("/alerts/")
        self.assertRedirects(r, "/login/?idle=1&next=/alerts/", fetch_redirect_response=False)
        self.assertEqual(self.client.get("/alerts/").status_code, 302)
        self.assertContains(self.client.get("/login/?idle=1"), "without activity")

    def test_lockout_counter_is_in_the_database(self):
        from django.conf import settings
        from django.core.cache import cache
        self.assertEqual(settings.CACHES["default"]["BACKEND"], "django.core.cache.backends.db.DatabaseCache")
        self.client.post("/login/", {"username": "ana", "password": "wrong"})
        self.assertEqual(cache.get("login-fail:ana"), 1)

    def test_client_ip_ignores_forwarded_header_unless_proxy_is_trusted(self):
        import ipaddress
        from django.test import RequestFactory, override_settings
        from soc.auth import client_ip
        rf = RequestFactory()
        spoof = rf.get("/", REMOTE_ADDR="198.51.100.7", HTTP_X_FORWARDED_FOR="1.2.3.4")
        self.assertEqual(client_ip(spoof), "198.51.100.7")  # default: header ignored
        with override_settings(TRUSTED_PROXIES=[ipaddress.ip_network("10.0.0.0/8")]):
            self.assertEqual(client_ip(spoof), "198.51.100.7")  # caller is not a trusted proxy
            via = rf.get("/", REMOTE_ADDR="10.0.0.2", HTTP_X_FORWARDED_FOR="9.9.9.9, 203.0.113.5, 10.0.0.9")
            self.assertEqual(client_ip(via), "203.0.113.5")  # the client's own forged 9.9.9.9 is not used
            bad = rf.get("/", REMOTE_ADDR="10.0.0.2", HTTP_X_FORWARDED_FOR="not-an-ip")
            self.assertEqual(client_ip(bad), "10.0.0.2")

    def test_mfa_secret_encrypted_at_rest(self):
        from django.db import connection
        from soc import mfa
        p = self.an.soc
        sec = mfa.new_secret()
        p.mfa_secret = sec
        p.save()
        with connection.cursor() as c:
            c.execute("SELECT mfa_secret FROM soc_profile WHERE id=%s", [p.pk])
            raw = c.fetchone()[0]
        self.assertTrue(raw.startswith("fernet:"))
        self.assertNotIn(sec, raw)
        p.refresh_from_db()
        self.assertEqual(p.mfa_secret, sec)



class AlertReadTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("seed_demo", verbosity=0)
        _no_mfa_policy()
        from django.contrib.auth.models import User
        cls.a = User.objects.create_superuser("a1", password="x")
        cls.b = User.objects.create_superuser("b1", password="x")

    def test_read_state_is_per_user_and_get_does_not_write(self):
        from soc.models import AlertRead
        from soc.views import unread_count
        al = Alert.objects.filter(t__gte=E.now() - E.timedelta(days=7), t__lte=E.now()).first()
        self.client.force_login(self.a)
        self.client.get(f"/alerts/?sel={al.code}")
        self.client.get(f"/partials/notifications/?sel={al.code}")
        self.assertFalse(AlertRead.objects.exists())  # GET never marks read
        before_b = unread_count(self.b)
        r = self.client.post("/api/act/", json.dumps({"k": "nread", "a": al.code}), content_type="application/json").json()
        self.assertTrue(r["ok"])
        self.assertEqual(unread_count(self.b), before_b)  # other users unaffected
        self.assertEqual(unread_count(self.a), before_b - 1)


class AuditPageAndHeadersTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        from django.contrib.auth.models import User
        from soc.models import Profile, Setting
        Setting.put("zt", {})
        cls.adm = User.objects.create_user("boss", password="x")
        Profile.objects.create(user=cls.adm, role="Admin")
        cls.vw = User.objects.create_user("vw", password="x")
        Profile.objects.create(user=cls.vw, role="Viewer")
        from soc.audit import acting
        from soc.services.engine import aud
        with acting("boss", "10.0.0.5"):
            aud("Block IP 203.0.113.9", target="203.0.113.9")
        with acting("ana", "10.0.0.6"):
            aud('=HYPERLINK("http://evil")', target="x")

    def test_audit_page_filters(self):
        self.client.force_login(self.adm)
        r = self.client.get("/audit/?actor=boss")
        self.assertContains(r, "Block IP 203.0.113.9")
        self.assertNotContains(r, "HYPERLINK")
        r = self.client.get("/audit/?ip=10.0.0.6")
        self.assertContains(r, "HYPERLINK")

    def test_audit_export_is_logged_and_formula_safe(self):
        from soc.models import AuditLog
        self.client.force_login(self.adm)
        r = self.client.get("/audit/export/")
        body = r.content.decode()
        self.assertIn("'=HYPERLINK", body)
        self.assertTrue(AuditLog.objects.filter(action__startswith="Audit log exported", actor="boss").exists())

    def test_viewer_cannot_open_audit(self):
        self.client.force_login(self.vw)
        self.assertEqual(self.client.get("/audit/").status_code, 403)
        self.assertEqual(self.client.get("/audit/export/").status_code, 403)

    def test_security_headers_and_nonce(self):
        r = self.client.get("/login/")
        csp = r["Content-Security-Policy"]
        self.assertIn("script-src 'self' 'nonce-", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("Permissions-Policy", r)
        self.client.force_login(self.adm)
        r = self.client.get("/audit/")
        nonce = r.wsgi_request.csp_nonce
        self.assertIn(f'<script nonce="{nonce}">', r.content.decode())
        self.assertIn(f"'nonce-{nonce}'", r["Content-Security-Policy"])
        self.assertNotIn("onclick=", self.client.get("/verify/").content.decode())

    def test_csrf_cookie_http_only(self):
        from django.conf import settings
        self.assertTrue(settings.CSRF_COOKIE_HTTPONLY)


class Round4Tests(TestCase):
    """Engine lock robustness, no fake data outside demo, failed-login audit, per-IP limit."""

    @classmethod
    def setUpTestData(cls):
        call_command("seed_demo", verbosity=0)
        _no_mfa_policy()
        from django.contrib.auth.models import User
        cls.adm = User.objects.create_superuser("adm", password="Adm1n-pass!")
        for i in range(25):
            User.objects.create_user(f"user{i}", password="Some-pass-123!")

    def setUp(self):
        from django.core.cache import cache
        cache.clear()

    def act(self, **d):
        return self.client.post("/api/act/", json.dumps(d), content_type="application/json")

    def test_engine_lock_detects_loss_and_competitor(self):
        from django.db import connection, connections
        from soc.management.commands.run_engine import LOCK_ID, holds_lock, take_lock
        other = connections.create_connection("default")
        try:
            self.assertTrue(take_lock())
            self.assertTrue(holds_lock())
            with connection.cursor() as c:  # simulate losing the lock (as if the connection had dropped)
                c.execute("SELECT pg_advisory_unlock(%s)", [LOCK_ID])
            self.assertFalse(holds_lock())
            with other.cursor() as c:  # another engine grabs it meanwhile
                c.execute("SELECT pg_try_advisory_lock(%s)", [LOCK_ID])
                self.assertTrue(c.fetchone()[0])
            self.assertFalse(take_lock())  # so this engine must wait, not keep working
            with other.cursor() as c:
                c.execute("SELECT pg_advisory_unlock(%s)", [LOCK_ID])
            self.assertTrue(take_lock())
        finally:
            with connection.cursor() as c:
                c.execute("SELECT pg_advisory_unlock_all()")
            other.close()

    def test_no_simulated_ddos_or_scan_outside_demo(self):
        from django.test import override_settings
        from soc.models import ScanRun, Setting, Vulnerability
        self.client.force_login(self.adm)
        n_ev, n_v = SecurityEvent.objects.count(), Vulnerability.objects.count()
        with override_settings(DEMO_MODE=False):
            self.assertIn("No DDoS mitigation", self.act(k="ddon").json()["flash"])
            self.assertIn("No vulnerability scanner", self.act(k="scan").json()["flash"])
            Setting.put("scan", {"run": True, "t0": (E.now() - E.timedelta(minutes=1)).isoformat(), "dur": 1})
            runs = ScanRun.objects.count()
            call_command("run_engine", once=True)
        self.assertEqual(SecurityEvent.objects.count(), n_ev)
        self.assertEqual(Vulnerability.objects.count(), n_v)
        self.assertEqual(ScanRun.objects.count(), runs)
        self.assertFalse(Setting.get("scan")["run"])

    def test_failed_sign_ins_and_lockout_are_audited(self):
        from soc.models import AuditLog
        for _ in range(5):
            self.client.post("/login/", {"username": "user1", "password": "nope"}, REMOTE_ADDR="198.51.100.7")
        fails = AuditLog.objects.filter(action__startswith="Failed sign-in for 'user1'")
        self.assertEqual(fails.count(), 5)
        self.assertEqual((fails[0].actor, fails[0].ip, fails[0].target), ("anonymous", "198.51.100.7", "user1"))
        self.assertTrue(AuditLog.objects.filter(action__startswith="Account 'user1' locked").exists())
        self.assertNotIn("nope", " ".join(AuditLog.objects.values_list("action", flat=True)))  # never log passwords

    def test_per_ip_limit_stops_password_spraying(self):
        from django.conf import settings
        from soc.models import AuditLog
        spray = "203.0.113.50"
        for i in range(settings.LOGIN_IP_MAX_ATTEMPTS):  # one guess per account: no account ever locks
            self.client.post("/login/", {"username": f"user{i}", "password": "Winter2026!"}, REMOTE_ADDR=spray)
        r = self.client.post("/login/", {"username": "user24", "password": "Some-pass-123!"}, REMOTE_ADDR=spray)
        self.assertContains(r, "Too many failed attempts from your network")  # even a correct password is refused
        self.assertTrue(AuditLog.objects.filter(action__startswith=f"IP {spray} blocked").exists())
        r = self.client.post("/login/", {"username": "user24", "password": "Some-pass-123!"}, REMOTE_ADDR="192.0.2.10")
        self.assertEqual(r.status_code, 302)  # other networks are unaffected



class ConsistencyTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("seed_demo", verbosity=0)
        _no_mfa_policy()
        from django.contrib.auth.models import User
        cls.adm = User.objects.create_superuser("adm", password="x")

    def test_blocked_attacks_equals_blocked_in_total_card(self):
        import html, re
        call_command("run_engine", once=True)
        self.client.force_login(self.adm)
        r = self.client.get("/")
        kpi = next(k for k in r.context["kpis"] if k["title"] == "Blocked Attacks")
        body = r.content.decode()
        blocked = re.search(r'</i>Blocked<span class="lgc">([\d,]+)</span>', body).group(1)
        self.assertEqual(f"{kpi['v']:,}", blocked)
        self.assertEqual(self.client.get(html.unescape(kpi["href"])).context["shown"], kpi["v"])

    def test_deny_events_are_always_blocked(self):
        from soc.services.engine import build_event, finalize
        self.assertTrue(finalize(build_event("fw_deny", E.now(), ip="198.51.100.4")).blocked)
        self.assertFalse(SecurityEvent.objects.filter(ev__in=["fw_deny", "waf_block"], blocked=False).exists())

    def test_simulator_switch_reports_state(self):
        self.client.force_login(self.adm)
        r = self.client.post("/api/act/", json.dumps({"k": "sim_toggle"}), content_type="application/json").json()
        self.assertTrue(r["ok"])
        self.assertIn("sim_on", r)
        self.assertTrue(r["norefresh"])


class StaleSessionTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        from django.contrib.auth.models import User
        from soc.models import Profile, Setting
        Setting.put("zt", {})
        cls.adm = User.objects.create_user("boss", password="Adm1n-pass!")
        Profile.objects.create(user=cls.adm, role="Admin")
        cls.an = User.objects.create_user("ana", password="Ana-pass-123!")
        Profile.objects.create(user=cls.an, role="Analyst")

    def _closed_browser_session(self):
        """Ana signs in, then closes the browser without signing out; 40 minutes pass."""
        from django.test import Client
        from django.utils import timezone
        from soc.models import LoginSession
        c = Client()
        c.post("/login/", {"username": "ana", "password": "Ana-pass-123!"})
        s = LoginSession.objects.get(user=self.an)
        LoginSession.objects.filter(pk=s.pk).update(last_seen=timezone.now() - E.timedelta(minutes=40))
        return c, s.session_key

    def test_stale_session_hidden_then_purged(self):
        from django.contrib.sessions.models import Session
        from soc.auth import purge_stale_sessions
        from soc.models import AuditLog, LoginSession
        c, key = self._closed_browser_session()
        self.client.force_login(self.adm)
        r = self.client.get("/iam/")
        self.assertNotIn(key, r.content.decode())  # not listed as signed in
        stale, _ = purge_stale_sessions()
        self.assertEqual(stale, 1)
        self.assertFalse(LoginSession.objects.filter(session_key=key).exists())
        self.assertFalse(Session.objects.filter(session_key=key).exists())
        self.assertEqual(c.get("/alerts/").status_code, 302)  # that browser cookie no longer works
        self.assertTrue(AuditLog.objects.filter(action__contains="without activity", target="ana").exists())

    def test_active_session_kept(self):
        from django.test import Client
        from soc.auth import purge_stale_sessions
        from soc.models import LoginSession
        c = Client()
        c.post("/login/", {"username": "ana", "password": "Ana-pass-123!"})
        self.assertEqual(purge_stale_sessions()[0], 0)
        self.assertTrue(LoginSession.objects.filter(user=self.an).exists())
        self.assertEqual(c.get("/alerts/").status_code, 200)

    def test_engine_runs_housekeeping(self):
        from soc.management.commands.run_engine import housekeeping
        from soc.models import LoginSession
        self._closed_browser_session()
        housekeeping(force=True)
        self.assertFalse(LoginSession.objects.exists())


class CriticalEmailTests(TestCase):
    """Critical incident email: only real (ingested) detections, Critical only, once per incident."""

    @classmethod
    def setUpTestData(cls):
        call_command("seed_demo", verbosity=0)
        _no_mfa_policy()
        from django.contrib.auth.models import User
        cls.adm = User.objects.create_superuser("adm", password="x")

    def attack(self, level="Critical", origin="ingested", ip="198.18.0.10", dst="10.10.1.5", method=0, mix=False):
        """Feed one brute-force scenario through the real detection pipeline."""
        from soc.models import Counter
        steps = E.spec(method, C.SEVR[level])
        t0 = E.now() - E.timedelta(seconds=30)
        objs = []
        for k, (off, ev, o) in enumerate(steps):
            o = dict(o, ip=ip, dst_ip=dst, origin=("simulated" if mix and k == 0 else origin))
            objs.append(E.finalize(E.build_event(ev, t0 + off * E.ms, **o), set()))
        SecurityEvent.objects.bulk_create(objs)
        Counter.add("evn", len(objs))
        E.run_engine(E.now())
        return Alert.objects.filter(ip=ip).order_by("-t").first()

    def logs(self):
        from soc.models import NotificationLog
        return NotificationLog.objects.filter(kind="critical_incident")

    @override_settings(NOTIFY_CRITICAL_EMAILS="aliapatriciaaa@gmail.com")
    def test_real_critical_incident_queues_one_email_with_db_facts(self):
        a = self.attack()
        self.assertEqual((a.severity, a.origin), ("Critical", "ingested"))
        self.assertEqual(self.logs().count(), 1)
        n = self.logs().get()
        i = a.incident
        self.assertEqual(n.incident, i)
        self.assertEqual(n.subject, f"[APSOVIA] CRITICAL SECURITY ALERT — {a.title}")
        self.assertEqual(n.recipients, ["aliapatriciaaa@gmail.com"])
        for k, v in [("Incident ID", i.code), ("Source IP", "198.18.0.10"), ("Destination IP", "10.10.1.5"),
                     ("Detection Rule", "R-1001"), ("Affected Asset", a.asset), ("Recommended Actions", "Block source IP")]:
            self.assertIn(k, n.body)
            self.assertIn(v, n.body)
        self.assertIn(a.crit, n.body)

    def test_deduplicated_per_incident(self):
        a = self.attack()
        E.run_engine(E.now())
        from soc import notify
        self.assertIsNone(notify.critical_incident(a.incident, a))  # same incident again: nothing new
        self.assertEqual(self.logs().count(), 1)

    def test_simulated_or_mixed_evidence_never_emails(self):
        self.assertEqual(self.attack(origin="simulated", ip="198.18.0.20").severity, "Critical")
        a = self.attack(mix=True, ip="198.18.0.21")
        self.assertEqual(a.origin, "simulated")  # one simulated event taints the evidence
        call_command("run_engine", once=True)  # demo traffic + simulator
        E.launch(0, "Critical")
        E.run_engine(E.now() + E.timedelta(seconds=5))
        self.assertEqual(self.logs().count(), 0)

    def test_high_and_lower_never_email(self):
        for lv, ip in (("High", "198.18.0.30"), ("Medium", "198.18.0.31"), ("Low", "198.18.0.32")):
            self.attack(level=lv, ip=ip)
        self.assertEqual(self.logs().count(), 0)

    def test_manual_severity_or_manual_incident_never_emails(self):
        a = self.attack(level="High", ip="198.18.0.40")
        self.client.force_login(self.adm)
        if a.incident:
            self.client.post("/api/act/", json.dumps({"k": "isev", "i": a.incident.code, "v": "Critical"}),
                             content_type="application/json")
        self.client.post("/api/act/", json.dumps({"k": "inew", "v": "Critical"}), content_type="application/json")
        self.assertEqual(self.logs().count(), 0)

    @override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend", EMAIL_HOST="smtp.test", NOTIFY_TRANSPORT="smtp",
                       NOTIFY_CRITICAL_EMAILS="aliapatriciaaa@gmail.com", DEFAULT_FROM_EMAIL="apsovia@test")
    def test_delivery_records_sent(self):
        from django.core import mail
        from soc import notify
        self.attack()
        self.assertEqual(notify.deliver_due(), 1)
        n = self.logs().get()
        self.assertEqual((n.status, n.attempts), ("sent", 1))
        self.assertIsNotNone(n.sent_at)
        self.assertEqual(len(mail.outbox), 1)
        m = mail.outbox[0]
        self.assertEqual(m.to, ["aliapatriciaaa@gmail.com"])
        self.assertTrue(m.subject.startswith("[APSOVIA] CRITICAL SECURITY ALERT — "))
        self.assertIn("text/html", [t for _, t in m.alternatives])
        self.assertEqual(notify.deliver_due(), 0)  # never sent twice

    @override_settings(EMAIL_HOST="", NOTIFY_TRANSPORT="smtp", NOTIFY_CRITICAL_EMAILS="aliapatriciaaa@gmail.com")
    def test_failure_is_logged_retried_then_final(self):
        from django.utils import timezone
        from soc import notify
        self.attack()
        n = self.logs().get()
        for k in range(5):
            type(n).objects.filter(pk=n.pk).update(next_attempt=timezone.now())
            notify.deliver_due()
        n.refresh_from_db()
        self.assertEqual((n.status, n.attempts), ("failed", 5))
        self.assertEqual(len(n.errors), 5)
        self.assertIn("SMTP is not configured", n.errors[-1][1])

    def test_history_page(self):
        self.attack()
        self.client.force_login(self.adm)
        r = self.client.get("/audit/notifications/")
        self.assertContains(r, "Email Notification History")
        self.assertContains(r, self.logs().get().incident.code)


    @override_settings(NOTIFY_TRANSPORT="blast", BLAST_BASE_URL="https://gw.test", BLAST_APP_UUID="56",
                       BLAST_CLIENT_KEY="k", BLAST_SECRET_TOKEN="t",
                       NOTIFY_CRITICAL_EMAILS="aliapatriciaaa@gmail.com,fachrizal@wikagedung.id")
    def test_blast_gateway_one_request_per_recipient_and_partial_retry(self):
        import io
        from unittest import mock
        from django.utils import timezone
        from soc import notify
        sent = []

        class Resp(io.BytesIO):
            status = 202
            def __enter__(self): return self
            def __exit__(self, *a): return False

        def fake(req, timeout=0, context=None):
            assert context is not None and context.verify_mode.name == "CERT_REQUIRED"
            import json as j
            body = j.loads(req.data)
            sent.append((req.full_url, req.headers.get("X-client-key"), body))
            if body["email"].endswith("wikagedung.id") and len(sent) == 2:
                import urllib.error
                raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, io.BytesIO(b'{"message":"IP not allowed"}'))
            return Resp(b'{"status":"success","message":"Email queued for delivery","data":{"notification_id":"n-%d"}}' % len(sent))

        self.attack()
        with mock.patch("urllib.request.urlopen", fake):
            self.assertFalse(notify.deliver_due())  # first attempt: one recipient refused
            n = self.logs().get()
            self.assertEqual(n.status, "pending")
            self.assertEqual(n.delivery["aliapatriciaaa@gmail.com"]["status"], "queued")
            self.assertIn("IP not allowed", n.errors[-1][1])
            type(n).objects.filter(pk=n.pk).update(next_attempt=timezone.now())
            self.assertEqual(notify.deliver_due(), 1)  # retry only the failed recipient
        n.refresh_from_db()
        self.assertEqual(n.status, "sent")
        self.assertEqual([b["email"] for _, _, b in sent],
                         ["aliapatriciaaa@gmail.com", "fachrizal@wikagedung.id", "fachrizal@wikagedung.id"])
        url, key, body = sent[0]
        self.assertEqual(url, "https://gw.test/api/v1/notify/email-external")
        self.assertEqual((key, body["app_uuid"]), ("k", "56"))
        self.assertTrue(body["title"].startswith("[APSOVIA] CRITICAL SECURITY ALERT — "))
        self.assertIn("APSOVIA Security Operations Center", body["content"])
        self.assertNotIn("<", body["content"])  # plain text: the gateway shows tags literally
        self.assertIn("Incident ID:", body["content"])


    @override_settings(EMAIL_HOST="", NOTIFY_TRANSPORT="smtp", NOTIFY_CRITICAL_EMAILS="aliapatriciaaa@gmail.com")
    def test_failed_smtp_test_is_never_retried(self):
        from django.core.management.base import CommandError
        from soc import notify
        from soc.models import NotificationLog
        with self.assertRaises(CommandError):
            call_command("notify_test")
        n = NotificationLog.objects.get(kind="smtp_test")
        self.assertEqual((n.status, n.attempts), ("failed", 1))
        NotificationLog.objects.filter(pk=n.pk).update(next_attempt=E.now())
        self.assertEqual(notify.deliver_due(), 0)
        n.refresh_from_db()
        self.assertEqual(n.attempts, 1)


class ActionOutputFixTests(TestCase):
    """Honest action outputs, escalation emails, protected list, deterministic High incidents, real owners."""

    @classmethod
    def setUpTestData(cls):
        call_command("seed_demo", verbosity=0)
        _no_mfa_policy()
        from django.contrib.auth.models import User
        from soc.models import Profile
        cls.adm = User.objects.create_superuser("adm", password="x")
        cls.ana = User.objects.create_user("ana", password="x")
        Profile.objects.create(user=cls.ana, role="Analyst")
        cls.vw = User.objects.create_user("vw", password="x")
        Profile.objects.create(user=cls.vw, role="Viewer")

    def act(self, **d):
        return self.client.post("/api/act/", json.dumps(d), content_type="application/json").json()

    def inc(self, origin="simulated", sev="High"):
        i = E.new_inc("Test incident", sev, auto=True, assets=["web-prod-01"], iocs=[{"t": "IP", "v": "198.18.5.5"}], origin=origin)
        return i

    # 1. escalate / management update
    @override_settings(NOTIFY_ESCALATION_EMAILS="aliapatriciaaa@gmail.com")
    def test_escalate_real_incident_queues_email_and_honest_timeline(self):
        from soc.models import NotificationLog
        self.client.force_login(self.ana)
        i = self.inc(origin="ingested")
        r = self.act(k="iesc", i=i.code)
        self.assertIn("escalation email queued to aliapatriciaaa@gmail.com", r["flash"])
        n = NotificationLog.objects.get(kind="escalation")
        self.assertEqual(n.recipients, ["aliapatriciaaa@gmail.com"])
        self.assertIn("ESCALATION", n.subject)
        self.assertIn(i.code, n.body)
        tl = i.timeline.first().tx
        self.assertNotIn("CISO and management notified", tl)
        self.assertIn("escalation email queued", tl)
        self.act(k="icomm", i=i.code)
        self.assertTrue(NotificationLog.objects.filter(kind="mgmt_update", incident=i).exists())

    @override_settings(NOTIFY_ESCALATION_EMAILS="aliapatriciaaa@gmail.com")
    def test_escalate_demo_incident_sends_nothing_and_says_so(self):
        from soc.models import NotificationLog
        self.client.force_login(self.ana)
        i = self.inc(origin="simulated")
        r = self.act(k="iesc", i=i.code)
        self.assertIn("no email sent (incident built from simulated/demo data)", r["flash"])
        r = self.act(k="icomm", i=i.code)
        self.assertIn("no email sent", r["flash"])
        self.assertFalse(NotificationLog.objects.exists())

    # 2. reset credentials
    def test_reset_credentials_is_labelled_as_manual_record(self):
        self.client.force_login(self.ana)
        i = self.inc()
        r = self.act(k="icred", i=i.code)
        self.assertIn("Manual credential reset recorded", r["flash"])
        self.assertNotIn("simulated", i.timeline.first().tx)
        self.assertContains(self.client.get(f"/cases/?i={i.code}"), "Record manual credential reset")

    # 3. device actions are honest
    def test_device_actions_say_recorded_in_apsovia_only(self):
        self.client.force_login(self.adm)
        a = Alert.objects.exclude(ip="").first()
        BlockedIP.objects.filter(ip=a.ip).delete()
        self.assertIn("Recorded in APSOVIA only: no firewall connector", self.act(k="blk", a=a.code)["flash"])
        self.assertIn("no EDR connector", self.act(k="iso", a=a.code)["flash"])
        self.assertContains(self.client.get("/intel/"), "Not connected to real devices yet")

    # 4. protected list
    def test_protected_list_blocks_every_path(self):
        from soc.models import ResponseAction, Setting
        self.client.force_login(self.adm)
        r = self.act(k="prot_save", pips="198.18.9.0/24\nnot-an-ip", phosts="", paccts="")
        self.assertFalse(r["ok"])
        self.assertTrue(self.act(k="prot_save", pips="198.18.9.0/24", phosts="web-prod-01", paccts="dimas")["ok"])
        self.assertIn("protected list", self.act(k="blkip", a="198.18.9.7")["flash"])
        self.assertFalse(BlockedIP.objects.filter(ip="198.18.9.7").exists())
        a = Alert.objects.exclude(ip="").first()
        a.asset = "web-prod-01"
        a.save()
        self.assertIn("protected list", self.act(k="iso", a=a.code)["flash"])
        x = ResponseAction.objects.create(code="RSP-T1", alert=a, method=0, key="blk", title="Block", target="198.18.9.8",
                                          risk="Low", status="Recommended", t=E.now())
        self.assertFalse(E.exec_act(x, "Auto (low risk)"))
        x.refresh_from_db()
        self.assertEqual(x.status, "Rejected")
        self.assertFalse(BlockedIP.objects.filter(ip="198.18.9.8").exists())
        self.client.force_login(self.ana)
        self.assertFalse(self.act(k="prot_save", pips="", phosts="", paccts="")["ok"])  # Admin only

    # 5. deterministic High incidents
    def test_every_high_alert_gets_an_incident(self):
        from soc.models import Counter
        for k in range(4):
            ip = f"198.18.7.{10 + k}"
            steps = E.spec(0, 2)  # High
            t0 = E.now() - E.timedelta(seconds=30)
            objs = [E.finalize(E.build_event(ev, t0 + off * E.ms, **dict(o, ip=ip)), set()) for off, ev, o in steps]
            SecurityEvent.objects.bulk_create(objs)
            Counter.add("evn", len(objs))
            E.run_engine(E.now())
            a = Alert.objects.filter(ip=ip).first()
            self.assertEqual(a.severity, "High")
            self.assertIsNotNone(a.incident, f"High alert {ip} has no incident")

    # 6. owners are APSOVIA accounts
    def test_owner_choices_are_apsovia_accounts(self):
        from soc.views import owner_choices
        self.client.force_login(self.ana)
        i = self.inc()
        self.assertEqual(owner_choices()[0], "Unassigned")
        self.assertIn("ana", owner_choices())
        self.assertNotIn("vw", owner_choices())  # Viewer cannot handle incidents
        self.assertFalse(self.act(k="iown", i=i.code, v="Rina Putri")["ok"])
        self.assertTrue(self.act(k="iown", i=i.code, v="adm")["ok"])
        self.act(k="iack", i=self.inc().code)
        self.assertEqual(type(i).objects.order_by("-id").first().owner, "ana")


class ActionOutputPart2Tests(TestCase):
    """False positive, reopen, release isolation, block expiry, device commands, audit of notes/tasks/playbook."""

    @classmethod
    def setUpTestData(cls):
        call_command("seed_demo", verbosity=0)
        _no_mfa_policy()
        from django.contrib.auth.models import User
        from soc.models import Profile
        cls.ana = User.objects.create_user("ana", password="x")
        Profile.objects.create(user=cls.ana, role="Analyst")
        cls.adm = User.objects.create_superuser("adm", password="x")

    def setUp(self):
        self.client.force_login(self.ana)

    def act(self, **d):
        return self.client.post("/api/act/", json.dumps(d), content_type="application/json").json()

    # 7
    def test_false_positive_needs_reason_withdraws_actions_and_counts_per_rule(self):
        from soc.models import AuditLog, ResponseAction
        a = Alert.objects.filter(method=0).first()
        x = ResponseAction.objects.create(code="RSP-FP1", alert=a, method=0, key="mfa", title="t", target="dimas",
                                          risk="Medium", status="Awaiting approval", t=E.now())
        self.assertFalse(self.act(k="afp", a=a.code, fpr="short")["ok"])
        self.assertFalse(self.act(k="ast", a=a.code, v="False positive")["ok"])
        r = self.act(k="afp", a=a.code, fpr="Admin testing the VPN with wrong passwords")
        self.assertTrue(r["ok"])
        a.refresh_from_db()
        x.refresh_from_db()
        self.assertEqual((a.status, a.fp_by), ("False positive", "ana"))
        self.assertEqual(x.status, "Rejected")
        self.assertTrue(AuditLog.objects.filter(action__contains="marked false positive", target=a.code).exists())
        self.assertNotIn(a, list(Alert.objects.exclude(status__in=Alert.CLOSED)))
        page = self.client.get("/engine/").content.decode()
        self.assertIn("False positives", page)
        self.act(k="ast", a=a.code, v="Investigation")  # reopening the alert clears the mark
        a.refresh_from_db()
        self.assertEqual(a.fp_reason, "")

    # 8
    def test_reopen_closed_incident(self):
        i = E.new_inc("Closed one", "High", auto=True, assets=["web-prod-01"])
        i.stage, i.closed = 5, E.now()
        i.save()
        self.assertFalse(self.act(k="ireopen", i=i.code, rr="no")["ok"])
        self.assertTrue(self.act(k="ireopen", i=i.code, rr="Same attacker came back an hour later")["ok"])
        i.refresh_from_db()
        self.assertEqual((i.stage, i.closed, i.reopened), (1, None, 1))
        self.assertFalse(self.act(k="ireopen", i=i.code, rr="Same attacker came back an hour later")["ok"])

    # 9
    def test_release_isolation(self):
        from soc.models import DeviceCommand, Host
        Host.objects.get_or_create(name="fin-srv-03")
        i = E.new_inc("Malware", "High", auto=True, assets=["fin-srv-03"])
        self.act(k="iiso", i=i.code, a=0)
        self.assertTrue(Host.objects.get(name="fin-srv-03").isolated)
        r = self.act(k="iunis", i=i.code, a=0)
        self.assertIn("released", r["flash"])
        self.assertFalse(Host.objects.get(name="fin-srv-03").isolated)
        self.assertEqual(list(DeviceCommand.objects.filter(target="fin-srv-03").values_list("kind", flat=True).order_by("created")),
                         ["isolate_host", "release_host"])

    # 10
    @override_settings(BLOCK_TTL_HOURS=24)
    def test_blocks_expire_and_are_lifted(self):
        from soc.models import AuditLog, BlockedIP, DeviceCommand
        ok, msg = E.add_bl("198.18.3.3", "test")
        self.assertIn("until", msg)
        b = BlockedIP.objects.get(ip="198.18.3.3")
        self.assertAlmostEqual((b.expires_at - b.t).total_seconds(), 24 * 3600, delta=5)
        self.client.force_login(self.adm)
        r = self.act(k="blkip", a="198.18.3.4", bdur="0")
        self.assertIn("permanently", r["flash"])
        self.assertIsNone(BlockedIP.objects.get(ip="198.18.3.4").expires_at)
        BlockedIP.objects.filter(ip="198.18.3.3").update(expires_at=E.now() - E.timedelta(minutes=1))
        self.assertFalse(E.is_bl("198.18.3.3"))  # expired blocks no longer count, even before clean-up
        self.assertEqual(E.expire_blocks(), 1)
        self.assertFalse(BlockedIP.objects.filter(ip="198.18.3.3").exists())
        self.assertTrue(DeviceCommand.objects.filter(kind="unblock_ip", target="198.18.3.3").exists())
        self.assertTrue(AuditLog.objects.filter(action__startswith="Unblock IP 198.18.3.3: block expired").exists())

    # 11
    def test_device_commands_local_without_connector_and_delivered_with_one(self):
        from soc import connectors
        from soc.models import DeviceCommand
        E.add_bl("198.18.4.4", "test", quiet=True)
        c = DeviceCommand.objects.get(kind="block_ip", target="198.18.4.4")
        self.assertEqual(c.status, "local")
        calls = []
        try:
            connectors.register("block_ip", lambda cmd: calls.append(cmd.target) or "added to APSOVIA-BLOCK")
            E.add_bl("198.18.4.5", "test", quiet=True)
            c = DeviceCommand.objects.get(target="198.18.4.5")
            self.assertEqual(c.status, "queued")
            self.assertEqual(connectors.deliver_due(), 1)
            c.refresh_from_db()
            self.assertEqual((c.status, calls), ("applied", ["198.18.4.5"]))

            def boom(cmd):
                raise ConnectionError("firewall unreachable")
            connectors.register("block_ip", boom)
            E.add_bl("198.18.4.6", "test", quiet=True)
            c = DeviceCommand.objects.get(target="198.18.4.6")
            for _ in range(5):
                DeviceCommand.objects.filter(pk=c.pk).update(next_attempt=E.now())
                connectors.deliver_due()
            c.refresh_from_db()
            self.assertEqual((c.status, c.attempts), ("failed", 5))
            self.assertIn("firewall unreachable", c.log[-1][1])
        finally:
            connectors.REGISTRY.clear()

    def test_device_command_stuck_in_sending_is_requeued(self):
        from soc import connectors
        from soc.models import DeviceCommand
        calls = []
        try:
            connectors.register("block_ip", lambda cmd: calls.append(cmd.target) or "ok")
            E.add_bl("198.18.4.7", "test", quiet=True)
            c = DeviceCommand.objects.get(target="198.18.4.7")
            self.assertEqual(len(connectors._claim()), 1)  # claimed, then the engine "crashes" before delivering
            c.refresh_from_db()
            self.assertEqual(c.status, "sending")
            self.assertEqual(connectors.release_stuck(), 0)  # a fresh claim is left alone
            DeviceCommand.objects.filter(pk=c.pk).update(last_attempt=E.now() - E.timedelta(minutes=10))
            self.assertEqual(connectors.release_stuck(), 1)
            self.assertEqual(connectors.deliver_due(), 1)
            c.refresh_from_db()
            self.assertEqual((c.status, calls), ("applied", ["198.18.4.7"]))
        finally:
            connectors.REGISTRY.clear()

    def test_response_center_shows_device_status(self):
        self.assertContains(self.client.get("/resp/"), "Device commands")

    # 12
    def test_notes_tasks_and_playbook_are_audited(self):
        from soc.models import AuditLog
        i = E.new_inc("Audit me", "Medium", auto=True)
        self.act(k="inote", i=i.code, inote="Called the user, login was not theirs")
        self.act(k="itask", i=i.code, a=i.tasks.first().order)
        self.act(k="chk", a="1-2", v=True)
        acts = list(AuditLog.objects.filter(actor="ana").values_list("action", flat=True))
        self.assertTrue(any("note added" in x for x in acts))
        self.assertTrue(any("task completed" in x for x in acts))
        self.assertTrue(any(x.startswith("Playbook step checked: 2. Detection & Analysis") for x in acts))


class AutomationSafetyTests(TestCase):
    """Observation mode and the circuit breaker for automatic actions."""

    @classmethod
    def setUpTestData(cls):
        call_command("seed_demo", verbosity=0)
        _no_mfa_policy()
        from django.contrib.auth.models import User
        from soc.models import Profile
        cls.lead = User.objects.create_user("lead", password="x")
        Profile.objects.create(user=cls.lead, role="Analyst", soc_lead=True)
        cls.ana = User.objects.create_user("ana", password="x")
        Profile.objects.create(user=cls.ana, role="Analyst")

    def act(self, **d):
        return self.client.post("/api/act/", json.dumps(d), content_type="application/json")

    def proposal(self, n, key="blk"):
        from soc.models import ResponseAction
        a = Alert.objects.first()
        return ResponseAction.objects.create(code=f"RSP-G{n}", alert=a, method=0, key=key, title="Block", target=f"198.18.20.{n}",
                                             risk="Low", status="Recommended", t=E.now(), auto_at=E.now() - E.timedelta(seconds=1))

    def test_observation_mode_holds_auto_actions_and_device_commands(self):
        from soc import connectors, guard
        from soc.models import DeviceCommand
        self.client.force_login(self.lead)
        self.assertTrue(self.act(k="obs_toggle").json()["ok"])
        self.assertTrue(guard.observing())
        x = self.proposal(1)
        E.resp_tick(E.now())
        x.refresh_from_db()
        self.assertEqual((x.status, x.would_auto, x.auto_at), ("Recommended", True, None))
        self.assertFalse(BlockedIP.objects.filter(ip="198.18.20.1").exists())
        try:  # queued device commands are held too
            connectors.register("block_ip", lambda c: "ok")
            E.add_bl("198.18.20.99", "manual", quiet=True)  # people can still act by hand
            self.assertEqual(connectors.deliver_due(), 0)
            self.assertEqual(DeviceCommand.objects.get(target="198.18.20.99").status, "queued")
        finally:
            connectors.REGISTRY.clear()
        self.assertContains(self.client.get("/resp/"), "would have run automatically")
        self.assertContains(self.client.get("/alerts/"), "Observation mode")
        self.client.force_login(self.ana)
        self.assertEqual(self.act(k="obs_toggle").status_code, 403)  # SOC Lead only

    @override_settings(AUTO_LIMIT_BLOCK_PER_HOUR=3)
    def test_circuit_breaker_pauses_after_limit(self):
        from soc import guard
        from soc.models import AuditLog, ResponseAction
        ResponseAction.objects.update(executed_by="seed")  # start the hour with no automatic actions
        xs = [self.proposal(n) for n in range(1, 6)]
        E.resp_tick(E.now())
        for x in xs:
            x.refresh_from_db()
        self.assertEqual([x.status for x in xs].count("Executed"), 3)
        self.assertEqual([x.status for x in xs].count("Awaiting approval"), 2)
        self.assertTrue(guard.tripped("block"))
        self.assertTrue(AuditLog.objects.filter(action__startswith="Circuit breaker tripped").exists())
        self.assertFalse(guard.tripped("isolate"))  # other groups unaffected
        self.client.force_login(self.lead)
        self.assertContains(self.client.get("/resp/"), "Paused since")
        self.assertTrue(self.act(k="breaker_reset", a="block").json()["ok"])
        self.assertFalse(guard.tripped("block"))

    def test_breaker_closes_itself_after_an_hour(self):
        from soc import guard
        from soc.models import Setting
        Setting.put("breaker", {"block": {"at": (E.now() - E.timedelta(minutes=61)).isoformat(), "limit": 20}})
        self.assertFalse(guard.tripped("block"))

    @override_settings(AUTO_LIMIT_BLOCK_PER_HOUR=1, NOTIFY_ESCALATION_EMAILS="aliapatriciaaa@gmail.com")
    def test_breaker_email_only_for_real_data(self):
        from soc.models import NotificationLog
        from soc.models import ResponseAction
        ResponseAction.objects.update(executed_by="seed")
        a = Alert.objects.first()
        a.origin = "simulated"
        a.save()
        self.proposal(1), self.proposal(2)
        E.resp_tick(E.now())
        self.assertFalse(NotificationLog.objects.filter(kind="breaker").exists())
