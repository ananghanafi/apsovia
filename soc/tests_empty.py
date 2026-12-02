"""Empty database, demo mode off: every page must render honestly (no invented numbers, clear "no data" text)."""
from django.contrib.auth.models import User
from django.test import Client, TestCase, override_settings

from soc import charts as CH
from soc.models import DetectionRule, Profile, Setting
from soc.services import engine as E
from soc.views import _delta, ioc_lookup

PAGES = ["/", "/flow/", "/events/", "/engine/", "/alerts/", "/cases/", "/resp/", "/verify/", "/threat/", "/iam/", "/fw/",
         "/dlp/", "/siem/", "/vuln/", "/intel/", "/risk/", "/mitre/", "/std/0/", "/ir/", "/audit/", "/audit/notifications/", "/sources/", "/assets/"]


@override_settings(DEMO_MODE=False)
class EmptyDatabaseTests(TestCase):
    def setUp(self):
        Setting.put("zt", {"mfaAll": False, "mfaAdm": False})
        u = User.objects.create_user("t_admin", password="x")
        Profile.objects.create(user=u, role="Admin", soc_lead=True)
        self.c = Client()
        self.c.force_login(u)

    def get(self, path):
        r = self.c.get(path)
        self.assertEqual(r.status_code, 200, path)
        return r.content.decode()

    def test_every_page_renders_on_an_empty_database(self):
        for p in PAGES:
            self.get(p)

    def test_no_invented_numbers(self):
        dash = self.get("/")
        self.assertNotIn("▲ 0.0%", dash)
        self.assertNotIn("▲ 0%", dash)
        self.assertIn("No alerts in the last 48 hours", dash)
        self.assertIn("No events in either period", dash)
        dlp = self.get("/dlp/")
        self.assertNotIn(">100%<", dlp)
        fw = self.get("/fw/")
        self.assertNotIn("Mbps)</h2>", fw)
        self.assertIn("No firewall, IPS or WAF events", fw)
        self.assertNotIn("Simulate DDoS attack", fw)
        siem = self.get("/siem/")
        self.assertIn("No log source has sent events yet", siem)
        self.assertNotIn("Cloudflare", siem)
        std = self.get("/std/0/")
        self.assertIn("Not assessed", std)
        self.assertNotIn("illustrative", std)
        self.assertNotIn("Attack Simulation", self.get("/events/"))
        self.assertNotIn("Run scan now", self.get("/vuln/"))
        self.assertNotIn("(simulated)", self.get("/intel/"))

    def test_empty_tables_say_so(self):
        for p in ["/dlp/", "/fw/", "/risk/", "/resp/", "/verify/", "/vuln/", "/intel/", "/cases/"]:
            self.assertIn("No data yet", self.get(p), p)

    def test_detection_rules_are_restored(self):
        DetectionRule.objects.all().delete()
        self.assertEqual(E.ensure_rules(), 10)
        self.assertEqual(DetectionRule.objects.filter(enabled=True).count(), 10)
        self.assertEqual(E.ensure_rules(), 0)

    def test_ioc_lookup_does_not_invent_a_rating(self):
        r = ioc_lookup("203.0.113.45")
        self.assertEqual(r["v"], "Unknown")
        self.assertIsNone(r["s"])


class HelperTests(TestCase):
    def test_delta(self):
        self.assertTrue(_delta(0, 0)["flat"])
        self.assertEqual(_delta(5, 0)["txt"], "new")
        self.assertEqual(_delta(5, 10), {"txt": "50.0%", "up": False, "flat": False})

    def test_empty_charts(self):
        self.assertIn("stroke:var(--bd)", CH.donut([("a", 0, "--crit")], 0, "x"))
        self.assertIn("No attacks from outside Indonesia", CH.map_svg([]))
