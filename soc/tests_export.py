"""Security Events / Alerts toolbar: rows per page and the Download range export.

    python manage.py test soc.tests_export
"""
import time

from django.test import override_settings
from django.utils import timezone

from soc.models import Alert, AuditLog, SecurityEvent
from soc.tests_assets import Base


@override_settings(DEMO_MODE=False)
class Export(Base):
    def setUp(self):
        super().setUp()
        n = timezone.now()
        for i in range(12):
            SecurityEvent.objects.create(code=f"EV-T{i}", t=n - timezone.timedelta(minutes=i), src="AD" if i % 2 else "Firewall",
                                         ev="login_failed", sev="low", ip="203.0.113.9", msg=f"=cmd {i}")
        Alert.objects.create(code="ALR-T1", t=n, title="Brute force", severity="High", asset="web-01", ip="203.0.113.9")

    def get(self, path, **q):
        now = int(time.time())
        q.setdefault("from", now - 3600)
        q.setdefault("to", now + 60)
        return self.c["Analyst"].get(path, q)

    def test_rows_and_toolbar(self):
        r = self.c["Analyst"].get("/events/?per=5")
        self.assertEqual(r.content.decode().count("<td>EV-T"), 5)
        self.assertContains(r, "aria-label=\"Pages\"")
        self.assertContains(r, 'class="fb fbar"')
        self.assertContains(self.c["Analyst"].get("/alerts/"), "Download")

    def test_export_filters_range_and_audit(self):
        j = self.get("/events/export/", count=1, es="AD").json()
        self.assertEqual(j["n"], 6)
        j = self.get("/events/export/", es="AD", scope="all").json()
        self.assertEqual(j["n"], 12)
        self.assertEqual(list(j["rows"][0])[:3], ["Time", "ID", "Source"])
        self.assertTrue(AuditLog.objects.filter(action__startswith="Security events downloaded").exists())
        self.assertEqual(self.get("/alerts/export/").json()["n"], 1)
        now = int(time.time())
        self.assertEqual(self.get("/events/export/", **{"from": now, "to": now - 5}).status_code, 400)
        self.assertIn("31 days", self.get("/events/export/", **{"from": now - 40 * 86400, "to": now}).json()["err"])
        self.assertEqual(self.get("/events/export/", **{"from": now - 30, "to": now - 20}).json()["n"], 0)


@override_settings(DEMO_MODE=False)
class LogSourcesCard(Base):
    def test_card_uses_registered_source_name_and_flags_delay(self):
        from soc.models import IngestSource
        n = timezone.now()
        fg = IngestSource.objects.create(name="FortiGate-HQ")
        SecurityEvent.objects.create(code="EV-F1", t=n, src="Firewall", ev="fw_deny", sev="low", ip="203.0.113.9", msg="x", source=fg)
        SecurityEvent.objects.create(code="EV-A1", t=n - timezone.timedelta(hours=2), src="AD", ev="login_failed", sev="low", ip="203.0.113.9", msg="y")
        r = self.c["Analyst"].get("/events/")
        self.assertContains(r, "FortiGate-HQ")
        self.assertContains(r, "2 sources · 1 delayed")
