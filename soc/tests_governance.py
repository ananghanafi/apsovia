"""Risk register and control assessments: who may change them, validation, scores, audit trail.

    python manage.py test soc.tests_governance
"""
from django.test import override_settings

from soc.models import AuditLog, Risk, Setting
from soc.tests_assets import Base


class Governance(Base):
    def risk(self, role="Admin", **f):
        d = dict(k="risk_save", title="Ransomware on the file server", own="Head of IT", l="4", im="5", tr="Mitigate",
                 ctl="A.8.13 Backup", pr="30")
        d.update(f)
        return self.act(role, **d)

    def test_risk_add_edit_delete_and_permissions(self):
        s, j = self.risk()
        self.assertEqual(s, 200, j)
        x = Risk.objects.get()
        self.assertEqual((x.code, x.score, x.treatment), ("R-01", 20, "Mitigate"))
        self.risk(a="R-01", pr="80", l="2")
        x.refresh_from_db()
        self.assertEqual((x.progress, x.score), (80, 10))
        self.risk(title="Second")
        self.assertTrue(Risk.objects.filter(code="R-02").exists())
        for bad in (dict(l="6"), dict(title=""), dict(tr="Ignore"), dict(pr="150")):
            n = Risk.objects.count()
            self.risk(**bad)
            self.assertEqual(Risk.objects.count(), n)
        for role in ("Analyst", "Engineer", "Viewer"):
            self.risk(role, title="nope")
        self.assertFalse(Risk.objects.filter(title="nope").exists())
        self.assertContains(self.c["Admin"].get("/risk/?e=R-01"), "Edit risk R-01")
        self.act("Admin", k="risk_del", a="R-02")
        self.assertFalse(Risk.objects.filter(code="R-02").exists())
        self.assertTrue(AuditLog.objects.filter(action__startswith="Risk R-01 added").exists())

    @override_settings(DEMO_MODE=False)
    def test_control_assessment_needs_evidence_and_sets_score(self):
        r = self.c["Admin"].get("/std/0/")
        self.assertContains(r, "0 of")
        s, j = self.act("Admin", k="ctl_save", a="0", v="0", s="2", ev="")
        self.assertFalse(Setting.get("comp", {}))
        self.act("Admin", k="ctl_save", a="0", v="0", s="2", ev="IR plan v2, approved 03/2026")
        self.act("Admin", k="ctl_save", a="0", v="1", s="0", ev="")
        rec = Setting.get("comp", {})["0"]
        self.assertEqual(len(rec), 2)
        r = self.c["Analyst"].get("/std/0/")
        self.assertContains(r, "2 of")
        self.assertContains(r, "50%")  # (2 + 0) / (2 controls x 2)
        self.act("Analyst", k="ctl_save", a="0", v="2", s="2", ev="x")
        self.assertEqual(len(Setting.get("comp", {})["0"]), 2)
        self.act("Admin", k="ctl_save", a="9", v="0", s="2", ev="x")
        self.assertTrue(AuditLog.objects.filter(action__startswith="Control assessed").exists())
