"""Incident playbooks: attached per detection method, steps done by evidence, buttons or notes, SLA, permissions.

    python manage.py test soc.tests_playbook
"""
from django.utils import timezone

from soc import catalog as C
from soc.models import Alert, AuditLog, BlockedIP, Incident
from soc.services import engine as E
from soc.tests_assets import Base


class Playbook(Base):
    def mk(self, pb="brute", sev="High", ip="203.0.113.50"):
        i = E.new_inc("Brute force succeeded", sev, auto=True, assets=["web-01"], iocs=[{"t": "IP", "v": ip}], pb=pb)
        Alert.objects.create(code=f"ALR-{i.pk}", t=timezone.now(), title="x", severity=sev, asset="web-01", ip=ip, method=0, incident=i)
        return i

    def test_method_maps_to_playbook_and_auto_evidence_ticks(self):
        self.assertEqual(E.pb_for(Alert(method=5)), "malware")
        self.assertEqual(E.pb_for(None), "gen")
        i = self.mk()
        self.assertEqual(i.tasks.count(), len(C.PB["brute"]["steps"]))
        E.pb_check(timezone.now())
        t = i.tasks.get(key="alerts")
        self.assertTrue(t.done)
        self.assertEqual(t.by, "System")
        r = self.c["Analyst"].get(f"/ir/?i={i.code}")
        self.assertContains(r, "Brute force / password attack")
        self.assertContains(r, "Next step")

    def test_manual_step_needs_note_and_action_button_runs_response(self):
        i = self.mk()
        man = i.tasks.get(kind="man", phase=0)
        s, j = self.act("Analyst", k="pbdone", a=man.pk, note="")
        man.refresh_from_db()
        self.assertFalse(man.done)
        self.act("Analyst", k="pbdone", a=man.pk, note="Owner says it was not them")
        man.refresh_from_db()
        self.assertTrue(man.done)
        self.assertEqual(man.note, "Owner says it was not them")
        blk = i.tasks.get(key="blk")
        s, j = self.act("Analyst", k="pbact", a=blk.pk)
        self.assertEqual(s, 200, j)
        blk.refresh_from_db()
        self.assertTrue(blk.done)
        self.assertTrue(BlockedIP.objects.filter(ip="203.0.113.50").exists())
        self.assertTrue(AuditLog.objects.filter(action__contains="playbook step done").exists())

    def test_viewer_cannot_work_steps_and_switch_keeps_done(self):
        i = self.mk()
        t = i.tasks.get(kind="man", phase=0)
        self.act("Viewer", k="pbdone", a=t.pk, note="x")
        t.refresh_from_db()
        self.assertFalse(t.done)
        self.act("Admin", k="pbdone", a=t.pk, note="checked")
        self.act("Admin", k="pbsw", i=i.code, v="account")
        i.refresh_from_db()
        self.assertEqual(i.pb, "account")
        self.assertTrue(i.tasks.filter(pk=t.pk, done=True).exists())
        self.assertTrue(i.tasks.filter(name__startswith="Contact the user").exists())

    def test_sla_scales_with_severity_and_manual_incident_gets_general(self):
        s, j = self.act("Admin", k="inew", intitle="Laptop behaves strangely", insev="Low")
        inc = Incident.objects.get(title="Laptop behaves strangely")
        self.assertEqual(inc.pb, "gen")
        Incident.objects.filter(pk=inc.pk).update(created=timezone.now() - timezone.timedelta(minutes=100))
        r = self.c["Admin"].get(f"/ir/?i={inc.code}")
        self.assertNotContains(r, "pb-sla late")  # 60 min x4 for Low = 240 min
        for tab in ("lib", "rdy"):
            self.assertEqual(self.c["Viewer"].get(f"/ir/?tab={tab}").status_code, 200)
