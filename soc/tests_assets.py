"""Asset inventory and log-source pages: who may change what, validation, CSV import, protected-list sync,
tokens shown once, and the link to incidents and isolation.

    python manage.py test soc.tests_assets
"""
import json
from datetime import timedelta

from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase

from soc import protect
from soc.models import Asset, AuditLog, Host, IngestSource, Profile, SecurityEvent, Setting
from soc.services import engine as E


class Base(TestCase):
    def setUp(self):
        Setting.put("zt", {"mfaAll": False, "mfaAdm": False})
        E.ensure_rules()
        self.c = {}
        for role in ["Admin", "Analyst", "Engineer", "Viewer", "Vendor"]:
            u = User.objects.create_user(f"z_{role.lower()}", password="x")
            Profile.objects.create(user=u, role=role, soc_lead=(role == "Admin"))
            c = Client()
            c.force_login(u)
            self.c[role] = c

    def act(self, role, **d):
        r = self.c[role].post("/api/act/", json.dumps(d), content_type="application/json")
        return r.status_code, r.json()

    def add(self, role="Admin", **f):
        d = {"k": "asset_save", "name": "db-core-01", "ips": "10.20.0.11, 10.20.0.12", "kind": "database",
             "criticality": "critical", "os": "Ubuntu 22.04", "owner": "Infra", "location": "DC", "protected": "0", "notes": ""}
        d.update(f)
        return self.act(role, **d)


class Assets(Base):
    def test_admin_and_engineer_can_add_others_cannot(self):
        self.assertEqual(self.add()[0], 200)
        self.assertEqual(self.add("Engineer", name="fw-hq", ips="10.20.0.1", kind="firewall")[0], 200)
        for role in ("Analyst", "Viewer", "Vendor"):
            self.assertEqual(self.add(role, name=f"x-{role.lower()}")[0], 403, role)
        self.assertEqual(sorted(Asset.objects.values_list("name", flat=True)), ["db-core-01", "fw-hq"])
        self.assertTrue(Host.objects.filter(name="db-core-01").exists(), "a host row so Isolate can find it")
        self.assertTrue(AuditLog.objects.filter(action__startswith="Asset added: db-core-01").exists())

    def test_page_visibility(self):
        for role, code in (("Admin", 200), ("Engineer", 200), ("Analyst", 200), ("Viewer", 200)):
            self.assertEqual(self.c[role].get("/assets/").status_code, code, role)
        self.assertIn(self.c["Vendor"].get("/assets/").status_code, (302, 403))
        self.assertNotIn('data-act="asset_save"', self.c["Viewer"].get("/assets/").content.decode(), "read-only for Viewer")

    def test_validation(self):
        code, out = self.add(name="bad name with spaces")
        self.assertFalse(out["ok"])
        code, out = self.add(ips="10.0.0.300")
        self.assertIn("not an IP", out["flash"])
        code, out = self.add(criticality="extreme")
        self.assertFalse(out["ok"])
        self.assertFalse(Asset.objects.exists())

    def test_protected_flag_syncs_the_protected_list(self):
        self.add(protected="1")
        p = protect.get()
        self.assertIn("db-core-01", p["hosts"])
        self.assertIn("10.20.0.11", p["ips"])
        self.assertTrue(protect.host_protected("db-core-01") and protect.ip_protected("10.20.0.12"))
        a = Asset.objects.get()
        self.act("Admin", k="asset_prot", a=a.pk)
        self.assertFalse(protect.host_protected("db-core-01") or protect.ip_protected("10.20.0.11"))
        self.act("Admin", k="asset_prot", a=a.pk)
        self.act("Admin", k="asset_del", a=a.pk)
        self.assertEqual(protect.get()["hosts"], [])
        self.assertFalse(Host.objects.filter(name="db-core-01").exists())

    def test_hand_entered_protected_entries_are_left_alone(self):
        Setting.put(protect.KEY, {"ips": ["192.168.1.1"], "hosts": ["mail-gw"], "accounts": ["ceo"]})
        self.add(protected="1")
        self.act("Admin", k="asset_del", a=Asset.objects.get().pk)
        self.assertEqual(protect.get(), {"ips": ["192.168.1.1"], "hosts": ["mail-gw"], "accounts": ["ceo"]})

    def test_edit_and_rename(self):
        self.add()
        a = Asset.objects.get()
        code, out = self.add(id=str(a.pk), name="db-core-1", criticality="high")
        self.assertTrue(out["ok"])
        a.refresh_from_db()
        self.assertEqual((a.name, a.criticality), ("db-core-1", "high"))
        self.assertTrue(Host.objects.filter(name="db-core-1").exists())
        self.assertFalse(Host.objects.filter(name="db-core-01").exists())

    def test_protected_asset_cannot_be_isolated(self):
        self.add(protected="1")
        E.launch(5, "High", E.now() - timedelta(seconds=30))
        E.run_engine(E.now())
        from soc.models import Incident
        i = Incident.objects.first()
        self.assertIsNotNone(i, "a High malware alert opens an incident")
        i.assets = ["db-core-01"]
        i.save()
        code, out = self.act("Admin", k="iiso", i=i.code, a=0)
        self.assertFalse(Host.objects.get(name="db-core-01").isolated, out)

    def test_last_seen_and_incident_shows_criticality(self):
        self.add()
        E.emit("dns_query", E.now() - timedelta(minutes=5), host="db-core-01", user="x", msg="x")
        html = self.c["Admin"].get("/assets/").content.decode()
        self.assertIn("Reporting", html)
        from soc.models import Incident
        i = E.new_inc("Test", "High", assets=["db-core-01"])
        html = self.c["Admin"].get(f"/cases/?i={i.code}").content.decode()
        self.assertIn("Critical", html)
        self.assertIn("PIC Infra", html)


class CsvImport(Base):
    def upload(self, text, role="Admin", name="assets.csv"):
        return self.c[role].post("/assets/import/", {"f": SimpleUploadedFile(name, text.encode("utf-8-sig"), "text/csv")})

    def test_indonesian_semicolon_excel_export(self):
        csv_text = ("Nama;Alamat IP;Jenis;Sistem Operasi;PIC;Lokasi;Tingkat;Dilindungi;Keterangan\n"
                    "DC01;10.20.0.5;server;Windows Server 2022;Tim IT;Ruang server;kritis;ya;Domain controller\n"
                    "hr-laptop-17;10.20.3.41;laptop;Windows 11;HRD;Kantor;sedang;tidak;\n"
                    "rusak baris;999.1.1.1;server;;;;;;\n")
        r = self.upload(csv_text)
        self.assertEqual(r.status_code, 302)
        self.assertEqual(sorted(Asset.objects.values_list("name", flat=True)), ["DC01", "hr-laptop-17"])
        dc = Asset.objects.get(name="DC01")
        self.assertEqual((dc.criticality, dc.protected, dc.owner), ("critical", True, "Tim IT"))
        html = self.c["Admin"].get("/assets/").content.decode()
        self.assertIn("2</b> added", html)
        self.assertIn("row 4", html)
        self.assertNotIn("row 4", self.c["Admin"].get("/assets/").content.decode(), "result shown once")

    def test_reimport_updates_instead_of_duplicating(self):
        self.upload("name,ip,criticality\nfw-hq,10.20.0.1,high\n")
        self.upload("name,ip,criticality\nfw-hq,10.20.0.1,critical\n")
        self.assertEqual(Asset.objects.get(name="fw-hq").criticality, "critical")
        self.assertEqual(Asset.objects.count(), 1)

    def test_no_name_column(self):
        self.upload("ip,owner\n10.0.0.1,x\n")
        self.assertIn("No name/hostname column", self.c["Admin"].get("/assets/").content.decode())

    def test_only_editors_may_import(self):
        self.assertEqual(self.upload("name\nx1\n", role="Analyst").status_code, 403)
        self.assertFalse(Asset.objects.exists())

    def test_template_and_export(self):
        t = self.c["Viewer"].get("/assets/csv/?template=1")
        self.assertEqual(t.status_code, 200)
        self.assertIn("name,ip,type", t.content.decode("utf-8-sig"))
        self.upload("name,ip\nweb-01,10.1.1.1\n")
        e = self.c["Admin"].get("/assets/csv/").content.decode("utf-8-sig")
        self.assertIn("web-01,10.1.1.1", e)


class Sources(Base):
    def test_admin_adds_source_and_sees_token_once(self):
        code, out = self.act("Admin", k="src_add", sname="dc-logs", sparser="windows", sips="")
        self.assertTrue(out["ok"], out)
        html = self.c["Admin"].get("/sources/").content.decode()
        self.assertIn("apsv_", html)
        tok = html.split('data-copy="')[1].split('"')[0]
        self.assertNotIn(tok, self.c["Admin"].get("/sources/").content.decode(), "token shown only once")
        r = Client().post("/api/ingest/", '{"ev":"login_failed","ip":"203.0.113.5","user":"x"}', content_type="application/json",
                          HTTP_AUTHORIZATION=f"Bearer {tok}")
        self.assertEqual(r.status_code, 202)
        self.assertNotIn(tok, "".join(AuditLog.objects.values_list("action", flat=True)), "token never written to the audit log")

    def test_only_admin_manages_sources(self):
        for role in ("Analyst", "Engineer", "Viewer"):
            self.assertEqual(self.act(role, k="src_add", sname=f"s-{role.lower()}", sparser="auto", sips="")[0], 403, role)
        self.assertFalse(IngestSource.objects.exists())
        self.assertNotIn('data-act="src_add"', self.c["Analyst"].get("/sources/").content.decode())

    def test_validation(self):
        self.assertFalse(self.act("Admin", k="src_add", sname="bad name", sparser="auto", sips="")[1]["ok"])
        self.assertFalse(self.act("Admin", k="src_add", sname="fw", sparser="auto", sips="10.0.0.999")[1]["ok"])
        self.assertFalse(self.act("Admin", k="src_add", sname="fw", sparser="nonsense", sips="")[1]["ok"])

    def test_disable_rotate_delete(self):
        self.act("Admin", k="src_add", sname="agent", sparser="json", sips="")
        tok1 = self.c["Admin"].get("/sources/").content.decode().split('data-copy="')[1].split('"')[0]
        s = IngestSource.objects.get()
        send = lambda t: Client().post("/api/ingest/", '{"ev":"log","msg":"x"}', content_type="application/json",  # noqa: E731
                                       HTTP_AUTHORIZATION=f"Bearer {t}").status_code
        self.act("Admin", k="src_toggle", a=s.pk)
        self.assertEqual(send(tok1), 401, "disabled source refused")
        self.act("Admin", k="src_toggle", a=s.pk)
        self.act("Admin", k="src_token", a=s.pk)
        tok2 = self.c["Admin"].get("/sources/").content.decode().split('data-copy="')[1].split('"')[0]
        self.assertEqual((send(tok1), send(tok2)), (401, 202), "old token dead, new token works")
        SecurityEvent.objects.update()
        self.act("Admin", k="src_del", a=s.pk)
        self.assertFalse(IngestSource.objects.exists())
        self.assertTrue(SecurityEvent.objects.exists(), "events kept after the source is deleted")
