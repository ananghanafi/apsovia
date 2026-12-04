"""Vulnerability findings from real sources: the add form, scanner report import, reopen/fix on re-import, permissions.

    python manage.py test soc.tests_vulns
"""
import json

from django.core.files.uploadedfile import SimpleUploadedFile

from soc.models import Asset, AuditLog, ScanRun, Vulnerability
from soc.tests_assets import Base

OPENVAS = b"""IP,Hostname,Port,Port Protocol,CVSS,Severity,Solution Type,NVT Name,Summary,NVT OID,CVEs
10.20.0.11,,22,tcp,9.8,High,VendorFix,OpenSSH regreSSHion,x,1.3.6.1,"CVE-2024-6387"
10.20.0.11,,443,tcp,7.5,High,VendorFix,OpenSSL issues,x,1.3.6.2,"CVE-2023-0286,CVE-2023-0215"
10.9.9.9,,80,tcp,5.0,Medium,Mitigation,Unknown host check,x,1.3.6.3,CVE-2021-41773
10.20.0.11,,0,tcp,0.0,Log,,OS detection,x,1.3.6.4,
"""


class Vulns(Base):
    def setUp(self):
        super().setUp()
        Asset.objects.create(name="db-core-01", ips=["10.20.0.11"], criticality="critical")

    def up(self, role, body, name="report.csv"):
        return self.c[role].post("/vuln/import/", {"f": SimpleUploadedFile(name, body)})

    def test_manual_add_needs_registered_asset_and_rw(self):
        s, j = self.act("Admin", k="vuln_add", cve="cve-2024-3400", component="PAN-OS 10.2", cvss="10", asset="db-core-01", kev="1")
        self.assertEqual(s, 200, j)
        v = Vulnerability.objects.get()
        self.assertEqual((v.cve, v.asset, v.kev, v.source), ("CVE-2024-3400", "db-core-01", True, "manual"))
        s, j = self.act("Admin", k="vuln_add", cve="CVE-2024-1", component="x", cvss="5", asset="nope")
        self.assertIn("not in Assets", json.dumps(j))
        s, j = self.act("Admin", k="vuln_add", cve="CVE-2024-3400", component="x", cvss="11", asset="db-core-01")
        self.assertEqual(Vulnerability.objects.count(), 1)
        for role in ("Analyst", "Viewer"):
            self.act(role, k="vuln_add", cve="CVE-2024-9", component="x", cvss="5", asset="db-core-01")
        self.assertEqual(Vulnerability.objects.count(), 1)
        self.assertEqual(self.up("Analyst", OPENVAS).status_code, 403)

    def test_openvas_import_maps_ips_and_reimport_reopens_and_fixes(self):
        self.up("Engineer", OPENVAS)
        self.assertEqual(Vulnerability.objects.filter(asset="db-core-01").count(), 3)
        self.assertTrue(Vulnerability.objects.filter(asset="10.9.9.9", cve="CVE-2021-41773").exists())
        run = ScanRun.objects.get()
        self.assertEqual((run.found, run.coverage), (4, 2))
        self.assertIn("OpenVAS", run.source)
        self.assertTrue(AuditLog.objects.filter(action__contains="Vulnerability report imported").exists())
        r = self.c["Admin"].get("/vuln/")
        self.assertContains(r, "CVE-2024-6387")
        # mark one patched; the next report still has it and no longer has CVE-2023-0215
        v = Vulnerability.objects.get(cve="CVE-2024-6387")
        v.status = 2
        v.save()
        self.up("Admin", OPENVAS.replace(b"CVE-2023-0286,CVE-2023-0215", b"CVE-2023-0286"))
        self.assertEqual(Vulnerability.objects.get(cve="CVE-2024-6387").status, 0)
        self.assertEqual(Vulnerability.objects.get(cve="CVE-2023-0215").status, 2)

    def test_trivy_and_generic_csv_and_bad_file(self):
        trivy = {"ArtifactName": "db-core-01", "Results": [{"Target": "x", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2024-45337", "PkgName": "golang.org/x/crypto", "InstalledVersion": "0.29",
             "Severity": "CRITICAL", "CVSS": {"nvd": {"V3Score": 9.1}}},
            {"VulnerabilityID": "CVE-2024-0001", "PkgName": "libz", "InstalledVersion": "1", "Severity": "LOW"}]}]}
        self.up("Admin", json.dumps(trivy).encode(), "t.json")
        self.assertEqual(Vulnerability.objects.get(cve="CVE-2024-45337").cvss, 9.1)
        self.assertEqual(Vulnerability.objects.get(cve="CVE-2024-0001").cvss, 2.0)
        self.up("Admin", b"cve;component;cvss;asset;kev\nCVE-2023-4966;NetScaler 13.1;9.4;10.20.0.11;ya\n")
        self.assertTrue(Vulnerability.objects.get(cve="CVE-2023-4966").kev)
        self.up("Admin", b"foo,bar\n1,2\n")
        self.assertContains(self.c["Admin"].get("/vuln/"), "Columns not recognised")

    def test_patch_and_delete_by_id(self):
        self.act("Admin", k="vuln_add", cve="CVE-2024-3400", component="PAN-OS", cvss="10", asset="db-core-01")
        v = Vulnerability.objects.get()
        self.act("Engineer", k="patch", a=v.pk)
        self.assertEqual(Vulnerability.objects.get().status, 1)
        self.act("Viewer", k="vuln_del", a=v.pk)
        self.assertEqual(Vulnerability.objects.count(), 1)
        self.act("Admin", k="vuln_del", a=v.pk)
        self.assertEqual(Vulnerability.objects.count(), 0)
