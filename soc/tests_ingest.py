"""Log ingestion (B7): parsers, HTTP and syslog receivers, de-duplication, and the full path
log line -> event -> alert -> incident -> Critical email queued, using the sample logs in docs/samples.

    python manage.py test soc.tests_ingest
"""
import json
import socket
import threading
import time
from datetime import timedelta
from pathlib import Path

from django.contrib.auth.models import User
from django.test import Client, TestCase, override_settings
from django.utils import timezone

from soc.ingest import ingest, new_token, token_hash
from soc.ingest.parsers import parse
from soc.ingest.samples import render
from soc.models import Alert, BlockedIP, Incident, IngestSource, NotificationLog, Profile, SecurityEvent, Setting
from soc.services import engine as E

SAMPLES = Path(__file__).resolve().parents[1] / "docs" / "samples"


def lines(name, now=None):
    return [ln for ln in render((SAMPLES / name).read_text(), now).splitlines() if ln.strip()]


def evs(name, parser):
    out = []
    for ln in lines(name):
        r = parse(ln, parser)
        out.append(r["ev"] if r else None)
    return out


class Parsers(TestCase):
    def test_fortigate(self):
        self.assertEqual(evs("fortigate.log", "fortigate"),
                         ["fw_allow", "fw_allow", "fw_deny", "fw_deny", "port_scan", "ips_alert", "waf_sqli", "waf_web"]
                         + ["login_failed"] * 6 + ["login_success", "malware_detect"])

    def test_windows(self):
        self.assertEqual(evs("windows_security.ndjson", "windows"),
                         ["login_failed"] * 6 + ["login_success", "log", "log", "priv_action", "log_cleared", "login_failed"])

    def test_cef(self):
        self.assertEqual(evs("paloalto_cef.log", "cef"),
                         ["fw_allow", "fw_deny", "waf_web", "waf_sqli", "port_scan", "malware_detect", "fw_deny"])

    def test_wazuh(self):
        self.assertEqual(evs("wazuh_alerts.ndjson", "wazuh"),
                         ["login_failed"] * 3 + ["waf_sqli", "waf_web", "malware_detect", "login_failed", "log"])

    def test_auto_detects_every_format(self):
        for f, p in [("fortigate.log", "fortigate"), ("paloalto_cef.log", "cef"), ("windows_security.ndjson", "windows"),
                     ("wazuh_alerts.ndjson", "wazuh")]:
            self.assertEqual(evs(f, "auto"), evs(f, p), f)

    def test_malformed_lines_are_rejected_not_guessed(self):
        self.assertEqual(evs("malformed.log", "auto"), [None] * 5)

    def test_fields(self):
        r = parse(lines("fortigate.log")[4], "fortigate")
        self.assertEqual((r["ip"], r["cc"], r["n"]), ("203.0.113.45", "CN", 140))
        r = parse(lines("windows_security.ndjson")[0], "windows")
        self.assertEqual((r["user"], r["ip"], r["host"]), ("s.wulandari", "203.0.113.77", "DC01.corp.example"))
        self.assertIsNotNone(r["t"])

    def test_country(self):
        from soc.ingest.parsers import country
        self.assertEqual([country(i) for i in ("10.1.1.1", "192.168.0.9", "172.20.0.1", "203.0.113.5", "8.8.8.8")],
                         ["ID", "ID", "ID", "XX", "XX"])
        self.assertEqual(country("1.2.3.4", "Russian Federation"), "RU")


class Base(TestCase):
    def setUp(self):
        E.ensure_rules()
        self.tok = new_token()
        self.src = IngestSource.objects.create(name="test-src", parser="auto", token_hash=token_hash(self.tok), token_hint=self.tok[-6:])

    def post(self, body, token=None, **extra):
        return Client().post("/api/ingest/", body, content_type=extra.pop("ctype", "text/plain"),
                             HTTP_AUTHORIZATION=f"Bearer {token if token is not None else self.tok}", **extra)


class Endpoint(Base):
    def test_token_is_required_and_checked(self):
        self.assertEqual(Client().post("/api/ingest/", "x", content_type="text/plain").status_code, 401)
        self.assertEqual(self.post("x", token="apsv_wrong").status_code, 401)
        self.src.enabled = False
        self.src.save()
        self.assertEqual(self.post("x").status_code, 401)
        self.assertFalse(SecurityEvent.objects.exists())

    def test_a_signed_in_session_is_not_a_substitute_for_the_token(self):
        u = User.objects.create_user("x_admin", password="x")
        Profile.objects.create(user=u, role="Admin", soc_lead=True)
        c = Client()
        c.force_login(u)
        self.assertEqual(c.post("/api/ingest/", "x", content_type="text/plain").status_code, 401)

    def test_token_cannot_reach_anything_else(self):
        c = Client(HTTP_AUTHORIZATION=f"Bearer {self.tok}")
        self.assertEqual(c.post("/api/act/", "{}", content_type="application/json").status_code, 401)
        self.assertEqual(c.get("/alerts/").status_code, 302)

    def test_sender_ip_restriction(self):
        self.src.allowed_ips = ["10.9.9.9"]
        self.src.save()
        self.assertEqual(self.post("\n".join(lines("fortigate.log"))).status_code, 403)

    def test_size_limits(self):
        self.assertEqual(self.post("a" * 1_000_001).status_code, 413)

    def test_accepts_text_ndjson_and_json_array(self):
        r = self.post("\n".join(lines("fortigate.log")))
        self.assertEqual(r.status_code, 202)
        self.assertEqual(r.json()["stored"], 16)
        r = self.post("\n".join(lines("wazuh_alerts.ndjson")))
        self.assertEqual(r.json()["stored"], 8)
        arr = json.dumps([json.loads(x) for x in lines("windows_security.ndjson")])
        r = self.post(arr, ctype="application/json")
        self.assertEqual((r.json()["stored"], r.json()["unmapped"]), (12, 2))
        self.assertFalse(SecurityEvent.objects.exclude(origin="ingested").exists())
        self.assertEqual(SecurityEvent.objects.filter(source=self.src).count(), 36)

    def test_counters_failures_and_duplicates(self):
        body = "\n".join(lines("paloalto_cef.log") + lines("malformed.log"))
        a = self.post(body).json()
        self.assertEqual((a["received"], a["stored"], a["failed"]), (12, 7, 5))
        b = self.post(body).json()  # the same lines again (an agent re-sending)
        self.assertEqual((b["stored"], b["duplicates"]), (0, 7))
        self.src.refresh_from_db()
        self.assertEqual((self.src.received, self.src.failed, self.src.duplicates), (24, 10, 7))
        self.assertTrue(self.src.last_error)

    def test_device_clock_far_off_uses_arrival_time(self):
        old = '{"ev":"login_failed","t":"2020-01-01T00:00:00Z","ip":"203.0.113.9","user":"x"}'
        self.post(old)
        e = SecurityEvent.objects.get()
        self.assertLess(abs((e.t - timezone.now()).total_seconds()), 60)
        self.assertEqual(e.fl["device_time"][:4], "2020")

    def test_blocklisted_ip_becomes_a_blocked_deny(self):
        BlockedIP.objects.create(ip="198.51.100.77", reason="test")
        self.post("\n".join(lines("fortigate.log")[6:8]))
        self.assertTrue(all(e.blocked and e.ev == "fw_deny" for e in SecurityEvent.objects.filter(ip="198.51.100.77")))

    def test_vendor_text_is_kept_and_blocklist_is_only_claimed_when_true(self):
        self.post("\n".join(lines("paloalto_cef.log")))
        deny = SecurityEvent.objects.get(ip="203.0.113.150", ev="fw_deny")
        self.assertNotIn("blocklisted", deny.msg)
        self.assertIn("Palo Alto", deny.msg)
        BlockedIP.objects.create(ip="198.51.100.9", reason="test")
        self.post('{"ev":"login_failed","ip":"198.51.100.9","user":"x","msg":"Failed password for x"}')
        e = SecurityEvent.objects.get(ip="198.51.100.9")
        self.assertTrue(e.blocked and e.fl.get("blocklisted") and "blocklist" in e.msg, (e.ev, e.blocked, e.fl, e.msg))

    def test_malicious_log_text_is_shown_as_text(self):
        x = '{"ev":"log","msg":"<script>alert(1)</script>","host":"<img src=x onerror=alert(2)>"}'
        self.post(x)
        u = User.objects.create_user("v_admin", password="x")
        Profile.objects.create(user=u, role="Admin", soc_lead=True)
        Setting.put("zt", {"mfaAll": False, "mfaAdm": False})
        c = Client()
        c.force_login(u)
        for p in ("/events/", "/siem/"):
            html = c.get(p).content.decode()
            self.assertNotIn("<script>alert(1)</script>", html)
            self.assertNotIn("<img src=x onerror", html)


@override_settings(NOTIFY_CRITICAL_EMAILS="soc-test@example.com")
class EndToEnd(Base):
    """Real-format logs must travel all the way: event -> alert -> incident -> Critical email queued."""

    def run_engine(self):
        E.run_engine(E.now())

    def test_vpn_brute_force_from_fortigate_becomes_a_critical_incident_with_email(self):
        self.post("\n".join(lines("fortigate.log")))
        self.run_engine()
        a = Alert.objects.get(rule="R-1001")
        self.assertEqual((a.severity, a.origin, a.user), ("Critical", "ingested", "r.pratama"))
        self.assertIsNotNone(a.incident)
        self.assertEqual(a.incident.origin, "ingested")
        self.assertTrue(NotificationLog.objects.filter(kind="critical_incident").exists(), "Critical email queued for real data")
        rules = set(Alert.objects.values_list("rule", flat=True))
        self.assertTrue({"R-1001", "R-1002", "R-1004", "R-1006"} <= rules, rules)

    def test_windows_brute_force_and_log_clearing(self):
        self.post("\n".join(lines("windows_security.ndjson")))
        self.run_engine()
        self.assertEqual(Alert.objects.get(rule="R-1001").severity, "Critical")
        self.assertTrue(Alert.objects.filter(rule="R-1010").exists(), "audit log cleared on a DC")

    def test_palo_alto_cef(self):
        self.post("\n".join(lines("paloalto_cef.log")))
        self.run_engine()
        rules = set(Alert.objects.values_list("rule", flat=True))
        self.assertTrue({"R-1002", "R-1003", "R-1004", "R-1006"} <= rules, rules)

    def test_wazuh(self):
        self.post("\n".join(lines("wazuh_alerts.ndjson")))
        self.run_engine()
        self.assertEqual(Alert.objects.get(rule="R-1001").severity, "Low", "3 SSH failures = Low")
        self.assertTrue(Alert.objects.filter(rule="R-1002").exists())

    def test_no_invented_ip_for_real_evidence(self):
        self.post("\n".join(lines("wazuh_alerts.ndjson")))
        self.run_engine()
        a = Alert.objects.get(rule="R-1006")
        self.assertEqual((a.ip, a.origin), ("", "ingested"), "the rootcheck log names no IP: none may be made up")
        self.assertFalse(a.actions.filter(key="blk").exists())

    def test_noise_alone_raises_nothing(self):
        self.post("\n".join(lines("fortigate.log")[:2] + lines("windows_security.ndjson")[7:9]))
        self.run_engine()
        self.assertFalse(Alert.objects.exists())
        self.assertFalse(Incident.objects.exists())

    def test_office_then_vpn_login_is_not_impossible_travel(self):
        n = E.now()
        body = [json.dumps({"ev": "login_success", "t": (n - timedelta(minutes=20)).isoformat(), "ip": "10.20.1.5", "user": "dina"}),
                json.dumps({"ev": "login_success", "t": (n - timedelta(minutes=5)).isoformat(), "ip": "203.0.113.200", "user": "dina"})]
        self.post("\n".join(body))
        self.run_engine()
        self.assertFalse(Alert.objects.filter(rule="R-1007").exists(), "unknown country (no GeoIP) is not travel")


class Syslog(Base):
    def test_udp_receiver_stores_lines_from_registered_senders_only(self):
        from soc.management.commands import run_syslog as rs
        self.src.allowed_ips = ["127.0.0.1"]
        self.src.parser = "fortigate"
        self.src.save()
        srv = rs.UDPServer(("127.0.0.1", 0), rs.UDP)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for ln in lines("fortigate.log"):
            s.sendto(ln.encode(), ("127.0.0.1", port))
        time.sleep(0.5)
        rs.BUF["10.66.66.66"].append(lines("fortigate.log")[0])  # an unregistered sender
        cmd = rs.Command()
        cmd.flush()
        srv.shutdown()
        self.assertEqual(SecurityEvent.objects.filter(source=self.src).count(), 16)
        self.assertEqual(rs.STATS["unknown"] >= 1, True)


class SiemPage(Base):
    def test_sources_and_parse_rate_are_shown(self):
        self.post("\n".join(lines("paloalto_cef.log") + lines("malformed.log")))
        u = User.objects.create_user("s_admin", password="x")
        Profile.objects.create(user=u, role="Admin", soc_lead=True)
        Setting.put("zt", {"mfaAll": False, "mfaAdm": False})
        c = Client()
        c.force_login(u)
        html = c.get("/siem/").content.decode()
        self.assertIn("test-src", html)
        self.assertIn("Receiving", html)
        self.assertIn("58%", html)  # 7 of 12 lines read
