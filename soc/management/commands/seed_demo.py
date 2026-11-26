"""Load the reference dataset into PostgreSQL and backfill history.

    python manage.py seed_demo          # wipe + reseed
"""
import bisect
import math
import random
from datetime import timedelta

from django.core.management.base import BaseCommand
from django.db import transaction
from django.utils import timezone

from soc import catalog as C
from soc.models import (Alert, AuditLog, BlockedIP, Counter, DetectionRule, DlpIncident, DlpPolicy,
                        EncryptedAsset, FirewallRule, Host, Incident, IOCFeed, IpsSignature, LogSource,
                        PlaybookCheck, ResponseAction, Risk, ScanRun, SecurityEvent, Setting, SocUser,
                        UserSession, Vulnerability)
from soc.services import engine as E

MIN = timedelta(minutes=1)


class Command(BaseCommand):
    help = "Wipe and seed the APSOVIA demo dataset (PostgreSQL)."

    def handle(self, *a, **k):
        from django.conf import settings
        from django.core.management.base import CommandError
        if not settings.DEMO_MODE:
            raise CommandError("seed_demo wipes all SOC data and is only allowed with DEMO_MODE=1")
        random.seed(7)
        with transaction.atomic():
            self.wipe()
            self.static()
            self.history()
            self.siem_logs()
            self.incidents()
        self.backfill()
        self.stdout.write(self.style.SUCCESS(
            f"Seeded: {SecurityEvent.objects.count()} events, {Alert.objects.count()} alerts, "
            f"{Incident.objects.count()} incidents, {ResponseAction.objects.count()} response actions"))

    # ------------------------------------------------------------------
    def wipe(self):
        from django.db import connection
        with connection.cursor() as c:  # the audit log is append-only; only a full demo reset may clear it
            c.execute("TRUNCATE soc_auditlog")
        for M in (ResponseAction, Alert, Incident, SecurityEvent, BlockedIP, IOCFeed, Vulnerability, ScanRun,
                  Risk, UserSession, SocUser, FirewallRule, IpsSignature, Host, EncryptedAsset, DlpPolicy, DlpIncident,
                  LogSource, PlaybookCheck, Setting, Counter, DetectionRule):
            M.objects.all().delete()

    def static(self):
        n = timezone.now()
        DetectionRule.objects.bulk_create([DetectionRule(idx=i) for i in range(10)])
        Setting.put("zt", {"mfaAll": True, "mfaAdm": True, "legacy": True, "geo": True, "dev": True})
        Setting.put("rauto", True)
        Setting.put("ddos", {"on": False, "t": None})
        Setting.put("scan", {"run": False, "sched": "Daily 02:00"})
        for ip, why, ago in [("198.51.100.7", "C2 beacon", 90), ("192.0.2.88", "Port scan", 1440)]:
            BlockedIP.objects.create(ip=ip, reason=why, t=n - ago * MIN)
        AuditLog.objects.create(t=n - timedelta(seconds=9000), action="Credentials of svc-backup account reset")
        AuditLog.objects.create(t=n - timedelta(seconds=3000), action="WAF rule for SQL Injection updated")
        for x in [["203.0.113.45", "IP", "Brute force SSH", 92], ["198.51.100.7", "IP", "C2 beacon", 88],
                  ["malware-drop.example.net", "Domain", "Malware hosting", 95], ["phish-login.example.org", "Domain", "Phishing", 81],
                  ["44d88612fea8a8f36de82e1278abb02f", "Hash MD5", "EICAR test file", 97], ["192.0.2.88", "IP", "Port scan", 54]]:
            IOCFeed.objects.create(indicator=x[0], type=x[1], category=x[2], confidence=x[3])
        cves = [["CVE-2021-44228", "Apache Log4j (Log4Shell)", 10, "web-prod-01", 1, 0], ["CVE-2023-4966", "Citrix NetScaler (Citrix Bleed)", 9.4, "vpn-edge-01", 1, 1],
                ["CVE-2023-34362", "MOVEit Transfer SQLi", 9.8, "fin-srv-03", 1, 0], ["CVE-2022-22965", "Spring4Shell", 9.8, "dev-ci-04", 1, 2],
                ["CVE-2020-1472", "Zerologon (Netlogon)", 10, "db-core-02", 1, 1], ["CVE-2021-34527", "PrintNightmare", 8.8, "hr-laptop-17", 1, 2],
                ["CVE-2024-3094", "xz Utils backdoor", 10, "mail-gw-01", 0, 2]]
        for i, c in enumerate(cves):
            Vulnerability.objects.create(cve=c[0], component=c[1], cvss=c[2], asset=c[3], kev=bool(c[4]), status=c[5],
                                         found_at=n - timedelta(days=6 - i % 6, hours=3),
                                         patched_at=(n - timedelta(hours=10 + i)) if c[5] == 2 else None)
        # lower-severity scanner findings (feed the "Active Vulnerabilities" chart)
        comps = [("TLS 1.0/1.1 enabled", 5.3), ("Outdated jQuery 1.12", 6.1), ("SMB signing not required", 5.9), ("Missing HTTP security headers", 4.3),
                 ("Self-signed certificate", 4.8), ("OpenSSL 1.1.1 end-of-life", 7.4), ("Apache httpd mod_proxy SSRF", 7.5), ("PHP 7.4 end-of-life", 7.3),
                 ("Weak SSH ciphers", 3.7), ("Directory listing enabled", 3.1), ("Verbose server banner", 2.6), ("Cookie without Secure flag", 3.5),
                 ("Nginx request smuggling", 6.5), ("Outdated WordPress plugin", 6.8), ("NTP mode 6 queries", 3.9), ("SNMP default community", 7.5)]
        assets = ["web-prod-01", "db-core-02", "hr-laptop-17", "mail-gw-01", "fin-srv-03", "vpn-edge-01", "dev-ci-04"]
        k = 0
        for d in range(7):
            for j in range(5):
                c = comps[(d * 5 + j) % len(comps)]
                k += 1
                found = n - (timedelta(days=random.randint(8, 30)) if j < 3 else timedelta(days=6 - d, hours=j * 2 + 1))
                patched = found + timedelta(days=random.randint(1, 4)) if random.random() < .35 else None
                if patched and patched > n:
                    patched = None
                Vulnerability.objects.create(cve="APV-2026-%04d" % k, component=c[0], cvss=c[1], asset=assets[(d + j) % 7],
                                             kev=False, status=2 if patched else (1 if random.random() < .2 else 0), found_at=found, patched_at=patched)
        for t, f, d in [(1, 2, "4 min"), (2, 0, "4 min"), (3, 1, "5 min")]:
            ScanRun.objects.create(t=n - timedelta(days=t), found=f, duration=d)
        for r in [["R1", "Ransomware disables core systems", 4, 5, "Mitigate", "A.8.13 Backup", "CISO", 70], ["R2", "Data leak via SQL Injection", 3, 5, "Mitigate", "A.8.28 Secure coding", "Head of Dev", 55],
                  ["R3", "Phishing and credential theft", 4, 4, "Mitigate", "A.6.3 Awareness", "HR & SOC", 60], ["R4", "Data leak by an insider", 2, 4, "Mitigate", "A.8.12 DLP", "DPO", 30],
                  ["R5", "Exploitation of unpatched vulnerability", 4, 4, "Mitigate", "A.8.8 Vulnerabilities", "IT Ops", 65], ["R6", "DDoS attack on public service", 3, 3, "Transfer", "A.8.20 Network security", "NetOps", 80],
                  ["R7", "Vendor supply-chain compromise", 2, 5, "Mitigate", "A.5.19 Supplier relationships", "Procurement", 25], ["R8", "Cloud misconfiguration", 3, 4, "Mitigate", "A.8.9 Configuration", "Cloud Team", 50]]:
            Risk.objects.create(code=r[0], title=r[1], likelihood=r[2], impact=r[3], treatment=r[4], control=r[5], owner=r[6], progress=r[7])
        users = [("u1", "Rina Putri", "Admin", "Hardware key", 5, []), ("u2", "Dimas Pratama", "Analyst", "Authenticator", 12, []),
                 ("u3", "Sari Wulandari", "Analyst", "Inactive", 95, ["Firewall"]), ("u4", "Budi Santoso", "Viewer", "SMS", 240, []),
                 ("u5", "Vendor Support", "Vendor", "Inactive", 30, ["Firewall", "DLP"]), ("u6", "Ayu Lestari", "Engineer", "Authenticator", 50, ["IAM"]),
                 ("u7", "svc-backup", "Engineer", "N/A (service account)", 2, [])]
        U = {}
        for uid, name, role, mfa, ago, ex in users:
            U[uid] = SocUser.objects.create(uid=uid, name=name, role=role, mfa=mfa, last_login=n - ago * MIN, excess=ex)
        for code, uid, ip, dev, loc, risk, ago in [("S-101", "u2", "203.0.113.10", "Windows 11 · Chrome", "ID", "Low", 12), ("S-102", "u1", "203.0.113.25", "macOS · Safari", "ID", "Low", 5),
                                                  ("S-103", "u5", "198.51.100.88", "Linux · Firefox", "RU", "High", 30), ("S-104", "u3", "203.0.113.31", "Windows 10 · Edge", "ID", "Medium", 90),
                                                  ("S-105", "u6", "203.0.113.44", "Android · App", "ID", "Low", 50)]:
            UserSession.objects.create(code=code, user=U[uid], ip=ip, device=dev, loc=loc, risk=risk, started=n - ago * MIN)
        fwr = [("Allow public HTTPS", "Any", "web-prod-01", "443/TCP", "Allow", 48210), ("Allow SSH from jump host", "10.0.5.10", "Server zone", "22/TCP", "Allow", 312),
               ("Block RDP from the internet", "Any", "Any", "3389/TCP", "Deny", 2204), ("Block cross-zone SMB", "User zone", "DB zone", "445/TCP", "Deny", 87),
               ("DNS only to internal resolvers", "LAN", "Resolver", "53/UDP", "Allow", 19320), ("Block risky geolocations", "Geo-list", "Any", "Any", "Deny", 5410),
               ("Default deny", "Any", "Any", "Any", "Deny", 9120)]
        for i, r in enumerate(fwr):
            FirewallRule.objects.create(order=i * 10, name=r[0], src=r[1], dst=r[2], port=r[3], action=r[4], hits=r[5], is_default=(i == len(fwr) - 1))
        for s in [("SQL Injection on an HTTP parameter", "Web", "High", "Block", 412), ("XSS reflected", "Web", "Medium", "Block", 203), ("Log4Shell JNDI exploit", "Exploit", "Critical", "Block", 58),
                  ("SSH brute force", "Auth", "High", "Block", 1290), ("Port scan (nmap)", "Recon", "Low", "Alert", 2310), ("DNS tunneling", "C2", "High", "Alert", 41),
                  ("Ransomware C2 beacon", "Malware", "Critical", "Block", 19), ("SMB EternalBlue exploit", "Exploit", "Critical", "Block", 7)]:
            IpsSignature.objects.create(name=s[0], cat=s[1], sev=s[2], action=s[3], hits=s[4])
        for h in ["hr-laptop-17", "fin-srv-03", "web-prod-01", "db-core-02", "dev-ci-04", "mob-exec-01", "mkt-laptop-09", "vpn-edge-01"]:
            Host.objects.create(name=h)
        for e in [("db-core-02 (PostgreSQL)", "AES-256 (TDE)", "TLS 1.3", "KMS-DB-01", 62), ("fin-srv-03 (file server)", "BitLocker AES-256", "SMB 3.1.1", "KMS-FS-02", 121),
                  ("web-prod-01 (application)", "LUKS AES-256", "TLS 1.3", "KMS-APP-01", 30), ("Offsite backup (object)", "AES-256 (SSE-KMS)", "TLS 1.2", "KMS-BKP-01", 97),
                  ("mob-exec-01 (mobile)", "FBE AES-256", "TLS 1.3", "Device lock", 200)]:
            EncryptedAsset.objects.create(name=e[0], rest=e[1], transit=e[2], key=e[3], rotated_at=n - timedelta(days=e[4]))
        for p in [("nik", "Personal data (16-digit national ID)", ["Email", "Cloud", "USB"], "Block", 46), ("cc", "Payment card number", ["Email", "Cloud", "USB", "Print"], "Block", 12),
                  ("key", "Credentials and API keys", ["Email", "Cloud"], "Block", 9), ("mail", "Customer email list (bulk)", ["Email", "Cloud"], "Encrypt", 73),
                  ("conf", "Documents labeled Confidential", ["USB", "Cloud"], "Alert", 31)]:
            DlpPolicy.objects.create(pid=p[0], name=p[1], channels=p[2], action=p[3], hits=p[4])
        for ago, u, ch, pol, act, f in [(20, "Sari Wulandari", "Email", "Personal data (16-digit national ID)", "Block", "customer_summary.xlsx"),
                                         (75, "Budi Santoso", "USB", "Documents labeled Confidential", "Alert", "roadmap_2027.pptx"),
                                         (180, "Ayu Lestari", "Cloud", "Credentials and API keys", "Block", "config.env"),
                                         (300, "Dimas Pratama", "Email", "Customer email list (bulk)", "Encrypt", "mailing_list.csv")]:
            DlpIncident.objects.create(t=n - ago * MIN, user=u, channel=ch, policy=pol, action=act, file=f)
        for s in [("Wazuh manager", 1, 820, 99), ("Cloudflare (Logpush)", 1, 430, 97), ("Firewall / IPS", 1, 610, 99), ("Endpoint agent", 1, 290, 98),
                  ("Active Directory", 1, 140, 96), ("Web application", 1, 240, 94), ("Cloud audit log", 0, 0, 0)]:
            LogSource.objects.create(name=s[0], connected=bool(s[1]), eps=s[2], parsed=s[3])

    def _bulk(self, evs):
        for e in evs:
            e.msg = E._ev_msg(e)
            e.code = "EV-%d" % Counter.next("ev")
        SecurityEvent.objects.bulk_create(evs, batch_size=1000)

    def history(self):
        """7 days of already-blocked edge traffic (WAF/IPS/endpoint) for the dashboard trends.
        Stored as blocked events so the detection engine never re-processes them."""
        n = timezone.now()
        cc_w = [("RU", 36), ("US", 21), ("CN", 21), ("BR", 9), ("IN", 10)]
        ccs = [c for c, w in cc_w for _ in range(w)]
        evs = []
        for i in range(41, -1, -1):  # 4-hour buckets
            start = n - timedelta(hours=4 * (i + 1))
            b = 70 + round(38 * math.sin(i / 5)) + round(random.random() * 40)
            mix = [("waf_sqli", round(b * .5)), ("waf_web", round(b * .26)), ("traffic_spike", round(b * .24)),
                   ("malware_detect", random.randint(2, 6)), ("login_failed", random.randint(2, 5))]
            for ev, cnt in mix:
                for _ in range(cnt):
                    t = min(start + timedelta(seconds=random.randint(0, 4 * 3600 - 1)), n - timedelta(minutes=2))
                    ip = E.atk_ip()
                    e = E.build_event(ev, t, ip=ip, cc=random.choice(ccs), host="web-prod-01" if ev in ("waf_sqli", "waf_web", "traffic_spike") else random.choice(E.HST),
                                      user=random.choice(E.USR + ["admin"]), x=2, n=random.randint(10, 40),
                                      fl={"k": random.choice(["xss", "trav"]), "fam": "Trojan.Dropper", "q": 1} if ev != "waf_sqli" else {})
                    e.blocked = True
                    evs.append(e)
        self._bulk(evs)

    def siem_logs(self):
        """The reference's 4-hour SIEM log set incl. correlation scenarios."""
        n = timezone.now()
        W = ["login_success"] * 3 + ["login_failed"] * 2 + ["fw_deny"] * 3 + ["waf_block", "proc_start", "proc_start", "dns_query"]
        NU = ["rina", "dimas", "sari", "budi", "ayu"]
        PT = [22, 80, 443, 445, 3389, 8080, 8443, 3306, 53, 25]
        evs = []

        def add(ev, t, ip, user, cc, port=0):
            e = E.build_event(ev, t, ip=ip, user=user, cc=cc, port=port)
            if ev == "waf_block":
                e.msg = f"WAF blocked SQLi request from {ip}"
            elif ev == "proc_start":
                e.msg = f"Process run by {user} (powershell.exe)"
            elif ev == "dns_query":
                e.msg = f"DNS query from {user} to cdn.example.com"
            evs.append(e)
        for _ in range(170):
            add(random.choice(W), n - timedelta(seconds=random.random() * 4 * 3600), "203.0.113.%d" % (100 + random.randrange(40)),
                random.choice(NU), "ID", random.choice(PT))
        for a in range(7):
            add("login_failed", n - (40 - a) * MIN, "198.51.100.23", "admin", "RU")
        add("login_success", n - 32 * MIN, "198.51.100.23", "admin", "RU")
        add("login_success", n - 55 * MIN, "203.0.113.10", "dimas", "ID")
        add("login_success", n - 30 * MIN, "192.0.2.150", "dimas", "RU")
        for j, p in enumerate([21, 22, 23, 25, 80, 110, 135, 139, 445, 1433, 3306, 3389]):
            add("fw_deny", n - timedelta(minutes=20 - j * .3), "203.0.113.77", "", "XX", p)
        add("ips_alert", n - 12 * MIN, "203.0.113.77", "", "XX", 8080)
        bl = set(BlockedIP.objects.values_list("ip", flat=True))
        for e in evs:
            if e.ip in bl and e.ev in C.ATKEV:
                e.ev, e.src, e.sev, e.blocked = "fw_deny", "Firewall", "low", True
        self._bulk(evs)
        # staged attack scenarios across the last 24 h (processed by the engine below)
        for m in range(10):
            for lvl, mins in [([0, 1, 2, 3][(m * 3 + 1) % 4], 150 - m * 13), ([1, 2, 0, 3][(m * 2 + 3) % 4], 70 - m * 6),
                              ([0, 1, 1, 2][(m + 2) % 4], 1400 - m * 95), ([1, 0, 2, 1][m % 4], 700 - m * 48)]:
                E.launch(m, C.SEVN[lvl], n - mins * MIN)
        # steady background of detections across the day
        for h in range(3, 24):
            for _ in range(random.randint(1, 3)):
                E.launch(random.randrange(10), random.choice(["Low", "Low", "Medium", "Medium", "High", "Critical"]),
                         n - timedelta(hours=h, minutes=random.randint(0, 59)))

    def incidents(self):
        n = timezone.now()
        E.new_inc("Phishing with a malicious attachment", "Medium", owner="Budi Santoso", code="INC-5004", st=5, created=n - 300 * MIN,
                  ack=n - 290 * MIN, closed=n - 70 * MIN, assets=["hr-laptop-17"], iocs=[{"t": "Domain", "v": "phish-login.example.org"}],
                  tech=["T1566.001 Spearphishing Attachment"], impact={"u": "1 user", "s": 1, "d": "No outbound data"},
                  pir={"rc": C.RC[0], "ls": "Add periodic phishing simulations and a macro attachment filter.", "t": (n - 65 * MIN).isoformat()},
                  timeline=[[300, "alert", "System", "Phishing email with a macro attachment detected"], [290, "act", "Budi Santoso", "Incident acknowledged"],
                            [270, "act", "Budi Santoso", "Email recalled from 6 mailboxes"], [200, "phase", "Budi Santoso", "Status → Eradication"],
                            [120, "phase", "Budi Santoso", "Status → Recovery"], [75, "note", "Budi Santoso", "PIR saved and incident closed."],
                            [70, "phase", "Budi Santoso", "Status → Closed"]])
        E.new_inc("Brute force succeeded on an admin account", "High", owner="Dimas Pratama", code="INC-5002", st=2, part=1, created=n - 140 * MIN,
                  ack=n - 135 * MIN, assets=["vpn-edge-01"], iocs=[{"t": "IP", "v": "198.51.100.23"}], tech=["T1110 Brute Force", "T1078 Valid Accounts"],
                  impact={"u": "1 admin account", "s": 1, "d": "No outbound data detected"},
                  timeline=[[142, "alert", "System", "8 failed logins followed by a successful login from 198.51.100.23"], [141, "sys", "System", "Incident created automatically (High severity)"],
                            [135, "act", "Dimas Pratama", "Incident acknowledged and taken over"], [120, "act", "Dimas Pratama", "Admin account locked and password reset"],
                            [110, "phase", "Dimas Pratama", "Status → Containment"], [70, "phase", "Dimas Pratama", "Status → Eradication"],
                            [40, "note", "Dimas Pratama", "No persistence found. Awaiting 7-day log verification."]])
        E.new_inc("Account takeover (anomalous login)", "Critical", code="INC-5003", st=0, created=n - 80 * MIN, b_resp=True, auto=True,
                  assets=["idp-sso-01"], iocs=[{"t": "IP", "v": "192.0.2.150"}], tech=["T1078 Valid Accounts"],
                  impact={"u": "1 user account", "s": 1, "d": "Suspicious privileged action"},
                  timeline=[[82, "alert", "System", "Logins from two countries in a short time (impossible travel)"], [81, "sys", "System", "Incident created automatically (Critical severity)"],
                            [65, "sla", "System", "Response SLA missed (15 min). Automatically escalated to SOC Lead."]])
        E.new_inc("Ransomware on finance server", "Critical", owner="Rina Putri", code="INC-5001", st=1, part=2, created=n - 35 * MIN, ack=n - 31 * MIN,
                  assets=["fin-srv-03", "hr-laptop-17"], iocs=[{"t": "IP", "v": "198.51.100.7"}, {"t": "Domain", "v": "malware-drop.example.net"}, {"t": "Hash", "v": "44d88612fea8a8f36de82e1278abb02f (EICAR test file)"}],
                  tech=["T1486 Data Encrypted for Impact", "T1490 Inhibit System Recovery", "T1204.002 User Execution"], impact={"u": "±40 users", "s": 2, "d": "Finance shared files encrypted"},
                  timeline=[[37, "alert", "System", "Endpoint Agent: mass encryption activity on fin-srv-03"], [36, "sys", "System", "Incident created automatically (Critical severity)"],
                            [31, "act", "Rina Putri", "Incident acknowledged and taken over"], [28, "act", "Rina Putri", "Host fin-srv-03 isolated from the network"],
                            [24, "act", "System", "IP 198.51.100.7 blocked at the firewall"], [20, "phase", "Rina Putri", "Status → Containment"],
                            [12, "note", "Rina Putri", "Initial vector suspected to be a macro in an email attachment; tracing other recipients."],
                            [5, "comms", "Rina Putri", "Update sent to management: impact limited to the finance server."]])
        E.new_inc("Exploitation of a vulnerable component (Log4Shell)", "High", owner="Sari Wulandari", code="INC-5005", st=0, created=n - 9 * MIN,
                  assets=["web-prod-01"], iocs=[{"t": "IP", "v": "203.0.113.77"}], tech=["T1190 Exploit Public-Facing App"], impact={"u": "—", "s": 1, "d": "Being assessed"},
                  timeline=[[9, "alert", "System", "IPS: JNDI payload detected on web-prod-01"], [8, "sys", "System", "Incident created automatically (High severity)"]])
        Counter.objects.update_or_create(name="inc", defaults={"value": 5005})

    def backfill(self):
        """Run the real engine minute-by-minute over the last 24 h (reference: BFILL)."""
        n = timezone.now()
        start = n - timedelta(hours=24)
        evs = sorted(SecurityEvent.objects.filter(t__gte=start - timedelta(hours=1), t__lte=n, blocked=False), key=lambda e: e.t)
        ts = [e.t for e in evs]
        ctx = {"recent": [], "flashes": []}
        for c in range(-1440, 1):
            t = n + c * MIN
            lo, hi = bisect.bisect_left(ts, t - timedelta(minutes=60)), bisect.bisect_right(ts, t)
            if lo == hi:
                continue
            with transaction.atomic():
                ctx["recent"] = [a for a in ctx["recent"] if a.t >= t - timedelta(hours=2)]
                E.run_engine(t, evs[lo:hi], ctx, backfill=True)
        # SOC Lead approvals of older pending actions
        for x in ResponseAction.objects.filter(status="Awaiting approval").select_related("alert"):
            if n - x.alert.t > 45 * MIN and E.hs(x.code) % 10 < 7:
                x.status = "Approved"
                x.save(update_fields=["status"])
                E.exec_act(x, "Rina Putri (SOC Lead)", x.alert.t + 3 * MIN)
        E.resp_tick(n + timedelta(seconds=C.VERIFY_SECONDS + 1))
        # link seed incidents to engine alerts (reference: SM map)
        SM = {"INC-5001": 5, "INC-5002": 0, "INC-5003": 6, "INC-5004": 8, "INC-5005": 2}
        for code, m in SM.items():
            i = Incident.objects.get(code=code)
            for a in Alert.objects.filter(method=m, incident__isnull=True)[:2]:
                a.incident = i
                if i.stage == 5:
                    a.status = "Resolved"
                a.save()
                ResponseAction.objects.filter(alert=a).update(incident=i)
        Alert.objects.update(read=True)
        Alert.objects.filter(t__gte=n - timedelta(minutes=90)).update(read=False)
