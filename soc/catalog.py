"""Static reference catalog ported 1:1 from the reference artifact."""

# ---------------------------------------------------------------- navigation
TABS = [
    ("dashboard", "Dashboard"), ("flow", "Security Flow"), ("events", "Security Events"),
    ("engine", "Detection Engine"), ("alerts", "Security Alerts"), ("cases", "Security Incident"),
    ("resp", "Response Center"), ("verify", "Verification & Reporting"), ("threat", "Threat Incident"),
    ("iam", "IAM & MFA"), ("fw", "Firewall & IPS"), ("dlp", "Encryption & DLP"), ("siem", "SIEM"), ("sources", "Log Sources"),
    ("vuln", "Vulnerability Scan"), ("assets", "Assets"), ("intel", "Threat Intel"), ("risk", "Risk"),
    ("mitre", "MITRE ATT&CK"), ("std0", "Standards · ISO/IEC 27001:2022"),
    ("std1", "Standards · NIST CSF 2.0"), ("std2", "Standards · CIS Controls v8"),
    ("std3", "Standards · OWASP Top 10"), ("ir", "Incident Playbook"), ("audit", "Audit Log"),
]
TAB_TITLE = dict(TABS)
NAV_GROUPS = {"dashboard": "Summary", "flow": "Security flow", "iam": "Core features",
              "intel": "Intelligence & Governance"}
STD_MENU = [("ISO/IEC 27001:2022", "std0"), ("OWASP Top 10", "std3"), ("MITRE ATT&CK", "mitre"),
            ("NIST CSF 2.0", "std1"), ("CIS Controls v8", "std2")]

# ---------------------------------------------------------------- icons (24x24 stroke paths)
_SHIELD = '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M8.5 12l2.5 2.5L16 9.5"/>'
ICONS = {
    "dashboard": '<rect x="3" y="3" width="7" height="9" rx="2"/><rect x="14" y="3" width="7" height="5" rx="2"/><rect x="14" y="12" width="7" height="9" rx="2"/><rect x="3" y="16" width="7" height="5" rx="2"/>',
    "alerts": '<path d="M12 3l10 18H2z"/><path d="M12 10v5M12 18v.01"/>',
    "mitre": '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1.2"/>',
    "compliance": _SHIELD, "shield": _SHIELD, "std0": _SHIELD, "std1": _SHIELD, "std2": _SHIELD, "std3": _SHIELD,
    "ir": '<rect x="5" y="4" width="14" height="17" rx="2"/><path d="M9 4V3h6v1M9 10h6M9 14h6M9 18h3"/>',
    "layers": '<path d="M12 3l9 5-9 5-9-5z"/><path d="M3 13l9 5 9-5"/>',
    "bell": '<path d="M6 8a6 6 0 0 1 12 0c0 7 3 8 3 8H3s3-1 3-8"/><path d="M10.3 21a1.9 1.9 0 0 0 3.4 0"/>',
    "sun": '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
    "flame": '<path d="M12 3c1 4 5 5 5 10a5 5 0 0 1-10 0c0-2 1-3 2-4 0 2 1 3 2 3 0-3-1-5 1-9z"/>',
    "clock": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    "server": '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5v.01M7 16.5v.01"/>',
    "db": '<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
    "vuln": '<path d="M8 8a4 4 0 0 1 8 0v6a4 4 0 0 1-8 0z"/><path d="M12 8v10M4 12h4M16 12h4M5 6l3 2M19 6l-3 2M5 19l3-2M19 19l-3-2"/>',
    "risk": '<circle cx="12" cy="12" r="9"/><path d="M12 12l4-4M7 16h.01M12 6v.01M17 16h.01"/>',
    "intel": '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/>',
    "cases": '<rect x="3" y="7" width="18" height="13" rx="2"/><path d="M9 7V5a2 2 0 0 1 2-2h2a2 2 0 0 1 2 2v2M3 13h18"/>',
    "audit": '<path d="M9 4h6l1 2h3v15H5V6h3z"/><path d="M9 11h6M9 15h6M9 19h3"/>',
    "account": '<circle cx="12" cy="8" r="4"/><path d="M4 21c.8-4 4-6 8-6s7.2 2 8 6"/>',
    "iam": '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.5-4 3.2-6 6.5-6"/><path d="M15 16l2.5 2.5L22 13"/>',
    "fw": '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 10h18M3 15h18M9 4v6M15 10v5M9 15v5"/>',
    "dlp": '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3M12 15v2"/>',
    "siem": '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
    "sources": '<path d="M4 6h10M4 12h7M4 18h10"/><path d="M17 9l3 3-3 3M13 12h7"/>',
    "assets": '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4M7 8h4M7 11h7"/>',
    "flow": '<circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="12" r="2.5"/><circle cx="6" cy="18" r="2.5"/><path d="M8.5 6H12a3 3 0 0 1 3 3v.5M8.5 18H12a3 3 0 0 0 3-3v-.5"/>',
    "events": '<path d="M4 6h16M4 12h16M4 18h10"/>',
    "engine": '<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
    "resp": '<path d="M13 2L4 14h7l-1 8 9-12h-7z"/>',
    "verify": '<circle cx="12" cy="12" r="9"/><path d="M8 12l3 3 5-6"/>',
    "threat": '<circle cx="12" cy="12" r="9"/><path d="M12 3v4M12 17v4M3 12h4M17 12h4"/><circle cx="12" cy="12" r="2"/>',
}

# ---------------------------------------------------------------- MITRE
TACT = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
        "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
        "Collection", "Command and Control", "Exfiltration", "Impact"]

# Alert templates: title, sev, tactic, technique, owasp, iso, nist, cis, response
TPL = [
    ["SSH brute force from an external IP", "High", "Credential Access", "T1110 Brute Force", "A07 Identification & Authentication Failures", "A.8.5 Secure authentication", "PR.AA Identity & Access", "CIS 5 Account Management", "Block IP, enable MFA, review affected accounts"],
    ["SQL Injection on /api/login", "Critical", "Initial Access", "T1190 Exploit Public-Facing App", "A03 Injection", "A.8.28 Secure coding", "PR.PS Platform Security", "CIS 16 Application Software Security", "Enable WAF rule, patch parameterized queries"],
    ["Mass file encryption (ransomware indication)", "Critical", "Impact", "T1486 Data Encrypted for Impact", "A04 Insecure Design", "A.8.13 Information backup", "RC.RP Recovery Plan", "CIS 11 Data Recovery", "Disconnect the host from the network, restore from offline backup"],
    ["Large data transfer to unknown cloud", "High", "Exfiltration", "T1567 Exfiltration Over Web Service", "A01 Broken Access Control", "A.8.12 Data leakage prevention", "DE.AE Adverse Event Analysis", "CIS 3 Data Protection", "Block destination domain, identify affected data"],
]
TP = {
    "ddos": ["Volumetric DDoS attack mitigated automatically", "Critical", "Impact", "T1498 Network Denial of Service", "A05 Security Misconfiguration", "A.8.20 Network security", "PR.IR Infrastructure Resilience", "CIS 13 Network Monitoring & Defense", "Keep rate limiting and scrubbing; review sources in the blocklist"],
    "bf": ["Brute force succeeded: successful login after many failures", "Critical", "Credential Access", "T1110 Brute Force", "A07 Identification & Authentication Failures", "A.8.5 Secure authentication", "PR.AA Identity & Access", "CIS 5 Account Management", "Reset credentials, enforce MFA, block source IP"],
    "scan": ["Port scan followed by an exploit attempt", "High", "Initial Access", "T1190 Exploit Public-Facing App", "A06 Vulnerable & Outdated Components", "A.8.8 Management of technical vulnerabilities", "DE.AE Adverse Event Analysis", "CIS 13 Network Monitoring & Defense", "Block IP, check the attacked service, apply patches"],
    "trav": ["Impossible travel: logins from two countries in a short time", "High", "Initial Access", "T1078 Valid Accounts", "A07 Identification & Authentication Failures", "A.8.5 Secure authentication", "PR.AA Identity & Access", "CIS 6 Access Control Management", "Verify the user, revoke sessions, require MFA"],
}


def _m(n, ttl, ceh, mt, mtd, mn, tac, rid, evs, win, ow, iso, nist, cis, sv, rs):
    return dict(n=n, ttl=ttl, ceh=ceh, mt=mt, mtd=mtd, mn=mn, tac=tac, rid=rid, evs=evs, win=win,
                ow=ow, iso=iso, nist=nist, cis=cis, sv=sv, rs=rs)


ATK = [
    _m("Brute Force & Password Attacks", "Brute force / password attack", "System Hacking", "T1110", "T1110", "Brute Force", "Credential Access", "R-1001", "login_failed, login_success", 10,
       "A07 Identification & Authentication Failures", "A.8.5 Secure authentication", "PR.AA Identity & Access", "CIS 5 Account Management",
       {"Low": "≥ 3 failed logins in 10 minutes from a single source", "Medium": "≥ 5 failed logins in 10 minutes", "High": "≥ 10 failed logins, or ≥ 5 failures on a privileged account", "Critical": "Successful login after ≥ 5 failures (account suspected hijacked)"},
       [["blk", "Block source IP at firewall/WAF", "Low", 0], ["mfa", "Require MFA and reset credentials of the target account", "Medium", 1], ["cred", "Disable the suspected compromised account", "High", 1]]),
    _m("SQL Injection (SQLi)", "SQL Injection detected", "SQL Injection", "T1190", "T1190*", "Exploit Public-Facing Application", "Initial Access", "R-1002", "waf_sqli", 10,
       "A03 Injection", "A.8.28 Secure coding", "PR.PS Platform Security", "CIS 16 Application Software Security",
       {"Low": "1–4 SQLi payloads blocked by WAF", "Medium": "≥ 5 SQLi payloads in 10 minutes from a single source", "High": "≥ 10 payloads, or an automated tool detected (e.g. sqlmap)", "Critical": "Indication of successful injection (response contains database error / abnormal data)"},
       [["waf", "Enable WAF rule to block SQLi payloads", "Low", 0], ["blk", "Block source IP", "Low", 0], ["patch", "Fix queries (parameterized) and patch the application", "Medium", 1]]),
    _m("Web Application Attacks (XSS, Path Traversal, RCE)", "Web application attacks (XSS/Traversal/RCE)", "Hacking Web Applications", "T1190", "T1190*", "Exploit Public-Facing Application", "Initial Access", "R-1003", "waf_web", 10,
       "A03 Injection", "A.8.26 Application security requirements", "PR.PS Platform Security", "CIS 16 Application Software Security",
       {"Low": "1–2 XSS / path traversal attempts blocked", "Medium": "≥ 3 traversal/XSS attempts or a combination of several types", "High": "RCE payload detected (command injection, JNDI)", "Critical": "Indication of successful RCE (webshell / outbound reverse connection)"},
       [["waf", "Tighten WAF rules for the attack pattern", "Low", 0], ["blk", "Block source IP", "Low", 0], ["iso", "Isolate the web server from the network", "Medium", 1], ["patch", "Patch the vulnerable component and audit for webshells", "Medium", 1]]),
    _m("Network & Port Scanning", "Network & port scanning", "Scanning Networks", "T1046", "T1046", "Network Service Discovery", "Discovery", "R-1004", "fw_deny, port_scan, ips_alert", 5,
       "A05 Security Misconfiguration", "A.8.20 Network security", "DE.CM Continuous Monitoring", "CIS 13 Network Monitoring & Defense",
       {"Low": "≥ 10 different ports scanned in 5 minutes", "Medium": "≥ 50 different ports", "High": "≥ 200 ports, or a scan from an internal host", "Critical": "Scan followed by an exploit attempt on the scanned port"},
       [["blk", "Block scanner IP", "Low", 0], ["seg", "Tighten ACLs / segment exposed services", "Medium", 1], ["patch", "Patch the attacked service", "Medium", 1]]),
    _m("Denial-of-Service (DoS/DDoS)", "DoS/DDoS attack", "Denial-of-Service", "T1498", "T1498", "Network Denial of Service", "Impact", "R-1005", "traffic_spike, svc_down", 5,
       "A04 Insecure Design (no rate limiting)", "A.8.6 Capacity management", "PR.IR Infrastructure Resilience", "CIS 13 Network Monitoring & Defense",
       {"Low": "Traffic ≥ 2× baseline", "Medium": "Traffic ≥ 3× baseline", "High": "Traffic ≥ 10× baseline, or a surge from ≥ 100 source IPs", "Critical": "Service degraded / unavailable (health check failed)"},
       [["rate", "Enable rate limiting on the target service", "Low", 0], ["blk", "Block dominant sources", "Low", 0], ["cdn", "Divert traffic to scrubbing center / CDN", "Medium", 1]]),
    _m("Malware & Ransomware", "Malware / ransomware", "Malware Threats", "T1486", "T1486, T1204", "Data Encrypted for Impact", "Impact", "R-1006", "malware_detect, file_encrypt, shadow_del", 30,
       "A08 Software & Data Integrity Failures", "A.8.7 Protection against malware", "DE.CM Continuous Monitoring", "CIS 10 Malware Defenses",
       {"Low": "PUA / adware detected and quarantined", "Medium": "Malware detected and quarantined automatically", "High": "Malware executed or failed to quarantine", "Critical": "Ransomware behavior (mass encryption / shadow copy deletion) or spreading to ≥ 2 hosts"},
       [["quar", "Quarantine files and stop malicious processes", "Low", 0], ["iso", "Isolate host from the network", "Medium", 1], ["restore", "Restore from a clean backup", "Medium", 1]]),
    _m("Account Hijacking & Unauthorized Access", "Account takeover / unauthorized access", "System Hacking", "T1078", "T1078", "Valid Accounts", "Initial Access", "R-1007", "login_anomaly, priv_action, login_success", 60,
       "A01 Broken Access Control", "A.8.2 Privileged access rights", "PR.AA Identity & Access", "CIS 6 Access Control Management",
       {"Low": "Login from a new device", "Medium": "Login from a new country, or outside working hours on a privileged account", "High": "Impossible travel (≥ 2 countries within < 60 minutes)", "Critical": "Privileged action (role change / data export) after an anomalous login"},
       [["sess", "Revoke active sessions and force re-authentication", "Low", 0], ["mfa", "Require step-up MFA", "Medium", 0], ["cred", "Temporarily disable the account and reset credentials", "High", 1]]),
    _m("Network Sniffing & Man-in-the-Middle", "Network sniffing / Man-in-the-Middle", "Sniffing", "T1557", "T1557", "Adversary-in-the-Middle", "Credential Access", "R-1008", "arp_spoof, cert_mismatch, cred_intercept", 15,
       "A02 Cryptographic Failures", "A.8.24 Use of cryptography", "PR.DS Data Security", "CIS 12 Network Infrastructure Management",
       {"Low": "1 single ARP anomaly", "Medium": "Repeated ARP spoofing (≥ 2 duplicate IP-MAC)", "High": "TLS certificate mismatch / SSL stripping indication", "Critical": "Credentials or sessions intercepted on the admin/finance segment"},
       [["seg", "Enable Dynamic ARP Inspection and isolate the switch port", "Medium", 1], ["tls", "Enforce HSTS/TLS 1.3 and rotate certificates", "Medium", 0], ["cred", "Reset intercepted credentials", "High", 1]]),
    _m("Phishing & Social Engineering", "Phishing & social engineering", "Social Engineering", "T1566", "T1566", "Phishing", "Initial Access", "R-1009", "mail_phish, link_click, attach_open, cred_submit, login_anomaly", 60,
       "A07 Identification & Authentication Failures", "A.6.3 Awareness, education and training", "PR.AT Awareness & Training", "CIS 14 Security Awareness Training",
       {"Low": "Phishing email blocked / reported by user", "Medium": "User clicked a phishing link", "High": "Credentials entered or malicious attachment opened", "Critical": "Credentials/attachment followed by an anomalous login by the same user"},
       [["mail", "Recall emails from all mailboxes and block the sender", "Low", 0], ["cred", "Reset credentials of affected users", "Medium", 1], ["edu", "Send awareness training to affected users", "Low", 0]]),
    _m("Security Evasion & Log Tampering", "Security evasion & log tampering", "Evading IDS, Firewalls and Honeypots", "T1562", "T1562, T1070", "Impair Defenses", "Defense Evasion", "R-1010", "av_disabled, log_cleared, audit_off, log_gap", 30,
       "A09 Security Logging & Monitoring Failures", "A.8.15 Logging", "DE.CM Continuous Monitoring", "CIS 8 Audit Log Management",
       {"Low": "Abnormal log gap from a single source", "Medium": "Security agent (AV) stopped on one host", "High": "Logs deleted or security rules disabled", "Critical": "Audit logging disabled on ≥ 2 hosts, or logs deleted on the host under attack"},
       [["svc", "Re-enable the security agent and lock its configuration", "Medium", 0], ["fwd", "Forward logs to immutable storage (SIEM)", "Low", 0], ["iso", "Isolate the tampered host", "Medium", 1]]),
]

# ---------------------------------------------------------------- incidents
IST = ["Triage", "Containment", "Eradication", "Recovery", "Post-incident", "Closed"]
SLAD = {"Critical": [15, 240], "High": [30, 480], "Medium": [120, 1440], "Low": [480, 4320]}
SEVN = ["Low", "Medium", "High", "Critical"]
SEVR = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
OWN = ["Unassigned", "Rina Putri", "Dimas Pratama", "Sari Wulandari", "Budi Santoso", "Analyst (You)"]
ME = "Analyst (You)"
RC = ["Phishing / social engineering", "Weak or stolen credentials", "Unpatched vulnerability",
      "Misconfiguration", "Insider / human error", "Unknown yet"]
TSK = [[0, "Confirm the alert is not a false positive"], [0, "Set initial severity and impact"], [0, "Collect logs and initial evidence"],
       [1, "Isolate affected assets"], [1, "Block IOC at firewall/WAF"], [1, "Revoke sessions and reset related credentials"],
       [2, "Remove malware and persistence mechanisms"], [2, "Patch the exploited vulnerability"], [2, "Verify no IOCs remain"],
       [3, "Restore the system from a clean backup"], [3, "Monitor closely for 48 hours"], [3, "Validate that services are back to normal"],
       [4, "Compile the incident report"], [4, "Conduct a lessons learned review"], [4, "Update detection rules and playbooks"]]
SIMT = [["SIEM: 4 new logs correlated with the incident", "Threat Intel: IOC matches feed (score 92)", "Wazuh: agent reported additional suspicious processes"],
        ["Endpoint Agent: additional child processes terminated", "Firewall: 12 connections to IOC denied", "IPS: 3 lateral movement attempts blocked"],
        ["Endpoint Agent: host rescan clean", "Patch installed on 3 hosts (verification OK)"],
        ["Backup validated (checksum OK)", "Service health check normal"],
        ["Incident report draft updated"]]

# ---------------------------------------------------------------- intel
TECH = {"scanner": "T1595 Active Scanning", "botnet": "T1583.005 Botnet", "c2": "T1071 Application Layer Protocol",
        "phishing": "T1566 Phishing", "tor-exit": "T1090.003 Multi-hop Proxy", "proxy": "T1090 Proxy",
        "malware-host": "T1608.001 Upload Malware", "credential-stuffing": "T1110.004 Credential Stuffing"}
TAGS = list(TECH)
CTRY = ["Russia", "China", "United States", "Brazil", "India", "Vietnam", "Germany", "Iran"]
CC_NAME = {"RU": "Russia", "CN": "China", "US": "United States", "BR": "Brazil", "IN": "India",
           "VN": "Vietnam", "IR": "Iran", "DE": "Germany", "ID": "Indonesia", "XX": "Unknown"}
CVEP = [["CVE-2024-6387", "OpenSSH regreSSHion", 8.1, "vpn-edge-01", 0], ["CVE-2023-44487", "HTTP/2 Rapid Reset", 7.5, "web-prod-01", 1],
        ["CVE-2023-38831", "WinRAR code execution", 7.8, "hr-laptop-17", 1], ["CVE-2024-21762", "Fortinet FortiOS SSL-VPN", 9.8, "vpn-edge-01", 1]]

# ---------------------------------------------------------------- IAM
PL = [["mfaAll", "MFA required for all users", "Service accounts excluded"],
      ["mfaAdm", "MFA required for Admin", "Least-privilege principle for privileged accounts"],
      ["legacy", "Block legacy authentication", "Basic auth and protocols without MFA"],
      ["geo", "Restrict untrusted countries", "Access geo-fencing"],
      ["dev", "Compliant device required", "Encrypted and endpoint protection active (device posture)"]]
ROLES = ["Admin", "Analyst", "Viewer", "Engineer", "Vendor"]
RES = ["SIEM", "Alert", "Firewall", "DLP", "Vuln", "IAM", "Audit"]
PERM = {"Admin": ["RW", "RW", "RW", "RW", "RW", "RW", "R"], "Analyst": ["R", "RW", "R", "R", "R", "—", "R"],
        "Viewer": ["R", "R", "—", "—", "R", "—", "—"], "Engineer": ["R", "R", "RW", "—", "RW", "—", "—"],
        "Vendor": ["—", "—", "—", "—", "R", "—", "—"]}

# ---------------------------------------------------------------- standards / governance
STD = [["Security Events", "A.8.15 Logging · A.8.17 Clock synchronization", "DE.CM Continuous Monitoring", "CIS 8 Audit Log Management", "A09 Logging & Monitoring Failures", "Data source ATT&CK"],
       ["Smart Detection Engine", "A.8.16 Monitoring activities", "DE.AE Adverse Event Analysis", "CIS 13 Network Monitoring & Defense", "A03 Injection · A07 Auth Failures", "10 methods, 11 techniques"],
       ["Security Alerts", "A.6.8 Event reporting · A.5.25 Event assessment", "DE.AE Adverse Event Analysis", "CIS 17 Incident Response Mgmt", "A09", "Tactic + technique per alert"],
       ["Security Incidents", "A.5.24 Planning · A.5.26 Response", "RS.MA Incident Management · RS.AN", "CIS 17.9 Incident Thresholds", "—", "Incident kill chain"],
       ["Response Center", "A.5.26 Response · A.8.20 Network security", "RS.MI Incident Mitigation", "CIS 17 · CIS 4 Secure Configuration", "A05 Security Misconfiguration", "M1031 · M1032 · M1030"],
       ["Verification & Reporting", "A.5.27 Learning · A.5.28 Evidence", "RC.RP · RS.CO · ID.IM", "CIS 17.8 Post-incident review", "—", "Lessons learned → new rule"]]
STDEV = ["ISO 27001", "NIST CSF 2.0", "CIS v8", "OWASP Top 10"]
COMP = [
    ["ISO/IEC 27001:2022 (Annex A)", [["A.5.24 Incident management planning", 2], ["A.5.26 Response to incidents", 2], ["A.6.3 Awareness & training", 1], ["A.8.5 Secure authentication", 2], ["A.8.7 Protection against malware", 2], ["A.8.8 Vulnerability management", 1], ["A.8.12 Data leakage prevention", 0], ["A.8.13 Backup", 2], ["A.8.15 Logging", 2], ["A.8.16 Monitoring", 2], ["A.8.22 Segregation of networks", 1], ["A.8.28 Secure coding", 1]]],
    ["NIST CSF 2.0", [["GV Govern", 1], ["ID Identify", 2], ["PR Protect", 1], ["DE Detect", 2], ["RS Respond", 2], ["RC Recover", 1]]],
    ["CIS Controls v8", [["1 Inventory of Assets", 2], ["3 Data Protection", 1], ["5 Account Management", 2], ["7 Vulnerability Management", 1], ["8 Audit Log Management", 2], ["10 Malware Defenses", 2], ["13 Network Monitoring", 2], ["14 Security Awareness Training", 1], ["16 Application Software Security", 0], ["17 Incident Response", 2]]],
    ["OWASP Top 10 (2021)", [["A01 Broken Access Control", 1], ["A02 Cryptographic Failures", 2], ["A03 Injection", 1], ["A04 Insecure Design", 0], ["A05 Security Misconfiguration", 1], ["A06 Vulnerable Components", 1], ["A07 Auth Failures", 2], ["A08 Integrity Failures", 1], ["A09 Logging & Monitoring Failures", 2], ["A10 SSRF", 0]]],
]
COMP_LABEL = ["Gap", "Partial", "Compliant"]
COMP_CLASS = ["gap", "par", "ok"]
IR = [["1. Preparation", "Playbooks & IR team roles documented", "Centralized logs (SIEM) & NTP time sync", "Escalation & vendor contacts updated", "Offline backup tested (ISO A.8.13)"],
      ["2. Detection & Analysis", "Triage alerts & determine severity", "Map to MITRE ATT&CK techniques", "Correlate logs & collect IOCs", "Document the incident timeline"],
      ["3. Containment, Eradication & Recovery", "Isolate host / block IOC", "Remove persistence & patch vulnerabilities", "Reset affected credentials", "Restore services & monitor closely"],
      ["4. Post-Incident Activity", "Lessons learned within 5 business days", "Update detection rules & playbooks", "Report to management (ISO 27001 cl. 10)", "Track corrective actions"]]
THREAT_POLICY = [["Critical", "Confirmed compromise or direct impact on critical systems", "15 min / 4 h", "Automatic incident, CISO escalation, actions need approval"],
                 ["High", "Active attack with potential compromise", "30 min / 8 h", "Automatic incident, actions need approval"],
                 ["Medium", "Repeated suspicious activity or partially blocked", "2 h / 24 h", "Low-risk actions are automatic; escalates to an incident if severity rises"],
                 ["Low", "Early indication or already blocked", "8 h / 72 h", "Monitored, no incidents"]]
ENGINE_PIPELINE = ["Ingest log", "Normalization", "Correlation per window", "Scoring severity", "Dedup & upgrade", "Alert + MITRE"]

# ---------------------------------------------------------------- response
TG = {"blk": "ip", "waf": "ip", "rate": "ip", "seg": "asset", "cdn": "asset", "iso": "asset", "quar": "asset",
      "restore": "asset", "svc": "asset", "fwd": "asset", "patch": "asset", "tls": "asset", "cred": "usr",
      "sess": "usr", "mfa": "usr", "mail": "usr", "edu": "usr"}
VERIFY_SECONDS = 25
GRACE_SECONDS = 8
PRIV = ["admin", "root", "rina"]
ATKEV = {"login_failed", "login_success", "waf_sqli", "waf_web", "port_scan", "ips_alert", "mail_phish", "fw_deny"}


# ---------------------------------------------------------------- incident playbooks
# Step: [phase (IST index), text, kind, SLA minutes for Critical/High, key]
#   kind "auto": ticked by the system when the evidence check `key` passes (see engine.pb_check)
#   kind "act":  a button that runs response `key` (blk = block IOC IPs, iso = isolate assets, cred = record credential reset)
#   kind "man":  done by a person; a note is required
# Medium incidents get twice the SLA time, Low four times.
PB_SLA_F = {"Critical": 1, "High": 1, "Medium": 2, "Low": 4}
PB_KINDS = {"auto": "Auto-evidence", "act": "Action", "man": "Manual + note"}
PB_ACT = {"blk": "Block IOC IPs", "iso": "Isolate affected assets", "cred": "Record credential reset"}
_PIR = [4, "Post-incident review (lessons learned)", "auto", 7200, "pir"]
_QUIET = [3, "No new related alert for 30 minutes", "auto", 480, "quiet"]
PB = {
    "brute": dict(t="Brute force / password attack", m=0, d="Many failed logins, sometimes followed by a success.", steps=[
        [0, "Alert evidence linked to the incident", "auto", 15, "alerts"], [0, "Confirm with the account owner whether it was them", "man", 30, ""],
        [1, "Block the source IP", "act", 60, "blk"], [1, "Reset the password and require MFA", "act", 60, "cred"],
        [2, "Review what the account did after the login", "man", 240, ""], _QUIET, _PIR]),
    "sqli": dict(t="SQL injection", m=1, d="Injection payloads against a web application or API.", steps=[
        [0, "Alert evidence linked to the incident", "auto", 15, "alerts"], [0, "Attacker IOCs recorded", "auto", 30, "iocs"],
        [1, "Block the attacker IP", "act", 60, "blk"], [1, "Tighten the WAF rule for the payload", "man", 60, ""],
        [2, "Fix the query (parameterised) and patch the application", "man", 1440, ""], _QUIET, _PIR]),
    "web": dict(t="Web application attack", m=2, d="XSS, path traversal or remote code execution attempts.", steps=[
        [0, "Alert evidence linked to the incident", "auto", 15, "alerts"], [0, "Attacker IOCs recorded", "auto", 30, "iocs"],
        [1, "Block the attacker IP", "act", 60, "blk"], [1, "Isolate the web server if code ran on it", "act", 120, "iso"],
        [2, "Patch the component and check for webshells", "man", 1440, ""], _QUIET, _PIR]),
    "scan": dict(t="Port scan / reconnaissance", m=3, d="Sweeps across ports or hosts, sometimes followed by an exploit.", steps=[
        [0, "Alert evidence linked to the incident", "auto", 15, "alerts"], [0, "Check whether the source is internal", "man", 30, ""],
        [1, "Block the scanning IP", "act", 60, "blk"], [2, "Close or restrict the exposed services", "man", 1440, ""], _QUIET, _PIR]),
    "ddos": dict(t="DoS / DDoS", m=4, d="Traffic floods that exhaust a service.", steps=[
        [0, "Alert evidence linked to the incident", "auto", 15, "alerts"], [1, "Enable mitigation at the CDN / ISP", "man", 30, ""],
        [1, "Block the top source IPs", "act", 60, "blk"], [3, "Confirm the service responds normally", "man", 240, ""], _QUIET, _PIR]),
    "malware": dict(t="Malware / ransomware", m=5, d="Malicious files, mass encryption, ransom notes.", steps=[
        [0, "Alert evidence linked to the incident", "auto", 15, "alerts"], [0, "IOCs (hashes, C2 IPs) recorded", "auto", 30, "iocs"],
        [1, "Isolate the infected hosts", "act", 60, "iso"], [1, "Block the C2 IPs", "act", 60, "blk"],
        [1, "Confirm the infected hosts are isolated", "auto", 90, "isolated"],
        [2, "Remove the malware or rebuild the hosts", "man", 240, ""], [2, "Reset credentials used on the infected hosts", "act", 240, "cred"],
        [3, "Restore files from the last clean backup", "man", 480, ""], _QUIET, _PIR]),
    "account": dict(t="Account takeover", m=6, d="Logins from unusual places, impossible travel, privilege misuse.", steps=[
        [0, "Alert evidence linked to the incident", "auto", 15, "alerts"], [0, "Contact the user by phone or in person", "man", 30, ""],
        [1, "End sessions and reset the credentials", "act", 60, "cred"], [1, "Block the attacker IP", "act", 60, "blk"],
        [2, "Review what was accessed during the takeover", "man", 240, ""], _QUIET, _PIR]),
    "mitm": dict(t="Sniffing / man-in-the-middle", m=7, d="ARP or DNS spoofing, rogue access points.", steps=[
        [0, "Alert evidence linked to the incident", "auto", 15, "alerts"], [1, "Isolate the rogue or affected host", "act", 60, "iso"],
        [2, "Check ARP / DNS tables and switch ports", "man", 240, ""], [2, "Reset credentials that crossed the network", "act", 240, "cred"],
        _QUIET, _PIR]),
    "phish": dict(t="Phishing", m=8, d="Malicious attachments or credential-harvest links.", steps=[
        [0, "Alert evidence linked to the incident", "auto", 15, "alerts"], [0, "Find the recipients who clicked or replied", "man", 60, ""],
        [1, "Block the sender / link IP", "act", 60, "blk"], [1, "Reset credentials of users who entered them", "act", 120, "cred"],
        [2, "Remove the email from all mailboxes", "man", 240, ""], _PIR]),
    "evasion": dict(t="Security evasion / log tampering", m=9, d="Logs cleared, agents stopped, auditing disabled.", steps=[
        [0, "Alert evidence linked to the incident", "auto", 15, "alerts"], [1, "Isolate the host", "act", 60, "iso"],
        [2, "Restore logging and the security agent; note the gap", "man", 240, ""], [2, "Reset credentials used on the host", "act", 240, "cred"],
        _QUIET, _PIR]),
    "gen": dict(t="General incident", m=None, d="For incidents created by hand with no matching detection rule.", steps=[
        [0, "Describe what was reported and by whom", "man", 60, ""], [0, "Identify the affected assets and accounts", "man", 120, ""],
        [1, "Contain: isolate, block or disable what is affected", "man", 240, ""], [3, "Recover and confirm normal operation", "man", 1440, ""],
        _PIR]),
}
PB_BY_METHOD = {v["m"]: k for k, v in PB.items() if v["m"] is not None}
