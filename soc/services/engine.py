"""Smart Detection Engine, incident automation and Response Center.

Python/PostgreSQL port of the reference artifact's in-browser engine:
events -> 10 windowed detection rules -> alerts (dedup + severity upgrade)
-> automatic incidents (High/Critical) -> response actions (auto/approval)
-> verification after VERIFY_SECONDS.
"""
import hashlib
import logging
import random
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from soc import catalog as C
from soc.models import (Alert, AuditLog, BlockedIP, Counter, DetectionRule, FirewallRule, Host,
                        Incident, IncidentTask, ResponseAction, SecurityEvent, Setting, SocUser,
                        TimelineEntry, UserSession, SEV_RANK)

ms = timedelta(milliseconds=1)

log = logging.getLogger("soc.engine")


def now():
    return timezone.now()


def hs(s):
    """Same string hash as the reference (h*31+c) >>> 0."""
    h = 0
    for ch in s:
        h = (h * 31 + ord(ch)) & 0xFFFFFFFF
    return h


def hip(s):
    return "10.0.%d.%d" % (hs(str(s)) % 8 + 1, hs(str(s) + "x") % 200 + 10)


def fm(td):
    m = round(abs(td.total_seconds()) / 60)
    return f"{m // 60}h {m % 60}m" if m >= 60 else f"{m} min"


def fmin(m):
    return (f"{m // 60} h" if m % 60 == 0 else f"{m / 60} h") if m >= 60 else f"{m} min"


# ------------------------------------------------------------------ audit / blocklist
def aud(text, t=None, target=""):
    """Append to the audit log. Actor and IP come from the current request or worker (soc.audit)."""
    from soc.audit import current
    actor, ip = current()
    AuditLog.objects.create(action=text, t=t or now(), actor=actor[:150], ip=ip, target=str(target)[:200])


def is_bl(ip):
    """Actively blocked (not yet expired)."""
    from django.db.models import Q
    return bool(ip) and BlockedIP.objects.filter(Q(expires_at__isnull=True) | Q(expires_at__gt=now()), ip=ip).exists()


def block_ttl_hours():
    from django.conf import settings
    return settings.BLOCK_TTL_HOURS


def _actor():
    from soc.audit import current
    return current()[0]


def add_bl(ip, why, quiet=False, ttl_hours="default", response_action=None, incident=None):
    """Return (ok, message). Never blocks an IP on the protected list (soc/protect.py)."""
    from soc import protect
    if protect.ip_protected(ip):
        if not quiet:
            aud(f"Block of {ip} refused: IP is on the protected list", target=ip)
        return False, f"{ip} is on the protected list and cannot be blocked"
    if is_bl(ip):
        return False, "IP is already in the blocklist"
    hours = block_ttl_hours() if ttl_hours == "default" else ttl_hours
    exp = now() + timedelta(hours=hours) if hours else None
    BlockedIP.objects.update_or_create(ip=ip, defaults={"reason": why[:128], "t": now(), "expires_at": exp})
    from soc import connectors
    connectors.request("block_ip", ip, _actor(), response_action=response_action, incident=incident,
                       expires_at=exp.isoformat() if exp else None, reason=why[:128])
    until = f" until {timezone.localtime(exp):%d %b %H:%M}" if exp else " permanently"
    if not quiet:
        aud(f"Block IP {ip}{until} (APSOVIA blocklist; firewall not connected yet)", target=ip)
    return True, f"IP {ip} blocked{until}"


def remove_bl(ip, why):
    """Lift a block (manual unblock or expiry) and record the device command."""
    n, _ = BlockedIP.objects.filter(ip=ip).delete()
    if not n:
        return False
    from soc import connectors
    connectors.request("unblock_ip", ip, _actor(), reason=why)
    aud(f"Unblock IP {ip}: {why}", target=ip)
    return True


def expire_blocks():
    """Lift blocks whose time is up (run by the engine about once a minute)."""
    out = 0
    for b in BlockedIP.objects.filter(expires_at__isnull=False, expires_at__lte=now()):
        out += remove_bl(b.ip, f"block expired (set {timezone.localtime(b.t):%d %b %H:%M})")
    return out


# ------------------------------------------------------------------ events
def _ev_msg(e):
    fl, ev = e.fl or {}, e.ev
    k = fl.get("k")
    M = {
        "login_failed": lambda: f"Failed login for {e.user} from {e.ip}",
        "login_success": lambda: f"Login succeeded: {e.user} from {e.ip} ({e.cc})",
        "waf_sqli": lambda: "WAF: payload SQLi" + (f" ({fl['tool']})" if fl.get("tool") else "") + f" from {e.ip}" + (" — response contains a database error" if fl.get("leak") else " blocked"),
        "waf_web": lambda: "WAF: " + {"xss": "XSS", "trav": "path traversal", "rce": "payload RCE", "shell": "webshell / reverse connection"}.get(k, k) + f" from {e.ip}",
        "fw_deny": lambda: f"Connections from blocklisted IPs denied: {e.ip}" if fl.get("blocklisted") or (e.blocked and e.origin != "ingested" and not e.port)
        else f"Connections denied {e.ip} → port {e.port}",
        "port_scan": lambda: f"Port scan from {e.ip}: {e.n} different ports",
        "ips_alert": lambda: f"IPS: exploit attempt from {e.ip}",
        "traffic_spike": lambda: f"Traffic surge {e.x}× baseline toward {e.host} ({e.n} Source IP)",
        "svc_down": lambda: f"Health check failed: {e.host} not responding",
        "malware_detect": lambda: f"Endpoint Agent: {fl.get('fam')} on {e.host}" + (" (quarantined)" if fl.get("q") else " (quarantine failed)"),
        "file_encrypt": lambda: f"Endpoint Agent: {e.n} files encrypted on {e.host}",
        "shadow_del": lambda: f"Endpoint Agent: shadow copy deleted on {e.host}",
        "login_anomaly": lambda: f"IdP: anomalous login {e.user} (" + {"newdev": "new device", "country": "new country", "travel": "impossible travel", "offhours": "outside working hours"}.get(k, k) + f") from {e.cc}",
        "priv_action": lambda: f"{e.user} performed a privileged action: {fl.get('act')}",
        "arp_spoof": lambda: f"ARP spoofing on {e.host}: IP {e.ip} mapped to duplicate MAC",
        "cert_mismatch": lambda: f"TLS certificate mismatch on {e.host} (SSL stripping indication)",
        "cred_intercept": lambda: f"IDS: credentials intercepted on segment {e.host}",
        "mail_phish": lambda: "Phishing email " + ("blocked" if fl.get("bl") else "delivered") + f" to {e.user} from {e.ip}",
        "link_click": lambda: f"{e.user} clicked a phishing link",
        "attach_open": lambda: f"{e.user} opened a malicious attachment (macro executed)",
        "cred_submit": lambda: f"{e.user} entered credentials on a phishing site",
        "av_disabled": lambda: f"Security agent stopped on {e.host}",
        "log_cleared": lambda: f"Logs deleted on {e.host} (wevtutil cl / history -c)",
        "audit_off": lambda: f"Audit logging disabled on {fl.get('hosts', 1)} host(s)",
        "log_gap": lambda: f"Abnormal log gap from {e.host}",
    }
    f = M.get(ev)
    try:
        return f() if f else e.msg
    except (TypeError, KeyError, AttributeError, ValueError):  # incomplete log: keep it, with a plain message
        return e.msg or f"{e.ev} from {e.ip or e.host or e.user or 'unknown source'}"


EVD = {"login_failed": ("AD", "low"), "login_success": ("AD", "info"), "waf_sqli": ("WAF", "med"),
       "waf_web": ("WAF", "med"), "fw_deny": ("Firewall", "low"), "port_scan": ("Firewall", "low"),
       "ips_alert": ("IPS", "high"), "traffic_spike": ("Network", "med"), "svc_down": ("Monitoring", "high"),
       "malware_detect": ("Endpoint", "high"), "file_encrypt": ("Endpoint", "high"), "shadow_del": ("Endpoint", "high"),
       "login_anomaly": ("IdP", "med"), "priv_action": ("IdP", "high"), "arp_spoof": ("Network", "med"),
       "cert_mismatch": ("Proxy", "high"), "cred_intercept": ("IDS", "high"), "mail_phish": ("Mail", "low"),
       "link_click": ("Proxy", "med"), "attach_open": ("Endpoint", "high"), "cred_submit": ("Proxy", "high"),
       "av_disabled": ("Endpoint", "med"), "log_cleared": ("Wazuh", "high"), "audit_off": ("Wazuh", "high"),
       "log_gap": ("Wazuh", "low"), "waf_block": ("WAF", "med"), "proc_start": ("Endpoint", "info"),
       "dns_query": ("Wazuh", "info"), "fw_allow": ("Firewall", "info"), "log": ("Log", "info")}


BLOCK_EVENTS = ("fw_deny", "waf_block")  # deny/block records are blocked events by definition


def build_event(ev, t=None, **o):
    src, sev = EVD[ev]
    e = SecurityEvent(t=t or now(), ev=ev, src=src, sev=sev, ip=o.get("ip", ""), user=o.get("user", ""),
                      host=o.get("host", ""), cc=o.get("cc", "ID"), port=o.get("port", 0), n=o.get("n", 1),
                      x=o.get("x", 0), fl=o.get("fl", {}), msg=o.get("msg", ""), blocked=ev in BLOCK_EVENTS,
                      dst_ip=o.get("dst_ip", ""), origin=o.get("origin", "simulated"))
    return e


def finalize(e, bl_set=None):
    bl = (e.ip in bl_set) if bl_set is not None else is_bl(e.ip)
    blocklisted = bool(e.ip and bl and e.ev in C.ATKEV)
    if blocklisted:
        e.ev, e.src, e.sev, e.blocked = "fw_deny", "Firewall", "low", True
        e.fl = {**(e.fl or {}), "blocklisted": True}
    if e.ev in BLOCK_EVENTS:  # a deny/block record is itself a blocked event
        e.blocked = True
    if e.origin == "ingested" and e.msg:
        # Real logs keep the device's own wording (more truthful than a generated sentence).
        e.msg = (f"Blocked (IP on the APSOVIA blocklist): {e.msg}" if blocklisted else e.msg)[:500]
    else:
        e.msg = _ev_msg(e)
    e.code = "EV-%d" % Counter.next("ev")
    return e


def emit(ev, t=None, **o):
    e = finalize(build_event(ev, t, **o))
    e.save()
    Counter.add("evn")
    return e


USR = ["sari", "budi", "ayu", "dimas"]
HST = ["fin-srv-03", "hr-laptop-17", "dev-ci-04", "db-core-02", "mkt-laptop-09"]
CCS = ["RU", "CN", "BR", "VN", "IR"]


def atk_ip():
    p = random.choice([("198.51.100.", 30, 59), ("203.0.113.", 210, 239), ("192.0.2.", 100, 129)])
    return p[0] + str(p[1] + random.randrange(p[2] - p[1]))


def spec(m, L):
    """Staged attack scenario: list of (offset_ms, ev, opts)."""
    ip, cc, u, h, s = atk_ip(), random.choice(CCS), USR[L], random.choice(HST), []
    if m == 0:
        c = [3, 5, 10, 6][L]
        s += [(i * 350, "login_failed", dict(ip=ip, user=u, cc=cc)) for i in range(c)]
        if L == 3:
            s.append((c * 350 + 400, "login_success", dict(ip=ip, user=u, cc=cc)))
    elif m == 1:
        c1 = [2, 6, 11, 4][L]
        s += [(i * 300, "waf_sqli", dict(ip=ip, host="web-prod-01", cc=cc, fl={"tool": "sqlmap" if L == 2 else 0, "leak": L == 3 and i == c1 - 1})) for i in range(c1)]
    elif m == 2:
        k = [["xss", "trav"], ["trav", "trav", "trav", "xss"], ["trav", "rce"], ["rce", "shell"]][L]
        s += [(j * 500, "waf_web", dict(ip=ip, host="web-prod-01", cc=cc, fl={"k": x})) for j, x in enumerate(k)]
    elif m == 3:
        s.append((0, "port_scan", dict(ip=ip, cc=cc, n=[12, 60, 220, 40][L])))
        if L == 3:
            s.append((1500, "ips_alert", dict(ip=ip, cc=cc)))
    elif m == 4:
        x, n = [2, 4, 12, 15][L], [20, 45, 140, 320][L]
        s += [(i * 700, "traffic_spike", dict(ip=ip, host="web-prod-01", x=x, n=n)) for i in range(3)]
        if L == 3:
            s.append((2400, "svc_down", dict(host="web-prod-01")))
    elif m == 5:
        f = [["PUA.Adware", 1, 1], ["Trojan.Dropper", 1, 0], ["Trojan.Loader", 0, 0], ["Ransom.Generic", 0, 0]][L]
        s.append((0, "malware_detect", dict(host=h, fl={"fam": f[0], "q": f[1], "pua": f[2]})))
        if L == 3:
            s += [(800, "file_encrypt", dict(host=h, n=240)), (1500, "shadow_del", dict(host=h))]
    elif m == 6:
        uu = ["sari", "budi", "dimas", "rina"][L]
        s.append((0, "login_anomaly", dict(user=uu, ip=ip, cc=cc, fl={"k": ["newdev", "country", "travel", "travel"][L]})))
        if L == 3:
            s.append((1200, "priv_action", dict(user=uu, ip=ip, cc=cc, fl={"act": "customer data export"})))
    elif m == 7:
        sw = "sw-fin-01"
        if L == 0:
            s.append((0, "arp_spoof", dict(host=sw, ip="10.20.0.15")))
        elif L == 1:
            s += [(i * 600, "arp_spoof", dict(host=sw, ip="10.20.0.15")) for i in range(3)]
        elif L == 2:
            s.append((0, "cert_mismatch", dict(host=sw)))
        else:
            s.append((0, "cred_intercept", dict(host=sw)))
    elif m == 8:
        pu = "ayu" if L == 3 else u
        s.append((0, "mail_phish", dict(user=pu, ip=ip, fl={"bl": L == 0})))
        if L >= 1:
            s.append((900, "link_click", dict(user=pu, ip=ip)))
        if L >= 2:
            s.append((1800, "cred_submit", dict(user=pu, ip=ip)))
        if L == 3:
            s.append((2700, "login_anomaly", dict(user=pu, ip=ip, cc=cc, fl={"k": "travel"})))
    else:
        s.append((0, ["log_gap", "av_disabled", "log_cleared", "audit_off"][L], dict(host=h, fl={"hosts": 3})))
    return s


def launch(m, level, t0=None):
    """Emit a staged scenario. Live: events get future timestamps and are
    picked up by the engine as their time arrives (same effect as setTimeout)."""
    base = t0 or now()
    bl = set(BlockedIP.objects.values_list("ip", flat=True))
    objs = [finalize(build_event(ev, base + off * ms, **o), bl) for off, ev, o in spec(m, C.SEVR[level])]
    SecurityEvent.objects.bulk_create(objs)
    Counter.add("evn", len(objs))
    return len(objs)


def noise():
    r, u = random.random(), random.choice(USR)
    ip = "203.0.113.%d" % (100 + random.randrange(40))
    if r < .4:
        emit("login_success", ip=ip, user=u)
    elif r < .6:
        emit("dns_query", user=u, msg=f"DNS query from {u} to cdn.example.com")
    elif r < .8:
        emit("proc_start", user=u, msg=f"Process run by {u} (powershell.exe)")
    elif r < .92:
        emit("fw_deny", ip=ip, port=random.choice([22, 80, 443, 445, 3389, 8080]))
    else:
        emit("login_failed", ip=ip, user=u)


# ------------------------------------------------------------------ detection rules
def _grp(a, k):
    o = {}
    for e in a:
        v = getattr(e, k)
        if v:
            o.setdefault(v, []).append(e)
    return o


def _ids(a):
    return [e.code for e in a]


def _uniq(a):
    return list(dict.fromkeys(a))


# Event types each rule reads and how far back (minutes). run_engine loads only these, so everyday traffic
# (DNS, process starts, allowed connections) never reaches the rules. Keep in sync with the w(...) calls below.
RULE_WINDOWS = {"login_failed": 10, "login_success": 60, "waf_sqli": 10, "waf_web": 10, "fw_deny": 5, "port_scan": 5,
                "ips_alert": 5, "traffic_spike": 5, "svc_down": 5, "malware_detect": 30, "file_encrypt": 30, "shadow_del": 30,
                "login_anomaly": 60, "priv_action": 60, "arp_spoof": 15, "cert_mismatch": 15, "cred_intercept": 15,
                "mail_phish": 60, "link_click": 60, "attach_open": 60, "cred_submit": 60, "av_disabled": 30,
                "log_cleared": 30, "audit_off": 30, "log_gap": 30}
RULE_FIELDS = ("id", "code", "t", "ev", "ip", "user", "host", "cc", "port", "n", "x", "fl", "blocked")


def rule_events(n):
    """Events the detection rules need at time n: only their types, only their look-back, only the fields they read."""
    from django.db.models import Q
    by_min = {}
    for ev, m in RULE_WINDOWS.items():
        by_min.setdefault(m, []).append(ev)
    q = Q()
    for m, evs in by_min.items():
        q |= Q(ev__in=evs, t__gte=n - timedelta(minutes=m))
    return list(SecurityEvent.objects.filter(q, t__lte=n, blocked=False).only(*RULE_FIELDS).order_by())


class Window:
    def __init__(self, events, n):
        self.n, self.by_type = n, {}
        for e in sorted(events, key=lambda e: e.t):  # index once per tick instead of scanning everything per rule
            if not e.blocked:
                self.by_type.setdefault(e.ev, []).append(e)

    def __call__(self, minutes, types):
        f = self.n - timedelta(minutes=minutes)
        out = [e for ty in types for e in self.by_type.get(ty, ()) if f <= e.t <= self.n]
        return sorted(out, key=lambda e: e.t) if len(types) > 1 else out


def r_bruteforce(w, n, ctx):
    o = []
    for ip, a in _grp(w(10, {"login_failed", "login_success"}), "ip").items():
        f = [e for e in a if e.ev == "login_failed"]
        c = len(f)
        if c < 3:
            continue
        lf = f[-1].t
        ok = next((e for e in a if e.ev == "login_success" and e.t > lf), None)
        adm = any(e.user in C.PRIV for e in f)
        s = "High" if c >= 10 else "Medium" if c >= 5 else "Low"
        why = f"{c} failed logins in 10 minutes"
        if ok and c >= 5:
            s = "Critical"; why += f", followed by a successful login ({ok.user})"
        elif adm and c >= 5:
            if C.SEVR[s] < 2:
                s = "High"
            why += " on a privileged account"
        o.append(dict(ent=ip, sev=s, why=why, ids=_ids(a), ip=ip, user=f[0].user, asset="idp-sso-01", t0=a[0].t))
    return o


def r_sqli(w, n, ctx):
    o = []
    for ip, a in _grp(w(10, {"waf_sqli"}), "ip").items():
        c = len(a)
        lk = any(e.fl.get("leak") for e in a)
        tl = any(e.fl.get("tool") for e in a)
        s = "Critical" if lk else "High" if (c >= 10 or tl) else "Medium" if c >= 5 else "Low"
        o.append(dict(ent=ip, sev=s, why=f"{c} SQLi payloads in 10 minutes" + (" (automated tool)" if tl else "") + (", response indicates a successful injection" if lk else ""),
                      ids=_ids(a), ip=ip, asset="web-prod-01", t0=a[0].t))
    return o


def r_web(w, n, ctx):
    o = []
    for ip, a in _grp(w(10, {"waf_web"}), "ip").items():
        k = [e.fl.get("k") or "unknown" for e in a]  # a device log may not say which web attack it was
        c = len(a)
        s = "Critical" if "shell" in k else "High" if "rce" in k else "Medium" if c >= 3 else "Low"
        o.append(dict(ent=ip, sev=s, why=f"{c} attempts ({', '.join(_uniq(k))}) in 10 minutes", ids=_ids(a), ip=ip, asset="web-prod-01", t0=a[0].t))
    return o


def r_scan(w, n, ctx):
    o = []
    for ip, a in _grp(w(5, {"fw_deny", "port_scan", "ips_alert"}), "ip").items():
        ps, c = set(), 0
        for e in a:
            if e.ev == "fw_deny" and e.port:
                ps.add(e.port)
            if e.ev == "port_scan":
                c = max(c, e.n)
        c += len(ps)
        if c < 10:
            continue
        ex = any(e.ev == "ips_alert" for e in a)
        it = ip.startswith("10.")
        s = "Critical" if ex else "High" if (c >= 200 or it) else "Medium" if c >= 50 else "Low"
        o.append(dict(ent=ip, sev=s, why=f"{c} different ports scanned in 5 minutes" + (" from an internal host" if it else "") + (", followed by an exploit attempt" if ex else ""),
                      ids=_ids(a), ip=ip, asset="edge-fw-01", t0=a[0].t))
    return o


def r_ddos(w, n, ctx):
    o = []
    for h, a in _grp(w(5, {"traffic_spike", "svc_down"}), "host").items():
        sp = [e for e in a if e.ev == "traffic_spike"]
        x = max([e.x for e in sp] + [0])
        sr = max([e.n for e in sp] + [0])
        dn = any(e.ev == "svc_down" for e in a)
        s = "Critical" if dn else "High" if (x >= 10 or sr >= 100) else "Medium" if x >= 3 else "Low" if x >= 2 else None
        if not s:
            continue
        o.append(dict(ent=h, sev=s, why=f"Traffic {x}× baseline from {sr} Source IP" + (", service not responding" if dn else ""),
                      ids=_ids(a), ip=sp[0].ip if sp else "", host=h, asset=h, t0=a[0].t))
    return o


def r_malware(w, n, ctx):
    a = w(30, {"malware_detect", "file_encrypt", "shadow_del"})
    o = []
    for h, b in _grp(a, "host").items():
        m = [e for e in b if e.ev == "malware_detect"]
        rans = any((e.ev == "file_encrypt" and e.n >= 50) or e.ev == "shadow_del" for e in b)
        fam = m[0].fl.get("fam") if m else ""
        sp = bool(fam) and len(_grp([e for e in a if e.ev == "malware_detect" and e.fl.get("fam") == fam], "host")) >= 2
        nq = any(not e.fl.get("q") for e in m)
        pua = bool(m) and all(e.fl.get("pua") for e in m)
        s = "Critical" if (rans or sp) else "High" if nq else "Low" if pua else "Medium"
        why = ("Ransomware behavior (mass encryption / shadow copy deletion)" if rans else "Malware spreads to ≥ 2 hosts" if sp
               else "Malware detected but failed to quarantine" if nq else "PUA/adware quarantined" if pua else "Malware detected and quarantined")
        o.append(dict(ent=h, sev=s, why=why + (f" ({fam})" if fam else ""), ids=_ids(b), host=h, asset=h, t0=b[0].t))
    return o


def _travel(logins):
    """True if two successful logins from different countries are less than 60 minutes apart.
    One pass over the time-sorted logins: compare each with the latest earlier login from every other country
    (the latest is the closest, so no pair is missed). Replaces an all-pairs check that grew with the square."""
    last = {}
    # An unknown country (XX: no GeoIP for that address) is not evidence of travel; comparing it would flag every
    # employee who signs in at the office and then over VPN.
    for e in sorted((e for e in logins if e.cc not in ("", "XX")), key=lambda e: e.t):
        if any(c != e.cc and (e.t - t).total_seconds() < 3600 for c, t in last.items()):
            return True
        last[e.cc] = e.t
    return False


def r_account(w, n, ctx):
    o = []
    for u, b in _grp(w(60, {"login_anomaly", "priv_action", "login_success"}), "user").items():
        an = [e for e in b if e.ev == "login_anomaly"]
        pr = next((e for e in b if e.ev == "priv_action" and any(x.t <= e.t for x in an)), None)
        ls = [e for e in b if e.ev == "login_success"]
        trL = _travel(ls)
        tr = trL or any(e.fl.get("k") == "travel" for e in an)
        co = any(e.fl.get("k") == "country" for e in an)
        oh = any(e.fl.get("k") == "offhours" for e in an) and u in C.PRIV
        nd = any(e.fl.get("k") == "newdev" for e in an)
        s = "Critical" if pr else "High" if tr else "Medium" if (co or oh) else "Low" if nd else None
        if not s:
            continue
        ev = an + ([pr] if pr else []) + (ls if trL else [])
        t0s = [e.t for e in an + (ls if trL else [])]
        o.append(dict(ent=u, sev=s, why=(f"Privileged action ({pr.fl.get('act')}) after an anomalous login" if pr else "Impossible travel (≥ 2 countries within < 60 minutes)" if tr
                                         else "Login from a new country / outside working hours (privileged)" if (co or oh) else "Login from a new device"),
                      ids=_uniq(_ids(ev)), ip=(an[0].ip if an else (ls[0].ip if ls else "")), user=u, asset="idp-sso-01", t0=min(t0s) if t0s else n))
    return o


def r_mitm(w, n, ctx):
    o = []
    for h, a in _grp(w(15, {"arp_spoof", "cert_mismatch", "cred_intercept"}), "host").items():
        ar = sum(1 for e in a if e.ev == "arp_spoof")
        cr = any(e.ev == "cred_intercept" for e in a)
        ce = any(e.ev == "cert_mismatch" for e in a)
        s = "Critical" if cr else "High" if ce else "Medium" if ar >= 2 else "Low"
        o.append(dict(ent=h, sev=s, why=(f"Credentials intercepted on segment {h}" if cr else "TLS certificate mismatch (SSL stripping indication)" if ce else f"{ar} ARP anomaly / duplicate IP-MAC"),
                      ids=_ids(a), ip=a[0].ip, host=h, asset=h, t0=a[0].t))
    return o


def r_phish(w, n, ctx):
    o = []
    for u, a in _grp(w(60, {"mail_phish", "link_click", "attach_open", "cred_submit", "login_anomaly"}), "user").items():
        t = lambda x: any(e.ev == x for e in a)
        if not (t("mail_phish") or t("link_click") or t("attach_open") or t("cred_submit")):
            continue
        hi = t("cred_submit") or t("attach_open")
        s = "Critical" if (hi and t("login_anomaly")) else "High" if hi else "Medium" if t("link_click") else "Low"
        why = ("Credentials entered followed by an anomalous login by the same user" if s == "Critical" else "Credentials entered or malicious attachment opened" if hi
               else "User clicked a phishing link" if s == "Medium" else "Phishing email blocked/reported")
        o.append(dict(ent=u, sev=s, why=why, ids=_ids(a), ip=a[0].ip if a else "", user=u, asset="mail-gw-01", t0=a[0].t))
    return o


def r_evasion(w, n, ctx):
    o = []
    for h, a in _grp(w(30, {"av_disabled", "log_cleared", "audit_off", "log_gap"}), "host").items():
        t = lambda x: any(e.ev == x for e in a)
        ao = next((e for e in a if e.ev == "audit_off"), None)
        busy = any(z.asset == h and z.rule != "R-1010" and (n - z.t).total_seconds() < 3600 for z in ctx["recent"])
        multi = ao is not None and (ao.fl.get("hosts") or 1) >= 2
        s = "Critical" if multi else "Critical" if (t("log_cleared") and busy) else "High" if t("log_cleared") else "Medium" if t("av_disabled") else "Low"
        why = (f"Audit logging disabled on {ao.fl.get('hosts')} hosts" if multi else ("Logs deleted" + (" on the host under attack" if busy else "")) if t("log_cleared")
               else "Security agent stopped" if t("av_disabled") else "Abnormal log gap")
        o.append(dict(ent=h, sev=s, why=why, ids=_ids(a), host=h, asset=h, t0=a[0].t))
    return o


RULES = [r_bruteforce, r_sqli, r_web, r_scan, r_ddos, r_malware, r_account, r_mitm, r_phish, r_evasion]


# ------------------------------------------------------------------ incidents
def tl(inc, ty, tx, by="System", t=None):
    TimelineEntry.objects.create(incident=inc, ty=ty, tx=tx, by=by, t=t or now())
    Incident.objects.filter(pk=inc.pk).update(updated=now())


def mk_tasks(inc, st=0, part=0, start=0):
    """Create the incident's checklist: its playbook's steps, or the older generic list when it has none."""
    steps = C.PB[inc.pb]["steps"] if inc.pb in C.PB else [[p, name, "man", 0, ""] for p, name in C.TSK]
    c, objs = {}, []
    for k, (p, name, kind, sla, key) in enumerate(steps):
        c[p] = c.get(p, 0) + 1
        done = p < st or (p == st and c[p] <= part)
        objs.append(IncidentTask(incident=inc, order=start + k, phase=p, name=name, done=done, kind=kind, key=key, sla=sla,
                                 by="System" if done else "", at=inc.created if done else None))
    IncidentTask.objects.bulk_create(objs)


def pb_for(alert=None):
    """Playbook key for an incident opened from this alert (its detection method), else the general one."""
    return C.PB_BY_METHOD.get(getattr(alert, "method", None), "gen")


def _evidence(i, key, n):
    """(passed, evidence text) for an automatic playbook step, from data APSOVIA already holds."""
    al = list(i.alerts.all().order_by("t"))
    if key == "alerts":
        return bool(al), f"{len(al)} alert(s) linked: " + ", ".join(a.code for a in al[:5])
    if key == "iocs":
        return bool(i.iocs), "IOCs recorded: " + ", ".join(o["v"] for o in i.iocs[:5])
    if key == "blocked":
        ips = [o["v"] for o in i.iocs if o["t"] == "IP"]
        return bool(ips) and all(is_bl(x) for x in ips), f"{len(ips)} IOC IP(s) on the blocklist"
    if key == "isolated":
        hs = set(Host.objects.filter(name__in=i.assets, isolated=True).values_list("name", flat=True))
        return bool(i.assets) and hs >= set(i.assets), f"Isolated: {', '.join(sorted(hs)) or 'none'}"
    if key == "quiet":
        last = al[-1].t if al else i.created
        return n - last >= timedelta(minutes=30) and i.stage >= 2, f"Last related alert {last:%d/%m %H:%M}; none since"
    if key == "pir":
        return bool(i.pir), "Post-incident review saved in Security Incident"
    return False, ""


def pb_check(n, incidents=None):
    """Tick automatic playbook steps whose evidence is present. Returns the number ticked."""
    c = 0
    for i in incidents if incidents is not None else Incident.objects.filter(stage__lt=5).exclude(pb=""):
        for t in i.tasks.filter(kind="auto", done=False):
            ok, ev = _evidence(i, t.key, n)
            if ok:
                t.done, t.by, t.at, t.note = True, "System", n, ev[:500]
                t.save(update_fields=["done", "by", "at", "note"])
                tl(i, "act", f"Playbook step done automatically: {t.name} ({ev[:200]})")
                c += 1
    return c


def new_inc(title, sev, owner=C.OWN[0], auto=False, ack=None, assets=None, iocs=None, tech=None, code=None,
            st=0, part=0, created=None, impact=None, closed=None, pir=None, b_resp=False, timeline=None, origin="simulated", pb=""):
    if not code:
        code = "INC-%d" % Counter.next("inc", 5000)
    assets = assets or []
    inc = Incident.objects.create(code=code, title=title, sev=sev, stage=st, owner=owner, created=created or now(), ack=ack,
                                  closed=closed, assets=assets, iocs=iocs or [], tech=tech or [], auto=auto, pir=pir, b_resp=b_resp,
                                  impact=impact or {"u": "—", "s": len(assets), "d": "Not yet assessed"}, origin=origin,
                                  pb=pb if pb in C.PB else "")
    mk_tasks(inc, st, part)
    if timeline:
        TimelineEntry.objects.bulk_create([TimelineEntry(incident=inc, t=now() - timedelta(minutes=m), ty=ty, by=by, tx=tx) for m, ty, by, tx in timeline])
    else:
        tl(inc, "sys", f"Incident created automatically from alert correlation (severity {sev})" if auto else "Incident created by analyst")
    return inc


def dues(i):
    d = C.SLAD[i.sev]
    return dict(r=i.created + timedelta(minutes=d[0]), s=i.created + timedelta(minutes=d[1]),
                rt=timedelta(minutes=d[0]), st=timedelta(minutes=d[1]))


DONE_KEY = {"Block IOC": "blk", "Isolate": "iso", "Revoke session": "cred"}


def done_task(i, prefix, by="System"):
    """A response ran: tick the generic task with this name and the playbook step for the same action."""
    IncidentTask.objects.filter(incident=i, name__startswith=prefix).update(done=True)
    if DONE_KEY.get(prefix):
        IncidentTask.objects.filter(incident=i, kind="act", key=DONE_KEY[prefix], done=False).update(done=True, by=by, at=now())


def link_ra(a):
    ResponseAction.objects.filter(alert=a).update(incident=a.incident)


def notify_critical(inc, a):
    """Queue the Critical email (only real, ingested detections; deduplicated per incident).
    Only the engine calls this: analyst-made incidents or hand-set severities never notify."""
    from soc import notify
    n = notify.critical_incident(inc, a)
    if n:
        tl(inc, "sys", f"Critical notification queued to {', '.join(n.recipients) or 'no recipients'}")


def inc_ingest(a, flashes):
    sv = a.severity
    if sv not in ("Critical", "High"):
        return
    cutoff = now() - timedelta(hours=6)
    op = None
    for i in Incident.objects.filter(stage__lt=5, created__gte=cutoff):
        if (a.asset in i.assets and a.technique in i.tech) or any(x.get("v") == a.ip for x in i.iocs):
            op = i
            break
    if op:
        a.incident = op
        a.save(update_fields=["incident"])
        link_ra(a)
        if a.asset not in op.assets:
            op.assets.append(a.asset)
        if not any(x.get("v") == a.ip for x in op.iocs):
            op.iocs.append({"t": "IP", "v": a.ip})
        if a.origin == "ingested":
            op.origin = "ingested"
        op.save(update_fields=["assets", "iocs", "origin"])
        tl(op, "alert", f"Alert {a.code} correlated: {a.title}")
        if C.SEVR[sv] > C.SEVR[op.sev]:
            op.sev = sv
            op.save(update_fields=["sev"])
            tl(op, "sla", f"Severity automatically raised to {sv} (SLA recalculated)")
            notify_critical(op, a)
    else:  # every High/Critical alert without an open correlated incident gets one (deterministic)
        n = new_inc(a.title, sv, auto=True, assets=[a.asset], iocs=[{"t": "IP", "v": a.ip}], tech=[a.technique],
                    origin=a.origin, pb=pb_for(a))
        a.incident = n
        a.save(update_fields=["incident"])
        link_ra(a)
        tl(n, "alert", f"Alert {a.code} triggers incident creation")
        flashes.append(f"New incident {n.code} created automatically")
        notify_critical(n, a)


def inc_up(a, sv, flashes):
    i = a.incident
    if i and i.stage < 5 and C.SEVR[sv] > C.SEVR[i.sev]:
        i.sev = sv
        i.save(update_fields=["sev"])
        tl(i, "sla", f"Severity automatically raised to {sv} ({a.code} increased)")
        notify_critical(i, a)
    elif not i and sv in ("High", "Critical"):
        inc_ingest(a, flashes)


def inc_sla(n, flashes):
    for i in Incident.objects.filter(stage__lt=5):
        d = dues(i)
        if not i.ack and not i.b_resp and n > d["r"]:
            i.b_resp = True
            i.save(update_fields=["b_resp"])
            tl(i, "sla", f"Response SLA missed ({fmin(C.SLAD[i.sev][0])}). Automatically escalated to SOC Lead.")
            flashes.append(f"Response SLA missed: {i.code}")
        if not i.b_res and n > d["s"]:
            i.b_res = True
            i.save(update_fields=["b_res"])
            tl(i, "sla", f"Resolution SLA missed ({fmin(C.SLAD[i.sev][1])}). Escalate to the CISO.")
            flashes.append(f"Resolution SLA missed: {i.code}")


def inc_sim():
    for i in Incident.objects.filter(stage__lt=5):
        if random.random() < .06:  # ~0.3 per 5 s at a 1 s tick
            tl(i, "sys", random.choice(C.SIMT[i.stage]))


def inc_closed(i):
    Alert.objects.filter(incident=i).exclude(status="False positive").update(status="Resolved")


# ------------------------------------------------------------------ response actions
def target(k, a):
    t = C.TG[k]
    return a.ip if t == "ip" else (a.user or a.entity) if t == "usr" else a.asset


def gen_acts(a, n=None, backfill=False):
    if a.method is None or a.severity == "Low":
        return
    M = C.ATK[a.method]
    rauto = Setting.get("rauto", True)
    for idx, (k, title, risk, ap) in enumerate(M["rs"]):
        if a.severity == "Medium" and idx > 0:
            continue
        tg = target(k, a)
        if ResponseAction.objects.filter(key=k, target=tg, alert=a).exists():
            continue
        t = (n or a.t) if backfill else now()
        x = ResponseAction.objects.create(code="RSP-%d" % Counter.next("rsp", 100), alert=a, method=a.method, key=k, title=title,
                                          target=tg, risk=risk, needs_approval=bool(ap),
                                          status="Awaiting approval" if ap else "Recommended", t=t, incident=a.incident)
        if rauto and not ap and risk == "Low":
            if backfill:
                exec_act(x, "Auto (low risk)", (n or a.t) + timedelta(seconds=2), backfill=True)
            else:
                from soc import guard
                outcome = guard.gate(x)
                if outcome == "run":
                    x.auto_at = now() + timedelta(seconds=C.GRACE_SECONDS)
                    x.save(update_fields=["auto_at"])
                else:
                    guard.hold(x, outcome)


def blk_after(ip, t):
    for e in SecurityEvent.objects.filter(ip=ip, t__gt=t, blocked=False, ev__in=C.ATKEV).exclude(ev="fw_deny"):
        e.ev, e.src, e.sev, e.blocked = "fw_deny", "Firewall", "low", True
        e.msg = _ev_msg(e)
        e.save()


def exec_act(x, by, t=None, backfill=False):
    a, i, k, tg = x.alert, x.incident, x.key, str(x.target)
    t = t or now()
    from soc import protect
    why = None
    if k in ("blk", "waf", "rate") and protect.ip_protected(tg):
        why = f"IP {tg} is on the protected list"
    elif k in ("iso", "quar", "seg") and protect.host_protected(tg):
        why = f"host {tg} is on the protected list"
    elif k in ("cred", "sess", "mfa") and protect.account_protected(tg):
        why = f"account {tg} is on the protected list"
    if why:  # never act on protected targets, whether automatic, approved or manual
        x.status, x.auto_at = "Rejected", None
        x.save(update_fields=["status", "auto_at"])
        if i:
            tl(i, "act", f"Response {x.code} not executed: {why}. Decide and act manually.", by, t)
        aud(f"Response {x.code} refused: {why}", t, target=tg)
        return False
    from soc import connectors
    if k == "blk":
        if not is_bl(tg):
            add_bl(tg, f"Response {x.code}", quiet=True, response_action=x, incident=i)
        if backfill:
            blk_after(tg, t)
    elif k == "iso":
        Host.objects.filter(name=tg).update(isolated=True)
        connectors.request("isolate_host", tg, by, response_action=x, incident=i)
    elif k in ("cred", "sess", "mfa"):
        for kind in {"cred": ["disable_account", "revoke_sessions"], "sess": ["revoke_sessions"],
                     "mfa": ["reset_credentials", "require_mfa"]}[k]:
            connectors.request(kind, tg, by, response_action=x, incident=i)
        u = SocUser.objects.filter(name__istartswith=tg).first()
        if u:
            if k == "cred":
                u.status = "Suspended"
            if k == "mfa":
                u.mfa = "Authenticator"
            u.save()
            UserSession.objects.filter(user=u).delete()
    elif k in ("waf", "rate", "seg"):
        if backfill and k != "seg":
            blk_after(tg, t)
        last = FirewallRule.objects.filter(is_default=True).first()
        order = (last.order - 1) if last else 0
        name = {"waf": "WAF: payload blocked from ", "rate": "Rate limit ", "seg": "Segmentation ACL "}[k] + tg
        connectors.request("firewall_rule", tg, by, response_action=x, incident=i, rule=name, action="Deny")
        if not FirewallRule.objects.filter(name=name).exists():
            FirewallRule.objects.create(order=order, name=name, src="User zone" if k == "seg" else tg,
                                        dst=a.asset if a else "Any", port="Any", action="Deny", hits=0, enabled=True)
    elif k == "cdn":
        Setting.put("ddos", {"on": True, "t": t.isoformat()})
    x.status, x.executed_at, x.executed_by, x.auto_at = "Executed", t, by, None
    x.save()
    if i:
        tl(i, "act", f"Response {x.code} executed ({by}): {x.title} → {tg}", by, t)
        pf = {"blk": "Block IOC", "iso": "Isolate", "cred": "Revoke session", "sess": "Revoke session",
              "patch": "Patch the exploited", "restore": "Restore the system"}.get(k)
        if pf:
            done_task(i, pf)
    aud(f"Response {x.code} executed ({by}): {x.title} → {tg}", t, target=tg)
    return True


ATTACK_HOST_EVS = ["malware_detect", "file_encrypt", "shadow_del", "arp_spoof", "cred_intercept", "log_cleared", "audit_off", "av_disabled"]
USER_EVS = ["login_anomaly", "priv_action", "cred_submit", "link_click"]


def verify(x, at=None):
    k, tg = x.key, x.target
    qs = SecurityEvent.objects.filter(t__gt=x.executed_at, blocked=False)
    if k in ("blk", "waf", "rate"):
        late = qs.filter(ip=tg, ev__in=C.ATKEV).exclude(ev="fw_deny").count()
    elif C.TG[k] == "usr":
        late = sum(1 for e in qs.filter(user=tg) if e.ev in USER_EVS or (e.ev == "login_success" and e.cc != "ID"))
    else:
        late = qs.filter(host=tg, ev__in=ATTACK_HOST_EVS).count()
    bl = SecurityEvent.objects.filter(t__gt=x.executed_at, blocked=True, ip=tg).count()
    ok = late == 0
    x.verify = {"t": (at or now()).isoformat(), "ok": ok, "late": late, "bl": bl}
    x.status = "Verified" if ok else "Verification failed"
    x.save(update_fields=["verify", "status"])
    if x.incident:
        tl(x.incident, "act" if ok else "sla",
           f"Verify {x.code}: " + (("passed" + (f" ({bl} attempts blocked after mitigation)" if bl else "")) if ok else f"failed ({late} follow-up activity)"), "System")


def resp_tick(n):
    from soc import guard
    for x in ResponseAction.objects.filter(status="Recommended", auto_at__isnull=False, auto_at__lte=n):
        outcome = guard.gate(x)  # re-checked at run time: observation mode or the breaker may have changed
        if outcome == "run":
            exec_act(x, "Auto (low risk)", n)
        else:
            guard.hold(x, outcome)
    for x in ResponseAction.objects.filter(status="Executed", executed_at__lte=n - timedelta(seconds=C.VERIFY_SECONDS)):
        verify(x, n)


# ------------------------------------------------------------------ engine core
def _evidence_origin(ids):
    from soc.notify import evidence_origin
    return evidence_origin(ids)


def fire(m, f, n, ctx, backfill=False):
    M = C.ATK[m]
    ids = set(f["ids"])  # set lookup: the old any(i in list) grew with (finding size x alert size)
    ex = next((a for a in ctx["recent"] if a.rule == M["rid"] and not ids.isdisjoint(a.ev_ids)), None)
    if ex:
        changed = False
        if len(f["ids"]) >= len(ex.ev_ids) and set(f["ids"]) != set(ex.ev_ids):
            ex.ev_ids, changed = f["ids"], True
            ex.origin = _evidence_origin(ex.ev_ids)
        ex.evn = len(ex.ev_ids)
        if C.SEVR[f["sev"]] > C.SEVR[ex.severity]:
            ex.severity, ex.crit, changed = f["sev"], f["why"], True
            ex.hist = ex.hist + [[int(n.timestamp() * 1000), f["sev"]]]
            ex.read = False
            ex.reads.all().delete()  # upgraded alert: unread again for everyone
            DetectionRule.objects.filter(idx=m).update(last=n)
            ex.save()
            if not backfill:
                inc_up(ex, f["sev"], ctx["flashes"])
            gen_acts(ex, n, backfill)
        elif changed:
            ex.save(update_fields=["ev_ids", "evn", "origin"])
        return
    tp = [M["ttl"], f["sev"], M["tac"], M["mt"] + " " + M["mn"], M["ow"], M["iso"], M["nist"], M["cis"], M["rs"][0][1]]
    origin = _evidence_origin(f["ids"])
    # The simulator derives a stand-in IP from the host name; real evidence never gets an invented address.
    alert_ip = f.get("ip") or ("" if origin == "ingested" else hip(f.get("host") or f["ent"]))
    a = Alert.objects.create(code="ALR-%d" % Counter.next("alr", 1000), t=n, title=tp[0], severity=tp[1], tactic=tp[2],
                             technique=tp[3], owasp=tp[4], iso=tp[5], nist=tp[6], cis=tp[7], response=tp[8], asset=f["asset"],
                             ip=alert_ip, user=f.get("user", ""), host=f.get("host", ""),
                             entity=f["ent"], rule=M["rid"], method=m, crit=f["why"], ev_ids=f["ids"], evn=len(f["ids"]),
                             t_event=f["t0"], hist=[[int(n.timestamp() * 1000), f["sev"]]], read=backfill,
                             origin=origin)
    ctx["recent"].insert(0, a)
    Counter.add("fired")
    DetectionRule.objects.filter(idx=m).update(last=n)
    from django.db.models import F
    DetectionRule.objects.filter(idx=m).update(hits=F("hits") + 1)
    if not backfill:
        inc_ingest(a, ctx["flashes"])
    gen_acts(a, n, backfill)


def ensure_rules():
    """The 10 detection rules are configuration: recreate any missing row (enabled) so an emptied table
    can never silently switch detection off."""
    have = set(DetectionRule.objects.values_list("idx", flat=True))
    missing = [DetectionRule(idx=i) for i in range(len(C.ATK)) if i not in have]
    if missing:
        DetectionRule.objects.bulk_create(missing)
        aud(f"Detection rules restored: {len(missing)} missing rule(s) recreated as enabled", target="detection rules")
    return len(missing)


def run_engine(n, events=None, ctx=None, backfill=False):
    Counter.add("eval")
    ctx = ctx or new_ctx(n)
    if events is None:
        events = rule_events(n)
    w = Window(events, n)
    enabled = set(DetectionRule.objects.filter(enabled=True).values_list("idx", flat=True))
    for m, rule in enumerate(RULES):
        if m in enabled:
            try:  # one rule tripping over an unexpected log must not stop the other nine
                with transaction.atomic():
                    for f in rule(w, n, ctx):
                        fire(m, f, n, ctx, backfill)
            except Exception:
                log.exception("Detection rule %s failed; the other rules keep running", C.ATK[m]["rid"])
    return ctx


def catch_up(since, until=None, step_s=60, max_hours=24):
    """Detection over a period the engine missed (it was stopped or crashed). Rules only look 5-60 minutes back
    from 'now', so without this an attack during the downtime would never become an alert. Runs the rules at
    every minute of the gap (a step shorter than the shortest rule window, so nothing falls between steps).
    Actions are proposed as usual (an analyst decides); nothing is executed for the past. Returns (minutes, alerts)."""
    until = until or now()
    start = max(since, until - timedelta(hours=max_hours))
    if until - start < timedelta(seconds=step_s):
        return 0, 0
    before = Alert.objects.count()
    n = start + timedelta(seconds=step_s)
    while n < until:
        run_engine(n)
        n += timedelta(seconds=step_s)
    minutes, new = round((until - start).total_seconds() / 60), Alert.objects.count() - before
    aud(f"Engine caught up {minutes} min of events missed while it was stopped: {new} alert(s)"
        + (f"; downtime longer than {max_hours} h, older events were not re-checked" if since < start else ""),
        target="detection engine")
    return minutes, new


def new_ctx(n):
    return {"recent": list(Alert.objects.filter(t__gte=n - timedelta(hours=2), method__isnull=False)), "flashes": []}


@transaction.atomic
def tick(live=True, demo=True):
    """One engine step, run by the background worker (manage.py run_engine) about once a second.

    live: generate simulated traffic (demo mode with the simulator switched on).
    demo: allow demo-only behaviour (simulated incident timeline notes)."""
    n = now()
    if live and demo:
        for _ in range(1 + random.randrange(3)):
            noise()
        if random.random() < .07:
            r = random.random()
            launch(random.randrange(10), "Low" if r < .4 else "Medium" if r < .7 else "High" if r < .9 else "Critical")
    ctx = run_engine(n)
    resp_tick(n)
    inc_sla(n, ctx["flashes"])
    pb_check(n)
    if demo:
        inc_sim()
    scan_tick(n, ctx["flashes"], demo)
    return ctx["flashes"]  # old events are removed by purge_old_events (engine housekeeping), not here


def purge_old_events(batch=5000, budget_s=0.3):
    """Retention: delete events older than EVENT_RETENTION_DAYS in small batches, each its own short transaction,
    and stop after budget_s so detection is never held up. Called once a minute; a backlog is cleared over
    several minutes. Returns the number of rows deleted."""
    import time as _t

    from django.conf import settings
    from django.db import connection
    cutoff = now() - timedelta(days=getattr(settings, "EVENT_RETENTION_DAYS", 8))
    done, t0 = 0, _t.monotonic()
    while _t.monotonic() - t0 < budget_s:
        with transaction.atomic(), connection.cursor() as c:
            c.execute("DELETE FROM soc_securityevent WHERE id IN "
                      "(SELECT id FROM soc_securityevent WHERE t < %s LIMIT %s)", [cutoff, batch])
            n = c.rowcount
        done += n
        if n < batch:
            break
    return done


# ------------------------------------------------------------------ vulnerability scan
def scan_tick(n, flashes, demo=True):
    """Finish a running scan. Findings are simulated, so this only happens in demo mode."""
    from soc.models import ScanRun, Vulnerability
    sc = Setting.get("scan", {})
    if not sc.get("run"):
        return
    if not demo:  # a scan left running from demo mode: stop it without inventing findings
        sc.update(run=False)
        Setting.put("scan", sc)
        aud("Simulated scan stopped: demo mode is off and no scanner is connected")
        return
    from datetime import datetime
    t0 = datetime.fromisoformat(sc["t0"])
    if (n - t0).total_seconds() < sc.get("dur", 5):
        return
    have = set(Vulnerability.objects.values_list("cve", flat=True))
    nw = [p for p in C.CVEP if p[0] not in have][:2]
    for p in nw:
        Vulnerability.objects.create(cve=p[0], component=p[1], cvss=p[2], asset=p[3], kev=bool(p[4]), status=0, found_at=n)
    ScanRun.objects.create(t=n, found=len(nw), duration="%d s" % max(1, round((n - t0).total_seconds())))
    sc.update(run=False)
    Setting.put("scan", sc)
    aud(f"Scan completed: {len(nw)} new findings")
    flashes.append(f"Scan completed: {len(nw)} new findings")
