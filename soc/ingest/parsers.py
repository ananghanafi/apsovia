"""Turn one raw log record (a syslog line or a JSON object) into a normalised APSOVIA event.

Every parser returns a dict, or None when the record cannot be read:
    {"ev": <event type the detection rules know, or "log">, "t": datetime|None, "ip", "user", "host", "cc", "port",
     "n", "x", "fl": {...}, "msg": <short readable text>, "dst_ip"}

Event types (see engine.EVD): login_failed, login_success, fw_deny, fw_allow, port_scan, ips_alert, waf_sqli, waf_web,
malware_detect, file_encrypt, shadow_del, priv_action, log_cleared, audit_off, av_disabled, mail_phish, log.
"log" = read correctly but not something a detection rule uses; it is stored and searchable, never alerted on.

Formats follow the vendors' published log references. Real devices can add or rename fields depending on firmware
and settings, which is why every source must also be tested with a sample of its own logs before go-live.
"""
import ipaddress
import json
import re
from datetime import datetime, timezone as dt_tz

# ------------------------------------------------------------------ helpers
SYSLOG_HDR = re.compile(r"^<\d{1,3}>(?:1 \S+ \S+ \S+ \S+ \S+ (?:-|\[.*?\])\s?|[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d \S+ (?:\S+?:\s)?)?")
COUNTRY = {"indonesia": "ID", "china": "CN", "russian federation": "RU", "russia": "RU", "united states": "US", "singapore": "SG",
           "brazil": "BR", "vietnam": "VN", "viet nam": "VN", "iran, islamic republic of": "IR", "iran": "IR", "india": "IN",
           "netherlands": "NL", "germany": "DE", "united kingdom": "GB", "japan": "JP", "korea, republic of": "KR",
           "hong kong": "HK", "malaysia": "MY", "thailand": "TH", "ukraine": "UA", "france": "FR", "philippines": "PH",
           "romania": "RO", "turkey": "TR", "nigeria": "NG", "pakistan": "PK", "bangladesh": "BD", "australia": "AU"}


# The organisation's own address space. Explicit on purpose: Python's is_private also covers documentation
# and benchmark ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, ...), which are not internal.
INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                              "169.254.0.0/16", "fc00::/7", "fe80::/10")]


def strip_syslog(line):
    """Remove an RFC 3164 / RFC 5424 syslog header, keeping the message."""
    return SYSLOG_HDR.sub("", line.strip(), count=1)


def clean_ip(v):
    v = (v or "").strip().strip("[]")
    if not v or v in ("-", "::1", "127.0.0.1", "0.0.0.0", "N/A"):
        return ""
    v = v.split("%")[0]
    if v.startswith("::ffff:"):
        v = v[7:]
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        return ""


def country(ip, name=""):
    """ISO code from the log's own country field; otherwise ID for internal (private) addresses, XX when unknown."""
    if name:
        n = name.strip().lower()
        if len(n) == 2 and n.isalpha():
            return n.upper() if n not in ("--", "zz") else "XX"
        if n in COUNTRY:
            return COUNTRY[n]
        if n in ("reserved", "private"):
            return "ID"
    if ip:
        try:
            a = ipaddress.ip_address(ip)
            if any(a in n for n in INTERNAL if n.version == a.version):
                return "ID"  # inside the organisation's own network
        except ValueError:
            pass
    return "XX"  # unknown (GeoIP database not connected)


def to_int(v, default=0):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return default


def parse_time(v):
    """ISO 8601, epoch seconds/ms/ns, or 'MMM dd yyyy HH:mm:ss'. Naive times are taken as UTC."""
    if v in (None, ""):
        return None
    s = str(v).strip()
    if s.isdigit():
        x = int(s)
        x = x / 1e9 if x > 1e17 else x / 1e3 if x > 1e11 else x
        try:
            return datetime.fromtimestamp(x, tz=dt_tz.utc)
        except (OverflowError, OSError, ValueError):
            return None
    s2 = s.replace("Z", "+00:00")
    s2 = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", s2)
    for fn in (lambda: datetime.fromisoformat(s2), lambda: datetime.strptime(s, "%b %d %Y %H:%M:%S"),
               lambda: datetime.strptime(s, "%Y-%m-%d %H:%M:%S")):
        try:
            d = fn()
            return d if d.tzinfo else d.replace(tzinfo=dt_tz.utc)
        except ValueError:
            continue
    return None


def web_kind(text):
    t = text.lower()
    if re.search(r"sql|union\s+select|sqli", t):
        return None  # SQL injection has its own event type
    if re.search(r"webshell|reverse.?shell|backdoor", t):
        return "shell"
    if re.search(r"\brce\b|remote code|command injection|os command|jndi|log4j|code execution", t):
        return "rce"
    if re.search(r"travers|\.\./|lfi|local file inclusion|directory", t):
        return "trav"
    if re.search(r"xss|cross.?site script", t):
        return "xss"
    return "web"


def ev_record(ev, **o):
    r = {"ev": ev, "t": None, "ip": "", "user": "", "host": "", "cc": "", "port": 0, "n": 1, "x": 0, "fl": {}, "msg": "", "dst_ip": ""}
    r.update({k: v for k, v in o.items() if v is not None})
    r["cc"] = r["cc"] or country(r["ip"])
    return r


# ------------------------------------------------------------------ FortiGate (key=value)
KV = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S*)')


def kv_pairs(msg):
    return {k: v[1:-1].replace('\\"', '"') if v.startswith('"') else v for k, v in KV.findall(msg)}


def parse_fortigate(line):
    d = kv_pairs(strip_syslog(line))
    if "type" not in d or ("logid" not in d and "devname" not in d):
        return None
    typ, sub, act = d.get("type", ""), d.get("subtype", ""), d.get("action", "").lower()
    t = parse_time(d.get("eventtime")) or parse_time(f"{d.get('date', '')} {d.get('time', '')}".strip() + d.get("tz", "").replace('"', ""))
    ip = clean_ip(d.get("srcip") or d.get("remip"))
    base = dict(t=t, ip=ip, cc=country(ip, d.get("srccountry", "")), host=d.get("devname", ""), dst_ip=clean_ip(d.get("dstip")),
                port=to_int(d.get("dstport")), user=d.get("user", "") or d.get("srcuser", ""))
    text = " ".join(d.get(k, "") for k in ("attack", "msg", "logdesc", "virus", "eventtype")).strip()
    base["msg"] = (text or f"{typ}/{sub} {act}")[:300]
    if typ == "traffic":
        if act in ("deny", "blocked", "block", "drop", "reset", "ip-conn"):
            return ev_record("fw_deny", **base)
        return ev_record("fw_allow", **base)
    if typ == "anomaly" or (typ == "utm" and sub == "anomaly"):
        if "scan" in text.lower():
            return ev_record("port_scan", n=max(to_int(d.get("count"), 1), 10), **base)
        return ev_record("ips_alert", fl={"attack": d.get("attack", "")}, **base)
    if typ == "utm":
        if sub == "virus":
            return ev_record("malware_detect", fl={"fam": d.get("virus", "unknown"), "q": act in ("blocked", "quarantine", "block")}, **base)
        if sub in ("waf", "ips", "webfilter"):
            if re.search(r"sql", text, re.I):
                return ev_record("waf_sqli", fl={"tool": "sqlmap" if "sqlmap" in text.lower() else 0}, **base)
            k = web_kind(text)
            if sub == "waf" or k in ("rce", "shell", "trav", "xss"):
                return ev_record("waf_web", fl={"k": k if k != "web" else "xss"}, **base)
            if sub == "ips":
                return ev_record("ips_alert", fl={"attack": d.get("attack", "")}, **base)
        return ev_record("log", **base)
    if typ == "event":
        desc = (d.get("logdesc", "") + " " + d.get("msg", "") + " " + act + " " + d.get("status", "")).lower()
        if re.search(r"login|logon|auth|ssl-login|tunnel", desc):
            if re.search(r"fail|denied|invalid|wrong|reject", desc):
                return ev_record("login_failed", **base)
            if re.search(r"success|tunnel-up|login(?!.*fail)", desc):
                return ev_record("login_success", **base)
        return ev_record("log", **base)
    return ev_record("log", **base)


# ------------------------------------------------------------------ CEF (Palo Alto, Check Point, Imperva, Trend, ...)
def _cef_split(head):
    parts, cur, esc = [], "", False
    for ch in head:
        if esc:
            cur += ch
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == "|" and len(parts) < 7:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    return parts


def _cef_ext(ext):
    keys = list(re.finditer(r"(?:^|\s)(\w+)=", ext))
    out = {}
    for i, m in enumerate(keys):
        end = keys[i + 1].start() if i + 1 < len(keys) else len(ext)
        out[m.group(1)] = ext[m.end():end].strip().replace("\\=", "=").replace("\\\\", "\\")
    return out


def parse_cef(line):
    s = strip_syslog(line)
    i = s.find("CEF:")
    if i < 0:
        return None
    parts = _cef_split(s[i + 4:])
    if len(parts) < 8:
        return None
    _, vendor, product, _, sig, name, sev, ext = parts[:8]
    e = _cef_ext(ext)
    ip = clean_ip(e.get("src") or e.get("c6a2"))
    act = (e.get("act", "") + " " + e.get("outcome", "")).lower()
    text = f"{name} {sig} {e.get('cat', '')} {e.get('msg', '')}"
    low = text.lower()
    base = dict(t=parse_time(e.get("rt") or e.get("end") or e.get("start")), ip=ip, user=e.get("suser") or e.get("duser", ""),
                host=e.get("dhost") or e.get("dvchost", "") or product, port=to_int(e.get("dpt")), dst_ip=clean_ip(e.get("dst")),
                cc=country(ip, e.get("cs6", "") if e.get("cs6Label", "").lower().startswith("src") and "country" in e.get("cs6Label", "").lower() else ""),
                msg=f"{vendor} {product}: {name}"[:300])
    if re.search(r"sql", low):
        return ev_record("waf_sqli", fl={"tool": "sqlmap" if "sqlmap" in low else 0}, **base)
    if re.search(r"xss|cross.?site|travers|command injection|remote code|rce|webshell|log4j|jndi", low):
        return ev_record("waf_web", fl={"k": web_kind(text) if web_kind(text) != "web" else "xss"}, **base)
    if re.search(r"port ?scan|host sweep|reconnaissance", low):
        return ev_record("port_scan", n=max(to_int(e.get("cnt"), 1), 10), **base)
    if re.search(r"virus|malware|trojan|ransom|wildfire", low):
        return ev_record("malware_detect", fl={"fam": e.get("fname") or name, "q": bool(re.search(r"block|quarantin|delet|clean", act))}, **base)
    if re.search(r"log ?on|log ?in|authentic", low):
        if re.search(r"fail|denied|invalid|bad password", low + " " + act):
            return ev_record("login_failed", **base)
        if re.search(r"success|succeeded|accepted", low + " " + act):
            return ev_record("login_success", **base)
    if re.search(r"deny|denied|drop|block|reset", act + " " + low) and re.search(r"traffic|connection|firewall|session|policy", low):
        return ev_record("fw_deny", **base)
    if re.search(r"exploit|vulnerability|overflow|brute", low):
        return ev_record("ips_alert", fl={"attack": name}, **base)
    if re.search(r"allow|accept|permit", act) and re.search(r"traffic|connection|firewall|session|end", low):
        return ev_record("fw_allow", **base)
    return ev_record("log", **base)


# ------------------------------------------------------------------ Windows Security events (Winlogbeat / NXLog / Wazuh)
def _get(d, *paths):
    for p in paths:
        cur = d
        for k in p.split("."):
            if not isinstance(cur, dict) or k not in cur:
                cur = None
                break
            cur = cur[k]
        if cur not in (None, "", "-"):
            return cur
    return ""


WIN = {4625: "login_failed", 4771: "login_failed", 4776: None, 4624: "login_success", 1102: "log_cleared", 104: "log_cleared",
       4719: "audit_off", 4728: "priv_action", 4732: "priv_action", 4756: "priv_action", 4672: None, 4740: "log",
       5001: "av_disabled", 7036: None}


def parse_windows(rec):
    eid = to_int(_get(rec, "winlog.event_id", "event.code", "EventID", "data.win.system.eventID", "System.EventID"))
    if not eid:
        return None
    ed = _get(rec, "winlog.event_data", "EventData", "data.win.eventdata") or rec
    pick = lambda *ks: next((str(ed.get(k)) for k in ks if isinstance(ed, dict) and ed.get(k) not in (None, "", "-")), "")  # noqa: E731
    ip = clean_ip(pick("IpAddress", "ipAddress", "SourceAddress"))
    user = pick("TargetUserName", "targetUserName", "SubjectUserName", "subjectUserName")
    host = str(_get(rec, "winlog.computer_name", "host.name", "Hostname", "Computer", "agent.name", "data.win.system.computer"))
    t = parse_time(_get(rec, "@timestamp", "EventTime", "TimeCreated", "timestamp", "data.win.system.systemTime"))
    ev = WIN.get(eid, "log")
    if eid == 4776:  # NTLM credential validation: failure when Status is not 0x0
        ev = "login_failed" if pick("Status", "status") not in ("", "0x0") else "log"
    if eid == 4624 and to_int(pick("LogonType", "logonType")) not in (2, 3, 7, 8, 10, 11):
        ev = "log"  # service / batch logons are not user sign-ins
    if ev is None:
        ev = "log"
    fl = {"eid": eid}
    if ev == "priv_action":
        fl["act"] = f"added {pick('MemberName', 'memberName') or 'a member'} to {pick('TargetUserName', 'targetUserName') or 'a privileged group'}"
        user = pick("SubjectUserName", "subjectUserName") or user
    msg = str(_get(rec, "message", "Message", "data.win.system.message"))[:300] or f"Windows event {eid}"
    if user.endswith("$"):  # computer accounts
        ev = "log" if ev in ("login_failed", "login_success") else ev
    return ev_record(ev, t=t, ip=ip, user=user, host=host, fl=fl, msg=msg.split("\n")[0][:300])


# ------------------------------------------------------------------ Wazuh alerts (alerts.json)
def parse_wazuh(rec):
    rule = rec.get("rule") if isinstance(rec, dict) else None
    if not isinstance(rule, dict) or "groups" not in rule:
        return None
    if _get(rec, "data.win.system.eventID"):
        r = parse_windows(rec)
        if r:
            r["fl"]["wazuh_rule"] = rule.get("id")
            return r
    g = set(rule.get("groups") or [])
    desc = rule.get("description", "")
    ip = clean_ip(_get(rec, "data.srcip", "data.src_ip"))
    base = dict(t=parse_time(rec.get("timestamp")), ip=ip, user=str(_get(rec, "data.srcuser", "data.dstuser", "data.user")),
                host=str(_get(rec, "agent.name")), msg=f"Wazuh {rule.get('id', '')}: {desc}"[:300], port=to_int(_get(rec, "data.dstport")))
    low = desc.lower()
    if g & {"authentication_failed", "authentication_failures", "invalid_login", "win_authentication_failed"}:
        return ev_record("login_failed", **base)
    if g & {"authentication_success"}:
        return ev_record("login_success", **base)
    if "sql_injection" in g or "sql injection" in low:
        return ev_record("waf_sqli", fl={"tool": 0}, **base)
    if g & {"web", "attack", "accesslog"} and re.search(r"xss|travers|command|shell|injection|attack", low):
        return ev_record("waf_web", fl={"k": web_kind(desc) if web_kind(desc) != "web" else "xss"}, **base)
    if g & {"virus", "malware", "rootcheck", "virustotal"} or re.search(r"malware|virus|trojan|rootkit", low):
        return ev_record("malware_detect", fl={"fam": desc[:80], "q": False}, **base)
    if "recon" in g or "scan" in low:
        return ev_record("port_scan", n=10, **base)
    if g & {"audit_log_cleared", "logs_cleared"}:
        return ev_record("log_cleared", **base)
    return ev_record("log", fl={"groups": sorted(g)[:8], "level": rule.get("level")}, **base)


# ------------------------------------------------------------------ APSOVIA JSON (custom agents / scripts)
KNOWN = {"login_failed", "login_success", "fw_deny", "fw_allow", "port_scan", "ips_alert", "waf_sqli", "waf_web", "traffic_spike",
         "svc_down", "malware_detect", "file_encrypt", "shadow_del", "login_anomaly", "priv_action", "arp_spoof", "cert_mismatch",
         "cred_intercept", "mail_phish", "link_click", "attach_open", "cred_submit", "av_disabled", "log_cleared", "audit_off",
         "log_gap", "log"}


def parse_json(rec):
    if not isinstance(rec, dict) or "ev" not in rec:
        return None
    ev = rec["ev"] if rec["ev"] in KNOWN else "log"
    ip = clean_ip(rec.get("ip"))
    fl = rec.get("fl") if isinstance(rec.get("fl"), dict) else {}
    return ev_record(ev, t=parse_time(rec.get("t")), ip=ip, user=str(rec.get("user", ""))[:64], host=str(rec.get("host", ""))[:64],
                     cc=country(ip, str(rec.get("cc", ""))), port=to_int(rec.get("port")), n=to_int(rec.get("n"), 1), x=to_int(rec.get("x")),
                     fl={k: v for k, v in list(fl.items())[:20]}, msg=str(rec.get("msg", ""))[:300], dst_ip=clean_ip(rec.get("dst_ip")))


# ------------------------------------------------------------------ dispatch
TEXT = {"fortigate": parse_fortigate, "cef": parse_cef}
JSONP = {"windows": parse_windows, "wazuh": parse_wazuh, "json": parse_json}


def parse(raw, parser="auto"):
    """raw: a text line or an already-decoded JSON object. Returns a normalised dict or None."""
    rec = raw
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8", "replace")
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return None
        body = strip_syslog(s)
        if body.startswith("{"):
            try:
                rec = json.loads(body)
            except ValueError:
                return None
        else:
            if parser in TEXT:
                return TEXT[parser](s)
            if parser == "auto":
                return parse_cef(s) if "CEF:" in s else parse_fortigate(s)
            return None
    if not isinstance(rec, dict):
        return None
    if parser in JSONP:
        return JSONP[parser](rec)
    if parser == "auto":
        for fn in (parse_wazuh, parse_windows, parse_json):
            r = fn(rec)
            if r:
                return r
    return None


__all__ = ["parse", "strip_syslog", "country", "parse_time"]
