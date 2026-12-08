"""Page views + JSON endpoints for the APSOVIA SOC console."""
import json
import random
import re
from collections import Counter as Cnt
from datetime import datetime, timedelta

from django.conf import settings
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Count, Q, Sum
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from soc import catalog as C
from soc import rbac
from soc import charts as CH
from soc.models import (Alert, AuditLog, BlockedIP, Counter, DetectionRule, DlpIncident, DlpPolicy,
                        EncryptedAsset, FirewallRule, Host, Incident, IncidentTask, IOCFeed, IpsSignature,
                        LogSource, PlaybookCheck, ResponseAction, Risk, ScanRun, SecurityEvent, Setting,
                        SocUser, TimelineEntry, UserSession, Vulnerability, SEV_RANK, Profile)
from soc.services import engine as E

def _asset_version():
    """Changes whenever a CSS/JS file changes, so browsers never keep a stale copy."""
    import os
    d = os.path.join(os.path.dirname(__file__), "static", "soc")
    return str(int(max(os.path.getmtime(os.path.join(r, f)) for r, _, fs in os.walk(d) for f in fs)))


ASSET_V = _asset_version()
SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
LC = {"Critical": "--crit", "High": "--high", "Medium": "--med", "Low": "--low"}
REFRESH = {"dashboard": 6, "alerts": 6, "mitre": 6, "cases": 6, "siem": 6, "std0": 6, "std1": 6, "std2": 6, "std3": 6,
           "flow": 2, "events": 2, "engine": 4, "resp": 2, "verify": 4, "threat": 4}


def lvl(s):
    return "Critical" if s >= 20 else "High" if s >= 12 else "Medium" if s >= 6 else "Low"


def nav(user):
    out, grp, shown = [], None, None
    for key, title in C.TABS:
        grp = C.NAV_GROUPS.get(key, grp)
        if key.startswith("std") or not rbac.can_read(user, rbac.TAB_RES[key]):
            continue
        out.append({"key": key, "title": title, "group": grp if grp != shown else None})
        shown = grp
    return out


def base(request, tab, **kw):
    u = request.user
    role, lead = rbac.role_of(u)
    can_alert = rbac.can_read(u, "Alert")
    ctx = {"tab": tab, "title": C.TAB_TITLE.get(tab, "My Account"), "asset_v": ASSET_V, "nav": nav(u), "now": timezone.now(),
           "std_menu": [(n, k) for n, k in C.STD_MENU if rbac.can_read(u, rbac.TAB_RES[k])],
           "refresh": REFRESH.get(tab, 0), "unread": unread_count(u) if can_alert else 0,
           "can_alert": can_alert, "soc_role": role, "soc_lead": lead,
           "page_level": rbac.level(u, rbac.TAB_RES[tab]) if tab in rbac.TAB_RES else "RW",
           "demo_mode": settings.DEMO_MODE, "sim_on": settings.DEMO_MODE and Setting.get("sim_on", True),
           "engine": engine_status(), **_guard_ctx(), "deny": ",".join(rbac.denied_actions(u))}
    ctx.update(kw)
    return ctx


def page(request, tab, tpl=None, **kw):
    return render(request, f"soc/pages/{tpl or tab}.html", base(request, tab, **kw))


def stat():
    n = timezone.now()
    act = list(Incident.objects.filter(stage__lt=5))
    mt = Alert.objects.filter(t_event__isnull=False).only("t", "t_event")
    mttd = [(a.t - a.t_event).total_seconds() for a in mt]
    ra = Cnt(ResponseAction.objects.values_list("status", flat=True))
    open_ = Alert.objects.exclude(status__in=Alert.CLOSED)
    return {
        "e60": SecurityEvent.objects.filter(t__gt=n - timedelta(minutes=1), t__lte=n).count(),
        "open": open_.count(), "hc": open_.filter(severity__in=["High", "Critical"]).count(),
        "act": len(act), "br": sum(1 for i in act if (not i.ack and n > E.dues(i)["r"]) or n > E.dues(i)["s"]),
        "pend": ra["Awaiting approval"], "exe": ra["Executed"] + ra["Verified"] + ra["Verification failed"],
        "ver": ra["Verified"], "vf": ra["Verification failed"], "on": DetectionRule.objects.filter(enabled=True).count(),
        "mttd": sum(mttd) / len(mttd) if mttd else 0, "inc": Alert.objects.filter(incident__isnull=False).count(),
    }


def mttd_txt(s):
    return f"{round(s)} s" if s else "—"


# ====================================================================== dashboard
def _cached(key, ttl, fn):
    """Shared short-lived cache for numbers computed over the (large) events table. ttl 0 = always fresh."""
    if not ttl:
        return fn()
    from django.core.cache import cache
    v = cache.get(key)
    if v is None:
        v = fn()
        cache.set(key, v, ttl)
    return v


def _ttl(long=False):
    """Cache time: DASHBOARD_CACHE_SECONDS for counts, 5 min for filter option lists; 0 (off) in tests."""
    base = getattr(settings, "DASHBOARD_CACHE_SECONDS", 0)
    return (300 if long else base) if base else 0


def _int_param(request, name, default=0):
    """A whole number from the query string; anything else (text, huge values) falls back to the default."""
    try:
        return int(str(request.GET.get(name, default))[:12])
    except (TypeError, ValueError):
        return default


def _pct(a, b):
    return round(abs(a - b) / b * 100, 1) if b else 0.0


def _delta(last, prev):
    """Change vs the previous period. 'flat' = nothing to compare (both zero), 'new' = nothing before."""
    if not last and not prev:
        return {"txt": "—", "up": False, "flat": True}
    if not prev:
        return {"txt": "new", "up": True, "flat": False}
    return {"txt": f"{_pct(last, prev)}%", "up": last >= prev, "flat": False}


# Dashboard KPI cards: category -> event filter (also used by the Events page "ek" filter).
KPI_Q = {
    # Same definition as "Blocked" in Total Security Events: every event a defence stopped.
    "blk": Q(blocked=True),
    "mal": Q(ev__in=["malware_detect", "file_encrypt"]),
    "sus": Q(ev__in=["login_failed", "login_anomaly"]),
}
KPI_Q["atk"] = Q(ev__in=["waf_sqli", "waf_web", "traffic_spike", "svc_down"])  # "Attacks Over Time" chart
KPI_NAME = {"blk": "Blocked attacks", "mal": "Malware", "sus": "Suspicious logins", "atk": "Web & DDoS attacks"}
KPI_META = [
    ("blk", "Blocked Attacks", "--low", "events",
     "Every event a defence stopped in the last 7 days: firewall, WAF, IPS, account lockout and malware quarantine. "
     "Same number as Blocked in Total Security Events. Change compares the last 24 h with the 24 h before."),
    ("mal", "Malware Detected", "--crit", "events",
     "Malware and file-encryption (ransomware) detections in the last 7 days. Change compares the last 24 h with the 24 h before."),
    ("vul", "Vulnerabilities Found", "--high", "vuln",
     "Vulnerabilities still open (not yet patched). Change compares new findings in the last 24 h with the 24 h before."),
    ("sus", "Suspicious Logins", "--med", "events",
     "Failed and anomalous logins in the last 7 days. Change compares the last 24 h with the 24 h before."),
]


def _window_counts(qs, tf, n, midnight, d7, with_total=True):
    """All KPI numbers of one queryset in ONE query (COUNT … FILTER), instead of 16 separate counts."""
    edges = [d7 + timedelta(hours=14 * i) for i in range(13)]
    agg = {"today": Count("pk", filter=Q(**{tf + "__gte": midnight})),
           "last": Count("pk", filter=Q(**{tf + "__gte": n - timedelta(days=1)})),
           "prev": Count("pk", filter=Q(**{tf + "__gte": n - timedelta(days=2), tf + "__lt": n - timedelta(days=1)}))}
    for i in range(12):
        agg[f"s{i}"] = Count("pk", filter=Q(**{tf + "__gte": edges[i], tf + "__lt": edges[i + 1]}))
    if with_total:
        agg["total"] = Count("pk", filter=Q(**{tf + "__gte": d7}))
    r = qs.filter(**{tf + "__lt": n}).aggregate(**agg)
    r["sp"] = [r.pop(f"s{i}") for i in range(12)]
    return r


def _dash_counts(n):
    """Every number the dashboard takes from the (large) events table, in a handful of queries."""
    d7 = n - timedelta(days=7)
    midnight = timezone.localtime(n).replace(hour=0, minute=0, second=0, microsecond=0)
    ev = SecurityEvent.objects
    out = {"kpi": {k: _window_counts(ev.filter(KPI_Q[k]), "t", n, midnight, d7) for k, *_ in KPI_META if k != "vul"}}
    atk = {}
    for i in range(41, -1, -1):
        s, e = n - timedelta(hours=4 * (i + 1)), n - timedelta(hours=4 * i)
        for key, evs in (("sql", ["waf_sqli"]), ("xss", ["waf_web"]), ("ddos", ["traffic_spike", "svc_down"])):
            atk[f"{key}{i}"] = Count("pk", filter=Q(t__gte=s, t__lt=e, ev__in=evs))
    a = ev.filter(t__gte=n - timedelta(hours=168), t__lt=n, ev__in=["waf_sqli", "waf_web", "traffic_spike", "svc_down"]).aggregate(**atk)
    out["atk"] = [{"sql": a[f"sql{i}"], "xss": a[f"xss{i}"], "ddos": a[f"ddos{i}"]} for i in range(41, -1, -1)]
    ext = ev.filter(t__gte=d7, t__lt=n).exclude(cc__in=["ID", "XX", ""])
    out["cc"] = list(ext.order_by().values("cc").annotate(c=Count("id")).order_by("-c")[:5])
    out["ext"] = ext.count()
    out.update(ev.filter(t__gte=d7, t__lte=n).aggregate(
        ev_tot=Count("pk", filter=Q(t__lt=n)), ev_blk=Count("pk", filter=Q(t__lt=n, blocked=True)),
        e_last=Count("pk", filter=Q(t__gte=n - timedelta(days=1))),
        e_prev=Count("pk", filter=Q(t__gte=n - timedelta(days=2), t__lt=n - timedelta(days=1))),
        ev_today=Count("pk", filter=Q(t__gte=midnight))))
    return out


def dashboard(request):
    # The event numbers are shared by everyone and cached for DASHBOARD_CACHE_SECONDS: with millions of events a
    # fresh count takes seconds. The page then uses the cached moment n everywhere, so every link (t0/t1) still
    # opens exactly the events behind its number.
    from django.core.cache import cache
    ttl = getattr(settings, "DASHBOARD_CACHE_SECONDS", 0)
    hit = cache.get("dash:counts") if ttl else None
    if hit:
        n, D = hit["n"], hit["d"]
    else:
        n = timezone.now().replace(microsecond=0)  # whole seconds: links carry t0/t1 in seconds
        D = _dash_counts(n)
        if ttl:
            cache.set("dash:counts", {"n": n, "d": D}, ttl)
    d7 = n - timedelta(days=7)
    midnight = timezone.localtime(n).replace(hour=0, minute=0, second=0, microsecond=0)
    kpis = []
    for k, title, color, href_tab, tip in KPI_META:
        if k == "vul":
            base_qs = Vulnerability.objects.all()
            r = _window_counts(base_qs, "found_at", n, midnight, d7, with_total=False)
            total, foot = base_qs.filter(status__lt=2).count(), "open now"
        else:
            r, foot = D["kpi"][k], "7 days"
            total = r["total"]
        today, last, prev, sp = r["today"], r["last"], r["prev"], r["sp"]
        href = None
        if rbac.can_read(request.user, rbac.TAB_RES[href_tab]):
            href = reverse(href_tab) + (f"?ek={k}&t0={int(d7.timestamp())}&t1={int(n.timestamp())}" if href_tab == "events" else "")
        dl = _delta(last, prev)
        kpis.append({"title": title, "v": total, "delta": dl["txt"], "up": dl["up"], "flat": dl["flat"], "color": color,
                     "today": today, "foot": foot, "href": href, "tip": tip,
                     "spark": CH.spark(sp if any(sp) else [0, 0], color)})
    # attacks over time (42 x 4h)
    A24, AL, AD = D["atk"], [], []
    can_ev = rbac.can_read(request.user, "SIEM")
    for i in range(41, -1, -1):
        s, e = n - timedelta(hours=4 * (i + 1)), n - timedelta(hours=4 * i)
        ls, le = timezone.localtime(s), timezone.localtime(e)
        AD.append({"title": f"{ls:%a %d/%m %H:%M} – {le:%H:%M}",
                   "href": f"{reverse('events')}?ek=atk&t0={int(s.timestamp())}&t1={int(e.timestamp())}" if can_ev else None})
        AL.append(timezone.localtime(e).strftime("%d/%m"))
    AK = [["sql", "SQL Injection", "--ac"], ["xss", "XSS", "--crit"], ["ddos", "DDoS", "--color-accent"]]
    # top threat sources
    cc = D["cc"]
    tot = D["ext"] or 1  # share of ALL external (non-Indonesian) events, not just the top 5
    can_ev = rbac.can_read(request.user, "SIEM")
    w7 = f"&t0={int(d7.timestamp())}&t1={int(n.timestamp())}"
    sources = [{"cc": x["cc"], "name": C.CC_NAME.get(x["cc"], x["cc"]), "c": x["c"], "p": round(x["c"] / tot * 100),
                "href": f"{reverse('events')}?cc={x['cc']}{w7}" if can_ev else None} for x in cc]
    pmax = max([s["p"] for s in sources] + [1])
    for s in sources:
        s["heat"] = CH.heat(s["p"] / pmax * 40)  # bar length relative to the top country
    map_src = [(CH.CC_POS.get(s["cc"], (30, 12)), s) for s in sources]
    # total security events (blocked vs not blocked), last 7 days
    ev_tot, ev_blk = D["ev_tot"], D["ev_blk"]
    ev_ok = ev_tot - ev_blk
    can_ev = rbac.can_read(request.user, "SIEM")
    w7e = f"&t0={int(d7.timestamp())}&t1={int(n.timestamp())}"
    pb = round(ev_blk / ev_tot * 100) if ev_tot else 0
    ev_parts = [["Blocked", pb, "--ok", f"{reverse('events')}?eb=1{w7e}" if can_ev else None, f"{ev_blk:,}"],
                ["Not blocked", 100 - pb if ev_tot else 0, "--high", f"{reverse('events')}?eb=0{w7e}" if can_ev else None, f"{ev_ok:,}"]]
    e_last, e_prev = D["e_last"], D["e_prev"]
    # severity / overview
    can_al = rbac.can_read(request.user, "Alert")
    al24 = list(Alert.objects.filter(t__gte=n - timedelta(hours=24)).values_list("severity", "t"))
    prev24 = Alert.objects.filter(t__gte=n - timedelta(hours=48), t__lt=n - timedelta(hours=24)).count()
    S = Cnt(s for s, _ in al24)
    T = len(al24)
    sev = [[k, round(S[k] / T * 100) if T else 0, LC[k], f"{reverse('alerts')}?fs={k}&fh=24" if can_al else None, S[k]]
           for k in ["Critical", "High", "Medium", "Low"]]
    hrs, HD = [], []
    for i in range(23, -1, -1):
        s, e = n - timedelta(hours=i + 1), n - timedelta(hours=i)
        inside = [sv for sv, t in al24 if s <= t < e]
        hrs.append({"t": len(inside), "l": f"{timezone.localtime(e).hour}:00"})
        hc = Cnt(inside)
        HD.append({"title": f"{timezone.localtime(s):%a %d/%m %H:%M} – {timezone.localtime(e):%H:%M}", "total": len(inside),
                   "items": [[k, LC[k], hc[k]] for k in ["Critical", "High", "Medium", "Low"]],
                   "href": f"{reverse('alerts')}?t0={int(s.timestamp())}&t1={int(e.timestamp())}" if can_al else None})
    top = sorted(Alert.objects.exclude(status__in=Alert.CLOSED)[:200], key=lambda a: (SEV_ORDER[a.severity], -a.t.timestamp()))[:5]
    for a in top:
        m = max(0, round((n - a.t).total_seconds() / 60))
        a.age = "new" if m < 1 else f"{m} min"
    # active vulnerabilities per day
    V7, VL = [], []
    vulns = list(Vulnerability.objects.all())
    for j in range(6, -1, -1):
        end = n - timedelta(days=j)
        op = [v for v in vulns if v.found_at <= end and (v.patched_at is None or v.patched_at > end)]
        V7.append({"h": sum(1 for v in op if v.cvss >= 7), "m": sum(1 for v in op if 4 <= v.cvss < 7), "lo": sum(1 for v in op if v.cvss < 4)})
        VL.append(timezone.localtime(end).strftime("%d/%m"))
    VK = [["h", "High", "--crit"], ["m", "Medium", "--high"], ["lo", "Low", "--med"]]
    return page(request, "dashboard",
                kpis=kpis, attacks=CH.stack_chart(A24, AK, AL, 6, True, details=AD), attacks_lg=CH.legend(AK + [["t", "Trend", "--ok"]]),
                sources=sources, map=CH.map_svg(map_src), sev_dn=CH.dn(sev, T, "Total"),
                ev_dn=CH.dn(ev_parts, f"{ev_tot:,}", "Events"), ev_today=D["ev_today"],
                ev_up=e_last >= e_prev, ev_pct=round(_pct(e_last, e_prev)), ev_d=_delta(e_last, e_prev), total24=T,
                overview_up=prev24 <= T, overview_pct=round(_pct(T, prev24)), overview_d=_delta(T, prev24), overview=CH.line_chart(hrs, [["t", "Total", "--crit"]], [h["l"] for h in hrs], 4, details=HD),
                top_alerts=top, vuln_chart=CH.stack_chart(V7, VK, VL, 1), vuln_lg=CH.legend(VK), vnow=V7[-1],
                latest=Alert.objects.all()[:5])


# ====================================================================== security flow
def flow(request):
    s = stat()
    evn, fired, ev_total = Counter.val("evn"), Counter.val("fired"), SecurityEvent.objects.count()
    inc_all = Incident.objects.all()
    nalerts = Alert.objects.count()
    stages = [
        ("events", "Security Events", "Logs arrive from the simulator (demo mode)" if settings.DEMO_MODE else "Logs arrive from connected devices", f"{ev_total:,}", f"{s['e60']} events/min · {evn:,} new events this session"),
        ("engine", "Smart Detection Engine", "Analysis using detection rules", f"{s['on']}/10 rule", f"{Counter.val('eval'):,} evaluations · {fired:,} alerts triggered"),
        ("alerts", "Security Alerts", "Alert + rule ID + MITRE context", s["open"], f"{s['hc']} High/Critical · MTTD {mttd_txt(s['mttd'])}"),
        ("cases", "Security Incidents", "Investigation and incident handling", s["act"], f"{s['br']} SLA missed · {inc_all.filter(auto=True).count()} created automatically"),
        ("resp", "Response Center", "Recommendations, approvals, and actions", s["pend"], f"awaiting approval · {s['exe']} executed"),
        ("verify", "Verification & Reporting", "Verification, recovery, and reporting", s["ver"], f"verified · {s['vf']} failed · {inc_all.filter(stage=5).count()} final report"),
    ]
    tr = [f"events analyzed by {s['on']} rules", f"1 alert per {round(evn / fired) if fired else '—'} events",
          f"High/Critical alerts become incidents ({round(s['inc'] / nalerts * 100) if nalerts else 0}% alert)",
          f"{ResponseAction.objects.count()} actions recommended", f"actions auto-verified ({C.VERIFY_SECONDS} s)"]
    steps = [{"key": x[0], "h": x[1], "d": x[2], "v": x[3], "s": x[4], "no": i + 1, "tr": tr[i - 1] if i else None} for i, x in enumerate(stages)]
    a = Alert.objects.filter(incident__isnull=False).exclude(ev_ids=[]).first() or Alert.objects.first()
    trail = None
    if a:
        ra = list(a.actions.all())
        e0 = SecurityEvent.objects.filter(code__in=a.ev_ids).order_by("t").last()
        M = C.ATK[a.method] if a.method is not None else None
        trail = {"a": a, "M": M, "ra": ra, "i": a.incident, "e0": e0, "stages": " · ".join(x.status for x in ra),
                 "verified": any(x.status == "Verified" for x in ra), "ist": C.IST[a.incident.stage] if a.incident else ""}
    return page(request, "flow", steps=steps, trail=trail, std=C.STD)


# ====================================================================== security events
def _ev_qs(g, now):
    """Security events filtered by the toolbar values in g (a QueryDict or dict). Returns (qs, f, rng)."""
    q, src, sv = g.get("eq", ""), g.get("es", ""), g.get("et", "")
    qs = SecurityEvent.objects.filter(t__lte=now)
    if src:
        qs = qs.filter(src=src)
    if sv:
        qs = qs.filter(sev=sv)
    eb = g.get("eb", "")
    if eb in ("0", "1"):
        qs = qs.filter(blocked=eb == "1")
    else:
        eb = ""
    cc = g.get("cc", "").upper()[:2]
    if cc:
        qs = qs.filter(cc=cc)
    ek = g.get("ek", "")
    if ek in KPI_Q:
        qs = qs.filter(KPI_Q[ek])
    else:
        ek = ""
    rng = None
    try:
        a, b = (datetime.fromtimestamp(int(g[x]), tz=timezone.get_current_timezone()) for x in ("t0", "t1"))
        qs = qs.filter(t__gte=a, t__lt=b)
        rng = f"{timezone.localtime(a):%a %d/%m %H:%M} – {timezone.localtime(b):%H:%M}"
    except (KeyError, ValueError, OverflowError, OSError):
        pass
    if q:
        qs = qs.filter(Q(msg__icontains=q) | Q(ip__icontains=q) | Q(user__icontains=q) | Q(host__icontains=q) | Q(ev__icontains=q))
    return qs, dict(eq=q, es=src, et=sv, eb=eb, cc=cc, ek=ek), rng


EV_PER = (5, 10, 30, 50)
LOG_DELAY_MIN = 15  # a log source silent this long is shown as delayed


def _per(g, choices, default=10):
    try:
        n = int(g.get("per", default))
    except ValueError:
        n = default
    return n if n in choices else default


def events(request):
    n = timezone.now()
    qs, f, rng = _ev_qs(request.GET, n)
    q, src, sv, eb, cc, ek = f["eq"], f["es"], f["et"], f["eb"], f["cc"], f["ek"]
    per = _per(request.GET, EV_PER)
    pg = Paginator(qs, per).get_page(request.GET.get("page"))
    rows = list(pg)
    linked = {}
    for a in Alert.objects.exclude(ev_ids=[]).only("code", "rule", "ev_ids")[:400]:
        for i in a.ev_ids:
            linked[i] = a
    for e in rows:
        e.alert = linked.get(e.code)
    recent = list(SecurityEvent.objects.filter(t__gt=n - timedelta(seconds=300), t__lte=n).values_list("t", flat=True))
    b = [{"v": sum(1 for t in recent if n - timedelta(seconds=(i + 1) * 10) < t <= n - timedelta(seconds=i * 10))} for i in range(29, -1, -1)]
    srcs, cc_codes = _cached("ev:opts", _ttl(long=True), lambda: (
        sorted(SecurityEvent.objects.order_by().values_list("src", flat=True).distinct()),
        list(SecurityEvent.objects.order_by().exclude(cc="").values_list("cc", flat=True).distinct())))
    ccs = sorted(((c, C.CC_NAME.get(c, c)) for c in cc_codes), key=lambda x: x[1])
    # Log Sources card: events per source in the last 24 h, top 5; a source is "delayed" when silent for 15 min
    def _src_stats():
        from django.db.models import Max
        from django.db.models.functions import Coalesce
        # name of the registered log source (e.g. "FortiGate-HQ") when the event came in through one, else its category
        rows = list(SecurityEvent.objects.filter(t__lte=n).order_by().annotate(sname=Coalesce("source__name", "src")).values("sname")
                    .annotate(c=Count("id", filter=Q(t__gt=n - timedelta(hours=24))), last=Max("t")))
        for x in rows:
            x["src"] = x.pop("sname")
        rows.sort(key=lambda x: (-x["c"], x["src"]))
        return rows
    src_rows = _cached("ev:srcstat", _ttl(), _src_stats)
    top = max([x["c"] for x in src_rows] + [1])
    for x in src_rows:
        x["pct"] = round(x["c"] / top * 100)
        x["late"] = x["last"] < n - timedelta(minutes=LOG_DELAY_MIN)
    lsrc = {"rows": src_rows[:5], "n": len(src_rows), "late": sum(1 for x in src_rows if x["late"]), "more": max(0, len(src_rows) - 5)}
    total, denied = _cached("ev:totals", _ttl(), lambda: (SecurityEvent.objects.filter(t__lte=n).count(),
                                                          SecurityEvent.objects.filter(blocked=True).count()))
    filtered = any((src, sv, eb, cc, ek in KPI_Q, rng, q))
    ctx = dict(lsrc=lsrc, rows=rows, page_obj=pg, qs_base=_qs(request, drop=["page"]), per=per, per_choices=EV_PER, shown=pg.paginator.count if filtered else total, total=total, srcs=srcs, eq=q, es=src, et=sv, ek=ek, rng=rng, cc=cc, cc_name=C.CC_NAME.get(cc, cc), ccs=ccs, eb=eb, kpi_names=KPI_NAME.items(),
               chart=CH.line_chart(b, [["v", "Event", "--ac"]], [f"{(i - 29) * 10}s" for i in range(30)], 6),
               e60=SecurityEvent.objects.filter(t__gt=n - timedelta(minutes=1), t__lte=n).count(),
               linked=len(linked), denied=denied)
    if request.GET.get("partial"):
        return render(request, "soc/components/event_rows.html", ctx)
    return page(request, "events", **ctx)


# ====================================================================== detection engine
def engine(request):
    s = stat()
    rsel = _int_param(request, "r") % 10
    E.ensure_rules()
    rules = {r.idx: r for r in DetectionRule.objects.all()}
    fp = dict(Alert.objects.filter(status="False positive").order_by().values_list("method").annotate(c=Count("id")))
    tot = dict(Alert.objects.order_by().values_list("method").annotate(c=Count("id")))
    rows = [{"i": i, "M": M, "r": rules.get(i), "fp": fp.get(i, 0),
             "fpr": f"{round(fp.get(i, 0) / tot[i] * 100)}%" if tot.get(i) else "—"} for i, M in enumerate(C.ATK)]
    M = C.ATK[rsel]
    la = Alert.objects.filter(method=rsel).first()
    return page(request, "engine", s=s, rows=rows, rsel=rsel, M=M, cur=la.severity if la else "", pipeline=C.ENGINE_PIPELINE,
                evals=Counter.val("eval"), fired=Counter.val("fired"), mttd=mttd_txt(s["mttd"]), levels=C.SEVN,
                rules_on=f"{s['on']}/10", rules_color="--high" if s["on"] < 10 else "--low")


# ====================================================================== threat incident
def threat(request):
    tsel = _int_param(request, "t") % 10
    rows = []
    for i, M in enumerate(C.ATK):
        sevs = list(Alert.objects.filter(method=i).values_list("severity", flat=True))
        top = max(sevs, key=lambda s: SEV_RANK[s]) if sevs else None
        rows.append({"i": i, "no": i + 1, "M": M, "n": len(sevs), "top": top})
    M = C.ATK[tsel]
    mapping = [("MITRE ATT&CK", f"{M['mtd']} {M['mn']}"), ("OWASP Top 10", M["ow"]), ("ISO 27001:2022", "Annex " + M["iso"]),
               ("NIST CSF 2.0", M["nist"]), ("CIS Controls v8", M["cis"])]
    return page(request, "threat", policy=C.THREAT_POLICY, rows=rows, tsel=tsel, M=M, no=tsel + 1, mapping=mapping, levels=C.SEVN)


# ====================================================================== alerts
def _al_qs(g):
    """Alerts filtered by the toolbar values in g. Returns (qs, f, arng)."""
    fq, fs, ft = g.get("fq", ""), g.get("fs", ""), g.get("ft", "")
    qs = Alert.objects.select_related("incident")
    if fs:
        qs = qs.filter(severity=fs)
    if ft:
        qs = qs.filter(status=ft)
    arng = None
    try:
        a0, a1 = (datetime.fromtimestamp(int(g[x]), tz=timezone.get_current_timezone()) for x in ("t0", "t1"))
        qs = qs.filter(t__gte=a0, t__lt=a1)
        arng = f"{timezone.localtime(a0):%a %d/%m %H:%M} – {timezone.localtime(a1):%H:%M}"
    except (KeyError, ValueError, OverflowError, OSError):
        pass
    fta = g.get("fta", "")
    if fta:
        qs = qs.filter(tactic=fta)
    fh = g.get("fh", "")
    if fh.isdigit() and 0 < int(fh) <= 24 * 30:
        qs = qs.filter(t__gte=timezone.now() - timedelta(hours=int(fh)))
    else:
        fh = ""
    if fq:
        qs = qs.filter(Q(code__icontains=fq) | Q(title__icontains=fq) | Q(severity__icontains=fq) | Q(tactic__icontains=fq) |
                       Q(technique__icontains=fq) | Q(ip__icontains=fq) | Q(asset__icontains=fq) | Q(rule__icontains=fq))
    return qs, dict(fq=fq, fs=fs, ft=ft, fta=fta, fh=fh), arng


def alerts(request):
    qs, f, arng = _al_qs(request.GET)
    fq, fs, ft, fta, fh = f["fq"], f["fs"], f["ft"], f["fta"], f["fh"]
    pg = Paginator(qs, _per(request.GET, EV_PER)).get_page(request.GET.get("page"))
    sel = request.GET.get("sel")
    a = Alert.objects.filter(code=sel).select_related("incident").first() if sel else None
    det = None
    if a:
        a.unread = not a.reads.filter(user=request.user).exists()
        ra = list(a.actions.all())
        det = {"a": a, "M": C.ATK[a.method] if a.method is not None else None, "ra": len(ra),
               "rv": sum(1 for x in ra if x.status == "Verified"), "ev3": ", ".join(a.ev_ids[:3]) + ("…" if a.evn > 3 else "")}
    ctx = dict(page_obj=pg, total=Alert.objects.count(), shown=pg.paginator.count, fq=fq, fs=fs, ft=ft, fh=fh, arng=arng, fta=fta,
               tactics=sorted(Alert.objects.order_by().values_list("tactic", flat=True).distinct()), det=det, sel=sel,
               sevs=["Critical", "High", "Medium", "Low"], statuses=Alert.STATUSES, per_choices=EV_PER, per=pg.paginator.per_page, qs_base=_qs(request, drop=["page"]))
    if request.GET.get("partial"):
        return render(request, "soc/components/alert_block.html", ctx)
    return page(request, "alerts", **ctx)


EXPORT_MAX_DAYS, EXPORT_MAX_ROWS = 31, 100_000


def stream_export(request, kind):
    """Rows of Security Events or Alerts in a date-time range, as JSON for the Download panel (the browser builds the
    CSV/JSON file). ?count=1 returns only the row count for the estimate. Scope 'cur' keeps the page's filters."""
    from django.http import JsonResponse
    g = request.GET
    try:
        a, b = (datetime.fromtimestamp(int(g[x]), tz=timezone.get_current_timezone()) for x in ("from", "to"))
    except (KeyError, ValueError, OverflowError, OSError):
        return JsonResponse({"err": "Choose the start and end date."}, status=400)
    if a >= b:
        return JsonResponse({"err": "The start must be before the end."}, status=400)
    if b - a > timedelta(days=EXPORT_MAX_DAYS):
        return JsonResponse({"err": "Choose a range up to 31 days."}, status=400)
    cur = g.get("scope") != "all"
    flt = {k: v for k, v in g.items() if k not in ("t0", "t1")} if cur else {}
    if kind == "events":
        qs, f, _ = _ev_qs(flt, timezone.now())
    else:
        qs, f, _ = _al_qs(flt)
    qs = qs.filter(t__gte=a, t__lt=b)
    if g.get("count"):
        return JsonResponse({"n": qs.count()})
    rows = list(qs.order_by("-t")[:EXPORT_MAX_ROWS])
    iso = lambda t: timezone.localtime(t).isoformat(timespec="seconds")  # noqa: E731
    if kind == "events":
        out = [{"Time": iso(e.t), "ID": e.code, "Source": e.src, "Type": e.ev, "Severity": e.sev, "IP": e.ip, "User": e.user,
                "Country": e.cc, "Blocked": "yes" if e.blocked else "no", "Message": e.msg} for e in rows]
    else:
        out = [{"Time": iso(x.t), "ID": x.code, "Severity": x.severity, "Alert": x.title, "Tactic": x.tactic, "Technique": x.technique,
                "Asset": x.asset, "IP": x.ip, "Status": x.status} for x in rows]
    if out:
        used = ", ".join(f"{k}={v}" for k, v in f.items() if v)
        E.aud(f"Security {kind} downloaded ({len(out)} rows, {timezone.localtime(a):%d/%m/%Y %H:%M} – {timezone.localtime(b):%d/%m/%Y %H:%M}, "
              f"{(g.get('fmt') or 'csv').upper()[:4]}, " + (f"filters: {used}" if cur and used else "all") + ")", target=f"security {kind}")
    return JsonResponse({"n": len(out), "rows": out})


PER_CHOICES = (5, 10, 25, 50)


def _paged(request, qs, default=10):
    """Paginate with the user's rows-per-page choice (?per=5|10|25|50)."""
    try:
        per = int(request.GET.get("per", default))
    except ValueError:
        per = default
    if per not in PER_CHOICES:
        per = default
    return Paginator(qs, per).get_page(request.GET.get("page"))


def _qs(request, drop=()):
    q = request.GET.copy()
    for k in list(drop) + ["partial"]:
        q.pop(k, None)
    return q.urlencode()


# ====================================================================== incidents
def _inc_row(i, n):
    d = E.dues(i)
    i.d = d
    return i


def cases(request):
    n = timezone.now()
    ifs = request.GET.get("ifs", "active")
    allinc = list(Incident.objects.all().prefetch_related("tasks"))
    act = [i for i in allinc if i.stage < 5]
    cr = sum(1 for i in act if i.sev == "Critical")
    br = sum(1 for i in act if (not i.ack and n > E.dues(i)["r"]) or n > E.dues(i)["s"])
    ak = [i for i in allinc if i.ack]
    cl = [i for i in allinc if i.stage == 5]
    ma = sum(((i.ack - i.created) for i in ak), timedelta()) / len(ak) if ak else None
    mr = sum(((i.closed - i.created) for i in cl), timedelta()) / len(cl) if cl else None
    lst = [i for i in allinc if ifs == "all" or (i.stage == 5 if ifs == "closed" else i.stage < 5)]
    acnt = dict(Alert.objects.filter(incident__isnull=False).order_by().values_list("incident").annotate(c=Count("id")))
    for i in lst:
        i.d = E.dues(i)
        i.n_alerts = acnt.get(i.pk, 0)
        i.steps = [k <= i.stage for k in range(6)]
        i.phase = C.IST[i.stage]
        i.dur = E.fm(i.closed - i.created) if i.stage == 5 and i.closed else None
        if i.ack:
            i.ack_ok, i.ack_txt = (i.ack - i.created) <= i.d["rt"], E.fm(i.ack - i.created)
        if i.closed:
            i.res_ok, i.res_txt = (i.closed - i.created) <= i.d["st"], E.fm(i.closed - i.created)
    sel = request.GET.get("i") or next((x.code for x in sorted(allinc, key=lambda x: x.created, reverse=True) if x.stage < 5), None)
    cur = next((i for i in allinc if i.code == sel), None) or (allinc[0] if allinc else None)
    det = _inc_detail(cur) if cur else None
    feed = []
    for i in allinc:
        for e in i.timeline.all()[:6]:
            feed.append((i, e))
    feed.sort(key=lambda x: x[1].t, reverse=True)
    return page(request, "cases", pbs=[(k, v["t"]) for k, v in C.PB.items()], ifs=ifs, lst=lst, act=len(act), cr=cr, br=br,
                mtta=(E.fm(ma) if ma else "—") + " / " + (E.fm(mr) if mr else "—"), cur=cur, det=det, feed=feed[:9],
                sevn_rev=list(reversed(C.SEVN)))


def _inc_detail(i):
    d = C.SLAD[i.sev]
    tasks = list(i.tasks.all())
    dn = sum(1 for t in tasks if t.done)
    pct = round(dn / len(tasks) * 100) if tasks else 0
    cl = i.stage == 5
    hosts = {h.name: h for h in Host.objects.all()}
    bl = set(BlockedIP.objects.values_list("ip", flat=True))
    from soc.models import Asset
    inv = {x.name.lower(): x for x in Asset.objects.filter(name__in=i.assets)} if i.assets else {}
    assets = [{"k": k, "name": a, "iso": hosts.get(a) and hosts[a].isolated, "inv": inv.get((a or "").lower())}
              for k, a in enumerate(i.assets)]
    iocs = [{"k": k, "t": o["t"], "v": o["v"], "ip": o["t"] == "IP", "bl": o["t"] == "IP" and o["v"] in bl} for k, o in enumerate(i.iocs)]
    phases = []
    for p, s in enumerate(C.IST[:5]):
        phases.append({"name": s, "cur": p == i.stage, "tasks": [t for t in tasks if t.phase == p]})
    ra = list(i.actions.all())
    dues = E.dues(i)
    resp_sla = None
    if i.ack:
        t = i.ack - i.created
        resp_sla = {"ok": t <= dues["rt"], "txt": E.fm(t)}
    res_sla = None
    if cl and i.closed:
        t = i.closed - i.created
        res_sla = {"ok": t <= dues["st"], "txt": E.fm(t)}
    return {"i": i, "cl": cl, "stz": [{"name": s, "k": k, "dn": k < i.stage, "cur": k == i.stage} for k, s in enumerate(C.IST)],
            "next": C.IST[i.stage + 1] if i.stage < 5 else None, "owners": owner_choices() + ([i.owner] if i.owner not in owner_choices() else []), "sevn": C.SEVN, "dues": dues,
            "resp_sla": resp_sla, "res_sla": res_sla, "dur": E.fm(i.closed - i.created) if cl and i.closed else None,
            "r_lim": E.fmin(d[0]), "s_lim": E.fmin(d[1]), "dn": dn, "nt": len(tasks), "pct": pct,
            "timeline": i.timeline.all()[:40], "phases": phases, "assets": assets, "iocs": iocs,
            "alerts": i.alerts.all()[:6], "ra": len(ra), "ra_pend": sum(1 for x in ra if x.status == "Awaiting approval"),
            "ra_ver": sum(1 for x in ra if x.status == "Verified"), "rc": C.RC}


# ====================================================================== response center
RK = {"Awaiting approval": 0, "Recommended": 1, "Approved": 2, "Executed": 3, "Verification failed": 4, "Verified": 5, "Rejected": 6}


def resp(request):
    s = stat()
    role = "SOC Lead" if rbac.role_of(request.user)[1] else rbac.role_of(request.user)[0]
    lst = sorted(ResponseAction.objects.select_related("incident", "alert")[:300], key=lambda x: (RK.get(x.status, 9), -x.t.timestamp()))[:40]
    from soc.models import DeviceCommand
    cmds = {}
    for c in DeviceCommand.objects.filter(response_action__in=lst).order_by("created"):
        cmds[c.response_action_id] = c
    for x in lst:
        x.rid = C.ATK[x.method]["rid"]
        x.vdue = x.executed_at + timedelta(seconds=C.VERIFY_SECONDS) if x.executed_at else None
        x.cmd = cmds.get(x.pk)
    would = ResponseAction.objects.filter(would_auto=True)
    obs = {"would": would.count(), "fp": would.filter(alert__status="False positive").count(),
           "rejected": would.filter(status="Rejected").count()}
    return page(request, "resp", cmds=DeviceCommand.objects.all()[:15], obs=obs, s=s, role=role, lst=lst, rauto=Setting.get("rauto", True), grace=C.GRACE_SECONDS,
                grace_td=timedelta(seconds=C.GRACE_SECONDS), vms_td=timedelta(seconds=C.VERIFY_SECONDS))


# ====================================================================== verification & reporting
def verify(request):
    s = stat()
    exd = ["Executed", "Verified", "Verification failed"]
    lst = list(ResponseAction.objects.filter(status__in=exd).order_by("-t")[:25])
    for x in lst:
        x.vdue = x.executed_at + timedelta(seconds=C.VERIFY_SECONDS) if x.executed_at else None
    incs = list(Incident.objects.all().prefetch_related("tasks", "actions"))
    rows = []
    for i in incs:
        ra = list(i.actions.all())
        rec = [t for t in i.tasks.all() if t.phase == 3]
        rd = sum(1 for t in rec if t.done)
        ready = i.stage < 5 and ra and not any(x.status in ("Executed", "Verification failed", "Awaiting approval") for x in ra) and rd == len(rec) and i.pir
        rows.append({"i": i, "phase": C.IST[i.stage], "v": sum(1 for x in ra if x.status == "Verified"), "nra": len(ra), "rd": rd, "nrec": len(rec),
                     "state": "Already closed" if i.stage == 5 else "Ready" if ready else "Not yet", "ok": i.stage == 5 or bool(ready)})
    ak = [i for i in incs if i.ack]
    cl = [i for i in incs if i.stage == 5 and i.closed]
    ma = sum(((i.ack - i.created) for i in ak), timedelta()) / len(ak) if ak else None
    mr = sum(((i.closed - i.created) for i in cl), timedelta()) / len(cl) if cl else None
    cov = Alert.objects.filter(method__isnull=False).order_by().values("method").distinct().count()
    done = s["ver"] + s["vf"]
    rep = request.GET.get("rep") or (incs[0].code if incs else None)
    report = _report(next((i for i in incs if i.code == rep), None)) if request.GET.get("on") else None
    return page(request, "verify", s=s, lst=lst, rows=rows, mtta=E.fm(ma) if ma else "—", mttr=E.fm(mr) if mr else "—",
                mttd=mttd_txt(s["mttd"]), cov=cov, rate=f"{round(s['ver'] / done * 100)}%" if done else "—", incs=incs, rep=rep,
                report=report, awaiting=ResponseAction.objects.filter(status="Executed").count(), vms=C.VERIFY_SECONDS,
                vms_td=timedelta(seconds=C.VERIFY_SECONDS))


def _report(i):
    if not i:
        return None
    n = timezone.now()
    al = list(i.alerts.all())
    a0 = al[0] if al else None
    ev0 = list(SecurityEvent.objects.filter(code__in=a0.ev_ids).order_by("t"))[-4:] if a0 and a0.ev_ids else []
    tl = list(reversed(list(i.timeline.all())))[-12:]
    mapping = [("MITRE", a0.technique), ("OWASP", a0.owasp), ("ISO 27001", "Annex " + a0.iso), ("NIST CSF", a0.nist), ("CIS", a0.cis)] if a0 else []
    fin = i.stage == 5
    return {"i": i, "fin": fin, "phase": C.IST[i.stage], "dur": E.fm((i.closed if fin and i.closed else n) - i.created),
            "alerts": al, "ev0": " | ".join(e.msg for e in ev0), "tl": tl, "ra": list(i.actions.all()), "mapping": mapping}


# ====================================================================== IAM
def iam(request):
    users = list(SocUser.objects.all())
    nonsvc = [u for u in users if not u.is_service]
    cov = round(sum(1 for u in nonsvc if u.mfa != "Inactive") / len(nonsvc) * 100) if nonsvc else 100
    exc = sum(len(u.excess) for u in users)
    z = Setting.get("zt", {})
    pol = [{"k": p[0], "t": p[1], "d": p[2], "on": z.get(p[0], False)} for p in C.PL]
    n = timezone.now()
    for u in users:
        m = round((n - u.last_login).total_seconds() / 60)
        u.ago = f"{m} min" if m < 60 else f"{m // 60} h"
    perm = [{"role": r, "cells": [{"v": v, "c": "pw" if v == "RW" else "pr" if v == "R" else "pn"} for v in C.PERM[r]]} for r in C.ROLES]
    # real APSOVIA sign-in accounts
    from django.contrib.auth.models import User
    from soc.auth import profile
    from soc.models import LoginSession
    accts = list(User.objects.order_by("username"))
    from soc.auth import active_sessions
    live = Cnt(active_sessions().values_list("user_id", flat=True))
    for a in accts:
        a.p = profile(a)
        a.role, a.lead = rbac.role_of(a)
        a.nsess = live[a.pk]
        a.mfa_need = (z.get("mfaAll") or (z.get("mfaAdm") and a.role == "Admin"))
    act_accts = [a for a in accts if a.is_active]
    acov = round(sum(1 for a in act_accts if a.p.mfa_enabled) / len(act_accts) * 100) if act_accts else 100
    return page(request, "iam", users=users, cov=acov, dcov=cov, exc=exc, admins=sum(1 for a in act_accts if a.role == "Admin"),
                accts=accts, roles=[r for r, _ in Profile.ROLES], lsess=active_sessions().select_related("user"),
                me=request.user.pk, new_acct=request.session.pop("new_acct", None),
                resets=__import__("soc.models", fromlist=["PasswordResetRequest"]).PasswordResetRequest.objects.select_related("user"),
                pending=__import__("soc.models", fromlist=["PendingPasswordReset"]).PendingPasswordReset.objects.select_related("user").order_by("ready_at"),
                sess=UserSession.objects.select_related("user"), pol=pol,
                res=C.RES, perm=perm)


def fw(request):
    n = timezone.now()
    rules = list(FirewallRule.objects.all())
    sigs = list(IpsSignature.objects.all())
    dd = Setting.get("ddos", {"on": False})
    ddt = datetime.fromisoformat(dd["t"]) if dd.get("on") and dd.get("t") else None
    # Firewall activity per hour from real events. Bandwidth (Mbps) needs NetFlow/SNMP, which is not connected.
    FWT = []
    for i in range(23, -1, -1):
        s0, e0 = n - timedelta(hours=i + 1), n - timedelta(hours=i)
        c = SecurityEvent.objects.filter(t__gte=s0, t__lt=e0, src__in=["Firewall", "IPS", "WAF", "IDS", "Network"])
        blk = c.filter(blocked=True).count()
        FWT.append({"l": f"{timezone.localtime(e0).hour}:00", "ok": c.count() - blk, "blk": blk})
    fw_total = sum(x["ok"] + x["blk"] for x in FWT)
    keys = [["ok", "Allowed", "--ac"], ["blk", "Blocked", "--crit"]]
    return page(request, "fw", rules=rules, sigs=sigs, active=sum(1 for r in rules if r.enabled),
                denied=sum(r.hits for r in rules if r.action == "Deny"), prevented=sum(s.hits for s in sigs if s.action == "Block"),
                dd_on=dd.get("on"), dd_for=E.fm(n - ddt) if ddt else "", chart=CH.line_chart(FWT, keys, [x["l"] for x in FWT], 4),
                fw_total=fw_total,
                lg=CH.legend(keys), nbl=BlockedIP.objects.count(), last_id=rules[-1].id if rules else None)


# ====================================================================== DLP
DLP_SAMPLE = ("Name: Budi Santoso\nNational ID: 3578012345670001\nCard: 4111 1111 1111 1111\n"
              "Email: budi@example.com, ani@example.com, rudi@example.com\napi_key=sk_live_abcdef1234567890\nThis document is Confidential.")


def luhn(s):
    tot, d = 0, False
    for ch in reversed(s):
        x = int(ch)
        if d:
            x *= 2
            if x > 9:
                x -= 9
        tot += x
        d = not d
    return tot % 10 == 0


def mask(s):
    return re.sub(r"\d(?=(?:\D*\d){4})", "•", s)


def dlp_scan(t, ch):
    f, nik, cc = [], [], []
    for m in re.finditer(r"\b\d(?:[ -]?\d){12,18}\b", t):
        dg = re.sub(r"\D", "", m.group(0))
        if luhn(dg) and len(dg) >= 13:
            cc.append(m.group(0))
        elif len(dg) == 16:
            nik.append(m.group(0))
    if nik:
        f.append({"id": "nik", "l": "NIK", "n": len(nik), "s": nik[0]})
    if cc:
        f.append({"id": "cc", "l": "Payment card", "n": len(cc), "s": cc[0]})
    k = re.findall(r"(AKIA[0-9A-Z]{16}|api[_-]?key\s*[=:]\s*\S{8,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)", t, re.I)
    if k:
        f.append({"id": "key", "l": "Credentials/API key", "n": len(k), "s": k[0]})
    em = re.findall(r"[\w.+-]+@[\w-]+\.[\w.]+", t)
    if len(em) >= 3:
        f.append({"id": "mail", "l": "Bulk email", "n": len(em), "s": em[0]})
    if re.search(r"confidential|rahasia", t, re.I):
        f.append({"id": "conf", "l": "Label Confidential", "n": 1, "s": "Confidential"})
    rank, best, r = {"Block": 3, "Encrypt": 2, "Alert": 1}, "Allow", 0
    pols = {p.pid: p for p in DlpPolicy.objects.all()}
    for x in f:
        p = pols.get(x["id"])
        x["act"] = "Allow"
        if p and p.enabled and p.action != "Off" and ch in p.channels:
            x["act"] = p.action
            DlpPolicy.objects.filter(pk=p.pk).update(hits=p.hits + 1)
            if rank[p.action] > r:
                r, best = rank[p.action], p.action
        x["sm"] = mask(x["s"])
    return {"f": f, "d": best, "ch": ch, "mk": mask(t)}


def dlp(request):
    encs = list(EncryptedAsset.objects.all())
    pols = list(DlpPolicy.objects.all())
    incs = DlpIncident.objects.all()[:20]
    enc_ok = sum(1 for e in encs if (e.rest or "").strip() not in ("", "—", "-", "None", "No", "none"))
    return page(request, "dlp", encs=encs, pols=pols, incs=incs, due=sum(1 for e in encs if e.age > 90),
                enc_pct=f"{round(enc_ok / len(encs) * 100)}%" if encs else "—",
                blk=DlpIncident.objects.filter(action="Block").count(), active_pol=sum(1 for p in pols if p.enabled and p.action != "Off"),
                text=request.session.get("dlp_text", DLP_SAMPLE), ch=request.session.get("dlp_ch", "Email"),
                res=request.session.get("dlp_res"), channels=["Email", "Cloud", "USB", "Print"])


# ====================================================================== SIEM
def correlate():
    n = timezone.now()
    # Only the four event types the patterns use, as light tuples (not full objects): a busy hour has 100k+ events.
    from types import SimpleNamespace as NS
    logs = [NS(t=t, ev=ev, ip=ip, user=user, port=port, cc=cc) for t, ev, ip, user, port, cc in
            SecurityEvent.objects.filter(t__gte=n - timedelta(hours=4), t__lte=n, blocked=False,
                                         ev__in=["login_failed", "login_success", "fw_deny", "ips_alert"])
            .order_by().values_list("t", "ev", "ip", "user", "port", "cc")]
    o, B = [], {}
    for l in logs:
        if l.ip:
            B.setdefault(l.ip, []).append(l)
    for ip, a in B.items():
        a.sort(key=lambda x: x.t)
        f = [l for l in a if l.ev == "login_failed"]
        ok = [l for l in a if l.ev == "login_success" and f and l.t > f[-1].t]
        if len(f) >= 5 and ok:
            o.append({"r": "Brute force followed by a successful login", "e": f"{ip} → account {ok[0].user}", "n": len(f) + 1, "sv": "Critical", "tc": "T1110", "t": ok[0].t})
        P = {l.port for l in a if l.ev == "fw_deny"}
        ex = [l for l in a if l.ev == "ips_alert"]
        if len(P) >= 10 and ex:
            o.append({"r": "Port scan followed by exploitation", "e": f"{ip} ({len(P)} ports)", "n": len(P) + len(ex), "sv": "High", "tc": "T1046 → T1190", "t": ex[0].t})
    BU = {}
    for l in logs:
        if l.ev == "login_success" and l.user and l.cc not in ("", "XX"):  # unknown country is not evidence of travel
            BU.setdefault(l.user, []).append(l)
    for u, a in BU.items():
        a.sort(key=lambda x: x.t)
        for i in range(1, len(a)):
            if a[i].cc != a[i - 1].cc and (a[i].t - a[i - 1].t).total_seconds() < 3600:
                o.append({"r": "Impossible travel", "e": f"{u}: {a[i - 1].cc} → {a[i].cc}", "n": 2, "sv": "High", "tc": "T1078", "t": a[i].t})
                break
    return sorted(o, key=lambda x: x["t"], reverse=True)


SIEM_SRC = {"Wazuh": ["Wazuh"], "Cloudflare": ["WAF"], "Firewall": ["Firewall", "IPS"], "Endpoint": ["Endpoint"], "AD": ["AD", "IdP"]}


def siem(request):
    n = timezone.now()
    # Log sources and throughput measured from the events actually received (not configured numbers).
    from django.db.models import Max
    stats = _cached("siem:src", _ttl(), lambda: list(SecurityEvent.objects.filter(t__lte=n).order_by().values("src").annotate(
        last=Max("t"), hour=Count("id", filter=Q(t__gte=n - timedelta(hours=1))))))
    srcs = [{"name": x["src"], "last": x["last"], "connected": x["last"] >= n - timedelta(minutes=15),
             "eps": round(x["hour"] / 3600, 2), "hour": x["hour"]} for x in stats if x["src"]]
    srcs.sort(key=lambda x: (not x["connected"], x["name"]))
    up = [s for s in srcs if s["connected"]]
    eps = round(SecurityEvent.objects.filter(t__gt=n - timedelta(seconds=60), t__lte=n).count() / 60, 2)
    from soc.models import IngestSource
    ingest_src = list(IngestSource.objects.all())
    for s_ in ingest_src:
        s_.live = bool(s_.enabled and s_.last_seen and s_.last_seen >= n - timedelta(minutes=15))
        s_.rate = round((s_.parsed + s_.unmapped) / s_.received * 100) if s_.received else None
    rec = sum(s_.received for s_ in ingest_src)
    pr = round(sum(s_.parsed + s_.unmapped for s_ in ingest_src) / rec * 100) if rec else None  # share of lines read
    co = correlate()
    lq, ls, lv = request.GET.get("lq", ""), request.GET.get("ls", ""), request.GET.get("lv", "")
    qs = SecurityEvent.objects.filter(t__lte=n)
    if ls:
        qs = qs.filter(src=ls)
    if lv:
        qs = qs.filter(sev=lv)
    if lq:
        qs = qs.filter(Q(msg__icontains=lq) | Q(ip__icontains=lq) | Q(user__icontains=lq))
    total = _cached("ev:total", _ttl(), lambda: SecurityEvent.objects.filter(t__lte=n).count())
    ctx = dict(rows=qs[:25], shown=qs.count() if (ls or lv or lq) else total, total=total, lq=lq, ls=ls, lv=lv)
    if request.GET.get("partial"):
        return render(request, "soc/components/log_rows.html", ctx)
    # EPS throughput: events per 10 s scaled to the connected sources' nominal EPS
    recent = list(SecurityEvent.objects.filter(t__gt=n - timedelta(seconds=300), t__lte=n).values_list("t", flat=True))
    EPSS = [{"v": round(sum(1 for t in recent if n - timedelta(seconds=(i + 1) * 10) < t <= n - timedelta(seconds=i * 10)) / 10, 1)}
            for i in range(29, -1, -1)]
    return page(request, "siem", srcs=srcs, up=len(up), eps=eps, pr=pr, co=co, ingest_src=ingest_src,
                chart=CH.line_chart(EPSS, [["v", "EPS", "--ac"]], [f"{(i - 29) * 10}s" for i in range(30)], 6),
                src_opts=[s["name"] for s in sorted(srcs, key=lambda x: x["name"])], **ctx)


# ====================================================================== vulnerability scan
def vuln(request):
    n = timezone.now()
    allv = list(Vulnerability.objects.all())
    op = [c for c in allv if c.status < 2]
    sc = Setting.get("scan", {})
    prog = 0
    if sc.get("run"):
        prog = min(99, round((n - datetime.fromisoformat(sc["t0"])).total_seconds() / sc.get("dur", 5) * 100))
    pg = _paged(request, allv)
    for c in pg:
        c.sv = "Critical" if c.cvss >= 9 else "High" if c.cvss >= 7 else "Medium" if c.cvss >= 4 else "Low"
        c.prio = "P1" if c.kev or c.cvss >= 9 else "P2" if c.cvss >= 7 else "P3"
        c.cls = "st-ok" if c.status == 2 else "st-par" if c.status else "st-gap"
        c.stn = Vulnerability.STATUS[c.status]
    hist = ScanRun.objects.all()[:4]
    from soc.models import Asset
    return page(request, "vuln", assets=list(Asset.objects.values_list("name", flat=True)),
                imp=request.session.pop("vuln_import", None), can_edit=not rbac.can_action(request.user, "vuln_add"), op=len(op), cr=sum(1 for c in op if c.cvss >= 9), kv=sum(1 for c in op if c.kev),
                pc=round(sum(1 for c in allv if c.status == 2) / len(allv) * 100) if allv else None, page_obj=pg, sc=sc, prog=prog,
                hist=hist, last=hist[0].t if hist else None, scheds=SCAN_SCHEDULES,
                refresh=1 if sc.get("run") else 0)


# ====================================================================== intel
def intel(request):
    from soc import protect
    return page(request, "intel", res=request.session.get("ioc"), q=request.session.get("iocq", ""), prot=protect.get(),
                ttl=settings.BLOCK_TTL_HOURS, now=timezone.now(),
                bl=BlockedIP.objects.all(), feed=IOCFeed.objects.all())


def ioc_lookup(q):
    if not settings.DEMO_MODE:
        f = IOCFeed.objects.filter(indicator=q).first()
        return {"q": q, "s": f.confidence if f else None, "v": ("Malicious" if f.confidence >= 70 else "Suspicious") if f else "Unknown",
                "tg": f.category if f else "—", "tech": "—", "ip": bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", q)),
                "cn": "—", "asn": "—", "seen": "—", "color": "--crit" if f else "--mu",
                "note": "Found in your IOC feed." if f else "No threat intelligence service is connected yet, so this indicator cannot be rated."}
    h = E.hs(q.lower())
    f = IOCFeed.objects.filter(indicator=q).first()
    s = f.confidence if f else h % 101
    v = "Malicious" if s >= 70 else "Suspicious" if s >= 40 else "Clean"
    tg = []
    if v != "Clean":
        for i in range(1 + h % 3):
            t = C.TAGS[(h >> (3 + i * 4)) % len(C.TAGS)]
            if t not in tg:
                tg.append(t)
    return {"q": q, "s": s, "v": v, "tg": ", ".join(tg) or "—", "tech": C.TECH[tg[0]] if tg else "—",
            "ip": bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", q)), "cn": C.CTRY[h % len(C.CTRY)], "asn": f"AS{1000 + h % 60000}",
            "seen": h % 90 + 1, "color": "--crit" if s >= 70 else "--high" if s >= 40 else "--low"}


# ====================================================================== risk
def risk(request):
    risks = list(Risk.objects.all())
    grid = []
    for i in range(5, 0, -1):
        cells = []
        for m in range(1, 6):
            cells.append({"c": LC[lvl(m * i)], "r": [r.code for r in risks if r.likelihood == m and r.impact == i]})
        grid.append({"i": i, "cells": cells})
    for r in risks:
        r.lv = lvl(r.score)
    summ = [(v, sum(1 for r in risks if r.lv == v)) for v in ["Critical", "High", "Medium", "Low"]]
    er = Risk.objects.filter(code=request.GET.get("e", "")).first()
    from soc.models import Asset
    owners = sorted({o for o in Asset.objects.values_list("owner", flat=True) if o} | {r.owner for r in risks if r.owner})
    return page(request, "risk", grid=grid, risks=risks, summ=summ, er=er, treatments=RISK_TREAT, owners=owners,
                controls=[c[0] for c in C.COMP[0][1]], can_edit=not rbac.can_action(request.user, "risk_save"))


RISK_TREAT = ["Mitigate", "Accept", "Transfer", "Avoid"]


def a_risk_save(r, d):
    errs = []
    title = (d.get("title") or "").strip()[:200]
    if not title:
        errs.append("Describe the risk")
    try:
        li, im = int(d.get("l")), int(d.get("im"))
        if not (1 <= li <= 5 and 1 <= im <= 5):
            raise ValueError
    except (TypeError, ValueError):
        errs.append("Likelihood and impact must be 1 to 5")
    tr = d.get("tr") if d.get("tr") in RISK_TREAT else None
    if not tr:
        errs.append("Choose a treatment")
    try:
        pr = int(d.get("pr") or 0)
        if not 0 <= pr <= 100:
            raise ValueError
    except ValueError:
        errs.append("Progress must be 0 to 100")
    if errs:
        raise Msg("; ".join(errs))
    x = Risk.objects.filter(code=d.get("a") or "").first()
    new = x is None
    if new:
        nums = [int(c[2:]) for c in Risk.objects.values_list("code", flat=True) if c[2:].isdigit()]
        x = Risk(code="R-%02d" % (max(nums, default=0) + 1))
    x.title, x.likelihood, x.impact, x.treatment, x.progress = title, li, im, tr, pr
    x.control, x.owner = (d.get("ctl") or "").strip()[:128], (d.get("own") or "").strip()[:64]
    x.save()
    E.aud(f"Risk {x.code} {'added' if new else 'updated'}: {x.title} (L{li} × I{im} = {li * im}, {tr}, {pr}%)", target=x.code)
    return {"flash": f"{x.code} {'added' if new else 'saved'}", "redirect": reverse("risk")}


def a_risk_del(r, d):
    x = Risk.objects.filter(code=d.get("a") or "").first()
    if not x:
        raise Msg("Risk not found")
    E.aud(f"Risk {x.code} deleted: {x.title}", target=x.code)
    x.delete()
    return {"flash": f"{x.code} deleted", "redirect": reverse("risk")}


# ====================================================================== MITRE
def mitre(request):
    rows = Alert.objects.values_list("tactic", "technique")
    by = {}
    for tac, tech in rows:
        d = by.setdefault(tac, {"n": 0, "t": {}})
        d["n"] += 1
        d["t"][tech.split(" ")[0]] = 1
    tacts = [{"name": t, "n": by.get(t, {}).get("n", 0), "tech": list(by.get(t, {}).get("t", {}))} for t in C.TACT]
    return page(request, "mitre", tacts=tacts)


# ====================================================================== standards
def comp_ev(fw):
    n = timezone.now()
    on = DetectionRule.objects.filter(enabled=True).count()
    en = set(DetectionRule.objects.filter(enabled=True).values_list("idx", flat=True))
    al = Alert.objects.count()
    wr = Alert.objects.exclude(crit="").count()
    exd = ResponseAction.objects.filter(status__in=["Executed", "Verified", "Verification failed"]).count()
    ve = ResponseAction.objects.filter(status="Verified").count()
    nra = ResponseAction.objects.count()
    cl = Incident.objects.filter(stage=5)
    pr = cl.filter(pir__isnull=False).count()
    inc = Incident.objects.count()
    ei = Incident.objects.filter(alerts__evn__gt=0).order_by().distinct().count()
    nl = SecurityEvent.objects.count()
    e1 = SecurityEvent.objects.filter(t__gt=n - timedelta(hours=1)).count()
    nsrc = SecurityEvent.objects.order_by().values("src").distinct().count()
    ev, fired = Counter.val("eval"), Counter.val("fired")
    r = [["ISO 27001", "A.8.15 Logging", f"{nl} events stored, {e1} within 1 hour", 2 if nl >= 100 else 1],
         ["ISO 27001", "A.8.16 Monitoring activities", f"{on}/10 detection rules active", 2 if on == 10 else 1 if on >= 7 else 0],
         ["ISO 27001", "A.6.8 Security event reporting", f"{al} alerts generated automatically", 2 if al else 0],
         ["ISO 27001", "A.5.25 Assessment & decision on events", f"Alert with severity + reason: {wr}/{al}", 2 if wr == al else 1],
         ["ISO 27001", "A.5.26 Response to incidents", f"{exd}/{nra} actions executed, {ve} verified", 2 if exd and ve else 1],
         ["ISO 27001", "A.5.27 Learning from incidents", f"{pr}/{cl.count()} closed incidents have a PIR", 2 if cl.count() and pr == cl.count() else 1],
         ["ISO 27001", "A.5.28 Collection of evidence", f"Incidents with event evidence attached: {ei}/{inc}", 2 if ei == inc else 1],
         ["NIST CSF 2.0", "DE.CM Continuous Monitoring", f"{nl} events monitored from {nsrc} sources", 2],
         ["NIST CSF 2.0", "DE.AE Adverse Event Analysis", f"{ev} engine evaluations, {fired} alerts triggered", 2 if fired else 1],
         ["NIST CSF 2.0", "RS.MA Incident Management", f"{inc} incidents, SLA monitored in real time", 2],
         ["NIST CSF 2.0", "RS.MI Incident Mitigation", f"{exd} mitigation actions executed", 2 if exd else 1],
         ["NIST CSF 2.0", "RC.RP Incident Recovery", f"{ve} actions verified, {cl.count()} incidents closed", 2 if ve else 1],
         ["CIS v8", "8 Audit Log Management", f"Centralized logs with {settings.EVENT_RETENTION_DAYS}-day retention in PostgreSQL", 2],
         ["CIS v8", "13 Network Monitoring & Defense", "Network rules: port scan, DoS, MITM active", 2 if {3, 4, 7} <= en else 1],
         ["CIS v8", "17.9 Incident Thresholds", "Severity conditions defined for 10 methods; automatic incident for High/Critical", 2],
         ["CIS v8", "17.8 Post-incident review", f"{pr} PIR saved", 2 if pr else 1],
         ["OWASP Top 10", "A03 Injection", "SQLi and web attack rules: " + ("active" if {1, 2} <= en else "partial"), 2 if {1, 2} <= en else 1],
         ["OWASP Top 10", "A07 Authentication Failures", "Brute force and account takeover rules: " + ("active" if {0, 6} <= en else "partial"), 2 if {0, 6} <= en else 1],
         ["OWASP Top 10", "A09 Logging & Monitoring Failures", f"{nl} events, {al} alerts", 2]]
    return [{"c": x[1], "e": x[2], "cls": C.COMP_CLASS[x[3]], "l": C.COMP_LABEL[x[3]]} for x in r if x[0] == fw]


def std(request, i):
    if i not in range(4):
        raise Http404
    name, ctrls = C.COMP[i]
    rec = Setting.get("comp", {}).get(str(i), {})
    items = []
    for k, (cn, base) in enumerate(ctrls):
        a = rec.get(cn)
        if a:
            a = dict(a, atd=datetime.fromisoformat(a["at"]))
        s = a["s"] if a else (base if settings.DEMO_MODE else None)  # demo keeps its labelled illustrative baseline
        items.append({"k": k, "n": cn, "s": s, "cls": C.COMP_CLASS[s] if s is not None else "par",
                      "l": C.COMP_LABEL[s] if s is not None else "Not assessed", "a": a})
    done = [x["s"] for x in items if x["s"] is not None]
    p = round(sum(done) / (len(done) * 2) * 100) if done else None
    return page(request, f"std{i}", tpl="std", name=name, p=p, items=items, ev=comp_ev(C.STDEV[i]), si=i,
                n_done=sum(1 for x in items if x["a"]), labels=list(enumerate(C.COMP_LABEL)),
                can_edit=not rbac.can_action(request.user, "ctl_save"))


def a_ctl_save(r, d):
    try:
        i, k, s = int(d.get("a")), int(d.get("v")), int(d.get("s"))
        cn = C.COMP[i][1][k][0]
        if s not in (0, 1, 2):
            raise ValueError
    except (TypeError, ValueError, IndexError):
        raise Msg("Unknown control or status")
    ev = (d.get("ev") or "").strip()[:500]
    if s > 0 and not ev:
        raise Msg("Write the evidence: what shows this control is in place (document, setting, report)")
    allr = Setting.get("comp", {})
    allr.setdefault(str(i), {})[cn] = {"s": s, "ev": ev, "by": r.user.username, "at": timezone.now().isoformat()}
    Setting.put("comp", allr)
    E.aud(f"Control assessed ({C.COMP[i][0]}): {cn} = {C.COMP_LABEL[s]}" + (f"; evidence: {ev[:150]}" if ev else ""), target=cn)
    return {"flash": f"{cn}: {C.COMP_LABEL[s]}", "redirect": reverse("std", args=[i])}


# ====================================================================== playbook
def _pb_steps(i, n):
    f = C.PB_SLA_F.get(i.sev, 1)
    out = []
    for t in i.tasks.all():
        t.due = i.created + timedelta(minutes=t.sla * f) if t.sla else None
        t.late = bool(t.due and not t.done and n > t.due)
        t.soon = bool(t.due and not t.done and not t.late and t.due - n < timedelta(minutes=15))
        t.left = abs(t.due - n) if t.due and not t.done else None
        t.kl = C.PB_KINDS.get(t.kind, "Manual + note")
        t.phn = C.IST[t.phase]
        t.al = C.PB_ACT.get(t.key, "")
        out.append(t)
    return out


def _readiness(n):
    from django.contrib.auth.models import User
    from soc import notify
    from soc.models import Asset, IngestSource
    srcs = IngestSource.objects.filter(enabled=True)
    live = srcs.filter(last_seen__gte=n - timedelta(hours=24)).count()
    assets = Asset.objects.all()
    no_owner = assets.filter(owner="").count()
    leads = User.objects.filter(is_active=True, soc__soc_lead=True).count()
    rules_on = DetectionRule.objects.filter(enabled=True).count()
    unassigned = Incident.objects.filter(stage__lt=5, owner=C.OWN[0]).count()
    try:
        rcpt = len(notify.recipients())
    except Exception:  # noqa: BLE001 - a broken mail setting should show as a failed check, not break the page
        rcpt = 0
    return [
        ["Log sources sent data in the last 24 h", f"{live} of {srcs.count()} enabled source(s) active", srcs.exists() and live == srcs.count(), "sources"],
        ["Assets are registered", f"{assets.count()} asset(s) in the inventory", assets.exists(), "assets"],
        ["Every asset has an owner (PIC)", f"{assets.count() - no_owner} of {assets.count()} have an owner", assets.exists() and not no_owner, "assets"],
        ["An active SOC Lead exists", f"{leads} SOC Lead(s)", leads > 0, "iam"],
        ["Escalation email recipients are set", f"{rcpt} recipient(s)", rcpt > 0, "notifications_log"],
        ["Detection rules are enabled", f"{rules_on} of {len(C.ATK)} rules on", rules_on == len(C.ATK), "engine"],
        ["Every open incident has an owner", f"{unassigned} unassigned", unassigned == 0, "cases"],
    ]


PB_FILTERS = [("all", "All"), ("crit", "Critical"), ("high", "High"), ("ml", "Medium / Low"), ("late", "Overdue"), ("mine", "Mine")]


def ir(request):
    n = timezone.now()
    tab = request.GET.get("tab", "run") if request.GET.get("tab") in ("run", "lib", "rdy") else "run"
    open_inc = list(Incident.objects.filter(stage__lt=5).prefetch_related("tasks"))
    E.pb_check(n, [i for i in open_inc if i.pb])
    me = request.user.username
    for i in open_inc:
        i.steps = _pb_steps(i, n)
        i.ndone = sum(1 for t in i.steps if t.done)
        i.nlate = sum(1 for t in i.steps if t.late)
        i.pct = round(i.ndone / len(i.steps) * 100) if i.steps else 0
        i.nxt = next((t for t in i.steps if not t.done), None)
        i.pbt = C.PB[i.pb]["t"] if i.pb in C.PB else "Generic checklist"
        i.stn = C.IST[i.stage]
    match = {"all": lambda i: True, "crit": lambda i: i.sev == "Critical", "high": lambda i: i.sev == "High",
             "ml": lambda i: i.sev in ("Medium", "Low"), "late": lambda i: i.nlate > 0, "mine": lambda i: i.owner in (me, C.ME)}
    flt = request.GET.get("f") if request.GET.get("f") in match else "all"
    chips = [(k, lbl, sum(1 for i in open_inc if match[k](i))) for k, lbl in PB_FILTERS]
    lst = sorted((i for i in open_inc if match[flt](i)), key=lambda i: (i.nlate == 0, -C.SEVR.get(i.sev, 0), i.created))
    cur = next((i for i in lst if i.code == request.GET.get("i")), lst[0] if lst else None)
    if cur:
        cur.phases = [{"n": k, "t": C.IST[k], "steps": [t for t in cur.steps if t.phase == k]} for k in range(5)]
        cur.phases = [p for p in cur.phases if p["steps"]]
        cur.alerts_ = list(cur.alerts.all().order_by("t")[:3])
        cur.slaf = C.PB_SLA_F.get(cur.sev, 1)
    allsteps = [t for i in open_inc for t in i.steps]
    done = [t for t in allsteps if t.done and t.by]
    rdy = _readiness(n)
    lib = [{"k": k, **v, "auto": sum(1 for s in v["steps"] if s[2] != "man"), "rule": C.ATK[v["m"]]["n"] if v["m"] is not None else "Manual (no detection rule)",
            "used": Incident.objects.filter(pb=k).count(),
            "rows": [{"ph": C.IST[s[0]], "t": s[1], "kind": s[2], "kl": C.PB_KINDS[s[2]], "sla": s[3], "key": C.PB_ACT.get(s[4], "")} for s in v["steps"]]}
           for k, v in C.PB.items()]
    return page(request, "ir", ptab=tab, lst=lst, cur=cur, chips=chips, flt=flt, lib=lib, rdy=rdy, pbs=[(k, v["t"]) for k, v in C.PB.items()],
                k_active=len(open_inc), k_late=sum(1 for t in allsteps if t.late),
                k_auto=round(sum(1 for t in done if t.by == "System") / len(done) * 100) if done else None,
                k_rdy=sum(1 for r in rdy if r[2]), n_rdy=len(rdy), can_edit=not rbac.can_action(request.user, "pbdone"))


# ====================================================================== audit log
def _audit_qs(request):
    g = request.GET
    qs = AuditLog.objects.all()
    f = {k: (g.get(k) or "").strip() for k in ("actor", "ip", "target", "q", "d0", "d1")}
    if f["actor"]:
        qs = qs.filter(actor=f["actor"])
    if f["ip"]:
        qs = qs.filter(ip=f["ip"]) if re.fullmatch(r"[0-9a-fA-F.:]+", f["ip"]) else qs.none()
    if f["target"]:
        qs = qs.filter(target__icontains=f["target"])
    if f["q"]:
        qs = qs.filter(action__icontains=f["q"])
    for k, op in (("d0", "gte"), ("d1", "lt")):
        if f[k]:
            try:
                d = datetime.strptime(f[k], "%Y-%m-%d")
                d = timezone.make_aware(d) + (timedelta(days=1) if k == "d1" else timedelta())
                qs = qs.filter(**{"t__" + op: d})
            except ValueError:
                f[k] = ""
    return qs, f


def audit(request):
    qs, f = _audit_qs(request)
    pg = _paged(request, qs)
    actors = sorted(AuditLog.objects.order_by().values_list("actor", flat=True).distinct())
    from urllib.parse import urlencode
    keep = urlencode({k: v for k, v in f.items() if v})
    return page(request, "audit", pg=pg, f=f, actors=actors, total=AuditLog.objects.count(), shown=pg.paginator.count,
                keep=keep, qs_base=_qs(request, drop=["page"]))


def notifications_log(request):
    """History of external notifications (Critical incident emails, SMTP tests) with delivery status."""
    from soc.models import NotificationLog
    qs = NotificationLog.objects.select_related("incident")
    st = request.GET.get("status", "")
    if st in dict(NotificationLog.STATUSES):
        qs = qs.filter(status=st)
    pg = _paged(request, qs)
    from soc import notify
    return page(request, "audit", tpl="notifications", pg=pg, st=st, statuses=NotificationLog.STATUSES, qs_base=_qs(request, drop=["page"]),
                smtp=bool(settings.EMAIL_HOST), rcpt=notify.recipients(), transport=settings.NOTIFY_TRANSPORT)


def audit_export(request):
    """CSV export of the filtered audit log (cells are guarded against spreadsheet formula injection)."""
    import csv
    from django.http import HttpResponse
    qs, f = _audit_qs(request)
    rows = list(qs[:50000])
    E.aud(f"Audit log exported ({len(rows)} rows)" + (f", filters: {', '.join(f'{k}={v}' for k, v in f.items() if v)}" if any(f.values()) else ""),
          target="audit log")

    def cell(v):
        v = "" if v is None else str(v)
        return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v
    resp = HttpResponse(content_type="text/csv; charset=utf-8")
    resp["Content-Disposition"] = f'attachment; filename="apsovia-audit-{timezone.localtime():%Y%m%d-%H%M}.csv"'
    w = csv.writer(resp)
    w.writerow(["time", "actor", "ip", "target", "action"])
    for x in rows:
        w.writerow([timezone.localtime(x.t).isoformat(timespec="seconds"), cell(x.actor), cell(x.ip), cell(x.target), cell(x.action)])
    return resp


# ====================================================================== notifications
@require_GET
def notifications(request):
    sel = request.GET.get("sel")
    items = list(Alert.objects.all()[:15])
    cur = next((a for a in items if a.code == sel), None)
    seen = set(request.user.alert_reads.filter(alert__in=items).values_list("alert_id", flat=True))
    for a in items:
        a.is_read = a.pk in seen
    body = None
    if cur:
        body = [("MITRE ATT&CK", f"{cur.tactic} → {cur.technique}"), ("OWASP", cur.owasp), ("ISO 27001", "Annex " + cur.iso),
                ("NIST CSF", cur.nist), ("CIS v8", cur.cis), ("Recommended", cur.response), ("Status", cur.status)]
    return render(request, "soc/components/notifications.html",
                  {"items": items, "sel": sel, "body": body, "cur": cur, "unread": unread_count(request.user)})


def act_label(a):
    g, s = a.tactic, a.severity
    return "Quarantined" if g in ("Execution", "Impact") else "Detected" if s in ("Low", "Medium") else "Blocked"


# ====================================================================== tick
def unread_count(user):
    """Alerts of the last 7 days this user has not opened yet."""
    return Alert.objects.filter(t__gte=timezone.now() - timedelta(days=7), t__lte=timezone.now()).exclude(reads__user=user).count()


def mark_read(user, alerts):
    from soc.models import AlertRead
    AlertRead.objects.bulk_create([AlertRead(user=user, alert=a) for a in alerts], ignore_conflicts=True)


def _guard_ctx():
    from soc import guard
    st = guard.status()
    return {"observe": guard.observing(), "breakers": st, "breaker_on": any(b["tripped"] for b in st)}


def engine_status():
    """Read the background engine heartbeat (written by manage.py run_engine)."""
    import time
    e = Setting.get("engine") or {}
    age = (time.time() * 1000 - e.get("beat", 0)) / 1000
    online = e.get("state") == "running" and age < 15
    return {"online": online, "age": round(age), "state": e.get("state", "never started")}


@require_POST
def tick(request):
    """Read-only status poll from open consoles. The engine itself runs in run_engine."""
    try:
        since = int(request.POST.get("since") or 0)
    except ValueError:
        since = 0
    flashes = [f for t, f in (Setting.get("flashlog") or []) if since and t > since]
    toasts = []
    for a in Alert.objects.filter(t__gte=timezone.now() - timedelta(minutes=10), severity__in=["High", "Critical"])[:20]:
        last = a.hist[-1][0] if a.hist else 0
        if since and last > since and a.hist[-1][1] in ("High", "Critical"):
            toasts.append({"id": a.code, "sev": a.severity, "title": a.title, "asset": a.asset, "ip": a.ip})
    st = engine_status()
    return JsonResponse({"flashes": flashes, "toast": toasts[0] if toasts else None, "engine": st["online"],
                         "unread": unread_count(request.user) if rbac.can_read(request.user, "Alert") else 0,
                         "now": int(timezone.now().timestamp() * 1000)})


# ====================================================================== actions
# No connector to real devices exists yet: device actions only change APSOVIA's records.
CONNECTED = {"firewall": False, "EDR": False, "directory (AD/Entra ID)": False, "patch system": False, "DLP tool / KMS": False}


def local_only(msg, device):
    if CONNECTED.get(device):
        return msg
    return f"{msg}. Recorded in APSOVIA only: no {device} connector yet, so apply it on the {device} too"


def owner_choices():
    """'Unassigned' + active APSOVIA accounts that may handle incidents (Alert write access)."""
    from django.contrib.auth.models import User
    names = [u.username for u in User.objects.filter(is_active=True).order_by("username") if rbac.can_write(u, "Alert")]
    return [C.OWN[0]] + names


class Msg(Exception):
    pass


SCAN_SCHEDULES = ["Daily 02:00", "Weekly (Sunday 01:00)", "Monthly"]


@require_POST
def act(request):
    try:
        data = json.loads(request.body or "{}")
    except ValueError:
        return JsonResponse({"ok": False, "flash": "Bad request"}, status=400)
    k = data.get("k", "")
    if k in ACTIONS:
        why = rbac.can_action(request.user, k)
        if why:
            return JsonResponse({"ok": False, "flash": why}, status=403)
    try:
        with transaction.atomic():
            out = ACTIONS[k](request, data) if k in ACTIONS else None
    except Msg as m:
        return JsonResponse({"ok": False, "flash": str(m)})
    except (SocUser.DoesNotExist, Alert.DoesNotExist, Incident.DoesNotExist, ResponseAction.DoesNotExist, KeyError, ValueError, IndexError):
        return JsonResponse({"ok": False, "flash": "Item not found"}, status=404)
    if k not in ACTIONS:
        return JsonResponse({"ok": False, "flash": "Unknown action"}, status=400)
    out = out or {}
    if isinstance(out, str):
        out = {"flash": out}
    out["ok"] = True
    return JsonResponse(out)


def _alert(d):
    return Alert.objects.get(code=d["a"])


def _inc(d):
    return Incident.objects.get(code=d["i"])


def a_ast(r, d):
    a = _alert(d)
    v = d.get("v")
    if v not in Alert.STATUSES:
        raise Msg("Unknown status")
    if v == "False positive":
        raise Msg("Use the False positive button and give a reason")
    a.status = v
    if a.fp_reason and v != "False positive":
        a.fp_reason, a.fp_by, a.fp_at = "", "", None  # reopened: no longer a false positive
    a.save(update_fields=["status", "fp_reason", "fp_by", "fp_at"])
    E.aud(f"{a.code} status → {a.status}", target=a.code)


def a_afp(r, d):
    """Mark an alert as a false positive (reason required) and withdraw its pending response actions."""
    a = _alert(d)
    why = (d.get("fpr") or "").strip()
    if len(why) < 10:
        raise Msg("Explain why this is a false positive (at least 10 characters)")
    a.status, a.fp_reason, a.fp_by, a.fp_at = "False positive", why[:2000], r.user.username, timezone.now()
    a.save(update_fields=["status", "fp_reason", "fp_by", "fp_at"])
    n = 0
    for x in a.actions.filter(status__in=["Recommended", "Awaiting approval", "Approved"]):
        x.status, x.auto_at = "Rejected", None
        x.save(update_fields=["status", "auto_at"])
        n += 1
    if a.incident:
        E.tl(a.incident, "note", f"{a.code} marked false positive by {r.user.username}: {why[:300]}", r.user.username)
    E.aud(f"{a.code} marked false positive ({a.rule}): {why[:200]}" + (f"; {n} pending action(s) withdrawn" if n else ""),
          target=a.code)
    return f"{a.code} marked as false positive" + (f"; {n} pending action(s) withdrawn" if n else "")

def a_blk(r, d):
    a = _alert(d)
    ok, m = E.add_bl(a.ip, a.title)
    return local_only(m, "firewall") if ok else m

def a_iso(r, d):
    from soc import protect
    a = _alert(d)
    if protect.host_protected(a.asset):
        raise Msg(f"{a.asset} is on the protected list and cannot be isolated from APSOVIA")
    a.status = "Containment"
    a.save(update_fields=["status"])
    Host.objects.filter(name=a.asset).update(isolated=True)
    from soc import connectors
    connectors.request("isolate_host", a.asset, r.user.username, incident=a.incident)
    E.aud(f"Isolate host {a.asset} ({a.code})")
    return local_only(f"Host {a.asset} marked isolated", "EDR")


def a_case(r, d):
    a = _alert(d)
    i = E.new_inc(a.title, a.severity, owner=r.user.username, ack=timezone.now(), assets=[a.asset], iocs=[{"t": "IP", "v": a.ip}], tech=[a.technique],
                  pb=E.pb_for(a))
    a.status, a.incident = "Investigation", i
    a.save(update_fields=["status", "incident"])
    E.link_ra(a)
    E.gen_acts(a)
    E.aud(f"Incident {i.code} created from {a.code}")
    return {"flash": f"Incident {i.code} created", "redirect": reverse("cases") + f"?i={i.code}#idet"}


def a_look(r, d):
    q = (d.get("q") or "").strip()
    if not q:
        raise Msg("Enter an IP, domain, or hash")
    res = ioc_lookup(q)
    r.session["ioc"], r.session["iocq"] = res, q
    E.aud(f"IOC lookup {q} → {res['v']}")


def a_blkip(r, d):
    dur = str(d.get("bdur", "default"))
    ttl = "default" if dur == "default" else (None if dur == "0" else int(dur)) if dur.isdigit() else "default"
    ok, m = E.add_bl(d["a"], "Manual block (Threat Intel)", ttl_hours=ttl)
    return local_only(m, "firewall") if ok else m

def a_unb(r, d):
    if not E.remove_bl(d["a"], f"unblocked by {r.user.username}"):
        raise Msg("IP is not in the blocklist")
    return local_only(f"IP {d['a']} unblocked", "firewall")

def vuln_import(request):
    from soc import vulns as VU
    if request.method != "POST":
        return redirect("vuln")
    why = rbac.can_action(request.user, "vuln_add")
    if why:
        return HttpResponse(why, status=403)
    f = request.FILES.get("f")
    if not f:
        res = {"err": "Choose a report file first."}
    else:
        res = VU.import_file(f.read(), f.name)
        if not res.get("err"):
            E.aud(f"Vulnerability report imported ({res['tool']}, {res['file']}): {res['hosts']} host(s), {res['new']} new, "
                  f"{res['reopened']} reopened, {res['resolved']} fixed, {len(res['p']) + res['more']} row(s) rejected", target="vuln")
    request.session["vuln_import"] = res
    return redirect("vuln")


def a_vuln_add(r, d):
    from soc import vulns as VU
    f, errors = VU.clean(d, VU.asset_index())
    if errors:
        raise Msg("; ".join(errors[:3]))
    if Vulnerability.objects.filter(cve=f["cve"], asset=f["asset"], status__lt=2).exists():
        raise Msg(f"{f['cve']} is already open on {f['asset']}")
    v = Vulnerability.objects.filter(cve=f["cve"], asset=f["asset"]).first() or Vulnerability(cve=f["cve"], asset=f["asset"])
    v.component, v.cvss, v.kev, v.status, v.patched_at, v.found_at, v.source = f["component"], f["cvss"], f["kev"], 0, None, timezone.now(), "manual"
    v.save()
    E.aud(f"Vulnerability added by hand: {v.cve} on {v.asset} (CVSS {v.cvss}{', KEV' if v.kev else ''})", target=v.asset)
    return {"flash": f"{v.cve} added on {v.asset}", "redirect": reverse("vuln")}


def a_vuln_del(r, d):
    v = Vulnerability.objects.filter(pk=_int_param_value(d.get("a"))).first()
    if not v:
        raise Msg("Finding not found")
    E.aud(f"Vulnerability finding deleted: {v.cve} on {v.asset}", target=v.asset)
    v.delete()
    return {"flash": f"{v.cve} on {v.asset} deleted", "redirect": reverse("vuln")}


def a_patch(r, d):
    c = Vulnerability.objects.filter(pk=_int_param_value(d.get("a"))).first()
    if not c:
        raise Msg("Finding not found")
    if c.status < 2:
        c.status += 1
        if c.status == 2:
            c.patched_at = timezone.now()
        c.save()
        E.aud(c.cve + (" patching in progress" if c.status == 1 else " patched") + f" on {c.asset}")
    return local_only(f"{c.cve}: " + Vulnerability.STATUS[c.status], "patch system")

def a_scan(r, d):
    if not settings.DEMO_MODE:
        raise Msg("No vulnerability scanner is connected yet. Scans only run in demo mode.")
    sc = Setting.get("scan", {})
    if sc.get("run"):
        return
    sc.update(run=True, t0=timezone.now().isoformat(), dur=random.randint(4, 7))
    Setting.put("scan", sc)
    E.aud("Vulnerability scan started (7 assets)")


def a_scs(r, d):
    if d.get("v") not in SCAN_SCHEDULES:
        raise Msg("Unknown schedule")
    sc = Setting.get("scan", {})
    sc["sched"] = d["v"]
    Setting.put("scan", sc)
    E.aud(f"Scan schedule: {d['v']}")


def a_mfa(r, d):
    u = SocUser.objects.get(uid=d["a"])
    u.mfa = "Authenticator"
    u.save()
    E.aud(f"MFA enabled for {u.name}")
    return local_only(f"MFA enabled for {u.name}", "directory (AD/Entra ID)")

def a_revoke(r, d):
    u = SocUser.objects.get(uid=d["a"])
    E.aud(f"Excess privileges revoked from {u.name}: {', '.join(u.excess)}")
    u.excess = []
    u.save()
    return local_only("Excess privileges revoked", "directory (AD/Entra ID)")

def a_susp(r, d):
    u = SocUser.objects.get(uid=d["a"])
    from soc import protect
    if u.status == "Active" and protect.account_protected(u.name):
        raise Msg(f"{u.name} is on the protected list and cannot be suspended from APSOVIA")
    u.status = "Suspended" if u.status == "Active" else "Active"
    u.save()
    from soc import connectors
    connectors.request("disable_account" if u.status != "Active" else "enable_account", u.name, r.user.username)
    if u.status != "Active":
        UserSession.objects.filter(user=u).delete()
    E.aud(f"Account {u.name} is now {u.status.lower()}")
    return local_only(f"{u.name} is now {u.status.lower()}", "directory (AD/Entra ID)")

def a_term(r, d):
    UserSession.objects.filter(code=d["a"]).delete()
    E.aud(f"Session {d['a']} ended")
    return local_only("Session terminated", "directory (AD/Entra ID)")

def a_pol(r, d):
    z = Setting.get("zt", {})
    z[d["a"]] = not z.get(d["a"])
    Setting.put("zt", z)
    E.aud(f"Zero Trust Policy {d['a']}" + (" active" if z[d["a"]] else " disabled"))


def a_fwt(r, d):
    x = FirewallRule.objects.get(pk=int(d["a"]))
    if x.is_default:
        raise Msg("Default deny cannot be disabled")
    x.enabled = not x.enabled
    x.save()
    E.aud(f"Firewall rule '{x.name}' " + ("enabled" if x.enabled else "disabled"))
    return local_only(f"Rule '{x.name}' " + ("enabled" if x.enabled else "disabled"), "firewall")

def a_ips(r, d):
    s = IpsSignature.objects.get(pk=int(d["a"]))
    s.action = {"Block": "Alert", "Alert": "Off", "Off": "Block"}[s.action]
    s.save()
    E.aud(f"Signature IPS '{s.name}' → {s.action}")
    return local_only(f"Signature '{s.name}' set to {s.action}", "firewall")

def a_ddon(r, d):
    if not settings.DEMO_MODE:
        raise Msg("No DDoS mitigation service (CDN or scrubbing) is connected yet. This button only works in demo mode.")
    dd = Setting.get("ddos", {})
    if dd.get("on"):
        return
    Setting.put("ddos", {"on": True, "t": timezone.now().isoformat()})
    for ip in ["203.0.113.201", "203.0.113.202", "198.51.100.99"]:
        BlockedIP.objects.get_or_create(ip=ip, defaults={"reason": "DDoS sources (auto-mitigated)"})
    E.launch(4, "Critical")
    E.aud("DDoS detected: rate limiting and scrubbing active, 3 sources blocked")
    return "DDoS mitigated automatically"


def a_ddoff(r, d):
    if not settings.DEMO_MODE:
        raise Msg("No DDoS mitigation service (CDN or scrubbing) is connected yet. This button only works in demo mode.")
    Setting.put("ddos", {"on": False, "t": None})
    E.aud("DDoS simulation ended")
    return "Traffic back to normal"


DA = ["Block", "Encrypt", "Alert", "Off"]


def a_dlpa(r, d):
    p = DlpPolicy.objects.get(pk=int(d["a"]))
    p.action = DA[(DA.index(p.action) + 1) % 4]
    p.save()
    E.aud(f"DLP policy '{p.name}' → {p.action}")
    return local_only(f"Policy '{p.name}' set to {p.action}", "DLP tool / KMS")

def a_dlpt(r, d):
    p = DlpPolicy.objects.get(pk=int(d["a"]))
    p.enabled = not p.enabled
    p.save()
    E.aud(f"DLP policy '{p.name}' " + ("active" if p.enabled else "disabled"))
    return local_only(f"Policy '{p.name}' " + ("enabled" if p.enabled else "disabled"), "DLP tool / KMS")

def a_rot(r, d):
    e = EncryptedAsset.objects.get(pk=int(d["a"]))
    e.rotated_at = timezone.now()
    e.save()
    E.aud(f"Rotate key {e.key}")
    return local_only(f"Key {e.key} rotation recorded", "DLP tool / KMS")


def a_dlpscan(r, d):
    text, ch = d.get("dlpt", DLP_SAMPLE)[:20000], d.get("dlpc", "Email")
    res = dlp_scan(text, ch)
    r.session["dlp_text"], r.session["dlp_ch"], r.session["dlp_res"] = text, ch, res
    if res["d"] == "Block":
        DlpIncident.objects.create(user="Analyst (test)", channel=ch, policy=", ".join(x["l"] for x in res["f"]), action="Block", file="test text")
    E.aud(f"DLP test channel {ch}: {res['d']}")


# ---- incidents
def a_inew(r, d):
    tt = (d.get("intitle") or "").strip()
    if not tt:
        raise Msg("Enter an incident title")
    i = E.new_inc(tt[:200], d.get("insev", "Medium") if d.get("insev") in C.SEVN else "Medium", owner=C.ME, ack=timezone.now(),
                  pb=d.get("inpb") if d.get("inpb") in C.PB else "gen")
    E.aud(f"Incident {i.code} created manually")
    return {"flash": f"{i.code} created", "redirect": reverse("cases") + f"?i={i.code}"}


def a_iack(r, d):
    i = _inc(d)
    i.ack = timezone.now()
    if i.owner == C.OWN[0]:
        i.owner = r.user.username
    i.save()
    E.tl(i, "act", f"Incident acknowledged and taken over by {r.user.username}", r.user.username)
    E.aud(f"{i.code} acknowledged")


def a_iadv(r, d):
    i = _inc(d)
    p = i.stage
    if p >= 5:
        return
    pend = i.tasks.filter(phase=p, done=False).count()
    if pend:
        raise Msg(f"{pend} phase tasks {C.IST[p]} not completed")
    if p == 4 and not i.pir:
        raise Msg("Save the Post-Incident Review first")
    i.stage += 1
    if i.stage == 5:
        i.closed = timezone.now()
    i.save()
    if i.stage == 5:
        E.inc_closed(i)
    E.tl(i, "phase", f"Status → {C.IST[i.stage]}" + (" (incident closed)" if i.stage == 5 else ""), C.ME)
    E.aud(f"{i.code} → {C.IST[i.stage]}")


def a_iesc(r, d):
    from soc import notify
    i = _inc(d)
    rk = C.SEVR[i.sev]
    if rk >= 3:
        raise Msg("Severity is already at maximum")
    old, i.sev = i.sev, C.SEVN[rk + 1]
    i.save()
    n, why = notify.incident_message(i, "escalation", r.user.username)
    sent = f"escalation email queued to {', '.join(n.recipients)}" if n else f"no email sent ({why})"
    E.tl(i, "sla", f"Incident escalated from {old} to {i.sev} by {r.user.username}; SLA recalculated; {sent}.", r.user.username)
    E.aud(f"{i.code} escalated to {i.sev}; {sent}", target=i.code)
    return f"Escalated to {i.sev}; {sent}"

def a_ireopen(r, d):
    """Reopen a closed incident (reason required): back to Containment, alerts back to Investigation."""
    i = _inc(d)
    if i.stage < 5:
        raise Msg("The incident is not closed")
    why = (d.get("rr") or "").strip()
    if len(why) < 10:
        raise Msg("Explain why the incident is reopened (at least 10 characters)")
    i.stage, i.closed, i.reopened = 1, None, i.reopened + 1
    i.save(update_fields=["stage", "closed", "reopened"])
    Alert.objects.filter(incident=i, status="Resolved").update(status="Investigation")
    E.tl(i, "phase", f"Incident reopened by {r.user.username} (back to {C.IST[1]}): {why[:300]}", r.user.username)
    E.aud(f"{i.code} reopened: {why[:200]}", target=i.code)
    return f"{i.code} reopened"


def a_icomm(r, d):
    from soc import notify
    i = _inc(d)
    n, why = notify.incident_message(i, "mgmt_update", r.user.username)
    sent = f"update email queued to {', '.join(n.recipients)}" if n else f"no email sent ({why})"
    E.tl(i, "comms", f"Management update by {r.user.username}: phase {C.IST[i.stage]}, impact {i.impact.get('s')} systems "
                     f"({i.impact.get('d')}); {sent}.", r.user.username)
    E.aud(f"Management update {i.code}; {sent}", target=i.code)
    return f"Management update: {sent}"

def _pb_task(d):
    t = IncidentTask.objects.select_related("incident").filter(pk=_int_param_value(d.get("a"))).first()
    if not t:
        raise Msg("Playbook step not found")
    if t.incident.stage == 5:
        raise Msg("The incident is closed")
    return t


def _pb_mark(t, who, note):
    t.done, t.by, t.at, t.note = True, who, timezone.now(), note[:500]
    t.save(update_fields=["done", "by", "at", "note"])
    E.tl(t.incident, "act", f"Playbook step done: {t.name}" + (f" ({note[:300]})" if note else ""), who)
    E.aud(f"{t.incident.code}: playbook step done: {t.name}", target=t.incident.code)


def a_pbdone(r, d):
    t = _pb_task(d)
    note = (d.get("note") or "").strip()
    if not note:
        raise Msg("Write what was done: the note goes to the incident timeline and the audit log")
    _pb_mark(t, r.user.username, note)
    return {"flash": "Step done · written to the audit log", "redirect": reverse("ir") + f"?i={t.incident.code}"}


def a_pbact(r, d):
    t = _pb_task(d)
    i, q = t.incident, {"i": t.incident.code}
    if t.key == "blk":
        if not any(o["t"] == "IP" for o in i.iocs):
            raise Msg("This incident has no IOC IP to block")
        msg = a_iblkall(r, q)
    elif t.key == "iso":
        if not i.assets:
            raise Msg("This incident has no affected asset to isolate")
        out = []
        for k in range(len(i.assets)):
            try:
                out.append(a_iiso(r, dict(q, a=k)))
            except Msg as m:
                out.append(str(m))
        msg = "; ".join(out)
    elif t.key == "cred":
        msg = a_icred(r, q)
    else:
        raise Msg("This step has no action button")
    t.refresh_from_db()
    if not t.done:
        _pb_mark(t, r.user.username, msg or "")
    else:
        IncidentTask.objects.filter(pk=t.pk).update(by=r.user.username, note=(msg or "")[:500])
    return {"flash": msg or "Done", "redirect": reverse("ir") + f"?i={i.code}"}


def a_pbchk(r, d):
    t = _pb_task(d)
    E.pb_check(timezone.now(), [t.incident])
    t.refresh_from_db()
    if not t.done:
        _, ev = E._evidence(t.incident, t.key, timezone.now())
        raise Msg(f"Evidence not there yet: {ev or 'nothing found'}. It ticks itself once it is.")
    return {"flash": "Evidence found, step ticked", "redirect": reverse("ir") + f"?i={t.incident.code}"}


def a_pbsw(r, d):
    i = _inc(d)
    k = d.get("v")
    if k not in C.PB:
        raise Msg("Unknown playbook")
    if i.stage == 5:
        raise Msg("The incident is closed")
    old = C.PB[i.pb]["t"] if i.pb in C.PB else "generic checklist"
    i.tasks.filter(done=False).delete()
    start = (i.tasks.order_by("-order").values_list("order", flat=True).first() or 0) + 1
    i.pb = k
    i.save(update_fields=["pb"])
    E.mk_tasks(i, start=start)
    E.tl(i, "act", f"Playbook switched from {old} to {C.PB[k]['t']}; completed steps kept", r.user.username)
    E.aud(f"{i.code}: playbook switched to {C.PB[k]['t']}", target=i.code)
    return {"flash": f"Playbook: {C.PB[k]['t']}", "redirect": reverse("ir") + f"?i={i.code}"}


def a_inote(r, d):
    i = _inc(d)
    tx = (d.get("inote") or "").strip()
    if not tx:
        raise Msg("Write a note first")
    E.tl(i, "note", tx[:4000], r.user.username)
    E.aud(f"{i.code}: note added ({len(tx)} characters): {tx[:120]}", target=i.code)

def a_itask(r, d):
    i = _inc(d)
    if i.stage == 5:
        return
    t = i.tasks.get(order=int(d["a"]))
    t.done = not t.done
    t.save()
    E.tl(i, "act", f"Task {'completed' if t.done else 'reopened'}: {t.name}", r.user.username)
    E.aud(f"{i.code}: task {'completed' if t.done else 'reopened'}: {t.name}", target=i.code)

def a_iblk(r, d):
    i = _inc(d)
    o = i.iocs[int(d["a"])]
    if o["t"] == "IP":
        ok, m = E.add_bl(o["v"], f"Incident {i.code}")
        if ok:
            E.tl(i, "act", f"IP {o['v']} added to the APSOVIA blocklist by {r.user.username} (firewall not connected yet)", r.user.username)
            E.done_task(i, "Block IOC")
        return local_only(m, "firewall") if ok else m


def a_iblkall(r, d):
    i = _inc(d)
    c = 0
    skipped = []
    for o in i.iocs:
        if o["t"] == "IP" and not E.is_bl(o["v"]):
            ok, _ = E.add_bl(o["v"], f"Incident {i.code}", quiet=True)
            if ok:
                c += 1
            else:
                skipped.append(o["v"])
    E.tl(i, "act", f"{c} IOC IP added to the APSOVIA blocklist by {r.user.username} (firewall not connected yet)"
                   + (f"; protected, not blocked: {', '.join(skipped)}" if skipped else ""), r.user.username)
    E.done_task(i, "Block IOC")
    E.aud(f"{i.code}: block IOC ({c})")
    return local_only(f"{c} IP blocked" + (f" ({len(skipped)} protected IP skipped)" if skipped else ""), "firewall")


def a_iiso(r, d):
    i = _inc(d)
    h = i.assets[int(d["a"])]
    from soc import protect
    if protect.host_protected(h):
        raise Msg(f"{h} is on the protected list and cannot be isolated from APSOVIA")
    e = Host.objects.filter(name=h).update(isolated=True)
    from soc import connectors
    connectors.request("isolate_host", h, r.user.username, incident=i)
    E.tl(i, "act", f"Asset {h} marked isolated in APSOVIA by {r.user.username} (EDR not connected yet: isolate it in the EDR too)", r.user.username)
    E.done_task(i, "Isolate")
    E.aud(f"{i.code}: isolation {h}")
    return local_only(f"{h} marked isolated", "EDR")


def a_iunis(r, d):
    """Release an isolated asset of an incident."""
    from soc import connectors
    i = _inc(d)
    h = i.assets[int(d["a"])]
    if not Host.objects.filter(name=h, isolated=True).update(isolated=False):
        raise Msg(f"{h} is not isolated")
    connectors.request("release_host", h, r.user.username, incident=i)
    E.tl(i, "act", f"Isolation of {h} released by {r.user.username} (EDR not connected yet: release it in the EDR too)",
         r.user.username)
    E.aud(f"{i.code}: isolation of {h} released", target=h)
    return local_only(f"{h} released from isolation", "EDR")


def a_icred(r, d):
    i = _inc(d)
    E.tl(i, "act", f"Recorded by {r.user.username}: related credentials were reset and sessions revoked manually in the "
                   f"directory (APSOVIA has no AD/Entra ID connector yet).", r.user.username)
    E.done_task(i, "Revoke session")
    E.aud(f"{i.code}: manual credential reset recorded", target=i.code)
    return "Manual credential reset recorded (APSOVIA cannot reset passwords in the directory yet)"

def a_ipir(r, d):
    i = _inc(d)
    ls = (d.get("pirl") or "").strip()
    if not ls:
        raise Msg("Enter lessons learned")
    rc = d.get("pirrc") if d.get("pirrc") in C.RC else C.RC[0]
    i.pir = {"rc": rc, "ls": ls[:4000], "t": timezone.now().isoformat()}
    i.save()
    E.tl(i, "note", f"PIR saved. Root cause: {rc}", C.ME)
    E.done_task(i, "Conduct a")
    E.aud(f"{i.code}: PIR saved")


def a_iown(r, d):
    i = _inc(d)
    if d["v"] not in owner_choices():
        raise Msg("Choose an active APSOVIA account (Admin or Analyst) as owner")
    i.owner = d["v"]
    i.save()
    E.tl(i, "act", f"Owner changed to {i.owner}", r.user.username)
    E.aud(f"{i.code} Owner → {i.owner}")


def a_isev(r, d):
    i = _inc(d)
    if d["v"] not in C.SEVN:
        raise Msg("Unknown severity")
    i.sev = d["v"]
    i.save()
    E.tl(i, "sla", f"Severity changed to {i.sev} (SLA recalculated)", C.ME)
    E.aud(f"{i.code} severity → {i.sev}")


# ---- engine / response
def a_sim(r, d):
    if not settings.DEMO_MODE:
        raise Msg("Attack simulation is only available in demo mode")
    m, lv = int(d["m"]), d["lv"]
    if lv not in C.SEVN:
        raise Msg("Unknown level")
    E.launch(m % 10, lv)
    E.aud(f"Simulate {C.ATK[m % 10]['n']} level {lv}")
    return f"Scenario {lv} started: monitor in Security Events and Security Alerts"


def a_rand(r, d):
    if not settings.DEMO_MODE:
        raise Msg("Attack simulation is only available in demo mode")
    m, lv = random.randrange(10), random.choice(C.SEVN)
    E.launch(m, lv)
    return f"Random attack: {C.ATK[m]['n']} ({lv})"


def a_rule(r, d):
    x = DetectionRule.objects.get(idx=int(d["a"]))
    x.enabled = not x.enabled
    x.save()
    E.aud(f"Rule {C.ATK[x.idx]['rid']}" + (" enabled" if x.enabled else " disabled"))


def a_rauto(r, d):
    v = not Setting.get("rauto", True)
    Setting.put("rauto", v)
    E.aud("Auto-execute low risk " + ("active" if v else "disabled"))


def _ra(d):
    return ResponseAction.objects.select_related("alert", "incident").get(code=d["a"])


def _lead(r):
    if not rbac.role_of(r.user)[1]:
        raise Msg("Only the SOC Lead can approve or reject actions")


def a_apv(r, d):
    _lead(r)
    x = _ra(d)
    if x.status == "Awaiting approval":
        E.aud(f"Approval {x.code} by SOC Lead")
        E.exec_act(x, "Approved by SOC Lead")


def a_rej(r, d):
    _lead(r)
    x = _ra(d)
    if x.status == "Awaiting approval":
        x.status = "Rejected"
        x.save()
        E.aud(f"Approval {x.code} rejected")
        if x.incident:
            E.tl(x.incident, "sla", f"Action {x.code} rejected by SOC Lead", "SOC Lead")


def a_exe(r, d):
    x = _ra(d)
    if x.status not in ("Recommended", "Approved"):
        raise Msg(f"{x.code} cannot be executed while it is '{x.status}'")
    if E.exec_act(x, r.user.username) is False:
        return f"{x.code} not executed: its target is on the protected list"
    dev = {"blk": "firewall", "waf": "firewall", "rate": "firewall", "seg": "firewall", "iso": "EDR", "quar": "EDR",
           "cred": "directory (AD/Entra ID)", "sess": "directory (AD/Entra ID)", "mfa": "directory (AD/Entra ID)"}.get(x.key)
    return local_only(f"{x.code} executed", dev) if dev else f"{x.code} executed"


def a_cancel(r, d):
    x = _ra(d)
    x.auto_at = None
    x.save()
    E.aud(f"Auto-execute {x.code} cancelled")


def a_ver(r, d):
    x = _ra(d)
    if x.status == "Executed":
        E.verify(x)


def a_chk(r, d):
    key, on = str(d["a"])[:8], bool(d.get("v"))
    PlaybookCheck.objects.update_or_create(key=key, defaults={"checked": on})
    try:
        ph, it = (int(x) for x in key.split("-"))
        label = f"{C.IR[ph][0]}: {C.IR[ph][it]}"
    except (ValueError, IndexError):
        label = key
    E.aud(f"Playbook step {'checked' if on else 'unchecked'}: {label}", target="playbook")
    return {"norefresh": True}

def a_nread(r, d):
    mark_read(r.user, Alert.objects.filter(code=str(d.get("a", ""))[:16]))
    return {"norefresh": True, "unread": unread_count(r.user)}


def a_nall(r, d):
    mark_read(r.user, Alert.objects.filter(t__gte=timezone.now() - timedelta(days=7)).exclude(reads__user=r.user))
    return {"norefresh": True}


# ---------------------------------------------------------------- APSOVIA account administration (IAM, Admin only)
def _acct(r, d):
    from django.contrib.auth.models import User
    from soc.auth import profile
    u = User.objects.get(pk=int(d["a"]))
    return u, profile(u)


def _other_admins(u):
    from django.contrib.auth.models import User
    return sum(1 for x in User.objects.filter(is_active=True).exclude(pk=u.pk) if rbac.role_of(x)[0] == "Admin")


def a_acct_role(r, d):
    u, p = _acct(r, d)
    role = d.get("v")
    if role not in dict(Profile.ROLES):
        raise Msg("Unknown role")
    if u.pk == r.user.pk and role != "Admin":
        raise Msg("You cannot remove your own Admin role")
    if p.role == "Admin" and role != "Admin" and not _other_admins(u):
        raise Msg("At least one active Admin must remain")
    p.role = role
    p.save(update_fields=["role"])
    E.aud(f"{r.user.username}: role of {u.username} set to {role}", target=u.username)
    return f"{u.username} is now {role}"


def a_acct_lead(r, d):
    u, p = _acct(r, d)
    p.soc_lead = not p.soc_lead
    p.save(update_fields=["soc_lead"])
    E.aud(f"{r.user.username}: SOC Lead {'granted to' if p.soc_lead else 'removed from'} {u.username}", target=u.username)
    return f"SOC Lead {'granted to' if p.soc_lead else 'removed from'} {u.username}"


def a_acct_susp(r, d):
    from soc.auth import end_sessions
    u, p = _acct(r, d)
    if u.pk == r.user.pk:
        raise Msg("You cannot suspend your own account")
    if u.is_active and p.role == "Admin" and not _other_admins(u):
        raise Msg("At least one active Admin must remain")
    u.is_active = not u.is_active
    u.save(update_fields=["is_active"])
    n = 0 if u.is_active else end_sessions(user=u)
    E.aud(f"{r.user.username}: account {u.username} {'re-activated' if u.is_active else f'suspended, {n} session(s) signed out'}", target=u.username)
    return f"{u.username} {'activated' if u.is_active else 'suspended and signed out'}"


def a_acct_mfareset(r, d):
    u, p = _acct(r, d)
    if not p.mfa_enabled:
        raise Msg("MFA is not set up for this account")
    p.mfa_enabled, p.mfa_secret, p.backup_codes, p.mfa_since = False, "", [], None
    p.save()
    E.aud(f"{r.user.username}: MFA reset for {u.username}", target=u.username)
    return f"MFA reset for {u.username}; they will set it up again at next sign-in"


def a_acct_pwreset(r, d):
    import secrets
    from soc.auth import end_sessions
    u, p = _acct(r, d)
    pw = secrets.token_urlsafe(9)
    u.set_password(pw)
    u.save()
    p.must_change_password = True  # the admin knows this password: the user must replace it at next sign-in
    p.save(update_fields=["must_change_password"])
    end_sessions(user=u)
    r.session["new_acct"] = {"u": u.username, "pw": pw, "why": "Password reset"}
    from soc.models import PasswordResetRequest
    PasswordResetRequest.objects.filter(user=u).delete()
    E.aud(f"{r.user.username}: password reset for {u.username}", target=u.username)
    return f"Password reset for {u.username}"


def a_acct_endall(r, d):
    from soc.auth import end_sessions
    u, p = _acct(r, d)
    n = end_sessions(user=u, keep=r.session.session_key)
    E.aud(f"{r.user.username}: signed out {n} session(s) of {u.username}", target=u.username)
    return f"{n} session{'s' if n != 1 else ''} signed out"


def a_acct_end(r, d):
    from soc.auth import end_sessions
    from soc.models import LoginSession
    k = str(d["a"])
    if k == r.session.session_key:
        raise Msg("Use Sign out to end your own current session")
    s = LoginSession.objects.select_related("user").get(session_key=k)
    end_sessions(keys=[k])
    E.aud(f"{r.user.username}: ended session of {s.user.username} ({s.ip})", target=s.user.username)
    return "Session signed out"


def a_acct_del(r, d):
    from soc.auth import end_sessions
    u, p = _acct(r, d)
    if u.pk == r.user.pk:
        raise Msg("You cannot delete your own account")
    if p.role == "Admin" and u.is_active and not _other_admins(u):
        raise Msg("At least one active Admin must remain")
    name = u.username
    end_sessions(user=u)
    u.delete()
    E.aud(f"{r.user.username}: account {name} deleted permanently", target=name)
    return f"Account {name} deleted"


def a_acct_rs_cancel(r, d):
    from soc.auth import cancel_pending_reset
    u, p = _acct(r, d)
    if not cancel_pending_reset(u, f"cancelled by {r.user.username}"):
        raise Msg("No scheduled reset for this account")
    return f"Scheduled reset for {u.username} cancelled"


def a_acct_rs_apply(r, d):
    from soc.auth import apply_pending_reset
    from soc.models import PendingPasswordReset
    u, p = _acct(r, d)
    if not PendingPasswordReset.objects.filter(user=u).update(ready_at=timezone.now()) or not apply_pending_reset(u.username):
        raise Msg("No scheduled reset for this account")
    E.aud(f"{r.user.username}: approved the scheduled password reset of {u.username} early", target=u.username)
    return f"New password for {u.username} is active"


def a_acct_reqdone(r, d):
    from soc.models import PasswordResetRequest
    x = PasswordResetRequest.objects.select_related("user").get(pk=int(d["a"]))
    x.delete()
    E.aud(f"{r.user.username}: dismissed password reset request from {x.user.username}", target=x.user.username)
    return "Request dismissed"


def a_acct_new(r, d):
    import secrets
    from django.contrib.auth.models import User
    name, role = (d.get("nu") or "").strip(), d.get("nr") or "Viewer"
    if not re.fullmatch(r"[\w.@+-]{3,150}", name):
        raise Msg("Username: 3 or more letters, digits or . @ + - _")
    if User.objects.filter(username__iexact=name).exists():
        raise Msg(f"{name} is already taken")
    if role not in dict(Profile.ROLES):
        raise Msg("Unknown role")
    pw = secrets.token_urlsafe(9)
    u = User.objects.create_user(name, password=pw, first_name=name)
    Profile.objects.create(user=u, role=role, must_change_password=True)
    r.session["new_acct"] = {"u": name, "pw": pw, "why": f"New {role} account"}
    E.aud(f"{r.user.username}: created account {name} ({role})", target=name)
    return f"Account {name} created"


def a_prot_save(r, d):
    from soc import protect
    val, errors = protect.parse(d.get("pips"), d.get("phosts"), d.get("paccts"))
    if errors:
        raise Msg("; ".join(errors[:3]))
    Setting.put(protect.KEY, val)
    E.aud(f"Protected list updated: {len(val['ips'])} IP/range, {len(val['hosts'])} host, {len(val['accounts'])} account",
          target="protected list")
    return "Protected list saved"


def a_obs_toggle(r, d):
    from soc import guard
    on = not guard.observing()
    guard.set_observing(on)
    E.aud(f"Observation mode {'ON: automatic actions and device commands paused' if on else 'OFF: automatic actions resume'}",
          target="automation")
    return {"flash": "Observation mode on: nothing runs automatically" if on else "Observation mode off: automatic actions resume",
            "sim_on": on}


def a_breaker_reset(r, d):
    from soc import guard
    done = guard.reset(str(d.get("a", "all")), r.user.username)
    if not done:
        raise Msg("No circuit breaker is tripped")
    return f"Circuit breaker reset: automatic {', '.join(guard.LABEL[g] for g in done)} resume"


def a_sim_toggle(r, d):
    if not settings.DEMO_MODE:
        raise Msg("The simulator is not available: DEMO_MODE is off")
    on = not Setting.get("sim_on", True)
    Setting.put("sim_on", on)
    E.aud(f"Demo traffic simulator {'started' if on else 'stopped'}", target="simulator")
    return {"flash": f"Simulator {'on: simulated traffic starts within a second' if on else 'off: no new simulated traffic'}",
            "norefresh": True, "sim_on": on}


# ====================================================================== asset inventory
def assets(request):
    from django.core.paginator import Paginator
    from django.db.models import Max

    from soc.models import Asset
    n = timezone.now()
    q, fk, fc = request.GET.get("q", "").strip(), request.GET.get("fk", ""), request.GET.get("fc", "")
    qs = Asset.objects.all()
    if q:
        qs = qs.filter(Q(name__icontains=q) | Q(owner__icontains=q) | Q(location__icontains=q) | Q(os__icontains=q)
                       | Q(notes__icontains=q) | Q(ips__icontains=q))
    if fk in dict(Asset.KINDS):
        qs = qs.filter(kind=fk)
    if fc in dict(Asset.CRIT):
        qs = qs.filter(criticality=fc)
    pg = _paged(request, qs)
    items = list(pg)
    names = [a.name for a in items]
    ips = [i for a in items for i in a.ips]
    seen = dict(SecurityEvent.objects.filter(host__in=names).order_by().values_list("host").annotate(m=Max("t")))
    for col in ("ip", "dst_ip"):
        for ip, t in SecurityEvent.objects.filter(**{col + "__in": ips}).order_by().values_list(col).annotate(m=Max("t")):
            seen[ip] = max(seen.get(ip, t), t)
    iso = set(Host.objects.filter(isolated=True).values_list("name", flat=True))
    for a in items:
        ts = [seen[k] for k in [a.name] + a.ips if k in seen]
        a.last = max(ts) if ts else None
        a.silent = not a.last or a.last < n - timedelta(hours=24)
        a.iso = a.name in iso
    allq = Asset.objects.all()
    ea = Asset.objects.filter(pk=_int_param(request, "e")).first() if request.GET.get("e") else None
    return page(request, "assets", items=items, page_obj=pg, q=q, fk=fk, fc=fc, kinds=Asset.KINDS, crits=Asset.CRIT, ea=ea,
                total=allq.count(), crit_n=allq.filter(criticality="critical").count(), prot_n=allq.filter(protected=True).count(),
                iso_n=len(iso & set(allq.values_list("name", flat=True))),
                imp=request.session.pop("asset_import", None), can_edit=not rbac.can_action(request.user, "asset_save"))


def assets_import(request):
    from soc import assets as AS
    if request.method != "POST":
        return redirect("assets")
    why = rbac.can_action(request.user, "asset_save")
    if why:
        return HttpResponse(why, status=403)
    f = request.FILES.get("f")
    if not f:
        request.session["asset_import"] = {"err": "Choose a CSV file first."}
    elif f.size > 2_000_000:
        request.session["asset_import"] = {"err": "The file is larger than 2 MB: split it into smaller files."}
    else:
        c, u, problems = AS.import_csv(f.read())
        request.session["asset_import"] = {"c": c, "u": u, "p": problems[:50], "more": max(0, len(problems) - 50), "file": f.name[:80]}
        E.aud(f"Asset import from {f.name[:80]}: {c} added, {u} updated, {len(problems)} row(s) rejected", target="assets")
    return redirect("assets")


def assets_csv(request):
    from soc import assets as AS
    from soc.models import Asset
    if request.GET.get("template"):
        import csv
        import io
        buf = io.StringIO()
        csv.writer(buf).writerows(AS.TEMPLATE_ROWS)
        body, name = buf.getvalue(), "apsovia-assets-template.csv"
    else:
        body, name = AS.export_csv(Asset.objects.all()), f"apsovia-assets-{timezone.localtime():%Y%m%d}.csv"
        E.aud("Asset inventory exported", target="assets")
    r = HttpResponse("﻿" + body, content_type="text/csv; charset=utf-8")
    r["Content-Disposition"] = f'attachment; filename="{name}"'
    return r


def a_asset_save(r, d):
    from soc import assets as AS
    fields, errors = AS.clean({k: d.get(k, "") for k in ("name", "ips", "kind", "os", "owner", "location", "criticality", "notes")}
                              | {"protected": d.get("protected") in ("1", "true", "on", True)})
    if errors:
        raise Msg("; ".join(errors[:3]))
    aid = _int_param_value(d.get("id"))
    from soc.models import Asset
    if Asset.objects.filter(name__iexact=fields["name"]).exclude(pk=aid or 0).exists() and aid:
        raise Msg(f"Another asset is already called {fields['name']}")
    a, created = AS.save(fields, aid)
    E.aud(f"Asset {'added' if created else 'updated'}: {a.name} ({a.get_kind_display()}, {a.get_criticality_display()}"
          + (", protected" if a.protected else "") + (f", {', '.join(a.ips)}" if a.ips else "") + ")", target=a.name)
    return {"flash": f"{a.name} {'added' if created else 'saved'}", "redirect": reverse("assets")}


def a_asset_del(r, d):
    from soc import assets as AS
    from soc.models import Asset
    a = Asset.objects.get(pk=int(d["a"]))
    AS.delete(a)
    E.aud(f"Asset deleted: {a.name}", target=a.name)
    return f"{a.name} deleted"


def a_asset_prot(r, d):
    from soc import assets as AS
    from soc.models import Asset
    a = Asset.objects.get(pk=int(d["a"]))
    fields = {k: getattr(a, k) for k in ("name", "ips", "kind", "os", "owner", "location", "criticality", "notes")}
    fields["protected"] = not a.protected
    AS.save(fields, a.pk)
    E.aud(f"Asset {a.name} {'added to' if fields['protected'] else 'removed from'} the protected list", target=a.name)
    return f"{a.name}: " + ("protected (never blocked, isolated or disabled)" if fields["protected"] else "no longer protected")


def _int_param_value(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


# ====================================================================== log sources
def sources(request):
    from soc.models import IngestSource
    n = timezone.now()
    items = list(IngestSource.objects.all())
    for s_ in items:
        s_.live = bool(s_.enabled and s_.last_seen and s_.last_seen >= n - timedelta(minutes=15))
        s_.rate = round((s_.parsed + s_.unmapped) / s_.received * 100) if s_.received else None
    host = request.get_host().split(":")[0]
    return page(request, "sources", items=items, parsers=IngestSource.PARSERS, new_tok=request.session.pop("new_src_token", None),
                ingest_url=request.build_absolute_uri(reverse("ingest")), syslog_host=host,
                can_edit=not rbac.can_action(request.user, "src_add"))


def _src(d):
    from soc.models import IngestSource
    return IngestSource.objects.get(pk=int(d["a"]))


def a_src_add(r, d):
    import ipaddress as ipa

    from soc.ingest import new_token, token_hash
    from soc.models import IngestSource
    name, parser = (d.get("sname") or "").strip(), d.get("sparser") or "auto"
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{1,63}", name):
        raise Msg("Name: 2-64 letters, digits, dot, dash or underscore, e.g. fw-hq")
    if IngestSource.objects.filter(name__iexact=name).exists():
        raise Msg(f"{name} already exists")
    if parser not in dict(IngestSource.PARSERS):
        raise Msg("Unknown log format")
    ips = []
    for part in re.split(r"[,\s;]+", d.get("sips") or ""):
        if part:
            try:
                ips.append(str(ipa.ip_address(part)))
            except ValueError:
                raise Msg(f"'{part[:40]}' is not an IP address")
    t = new_token()
    s_ = IngestSource.objects.create(name=name, parser=parser, allowed_ips=ips, token_hash=token_hash(t), token_hint=t[-6:])
    r.session["new_src_token"] = {"name": s_.name, "token": t}
    E.aud(f"Log source {name} added ({s_.get_parser_display()}; senders {', '.join(ips) or 'token only'})", target=name)
    return {"flash": f"{name} added: copy its token now", "redirect": reverse("sources")}


def a_src_toggle(r, d):
    s_ = _src(d)
    s_.enabled = not s_.enabled
    s_.save(update_fields=["enabled"])
    E.aud(f"Log source {s_.name} {'enabled' if s_.enabled else 'disabled'}", target=s_.name)
    return f"{s_.name} {'enabled' if s_.enabled else 'disabled: its logs are refused'}"


def a_src_token(r, d):
    from soc.ingest import new_token, token_hash
    s_ = _src(d)
    t = new_token()
    s_.token_hash, s_.token_hint = token_hash(t), t[-6:]
    s_.save(update_fields=["token_hash", "token_hint"])
    r.session["new_src_token"] = {"name": s_.name, "token": t}
    E.aud(f"Log source {s_.name}: new token issued (…{s_.token_hint}); the previous one no longer works", target=s_.name)
    return {"flash": "New token issued: copy it now", "redirect": reverse("sources")}


def a_src_del(r, d):
    s_ = _src(d)
    name = s_.name
    s_.delete()
    E.aud(f"Log source {name} deleted (its events are kept)", target=name)
    return f"{name} deleted; its events are kept"


ACTIONS = {k[2:]: v for k, v in globals().items() if k.startswith("a_") and callable(v)}
