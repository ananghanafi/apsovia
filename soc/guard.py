"""Safety gate for automatic response actions.

1. Observation mode (Setting "observe"): detection, alerts, incidents and proposals keep working, but
   nothing runs automatically and queued device commands are held. Proposals that would have run are
   marked would_auto=True so the team can judge the engine before trusting it.
2. Circuit breaker: at most AUTO_LIMIT_BLOCK_PER_HOUR automatic blocks and AUTO_LIMIT_ISOLATE_PER_HOUR
   automatic isolations per hour. When a limit is reached that group stops running automatically, further
   proposals wait for SOC Lead approval, the trip is audited and (for real data) emailed. It resets by
   itself one hour after tripping, or a SOC Lead resets it.
Manual actions by people are never blocked by this gate.
"""
from datetime import datetime, timedelta

from django.conf import settings
from django.utils import timezone

from soc.models import ResponseAction, Setting

GROUPS = {"block": ("blk", "waf", "rate"), "isolate": ("iso", "quar", "seg")}
LABEL = {"block": "IP blocks / firewall rules", "isolate": "host isolations"}
WINDOW = timedelta(hours=1)


def limits():
    return {"block": settings.AUTO_LIMIT_BLOCK_PER_HOUR, "isolate": settings.AUTO_LIMIT_ISOLATE_PER_HOUR}


def group_of(key):
    return next((g for g, keys in GROUPS.items() if key in keys), None)


# ------------------------------------------------------------------ observation mode
def observing():
    return bool(Setting.get("observe", False))


def set_observing(on):
    Setting.put("observe", bool(on))


# ------------------------------------------------------------------ circuit breaker
def _state():
    return Setting.get("breaker") or {}


def tripped(group):
    """True while the group's breaker is open; closes by itself one hour after tripping."""
    st = _state().get(group)
    if not st:
        return False
    if timezone.now() - datetime.fromisoformat(st["at"]) >= WINDOW:
        reset(group, "system (automatic after 1 hour)")
        return False
    return True


def auto_count(group, now=None):
    now = now or timezone.now()
    return ResponseAction.objects.filter(key__in=GROUPS[group], executed_by__startswith="Auto",
                                         executed_at__gte=now - WINDOW).count()


def trip(group, x):
    from soc.services.engine import aud
    st = _state()
    if group in st:
        return
    lim = limits()[group]
    st[group] = {"at": timezone.now().isoformat(), "limit": lim, "by_action": x.code}
    Setting.put("breaker", st)
    aud(f"Circuit breaker tripped: {lim} automatic {LABEL[group]} within 1 hour. Automatic {LABEL[group]} paused; "
        f"new proposals need SOC Lead approval.", target=group)
    from soc import notify
    notify.breaker_message(group, LABEL[group], lim, x)


def reset(group, by):
    from soc.services.engine import aud
    st = _state()
    groups = list(st) if group == "all" else [group]
    done = [g for g in groups if st.pop(g, None) is not None]
    if done:
        Setting.put("breaker", st)
        for g in done:
            aud(f"Circuit breaker reset for automatic {LABEL[g]} by {by}", target=g)
    return done


def status():
    st = _state()
    out = []
    for g, lim in limits().items():
        on = tripped(g)
        out.append({"group": g, "label": LABEL[g], "limit": lim, "count": auto_count(g), "tripped": on,
                    "at": datetime.fromisoformat(st[g]["at"]) if on else None})
    return out


# ------------------------------------------------------------------ the gate
def gate(x):
    """Decide what happens to an automatic (low-risk) action: 'run', 'observe' or 'approval'."""
    if observing():
        return "observe"
    g = group_of(x.key)
    if g is None:
        return "run"
    if tripped(g):
        return "approval"
    if auto_count(g) >= limits()[g]:
        trip(g, x)
        return "approval"
    return "run"


def hold(x, outcome):
    """Apply a non-'run' gate outcome to a proposed action and note it on the incident."""
    from soc.services.engine import tl
    if outcome == "observe":
        x.auto_at, x.would_auto = None, True
        x.save(update_fields=["auto_at", "would_auto"])
        msg = f"Response {x.code} would have run automatically; held because observation mode is on"
    else:
        x.auto_at, x.needs_approval, x.status = None, True, "Awaiting approval"
        x.save(update_fields=["auto_at", "needs_approval", "status"])
        msg = f"Response {x.code} needs SOC Lead approval: automatic {LABEL[group_of(x.key)]} are paused (circuit breaker)"
    if x.incident:
        tl(x.incident, "sys", msg)
