"""Reusable UI primitives (ports of sevTag, ab, ic, sw, tkHtml, ago, hh)."""
from django import template
from django.utils import timezone
from django.utils.html import escape, format_html
from django.utils.safestring import mark_safe

from soc import catalog as C

register = template.Library()


@register.simple_tag
def ic(name, size=20):
    return mark_safe(f'<svg viewBox="0 0 24 24" width="{size}" height="{size}" fill="none" stroke="currentColor" stroke-width="1.8" '
                     f'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{C.ICONS.get(name, "")}</svg>')


@register.filter
def sev(s):
    return format_html('<span class="sev {}">{}</span>', s, s)


@register.filter
def svl(s):
    if s == "info":
        return mark_safe('<span class="note">info</span>')
    return sev({"low": "Low", "med": "Medium", "high": "High"}.get(s, s))


@register.filter
def ab(c):
    return format_html('<span class="ab {}">{}</span>', c, c)


@register.simple_tag
def sw(on, act, a, disabled=False):
    return format_html('<button class="sw{}" data-act="{}" data-a="{}" aria-pressed="{}"{}></button>',
                       " on" if on else "", act, a, "true" if on else "false", mark_safe(" disabled") if disabled else "")


@register.filter
def hh(d):
    if not d:
        return "—"
    return timezone.localtime(d).strftime("%H:%M:%S")


@register.filter
def num(v):
    try:
        return f"{int(v):,}"
    except (TypeError, ValueError):
        return v


@register.filter
def ago(t):
    s = max(0, int((timezone.now() - t).total_seconds()))
    return f"{s} s ago" if s < 60 else f"{s // 60} min ago" if s < 3600 else f"{s // 3600} hours ago"


@register.filter
def ago_short(t):
    m = max(0, round((timezone.now() - t).total_seconds() / 60))
    return "just now" if m < 1 else f"{m} min ago" if m < 60 else f"{m // 60} hours ago"


@register.filter
def ms(t):
    return int(t.timestamp() * 1000) if t else 0


@register.filter
def first_word(s):
    return s.split(" ")[0] if s else ""


@register.filter
def rest_words(s):
    return " ".join(s.split(" ")[1:])


@register.filter
def two_words(s):
    return " ".join(s.split(" ")[:2])


@register.filter
def get(d, k):
    try:
        return d[k]
    except (KeyError, IndexError, TypeError):
        return ""


def _tk(ms_left):
    s = int(abs(ms_left) // 1000)
    h, m, s = s // 3600, s % 3600 // 60, s % 60
    return (f"{h}:" if h else "") + f"{m:02d}:{s:02d}"


@register.simple_tag
def tk(kind, due, tot=None):
    """Live countdown/elapsed timer; updated each second by app.js."""
    n = timezone.now()
    due_ms = int(due.timestamp() * 1000)
    tot_ms = int(tot.total_seconds() * 1000) if tot else 0
    if kind == "el":
        return mark_safe(f'<b class="tk " data-k="el" data-due="{due_ms}" data-tot="0">{_tk((n - due).total_seconds() * 1000)}</b>')
    r = (due - n).total_seconds() * 1000
    c = "st-gap" if r < 0 else "st-par" if r < tot_ms * .25 else "st-ok"
    return mark_safe(f'<b class="tk {c}" data-k="{kind}" data-due="{due_ms}" data-tot="{tot_ms}">{"Missed " if r < 0 else ""}{_tk(r)}</b>')


@register.inclusion_tag("soc/components/chip.html")
def chip(icon, value, label, color, extra=""):
    return {"icon": icon, "value": value, "label": label, "color": color, "extra": extra}


@register.inclusion_tag("soc/components/mini.html")
def mini(label, value):
    return {"label": label, "value": value}


@register.simple_tag
def opt_selected(a, b):
    return mark_safe(" selected") if str(a) == str(b) else ""


@register.filter
def page_range(pg):
    """Elided page numbers for the pager: 1 2 3 … 9 (None marks a gap)."""
    return [None if x == pg.paginator.ELLIPSIS else x
            for x in pg.paginator.get_elided_page_range(pg.number, on_each_side=1, on_ends=1)]


@register.filter
def dur(td):
    """timedelta -> '2h 05m' / '12m' / '3d 4h' (playbook SLA countdowns)."""
    if td is None:
        return ""
    m = int(td.total_seconds() // 60)
    if m >= 1440:
        return f"{m // 1440}d {m % 1440 // 60}h"
    return f"{m // 60}h {m % 60:02d}m" if m >= 60 else f"{m}m"


@register.filter
def mins(m):
    """SLA minutes -> '15 min' / '4 h' / '5 days'."""
    m = int(m or 0)
    return f"{m // 1440} days" if m >= 1440 else f"{m // 60} h" if m >= 60 else f"{m} min"
