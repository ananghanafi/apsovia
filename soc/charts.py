"""Server-side SVG charts: exact ports of the reference artifact's chart
functions (lineChart, stackChart, donut, spark, heat, mapSvg, legend), fed by
PostgreSQL data from the views."""
import math

from django.utils.html import escape
from django.utils.safestring import mark_safe


def _f(v):
    return f"{v:.1f}"


def _n(v):
    """JS-like number to string (no trailing .0)."""
    return str(int(v)) if float(v).is_integer() else str(round(v, 4))


def legend(keys):
    return mark_safe('<div class="lg">' + "".join(f'<span><i style="background:var({k[2]})"></i>{k[1]}</span>' for k in keys) + '</div>')


def line_chart(rows, keys, labels, step, lo=0, hi=None, details=None):
    """details: optional list (one per point) of {"title", "href", "items": [[name, color, value]], "total"}."""
    W, H, L, B, T, R = 640, 230, 34, 24, 10, 10
    n = max(1, len(rows) - 1)
    iw, ih = W - L - R, H - T - B
    if hi is None:
        hi = max([max(r[k[0]] for k in keys) for r in rows] + [0]) + 1
        hi = max(4, math.ceil(hi / 4) * 4) if hi <= 8 else hi  # at least 4 distinct whole-number ticks
    X = lambda i: L + i * iw / n
    Y = lambda v: T + ih - (v - lo) / ((hi - lo) or 1) * ih
    s = f'<svg viewBox="0 0 {W} {H}" width="100%" role="img" aria-label="Trend chart">'
    for g in range(5):
        v = round(lo + (hi - lo) * g / 4)
        y = Y(v)
        s += f'<line x1="{L}" x2="{W - R}" y1="{_n(y)}" y2="{_n(y)}" style="stroke:var(--bd)"/><text x="{L - 6}" y="{_n(y + 4)}" text-anchor="end" font-size="10" style="fill:var(--mu)">{v}</text>'
    for i, l in enumerate(labels):
        if i % step == 0:
            s += f'<text x="{_n(X(i))}" y="{H - 6}" text-anchor="middle" font-size="10" style="fill:var(--mu)">{escape(l)}</text>'
    for ki, k in enumerate(keys):
        pts = " ".join(f"{_f(X(i))},{_f(Y(r[k[0]]))}" for i, r in enumerate(rows))
        if ki == 0:
            s += f'<polygon points="{_n(X(0))},{_n(Y(lo))} {pts} {_n(X(n))},{_n(Y(lo))}" style="fill:var({k[2]});opacity:.13"/>'
        s += (f'<polyline points="{pts}" fill="none" stroke-width="2.4" stroke-linejoin="round" stroke-linecap="round" style="stroke:var({k[2]})"/>'
              f'<circle cx="{_n(X(n))}" cy="{_n(Y(rows[-1][k[0]]))}" r="3.5" style="fill:var({k[2]})"/>')
    if details:
        import json
        k0 = keys[0]
        step_w = iw / n
        for i, r in enumerate(rows):
            d = details[i]
            data = {"i": i, "title": d["title"], "href": d.get("href"), "total": d.get("total", r[k0[0]]),
                    "items": d.get("items") or [[k[1], k[2], r[k[0]]] for k in keys]}
            x0 = max(L, X(i) - step_w / 2)
            w = min(W - R, X(i) + step_w / 2) - x0
            s += (f'<circle class="lpt" cx="{_f(X(i))}" cy="{_f(Y(r[k0[0]]))}" r="3" style="fill:var({k0[2]})"/>'
                  f'<rect class="bh" x="{_f(x0)}" y="{T}" width="{_f(w)}" height="{_f(ih)}" fill="transparent" '
                  f'tabindex="0" role="button" aria-label="{escape(d["title"])}: {data["total"]}. Show details" '
                  f'data-i="{i}" data-bar="{escape(json.dumps(data))}"/>')
    return mark_safe(s + '</svg>')


def stack_chart(rows, keys, labels, step, line=False, details=None):
    """details: optional list (one per bar) of {"title": str, "href": str}; makes bars clickable."""
    W, H, L, B, T, R = 640, 230, 34, 24, 10, 8
    n = max(1, len(rows))
    iw, ih = W - L - R, H - T - B
    bw = iw / n
    tot = [sum(r[k[0]] for k in keys) for r in rows]
    mx = math.ceil((max(tot + [1])) * 1.1 / 4) * 4 or 4
    Y = lambda v: T + ih - v / mx * ih
    s = f'<svg viewBox="0 0 {W} {H}" width="100%" role="img" aria-label="Bar chart">'
    for g in range(5):
        v = round(mx * g / 4)
        y = Y(v)
        s += f'<line x1="{L}" x2="{W - R}" y1="{_n(y)}" y2="{_n(y)}" style="stroke:var(--bd)"/><text x="{L - 6}" y="{_n(y + 4)}" text-anchor="end" font-size="10" style="fill:var(--mu)">{v}</text>'
    for i, r in enumerate(rows):
        base, x = 0, L + i * bw + bw * .12
        for k in keys:
            h = r[k[0]] / mx * ih
            s += f'<rect x="{_f(x)}" y="{_f(Y(base + r[k[0]]))}" width="{_f(bw * .76)}" height="{_f(h)}" style="fill:var({k[2]})"><title>{escape(labels[i])} · {k[1]}: {r[k[0]]}</title></rect>'
            base += r[k[0]]
        if i % step == 0:
            s += f'<text x="{_n(x + bw * .38)}" y="{H - 6}" text-anchor="middle" font-size="10" style="fill:var(--mu)">{escape(labels[i])}</text>'
    trend = []
    if line:
        pts = []
        for i in range(len(tot)):
            a = tot[max(0, i - 5):i + 1]
            trend.append(round(sum(a) / len(a), 1))
            pts.append(f"{_f(L + i * bw + bw / 2)},{_f(Y(sum(a) / len(a)))}")
        s += f'<polyline points="{" ".join(pts)}" fill="none" stroke-width="2.2" stroke-linejoin="round" style="stroke:var(--ok)"/>'
    if details:
        import json
        for i, r in enumerate(rows):
            d = details[i]
            data = {"i": i, "title": d["title"], "href": d.get("href"), "total": tot[i],
                    "items": [[k[1], k[2], r[k[0]]] for k in keys]}
            if trend:
                data["trend"] = trend[i]
            s += (f'<rect class="bh" x="{_f(L + i * bw)}" y="{T}" width="{_f(bw)}" height="{_f(ih)}" fill="transparent" '
                  f'tabindex="0" role="button" aria-label="{escape(d["title"])}: {tot[i]} attacks. Show details" '
                  f'data-i="{i}" data-bar="{escape(json.dumps(data))}"/>')
    return mark_safe(s + '</svg>')


def donut(parts, ctr, sub):
    Cc, off = 2 * math.pi * 54, 0
    s = '<svg viewBox="0 0 140 140" role="img" aria-label="Donut chart">'
    if not any(p[1] for p in parts):  # no data: keep the ring visible instead of an empty space
        s += '<circle cx="70" cy="70" r="54" fill="none" stroke-width="16" style="stroke:var(--bd)"/>'
    for p in parts:
        ln = p[1] / 100 * Cc
        c = (f'<circle cx="70" cy="70" r="54" fill="none" stroke-width="16" style="stroke:var({p[2]})" '
             f'stroke-dasharray="{_f(ln)} {_f(Cc - ln)}" stroke-dashoffset="{_f(-off)}" transform="rotate(-90 70 70)"/>')
        href = p[3] if len(p) > 3 else None
        s += f'<a href="{escape(href)}" tabindex="-1" aria-hidden="true">{c}</a>' if href else c
        off += ln
    s += (f'<text x="70" y="70" text-anchor="middle" font-size="22" font-weight="600" style="fill:var(--tx)">{ctr}</text>'
          f'<text x="70" y="88" text-anchor="middle" font-size="10" style="fill:var(--mu)">{sub}</text></svg>')
    return s


def dn(parts, ctr, sub):
    """parts: [name, pct, color] or [name, pct, color, href, count] (linked legend + segments)."""
    rows = []
    for p in parts:
        inner = f'<i style="background:var({p[2]})"></i>{p[0]}'
        if len(p) > 4:
            inner += f'<span class="lgc">{p[4]}</span>'
        inner += f'<b>{p[1]}%</b>'
        if len(p) > 3 and p[3]:
            rows.append(f'<a class="lgi lgl" href="{escape(p[3])}">{inner}<span class="lga" aria-hidden="true">›</span></a>')
        else:
            rows.append(f'<div class="lgi">{inner}</div>')
    return mark_safe('<div class="dn">' + donut(parts, ctr, sub) + '<div style="flex:1;min-width:120px">' + "".join(rows) + '</div></div>')


def spark(a, c):
    W, H = 120, 36
    mx, mn = max(a), min(a)
    p = " ".join(f"{_f(i * W / (len(a) - 1))},{_f(H - 3 - (v - mn) / ((mx - mn) or 1) * (H - 6))}" for i, v in enumerate(a))
    return mark_safe(f'<svg viewBox="0 0 {W} {H}" height="36" preserveAspectRatio="none" aria-hidden="true"><polygon points="0,{H} {p} {W},{H}" style="fill:var({c});opacity:.14"/>'
                     f'<polyline points="{p}" fill="none" stroke-width="2" vector-effect="non-scaling-stroke" style="stroke:var({c})"/></svg>')


def heat(p):
    s = '<div class="ht">'
    for i in range(24):
        on = i < round(p / 40 * 24)
        op = f"{.55 + .45 * ((i * 7) % 5) / 4:.2f}" if on else ".1"
        s += f'<i style="background:hsl({round(i / 23 * 120)} 62% 48%);opacity:{op}"></i>'
    return mark_safe(s + '</div>')


LAND = "0:22-26,38-45;1:8-16,21-27,37-50;2:4-18,21-27,29-31,34-52;3:3-19,22-26,28-32,33-53;4:4-20,22-24,28-31,33-54;5:5-20,29-31,32-40,42-54;6:6-20,29-38,39-52,55-56;7:7-19,28-38,39-50,54-56;8:8-18,28-38,38-47,48-50,54-56;9:9-16,27-39,40-46,47-51;10:10-16,26-40,41-45,47-50;11:11-15,26-40,42-43,44-46,48-52;12:14-17,19-23,27-40,44-46,49-53;13:18-24,28-40,45-46,49-56;14:18-25,29-40,48-53,54-57;15:18-25,30-40,49-53;16:19-25,30-39;17:19-24,30-38,50-55;18:19-23,31-37,49-55;19:19-22,31-36,38-39,49-55;20:19-22,32-36,50-55;21:19-21,33-35,51-54;22:19-21;23:19-20;24:19-20"


def _dots():
    s = ""
    for r in LAND.split(";"):
        row, gs = r.split(":")
        y = int(row) * 10 + 5
        for g in gs.split(","):
            a, b = map(int, g.split("-"))
            for c in range(a, b + 1):
                s += f'<circle cx="{c * 10 + 5}" cy="{y}" r="2.2"/>'
    return s


DOTS = _dots()
# approximate dot-grid positions (col,row) for attacker countries
CC_POS = {"RU": (40, 4), "US": (13, 7), "CN": (47, 8), "BR": (22, 16), "IN": (43, 11), "DE": (32, 5),
          "VN": (48, 11), "IR": (39, 9), "XX": (30, 12)}


def map_svg(sources):
    tx, ty = 495, 155
    s = f'<svg viewBox="0 0 600 260" width="100%" role="img" aria-label="Live attack map"><g style="fill:var(--mu);opacity:.32">{DOTS}</g>'
    for i, src in enumerate(sources):
        (cx, cy), info = src if isinstance(src[0], tuple) else (src, None)
        x, y = cx * 10 + 5, cy * 10 + 5
        d = math.hypot(tx - x, ty - y)
        s += (f'<path class="arc" d="M{x} {y} Q{_n((x + tx) / 2)} {_n((y + ty) / 2 - d * .3)} {tx} {ty}" fill="none" stroke-width="1.5" style="stroke:var(--crit);animation-delay:-{_n(i * .3)}s"/>'
              f'<circle class="pl" cx="{x}" cy="{y}" r="3" style="fill:var(--crit)"/>')
        if info:
            tip = f'{info["name"]}: {info["c"]:,} events ({info["p"]}%) in the last 7 days'
            dot = (f'<circle cx="{x}" cy="{y}" r="11" fill="transparent" class="mhit"><title>{escape(tip)}</title></circle>'
                   f'<text x="{x}" y="{y - 13}" text-anchor="middle" font-size="9" font-weight="600" class="mlab" style="fill:var(--tx)">{escape(info["cc"])}</text>')
            s += f'<a href="{escape(info["href"])}" aria-label="{escape(tip)}. Open events">{dot}</a>' if info.get("href") else dot
    if not sources:
        s += ('<text x="300" y="235" text-anchor="middle" font-size="12" style="fill:var(--mu)">'
              'No attacks from outside Indonesia in the last 7 days</text>')
    return mark_safe(s + f'<circle cx="{tx}" cy="{ty}" r="5.5" style="fill:var(--color-accent)"/><text x="{tx - 62}" y="{ty + 20}" font-size="11" font-weight="600" style="fill:var(--tx)">Data Center</text></svg>')
