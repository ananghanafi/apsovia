"""Sample-log templates (docs/samples): {ISO:-30}, {MS:-30}, {NS:-30} = 30 seconds before now, in ISO 8601,
epoch milliseconds or epoch nanoseconds. Rendering keeps the order and spacing of the events, so a replay looks
like an attack happening right now."""
import re
from datetime import timedelta

from django.utils import timezone

TPL = re.compile(r"\{(ISO|MS|NS):(-?\d+)\}")


def render(text, now=None):
    now = now or timezone.now()

    def one(m):
        t = now + timedelta(seconds=int(m.group(2)))
        return {"ISO": t.isoformat(), "MS": str(int(t.timestamp() * 1000)), "NS": str(int(t.timestamp() * 1e9))}[m.group(1)]
    return TPL.sub(one, text)
