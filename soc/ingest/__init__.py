"""Log ingestion: real device logs -> SecurityEvent (origin "ingested").

Entry points (all call ingest()):
  * HTTP   POST /api/ingest/ with "Authorization: Bearer <token>"   (agents: Wazuh, Winlogbeat, Fluent Bit, scripts)
  * syslog manage.py run_syslog                                       (firewalls and network devices, UDP/TCP)
  * file   manage.py ingest_file <path> --source <name>               (sample logs, back-fill)
Sources are managed with manage.py ingest_source.
"""
import hashlib
import json
from datetime import timedelta

from django.db import transaction
from django.db.models import F
from django.utils import timezone

from soc.ingest.parsers import parse

MAX_PAST = timedelta(hours=24)     # older timestamps are distrusted (wrong device clock / replayed archive)
MAX_FUTURE = timedelta(minutes=5)  # a device clock running ahead


def _raw_text(raw):
    if isinstance(raw, (bytes, bytearray)):
        return raw.decode("utf-8", "replace")
    return raw if isinstance(raw, str) else json.dumps(raw, sort_keys=True, default=str)


def ingest(records, source, now=None):
    """Parse and store a batch of raw records from one IngestSource. Returns counters for the batch."""
    from soc.models import Counter, IngestSource, SecurityEvent
    from soc.services import engine as E

    now = now or timezone.now()
    out = {"received": 0, "stored": 0, "parsed": 0, "unmapped": 0, "failed": 0, "duplicates": 0}
    rows, hashes, error = [], set(), ""
    from django.db.models import Q
    bl = set(E.BlockedIP.objects.filter(Q(expires_at__isnull=True) | Q(expires_at__gt=now)).values_list("ip", flat=True))
    for raw in records:
        out["received"] += 1
        text = _raw_text(raw)
        try:
            r = parse(raw, source.parser)
        except Exception as e:  # a parser bug must never stop the batch
            r, error = None, f"{type(e).__name__}: {e}"[:300]
        if not r:
            out["failed"] += 1
            error = error or f"Unreadable record: {text[:120]}"
            continue
        h = hashlib.sha256(f"{source.pk}|{text}".encode()).hexdigest()
        if h in hashes:
            out["duplicates"] += 1
            continue
        hashes.add(h)
        t = r["t"]
        fl = dict(r["fl"] or {})
        if t is None or t < now - MAX_PAST or t > now + MAX_FUTURE:
            if t is not None:
                fl["device_time"] = t.isoformat()  # keep what the device said, use the arrival time instead
            t = now
        if r["msg"]:
            fl["raw"] = r["msg"]
        e = E.build_event(r["ev"], t, ip=r["ip"], user=r["user"][:64], host=r["host"][:64], cc=(r["cc"] or "XX")[:4],
                          port=r["port"], n=r["n"], x=r["x"], fl=fl, msg=r["msg"], dst_ip=r["dst_ip"], origin="ingested")
        if r["ev"] == "log":
            e.src = source.name[:32]
        e.source, e.ext_hash = source, h
        rows.append((e, r["ev"]))
    if hashes:
        seen = set(SecurityEvent.objects.filter(ext_hash__in=hashes).values_list("ext_hash", flat=True))
        if seen:
            out["duplicates"] += sum(1 for e, _ in rows if e.ext_hash in seen)
            rows = [(e, ev) for e, ev in rows if e.ext_hash not in seen]
    with transaction.atomic():
        objs = [E.finalize(e, bl) for e, _ in rows]
        SecurityEvent.objects.bulk_create(objs, ignore_conflicts=True)
        if objs:
            Counter.add("evn", len(objs))
        out["stored"] = len(objs)
        out["unmapped"] = sum(1 for _, ev in rows if ev == "log")
        out["parsed"] = out["stored"] - out["unmapped"]
        upd = dict(received=F("received") + out["received"], parsed=F("parsed") + out["parsed"],
                   unmapped=F("unmapped") + out["unmapped"], failed=F("failed") + out["failed"],
                   duplicates=F("duplicates") + out["duplicates"], last_seen=now)
        if error:
            upd["last_error"] = error
        IngestSource.objects.filter(pk=source.pk).update(**upd)
    return out


def new_token():
    import secrets
    return "apsv_" + secrets.token_urlsafe(32)


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def source_for_token(token):
    import hmac

    from soc.models import IngestSource
    if not token or not token.startswith("apsv_"):
        return None
    h = token_hash(token)
    for s in IngestSource.objects.filter(enabled=True).exclude(token_hash=""):
        if hmac.compare_digest(s.token_hash, h):
            return s
    return None


def source_for_ip(ip):
    from soc.models import IngestSource
    for s in IngestSource.objects.filter(enabled=True):
        if ip in (s.allowed_ips or []):
            return s
    return None
