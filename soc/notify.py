"""Critical security email notifications, built only from real (ingested) detections.

Flow (all inside the background engine, manage.py run_engine):

  real log event (origin="ingested")
    -> detection rule fires an alert           (alert.origin = "ingested" only if ALL evidence is ingested)
    -> engine creates / raises an incident to Critical
    -> critical_incident(incident, alert)       (queues one NotificationLog row; dedup_key is unique)
    -> deliver_due()                            (engine delivery thread, checked every second)

Never triggered by: simulated or demo data, incidents created by an analyst, or a
severity an analyst changed by hand. High / Medium / Low / Informational never email.

Timing: the engine checks for new events once a second, and the delivery thread
checks for queued emails once a second, so an email normally leaves within about
1–2 seconds of the triggering event arriving. Delivery after that depends on the
SMTP server.
"""
import logging
from datetime import timedelta

from django.conf import settings
from django.core.mail import EmailMultiAlternatives, get_connection
from django.db import transaction
from django.utils import timezone
from django.utils.html import escape

from soc import catalog as C
from soc.models import Alert, NotificationLog, ResponseAction, SecurityEvent

log = logging.getLogger("soc.notify")
RETRY_MINUTES = [1, 5, 15, 60]  # after attempt 1, 2, 3, 4; attempt 5 failing is final


def recipients():
    return [x.strip() for x in settings.NOTIFY_CRITICAL_EMAILS.split(",") if x.strip()]


def evidence_origin(ev_codes):
    """'ingested' only if every evidence event exists and came from a real log source."""
    codes = set(ev_codes or [])
    if not codes:
        return "simulated"
    rows = SecurityEvent.objects.filter(code__in=codes)
    if rows.count() != len(codes) or rows.exclude(origin="ingested").exists():
        return "simulated"
    return "ingested"


# ------------------------------------------------------------------ queueing (called by the engine)
def critical_incident(incident, alert):
    """Queue the Critical email for this incident, once. Returns the NotificationLog or None."""
    if incident is None or alert is None or incident.sev != "Critical":
        return None
    if incident.origin != "ingested" or alert.origin != "ingested":
        return None  # simulated / demo data never notifies
    to = recipients()
    key = f"email:critical:{incident.code}"
    subject, text, html = compose(incident, alert)
    n, created = NotificationLog.objects.get_or_create(
        dedup_key=key,
        defaults=dict(channel="email", kind="critical_incident", incident=incident, alert=alert, recipients=to,
                      subject=subject, body=text, status="pending" if to else "failed",
                      errors=[] if to else [[timezone.now().isoformat(), "No recipients: NOTIFY_CRITICAL_EMAILS is empty"]]))
    if created:
        n._html = html
        log.info("Queued critical email for %s", incident.code)
    return n if created else None


# ------------------------------------------------------------------ content (from PostgreSQL)
def _local(t):
    return timezone.localtime(t).strftime("%Y-%m-%d %H:%M:%S %Z") if t else "—"


def incident_facts(incident, alert):
    ev = list(SecurityEvent.objects.filter(code__in=alert.ev_ids or []).order_by("t"))
    rule = C.ATK[alert.method] if alert.method is not None else None
    src = sorted({e.ip for e in ev if e.ip} | ({alert.ip} if alert.ip else set()))
    dst = sorted({e.dst_ip for e in ev if e.dst_ip})
    actions = list(ResponseAction.objects.filter(alert=alert).order_by("id"))
    rec = [f"{x.title} → {x.target} (risk {x.risk}, status {x.status})" for x in actions]
    if rule:
        rec += [r[1] for r in rule.get("rs", []) if r[1] not in " ".join(rec)]
    return {
        "Incident ID": incident.code,
        "Attack Type": alert.title,
        "Source IP": ", ".join(src) or "Not provided by the log source",
        "Destination IP": ", ".join(dst) or "Not provided by the log source",
        "Detection Time": _local(alert.t),
        "First Evidence": _local(alert.t_event),
        "Detection Rule": f"{alert.rule} {rule['n'] if rule else ''}".strip(),
        "Affected Asset": ", ".join(incident.assets or [alert.asset]),
        "Threat Description": f"{alert.crit}. MITRE ATT&CK: {alert.tactic} / {alert.technique}.",
        "Evidence": f"{len(ev)} event(s): " + ", ".join(e.code for e in ev[:10]) + (" …" if len(ev) > 10 else ""),
        "_actions": rec or ["See the incident in APSOVIA"],
    }


def compose(incident, alert):
    f = incident_facts(incident, alert)
    subject = f"[APSOVIA] CRITICAL SECURITY ALERT — {f['Attack Type']}"[:255]
    link = f"{settings.APSOVIA_BASE_URL.rstrip('/')}/cases/?i={incident.code}#idet"
    rows = [(k, v) for k, v in f.items() if not k.startswith("_")]
    text = ("APSOVIA detected a CRITICAL security incident from real log data.\n\n"
            + "\n".join(f"{k}: {v}" for k, v in rows)
            + "\n\nRecommended Actions:\n" + "\n".join(f"  - {a}" for a in f["_actions"])
            + f"\n\nOpen the incident: {link}\n\nThis message was generated by the APSOVIA detection engine. Do not reply.")
    html = ('<div style="font-family:Arial,sans-serif;max-width:640px">'
            '<div style="background:#C62828;color:#fff;padding:14px 18px;border-radius:8px 8px 0 0;font-weight:bold">'
            'CRITICAL SECURITY ALERT</div><table style="border-collapse:collapse;width:100%;border:1px solid #ddd">'
            + "".join(f'<tr><td style="padding:8px;border:1px solid #ddd;background:#f6f7fb;width:170px"><b>{escape(k)}</b></td>'
                      f'<td style="padding:8px;border:1px solid #ddd">{escape(str(v))}</td></tr>' for k, v in rows)
            + '</table><h3 style="margin:16px 0 6px">Recommended Actions</h3><ul>'
            + "".join(f"<li>{escape(a)}</li>" for a in f["_actions"])
            + f'</ul><p><a href="{escape(link)}">Open the incident in APSOVIA</a></p>'
            '<p style="color:#777;font-size:12px">Generated by the APSOVIA detection engine from real log data. Do not reply.</p></div>')
    return subject, text, html


# ------------------------------------------------------------------ delivery (engine delivery thread)
def _claim_due(limit=10):
    with transaction.atomic():
        rows = list(NotificationLog.objects.select_for_update(skip_locked=True)
                    .filter(status="pending", next_attempt__lte=timezone.now()).order_by("created")[:limit])
        NotificationLog.objects.filter(pk__in=[r.pk for r in rows]).update(status="sending")
    return rows


def deliver(n):
    """Send one notification; record the outcome. Returns True when sent."""
    now = timezone.now()
    n.attempts += 1
    n.last_attempt = now
    try:
        if not settings.EMAIL_HOST:
            raise RuntimeError("SMTP is not configured (EMAIL_HOST is empty in .env)")
        html = getattr(n, "_html", None)
        if html is None and n.incident and n.alert:
            html = compose(n.incident, n.alert)[2] if n.kind == "critical_incident" else None
        conn = get_connection(timeout=settings.EMAIL_TIMEOUT)
        msg = EmailMultiAlternatives(n.subject, n.body, settings.DEFAULT_FROM_EMAIL, n.recipients, connection=conn)
        if html:
            msg.attach_alternative(html, "text/html")
        msg.send(fail_silently=False)
        n.status, n.sent_at = "sent", timezone.now()
        n.save(update_fields=["status", "attempts", "last_attempt", "sent_at"])
        return True
    except Exception as e:  # recorded, retried with backoff, then final failure
        err = f"{type(e).__name__}: {e}"[:500]
        n.errors = (n.errors or []) + [[now.isoformat(), err]]
        if n.attempts <= len(RETRY_MINUTES):
            n.status, n.next_attempt = "pending", now + timedelta(minutes=RETRY_MINUTES[n.attempts - 1])
        else:
            n.status = "failed"
        n.save(update_fields=["status", "attempts", "last_attempt", "next_attempt", "errors"])
        log.warning("Notification %s attempt %s failed: %s", n.dedup_key, n.attempts, err)
        return False


def deliver_due():
    sent = 0
    for n in _claim_due():
        sent += deliver(n)
    return sent


def release_stuck(minutes=5):
    """Rows left in 'sending' by a crashed engine go back to the queue."""
    cut = timezone.now() - timedelta(minutes=minutes)
    return NotificationLog.objects.filter(status="sending", last_attempt__lt=cut).update(status="pending") + \
        NotificationLog.objects.filter(status="sending", last_attempt__isnull=True, created__lt=cut).update(status="pending")
