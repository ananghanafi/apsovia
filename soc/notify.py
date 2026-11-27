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


# ------------------------------------------------------------------ escalation / management update (manual, by an analyst)
def incident_message(incident, kind, actor):
    """Queue an escalation or management-update email for this incident.

    Returns (NotificationLog, "") or (None, reason). Only incidents built from real (ingested) data are
    emailed, so demo incidents never reach a real mailbox."""
    to = [x.strip() for x in settings.NOTIFY_ESCALATION_EMAILS.split(",") if x.strip()]
    if not to:
        return None, "NOTIFY_ESCALATION_EMAILS is empty"
    if incident.origin != "ingested":
        return None, "incident built from simulated/demo data"
    from soc import catalog as Cat
    now = timezone.now()
    alert = incident.alerts.order_by("-t").first()
    f = incident_facts(incident, alert) if alert else None
    link = f"{settings.APSOVIA_BASE_URL.rstrip('/')}/cases/?i={incident.code}#idet"
    head = {"escalation": f"[APSOVIA] ESCALATION — {incident.code} raised to {incident.sev}: {incident.title}",
            "mgmt_update": f"[APSOVIA] Incident update — {incident.code}: {incident.title}"}[kind][:255]
    lead = {"escalation": f"{actor} escalated incident {incident.code} to {incident.sev}. Management attention is requested.",
            "mgmt_update": f"{actor} sent a status update for incident {incident.code}."}[kind]
    body = "\n".join([
        f"{'INCIDENT ESCALATION' if kind == 'escalation' else 'INCIDENT STATUS UPDATE'}", SENDER, "", lead, "",
        "Incident",
        f"Incident ID: {incident.code}", f"Title: {incident.title}", f"Severity: {incident.sev}",
        f"Phase: {Cat.IST[incident.stage]}", f"Owner: {incident.owner}",
        f"Opened: {_local(incident.created)}", f"Acknowledged: {_local(incident.ack) if incident.ack else 'not yet'}",
        f"Affected assets: {', '.join(incident.assets) or '—'}",
        f"Impact: {incident.impact.get('d', '—')} ({incident.impact.get('s', '—')} systems)", "",
    ] + ([f"Latest alert: {alert.code} — {f['Threat Description']}", f"Source IP: {f['Source IP']}", ""] if f else []) + [
        f"Open the incident in APSOVIA: {link}", "",
        f"Sent by APSOVIA on behalf of {actor}. Do not reply."])
    n = NotificationLog.objects.create(dedup_key=f"email:{kind}:{incident.code}:{now.isoformat()}", channel="email", kind=kind,
                                       incident=incident, alert=alert, recipients=to, subject=head, body=body)
    return n, ""


def breaker_message(group, label, limit, x):
    """Warn the escalation recipients that automatic actions were paused (real data only)."""
    to = [r.strip() for r in settings.NOTIFY_ESCALATION_EMAILS.split(",") if r.strip()]
    if not to or getattr(x.alert, "origin", "simulated") != "ingested":
        return None
    now = timezone.now()
    body = "\n".join([
        "AUTOMATIC ACTIONS PAUSED", SENDER, "",
        f"APSOVIA ran {limit} automatic {label} within one hour, which is the configured safety limit.",
        f"Automatic {label} are paused for one hour. New proposals wait for SOC Lead approval in the Response Center.",
        "", "Please check whether a detection rule or a log source is misbehaving before resetting the breaker.",
        f"Last proposal: {x.code} {x.title} → {x.target}", "",
        f"Response Center: {settings.APSOVIA_BASE_URL.rstrip('/')}/resp/", "",
        "Sent automatically by APSOVIA. Do not reply."])
    return NotificationLog.objects.create(dedup_key=f"email:breaker:{group}:{now.isoformat()}", channel="email", kind="breaker",
                                          alert=x.alert, recipients=to,
                                          subject=f"[APSOVIA] Automatic {label} paused (safety limit reached)", body=body)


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


def render_text(f, link, banner="", lead="APSOVIA detected a CRITICAL security incident from real log data. Please act on it now."):
    """Plain text (the Blast Gateway shows content as text and keeps line breaks)."""
    acts = "\n".join(f"{k}. {a}" for k, a in enumerate(f["_actions"], 1))
    return (
        (banner + "\n\n" if banner else "")
        + f"CRITICAL SECURITY ALERT\n{SENDER}\n\n"
        f"{lead}\n\n"
        "Incident\n"
        f"Incident ID: {f['Incident ID']}\n"
        f"Attack Type: {f['Attack Type']}\n"
        f"Detection Time: {f['Detection Time']} (first evidence {f['First Evidence']})\n"
        f"Detection Rule: {f['Detection Rule']}\n\n"
        "Source and target\n"
        f"Source IP: {f['Source IP']}\n"
        f"Destination IP: {f['Destination IP']}\n"
        f"Affected Asset: {f['Affected Asset']}\n\n"
        "Threat Description\n"
        f"{f['Threat Description']}\n"
        f"Evidence: {f['Evidence']}\n\n"
        "Recommended Actions\n"
        f"{acts}\n\n"
        f"Open the incident in APSOVIA: {link}\n\n"
        "This message was generated automatically by the APSOVIA detection engine. Do not reply."
    )


def preview(incident, alert):
    """Labelled preview of the Critical email built from an existing incident (not an alert; never queued
    as a Critical notification)."""
    f = incident_facts(incident, alert)
    link = f"{settings.APSOVIA_BASE_URL.rstrip('/')}/cases/?i={incident.code}#idet"
    origin = "real (ingested) data" if incident.origin == "ingested" else "SIMULATED / demo data"
    banner = (f"*** PREVIEW ONLY — THIS IS NOT A REAL SECURITY ALERT ***\n"
              f"This shows what a Critical notification looks like, using incident {incident.code} "
              f"which contains {origin}. No action is needed.")
    subject = f"[APSOVIA] PREVIEW (not a real alert) — CRITICAL SECURITY ALERT — {f['Attack Type']}"[:255]
    return subject, render_text(f, link, banner, lead="Below is the layout of a Critical notification.")


def compose(incident, alert):
    f = incident_facts(incident, alert)
    subject = f"[APSOVIA] CRITICAL SECURITY ALERT — {f['Attack Type']}"[:255]
    link = f"{settings.APSOVIA_BASE_URL.rstrip('/')}/cases/?i={incident.code}#idet"
    rows = [(k, v) for k, v in f.items() if not k.startswith("_")]
    text = render_text(f, link)
    html = ('<div style="font-family:Arial,sans-serif;max-width:640px">'
            '<div style="background:#0E1630;color:#fff;padding:10px 18px;border-radius:8px 8px 0 0;font-size:13px">'
            f'{SENDER}</div>'
            '<div style="background:#C62828;color:#fff;padding:14px 18px;font-weight:bold">'
            'CRITICAL SECURITY ALERT</div><table style="border-collapse:collapse;width:100%;border:1px solid #ddd">'
            + "".join(f'<tr><td style="padding:8px;border:1px solid #ddd;background:#f6f7fb;width:170px"><b>{escape(k)}</b></td>'
                      f'<td style="padding:8px;border:1px solid #ddd">{escape(str(v))}</td></tr>' for k, v in rows)
            + '</table><h3 style="margin:16px 0 6px">Recommended Actions</h3><ul>'
            + "".join(f"<li>{escape(a)}</li>" for a in f["_actions"])
            + f'</ul><p><a href="{escape(link)}">Open the incident in APSOVIA</a></p>'
            '<p style="color:#777;font-size:12px">Generated by the APSOVIA detection engine from real log data. Do not reply.</p></div>')
    return subject, text, html


# ------------------------------------------------------------------ transports
SENDER = "APSOVIA Security Operations Center"


def _ssl_ctx():
    """TLS context that always verifies certificates. Uses NOTIFY_CA_BUNDLE, SSL_CERT_FILE, certifi or the
    operating system bundle (python.org builds on macOS ship without one)."""
    import os
    import ssl
    for f in (settings.NOTIFY_CA_BUNDLE, os.environ.get("SSL_CERT_FILE"), _certifi(), "/etc/ssl/cert.pem",
              "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"):
        if f and os.path.exists(f):
            return ssl.create_default_context(cafile=f)
    return ssl.create_default_context()


def _certifi():
    try:
        import certifi
        return certifi.where()
    except ImportError:
        return None


def _blast_send(to, subject, content):
    """POST one email to the Blast Gateway (one recipient per request). Returns the provider id."""
    import json
    import urllib.error
    import urllib.request
    s = settings
    if not (s.BLAST_BASE_URL and s.BLAST_APP_UUID and s.BLAST_CLIENT_KEY and s.BLAST_SECRET_TOKEN):
        raise RuntimeError("Blast Gateway is not configured (BLAST_* settings in .env)")
    body = json.dumps({"app_uuid": str(s.BLAST_APP_UUID), "name": to.split("@")[0], "email": to,
                       "title": subject, "content": content}).encode()
    req = urllib.request.Request(s.BLAST_BASE_URL.rstrip("/") + "/api/v1/notify/email-external", data=body, method="POST",
                                 headers={"X-Client-Key": s.BLAST_CLIENT_KEY, "X-Secret-Token": s.BLAST_SECRET_TOKEN,
                                          "Content-Type": "application/json", "Accept": "application/json",
                                          "User-Agent": "APSOVIA-notify/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=settings.EMAIL_TIMEOUT, context=_ssl_ctx()) as r:
            code, raw = r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        code, raw = e.code, e.read().decode("utf-8", "replace")
    try:
        data = json.loads(raw)
    except ValueError:
        data = {}
    if code in (200, 201, 202) and data.get("status") == "success":
        return (data.get("data") or {}).get("notification_id", "")
    msg = data.get("message") or raw[:200] or "no response body"
    if data.get("errors"):
        msg += f" {data['errors']}"
    raise RuntimeError(f"Blast Gateway HTTP {code}: {msg}"[:450])


def blast_status(notification_id):
    """Ask the Blast Gateway for the delivery status of one queued email (optional check)."""
    import json
    import urllib.error
    import urllib.request
    s = settings
    req = urllib.request.Request(f"{s.BLAST_BASE_URL.rstrip('/')}/api/v1/notify/{notification_id}/status",
                                 headers={"X-Client-Key": s.BLAST_CLIENT_KEY, "X-Secret-Token": s.BLAST_SECRET_TOKEN,
                                          "Accept": "application/json", "User-Agent": "APSOVIA-notify/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=settings.EMAIL_TIMEOUT, context=_ssl_ctx()) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return {"status": "error", "http": e.code, "body": e.read().decode("utf-8", "replace")[:300]}


def _html_for(n):
    if getattr(n, "_html", None):
        return n._html
    if n.kind == "critical_incident" and n.incident and n.alert:
        return compose(n.incident, n.alert)[2]
    return "<pre style=\"font-family:Arial,sans-serif;white-space:pre-wrap\">" + escape(n.body) + "</pre>"


# ------------------------------------------------------------------ delivery (engine delivery thread)
def _claim_due(limit=10):
    with transaction.atomic():
        rows = list(NotificationLog.objects.select_for_update(skip_locked=True)
                    .filter(status="pending", next_attempt__lte=timezone.now()).order_by("created")[:limit])
        NotificationLog.objects.filter(pk__in=[r.pk for r in rows]).update(status="sending")
    return rows


def deliver(n):
    """Send one notification to every recipient not yet delivered; record the outcome.
    Returns True when all recipients have been handed over to the transport."""
    now = timezone.now()
    n.attempts += 1
    n.last_attempt = now
    done = dict(n.delivery or {})
    errs = []
    try:
        if settings.NOTIFY_TRANSPORT == "blast":
            # The gateway wraps "content" in its own template and shows it as plain text (HTML tags would
            # appear literally), keeping line breaks, so the plain-text body is sent.
            for to in n.recipients:
                if done.get(to, {}).get("status") == "queued":
                    continue  # already accepted on an earlier attempt: never send twice
                try:
                    pid = _blast_send(to, n.subject, n.body)
                    done[to] = {"status": "queued", "id": pid, "t": timezone.now().isoformat()}
                except Exception as e:
                    done[to] = {"status": "failed", "t": timezone.now().isoformat()}
                    errs.append(f"{to}: {e}")
        else:
            if not settings.EMAIL_HOST:
                raise RuntimeError("SMTP is not configured (EMAIL_HOST is empty in .env)")
            conn = get_connection(timeout=settings.EMAIL_TIMEOUT)
            msg = EmailMultiAlternatives(n.subject, n.body, settings.DEFAULT_FROM_EMAIL, n.recipients, connection=conn)
            msg.attach_alternative(_html_for(n), "text/html")
            msg.send(fail_silently=False)
            for to in n.recipients:
                done[to] = {"status": "queued", "t": timezone.now().isoformat()}
    except Exception as e:
        errs.append(f"{type(e).__name__}: {e}")
    n.delivery = done
    if not errs:
        n.status, n.sent_at = "sent", timezone.now()
        n.save(update_fields=["status", "attempts", "last_attempt", "sent_at", "delivery"])
        return True
    err = " | ".join(errs)[:500]
    n.errors = (n.errors or []) + [[now.isoformat(), err]]
    if n.kind == "smtp_test":
        n.status = "failed"  # a manual test is never retried in the background
    elif n.attempts <= len(RETRY_MINUTES):
        n.status, n.next_attempt = "pending", now + timedelta(minutes=RETRY_MINUTES[n.attempts - 1])
    else:
        n.status = "failed"
    n.save(update_fields=["status", "attempts", "last_attempt", "next_attempt", "errors", "delivery"])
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
