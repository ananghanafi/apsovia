"""Check the SMTP settings by sending a clearly labelled test email (not a security alert).

    python manage.py notify_test                 # to NOTIFY_CRITICAL_EMAILS
    python manage.py notify_test --to me@x.com

The attempt is recorded in the notification history like any other email.
"""
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from soc import notify
from soc.models import NotificationLog


class Command(BaseCommand):
    help = "Send an SMTP test email (labelled as a test) and record the result."

    def add_arguments(self, p):
        p.add_argument("--to", help="Comma-separated recipients (default: NOTIFY_CRITICAL_EMAILS)")
        p.add_argument("--preview", metavar="INCIDENT",
                       help="Send a labelled PREVIEW of the Critical email built from this existing incident")

    def handle(self, to=None, preview=None, **o):
        rcpt = [x.strip() for x in (to or settings.NOTIFY_CRITICAL_EMAILS).split(",") if x.strip()]
        if not rcpt:
            raise CommandError("No recipients: set NOTIFY_CRITICAL_EMAILS in .env or use --to")
        now = timezone.now()
        if preview:
            from soc.models import Incident
            inc = Incident.objects.filter(code=preview).first()
            alert = inc and inc.alerts.order_by("-severity", "t").filter(severity="Critical").first() or (inc and inc.alerts.order_by("t").first())
            if not inc or not alert:
                raise CommandError(f"No incident {preview} with an alert")
            subject, body = notify.preview(inc, alert)
        else:
            subject = "[APSOVIA] SMTP test (not a security alert)"
            body = ("This is a test message from APSOVIA to confirm that email delivery works.\n"
                    "It is NOT a security alert. Critical alerts are only sent for real detected incidents.\n\n"
                    f"Sent at {timezone.localtime(now):%Y-%m-%d %H:%M:%S %Z} via "
                    f"{'Blast Gateway' if settings.NOTIFY_TRANSPORT == 'blast' else settings.EMAIL_HOST or '(no SMTP host)'}.")
        n = NotificationLog.objects.create(
            dedup_key=f"email:smtp_test:{now.isoformat()}", kind="smtp_test", recipients=rcpt,
            subject=subject, body=body, status="sending")
        ok = notify.deliver(n)
        n.refresh_from_db()
        if ok:
            ids = ", ".join(f"{k} → {v.get('id') or 'accepted'}" for k, v in n.delivery.items())
            self.stdout.write(self.style.SUCCESS(f"Accepted for delivery: {ids}"))
        else:
            raise CommandError(f"Not sent: {n.errors[-1][1]}")
