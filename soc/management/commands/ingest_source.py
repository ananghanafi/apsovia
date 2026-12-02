"""Manage log sources (devices/agents allowed to send logs).

    manage.py ingest_source add fw-hq --parser fortigate --ip 10.0.0.1      # syslog sender
    manage.py ingest_source add wazuh --parser wazuh                       # HTTP sender: prints its token ONCE
    manage.py ingest_source list
    manage.py ingest_source token wazuh        # new token (the old one stops working)
    manage.py ingest_source disable fw-hq | enable fw-hq | delete fw-hq
"""
from django.core.management.base import BaseCommand, CommandError

from soc.audit import acting
from soc.ingest import new_token, token_hash
from soc.models import IngestSource
from soc.services.engine import aud


class Command(BaseCommand):
    help = "Add, list, enable/disable log sources and issue their tokens."

    def add_arguments(self, p):
        p.add_argument("action", choices=["add", "list", "token", "enable", "disable", "delete"])
        p.add_argument("name", nargs="?")
        p.add_argument("--parser", default="auto", choices=[c for c, _ in IngestSource.PARSERS])
        p.add_argument("--ip", action="append", default=[], help="sender IP (syslog), repeatable")

    def handle(self, action, name=None, parser="auto", ip=(), **o):
        with acting("system:cli"):
            if action == "list":
                for s in IngestSource.objects.all():
                    self.stdout.write(f"{s.name:<20} {s.parser:<10} {'on ' if s.enabled else 'off'} ips={','.join(s.allowed_ips) or '-'} "
                                      f"token={'…' + s.token_hint if s.token_hash else '-'} received={s.received} parsed={s.parsed} "
                                      f"unmapped={s.unmapped} failed={s.failed} dup={s.duplicates} last={s.last_seen or '-'}")
                return
            if not name:
                raise CommandError("Give the source name")
            if action == "add":
                if IngestSource.objects.filter(name=name).exists():
                    raise CommandError(f"{name} already exists")
                s = IngestSource.objects.create(name=name, parser=parser, allowed_ips=list(ip))
                aud(f"Log source {name} added ({parser}; senders {', '.join(ip) or 'token only'})", target=name)
                self._token(s)
                return
            s = IngestSource.objects.filter(name=name).first()
            if not s:
                raise CommandError(f"No source named {name}")
            if action == "token":
                self._token(s)
            elif action in ("enable", "disable"):
                s.enabled = action == "enable"
                s.save(update_fields=["enabled"])
                aud(f"Log source {name} {action}d", target=name)
                self.stdout.write(f"{name} {action}d")
            elif action == "delete":
                s.delete()
                aud(f"Log source {name} deleted (its events are kept)", target=name)
                self.stdout.write(f"{name} deleted; its events are kept")

    def _token(self, s):
        t = new_token()
        s.token_hash, s.token_hint = token_hash(t), t[-6:]
        s.save(update_fields=["token_hash", "token_hint"])
        aud(f"Log source {s.name}: new token issued (…{s.token_hint})", target=s.name)
        self.stdout.write(f"Source {s.name} ({s.parser}). Token, shown only now; put it in the sender's configuration:\n{t}")
