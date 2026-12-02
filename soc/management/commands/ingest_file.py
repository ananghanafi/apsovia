"""Ingest a log file (one record per line: syslog text or JSON).

    manage.py ingest_file samples/fortigate.log --source fw-hq
"""
from django.core.management.base import BaseCommand, CommandError

from soc.ingest import ingest
from soc.models import IngestSource


class Command(BaseCommand):
    help = "Ingest a log file through a registered source."

    def add_arguments(self, p):
        p.add_argument("path")
        p.add_argument("--source", required=True)

    def handle(self, path, source, **o):
        src = IngestSource.objects.filter(name=source, enabled=True).first()
        if not src:
            raise CommandError(f"No enabled source named {source} (see: manage.py ingest_source list)")
        tot = {}
        with open(path, encoding="utf-8", errors="replace") as f:
            batch = []
            for line in f:
                if not line.strip():
                    continue
                batch.append(line.rstrip("\n"))
                if len(batch) == 1000:
                    for k, v in ingest(batch, src).items():
                        tot[k] = tot.get(k, 0) + v
                    batch = []
            if batch:
                for k, v in ingest(batch, src).items():
                    tot[k] = tot.get(k, 0) + v
        self.stdout.write(f"{source}: {tot}")
