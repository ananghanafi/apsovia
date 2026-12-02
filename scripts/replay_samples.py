"""Replay sample logs (docs/samples) to a running APSOVIA as if devices were sending them now.

    # HTTP, like an agent (token from: manage.py ingest_source add <name> --parser <p>)
    python scripts/replay_samples.py docs/samples/windows_security.ndjson --url http://127.0.0.1:8080/api/ingest/ --token apsv_...
    # syslog over UDP, like a firewall (register the sender IP: --ip 127.0.0.1)
    python scripts/replay_samples.py docs/samples/fortigate.log --syslog 127.0.0.1:5514

Events from a replay are "ingested", exactly like real logs: Critical incidents send email to the configured
recipients. Use a test database or empty the NOTIFY_* recipients when you only want to see the flow.
"""
import argparse
import json
import os
import socket
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("file")
    p.add_argument("--url")
    p.add_argument("--token")
    p.add_argument("--syslog", help="host:port")
    a = p.parse_args()
    import django
    django.setup()
    from soc.ingest.samples import render
    lines = [ln for ln in render(Path(a.file).read_text()).splitlines() if ln.strip()]
    if a.syslog:
        host, port = a.syslog.rsplit(":", 1)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for ln in lines:
            s.sendto(ln.encode(), (host, int(port)))
        print(f"sent {len(lines)} syslog line(s) to {a.syslog}")
    elif a.url and a.token:
        req = urllib.request.Request(a.url, data="\n".join(lines).encode(), method="POST",
                                     headers={"Authorization": f"Bearer {a.token}", "Content-Type": "text/plain"})
        with urllib.request.urlopen(req, timeout=30) as r:
            print(r.status, json.loads(r.read()))
    else:
        p.error("give --url and --token, or --syslog")


if __name__ == "__main__":
    main()
