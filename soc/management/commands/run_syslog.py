"""Syslog receiver (UDP and TCP). Firewalls and network devices send here.

    manage.py run_syslog                 # listens on 0.0.0.0:5514 (UDP+TCP)
    manage.py run_syslog --port 514      # needs root; in production prefer forwarding 514 -> 5514

A sender must be registered with its IP:  manage.py ingest_source add fw-hq --parser fortigate --ip 10.0.0.1
Lines from unknown senders are dropped (counted in the log). Lines are stored in small batches (every second
or 500 lines), so a burst does not hit the database line by line.
"""
import socketserver
import threading
import time
from collections import defaultdict

from django.core.management.base import BaseCommand
from django.db import close_old_connections

from soc.ingest import ingest, source_for_ip

BUF, LOCK, STATS = defaultdict(list), threading.Lock(), {"unknown": 0}


def _add(ip, line):
    if line.strip():
        with LOCK:
            BUF[ip].append(line)


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        _add(self.client_address[0], self.request[0][:65000].decode("utf-8", "replace"))


class TCP(socketserver.StreamRequestHandler):
    timeout = 300

    def handle(self):
        for raw in self.rfile:  # newline-framed (RFC 6587 non-transparent framing)
            _add(self.client_address[0], raw[:65000].decode("utf-8", "replace"))


class Threaded(socketserver.ThreadingMixIn):
    daemon_threads = True
    allow_reuse_address = True


class UDPServer(Threaded, socketserver.UDPServer):
    pass


class TCPServer(Threaded, socketserver.TCPServer):
    pass


class Command(BaseCommand):
    help = "Receive syslog from registered devices (UDP+TCP) and ingest it."

    def add_arguments(self, p):
        p.add_argument("--host", default="0.0.0.0")
        p.add_argument("--port", type=int, default=5514)

    def handle(self, host, port, **o):
        servers = [UDPServer((host, port), UDP), TCPServer((host, port), TCP)]
        for s in servers:
            threading.Thread(target=s.serve_forever, daemon=True).start()
        self.stdout.write(f"Syslog receiver on {host}:{port} (UDP+TCP). Ctrl+C stops it.")
        self.stdout.flush()
        try:
            while True:
                time.sleep(1)
                self.flush()
        except KeyboardInterrupt:
            pass
        finally:
            for s in servers:
                s.shutdown()
            self.flush()

    def flush(self):
        with LOCK:
            batches = {ip: lines for ip, lines in BUF.items() if lines}
            BUF.clear()
        if not batches:
            return
        from django.db import connection
        if not connection.in_atomic_block:  # drop a stale DB connection between batches (not inside a transaction)
            close_old_connections()
        for ip, lines in batches.items():
            src = source_for_ip(ip)
            if src is None:
                STATS["unknown"] += len(lines)
                self.stderr.write(f"Dropped {len(lines)} line(s) from unregistered sender {ip}")
                continue
            for i in range(0, len(lines), 500):
                try:
                    out = ingest(lines[i:i + 500], src)
                except Exception as e:  # one bad batch or a DB hiccup must not kill the receiver or drop other sources
                    self.stderr.write(f"{src.name}: could not store {len(lines[i:i + 500])} line(s): {type(e).__name__}: {e}")
                    close_old_connections()
                    continue
                self.stdout.write(f"{src.name}: {out}")
        self.stdout.flush()


