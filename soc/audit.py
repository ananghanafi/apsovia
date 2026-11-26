"""Who is acting right now, for the audit log.

Set per request by the auth middleware (account + client IP) and by the engine
worker ("system:engine"). Code that writes the audit log does not need to pass
the request around.
"""
from contextlib import contextmanager
from contextvars import ContextVar

_actor = ContextVar("audit_actor", default="system")
_ip = ContextVar("audit_ip", default=None)


def current():
    return _actor.get(), _ip.get()


@contextmanager
def acting(actor, ip=None):
    a, i = _actor.set(actor), _ip.set(ip)
    try:
        yield
    finally:
        _actor.reset(a)
        _ip.reset(i)
