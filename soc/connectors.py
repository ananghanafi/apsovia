"""Device commands: where APSOVIA actions meet real devices (firewall, EDR, directory).

Every device action calls request(). Today no connector is registered, so each command is stored with
status "local" (APSOVIA's records changed, the device was not told) and the UI says so.

Adding a real integration later = register one function per command kind, for example:

    from soc import connectors

    def fortigate_block(cmd):            # cmd is a soc.models.DeviceCommand
        api.add_to_address_group("APSOVIA-BLOCK", cmd.target)
        return "Added to address group APSOVIA-BLOCK"

    connectors.register("block_ip", fortigate_block)

From then on new commands of that kind are "queued" and the engine (run_engine) sends them, retrying
after 1, 5, 15 and 60 minutes before marking them "failed". The result is written back to the command
and shown in the Response Center. A handler raises an exception to report failure.
"""
import logging
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from soc.models import DeviceCommand

log = logging.getLogger("soc.connectors")

# kind -> device that has to carry it out
DEVICES = {
    "block_ip": "firewall", "unblock_ip": "firewall", "firewall_rule": "firewall",
    "isolate_host": "EDR", "release_host": "EDR",
    "disable_account": "directory (AD/Entra ID)", "enable_account": "directory (AD/Entra ID)",
    "reset_credentials": "directory (AD/Entra ID)", "revoke_sessions": "directory (AD/Entra ID)",
    "require_mfa": "directory (AD/Entra ID)",
}
REGISTRY = {}  # kind -> handler(cmd) returning a short result message
RETRY_MINUTES = [1, 5, 15, 60]


def register(kind, handler):
    if kind not in DEVICES:
        raise ValueError(f"Unknown command kind: {kind}")
    REGISTRY[kind] = handler


def connected(kind):
    return kind in REGISTRY


def request(kind, target, by, response_action=None, incident=None, **params):
    """Record a device command. Returns the DeviceCommand."""
    now = timezone.now()
    status = "queued" if connected(kind) else "local"
    note = "Queued for the device" if status == "queued" else f"No {DEVICES[kind]} connector: recorded in APSOVIA only"
    return DeviceCommand.objects.create(kind=kind, target=str(target)[:200], device=DEVICES[kind], requested_by=str(by)[:150],
                                        params=params, status=status, response_action=response_action, incident=incident,
                                        log=[[now.isoformat(), note]])


def _claim(limit=20):
    with transaction.atomic():
        rows = list(DeviceCommand.objects.select_for_update(skip_locked=True)
                    .filter(status="queued", next_attempt__lte=timezone.now()).order_by("created")[:limit])
        DeviceCommand.objects.filter(pk__in=[c.pk for c in rows]).update(status="sending", last_attempt=timezone.now())
    return rows


def release_stuck(minutes=5):
    """Commands left in 'sending' by a crashed engine go back to the queue (the handler must be idempotent)."""
    cut = timezone.now() - timedelta(minutes=minutes)
    return DeviceCommand.objects.filter(status="sending", last_attempt__lt=cut).update(status="queued")


def deliver(cmd):
    from soc.services.engine import aud
    now = timezone.now()
    cmd.attempts += 1
    cmd.last_attempt = now
    handler = REGISTRY.get(cmd.kind)
    try:
        if handler is None:
            raise RuntimeError(f"No connector registered for {cmd.kind}")
        msg = handler(cmd) or "Applied"
        cmd.status, cmd.applied_at = "applied", timezone.now()
        cmd.log = cmd.log + [[cmd.applied_at.isoformat(), str(msg)[:300]]]
        cmd.save(update_fields=["status", "attempts", "last_attempt", "applied_at", "log"])
        aud(f"Device command {cmd.kind} → {cmd.target} applied on {cmd.device}: {msg}", target=cmd.target)
        return True
    except Exception as e:
        err = f"{type(e).__name__}: {e}"[:300]
        cmd.log = cmd.log + [[now.isoformat(), f"Attempt {cmd.attempts} failed: {err}"]]
        if cmd.attempts <= len(RETRY_MINUTES):
            cmd.status, cmd.next_attempt = "queued", now + timedelta(minutes=RETRY_MINUTES[cmd.attempts - 1])
        else:
            cmd.status = "failed"
            aud(f"Device command {cmd.kind} → {cmd.target} FAILED on {cmd.device} after {cmd.attempts} attempts: {err}",
                target=cmd.target)
        cmd.save(update_fields=["status", "attempts", "last_attempt", "next_attempt", "log"])
        log.warning("Device command %s %s attempt %s failed: %s", cmd.kind, cmd.target, cmd.attempts, err)
        return False


def deliver_due():
    from soc import guard
    if guard.observing():  # observation mode: queued commands are held, nothing reaches devices
        return 0
    return sum(deliver(c) for c in _claim())


def latest_for(response_action):
    return response_action.commands.order_by("-created").first()
