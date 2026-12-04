"""APSOVIA SOC data model (PostgreSQL).

Every mutable piece of state that the reference artifact kept in JS memory
lives here. Static reference catalogs (attack methods, standards text,
compliance baselines) live in ``soc.catalog``.
"""
from django.db import models

from soc.crypto import EncryptedCharField
from django.utils import timezone

SEVERITIES = ["Critical", "High", "Medium", "Low"]
# Where data came from. Only "ingested" (real log sources) may ever trigger external notifications.
ORIGINS = [("simulated", "Simulated / demo"), ("ingested", "Ingested from a real log source")]

SEV_RANK = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}


class Setting(models.Model):
    key = models.CharField(max_length=64, primary_key=True)
    value = models.JSONField(default=dict)

    @classmethod
    def get(cls, key, default=None):
        o = cls.objects.filter(key=key).first()
        return o.value if o else default

    @classmethod
    def put(cls, key, value):
        cls.objects.update_or_create(key=key, defaults={"value": value})


class Counter(models.Model):
    """Monotonic sequences (ALR-, INC-, RSP-, EV-) and engine statistics."""
    name = models.CharField(max_length=32, primary_key=True)
    value = models.BigIntegerField(default=0)

    @classmethod
    def next(cls, name, start=0):
        from django.db.models import F
        obj, _ = cls.objects.get_or_create(name=name, defaults={"value": start})
        cls.objects.filter(name=name).update(value=F("value") + 1)
        obj.refresh_from_db()
        return obj.value

    @classmethod
    def add(cls, name, n=1):
        from django.db.models import F
        cls.objects.get_or_create(name=name)
        cls.objects.filter(name=name).update(value=F("value") + n)

    @classmethod
    def val(cls, name):
        o = cls.objects.filter(name=name).first()
        return o.value if o else 0


class SecurityEvent(models.Model):
    code = models.CharField(max_length=16, unique=True)
    t = models.DateTimeField(db_index=True)
    ev = models.CharField(max_length=32, db_index=True)
    src = models.CharField(max_length=32)
    sev = models.CharField(max_length=8)  # info / low / med / high
    ip = models.CharField(max_length=64, blank=True, db_index=True)
    user = models.CharField(max_length=64, blank=True)
    host = models.CharField(max_length=64, blank=True, db_index=True)
    cc = models.CharField(max_length=4, default="ID")
    port = models.IntegerField(default=0)
    n = models.IntegerField(default=1)
    x = models.IntegerField(default=0)
    fl = models.JSONField(default=dict, blank=True)
    blocked = models.BooleanField(default=False)
    msg = models.TextField()
    dst_ip = models.CharField(max_length=64, blank=True)  # destination IP when the log source provides it
    origin = models.CharField(max_length=10, choices=ORIGINS, default="simulated", db_index=True)
    # Ingested logs only: which source sent it and a fingerprint of the raw line (drops exact re-sends).
    source = models.ForeignKey("IngestSource", null=True, blank=True, on_delete=models.SET_NULL, related_name="events")
    ext_hash = models.CharField(max_length=64, null=True, blank=True, unique=True)

    class Meta:
        ordering = ["-t", "-id"]


class DetectionRule(models.Model):
    idx = models.PositiveSmallIntegerField(primary_key=True)  # index in catalog.ATK
    enabled = models.BooleanField(default=True)
    hits = models.IntegerField(default=0)
    last = models.DateTimeField(null=True, blank=True)


class Incident(models.Model):
    code = models.CharField(max_length=16, unique=True)
    title = models.CharField(max_length=200)
    sev = models.CharField(max_length=10)
    stage = models.PositiveSmallIntegerField(default=0)  # catalog.IST index
    owner = models.CharField(max_length=64, default="Unassigned")
    created = models.DateTimeField(default=timezone.now)
    ack = models.DateTimeField(null=True, blank=True)
    closed = models.DateTimeField(null=True, blank=True)
    assets = models.JSONField(default=list)
    iocs = models.JSONField(default=list)       # [{"t": "IP", "v": "1.2.3.4"}]
    tech = models.JSONField(default=list)
    impact = models.JSONField(default=dict)     # {"u":..,"s":..,"d":..}
    b_resp = models.BooleanField(default=False)
    b_res = models.BooleanField(default=False)
    auto = models.BooleanField(default=False)
    pir = models.JSONField(null=True, blank=True)
    updated = models.DateTimeField(auto_now=True)

    reopened = models.PositiveSmallIntegerField(default=0)
    origin = models.CharField(max_length=10, choices=ORIGINS, default="simulated")
    pb = models.CharField(max_length=16, blank=True)  # catalog.PB key; "" = the older generic task list

    class Meta:
        ordering = ["-created"]

    def __str__(self):
        return self.code


class Alert(models.Model):
    STATUSES = ["New", "Investigation", "Containment", "Resolved", "False positive"]
    CLOSED = ("Resolved", "False positive")
    code = models.CharField(max_length=16, unique=True)
    t = models.DateTimeField(db_index=True)
    title = models.CharField(max_length=200)
    severity = models.CharField(max_length=10, db_index=True)
    tactic = models.CharField(max_length=64)
    technique = models.CharField(max_length=128)
    owasp = models.CharField(max_length=128)
    iso = models.CharField(max_length=128)
    nist = models.CharField(max_length=128)
    cis = models.CharField(max_length=128)
    response = models.CharField(max_length=255)
    asset = models.CharField(max_length=64)
    ip = models.CharField(max_length=64)
    user = models.CharField(max_length=64, blank=True)
    host = models.CharField(max_length=64, blank=True)
    entity = models.CharField(max_length=128, blank=True)
    status = models.CharField(max_length=16, default="New", db_index=True)
    rule = models.CharField(max_length=16, blank=True)
    method = models.SmallIntegerField(null=True, blank=True)
    crit = models.TextField(blank=True)
    ev_ids = models.JSONField(default=list)
    evn = models.IntegerField(default=0)
    t_event = models.DateTimeField(null=True, blank=True)  # first evidence (MTTD)
    hist = models.JSONField(default=list)
    incident = models.ForeignKey(Incident, null=True, blank=True, on_delete=models.SET_NULL, related_name="alerts")
    read = models.BooleanField(default=False)
    origin = models.CharField(max_length=10, choices=ORIGINS, default="simulated")  # "ingested" only if all evidence is
    fp_reason = models.TextField(blank=True)  # why an analyst marked it a false positive
    fp_by = models.CharField(max_length=150, blank=True)
    fp_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-t", "-id"]


class IncidentTask(models.Model):
    incident = models.ForeignKey(Incident, on_delete=models.CASCADE, related_name="tasks")
    order = models.PositiveSmallIntegerField()
    phase = models.PositiveSmallIntegerField()
    name = models.CharField(max_length=128)
    done = models.BooleanField(default=False)
    kind = models.CharField(max_length=8, default="man")  # auto | act | man (catalog.PB)
    key = models.CharField(max_length=16, blank=True)     # evidence check or response action
    sla = models.PositiveIntegerField(default=0)          # minutes after the incident was created (Critical/High)
    by = models.CharField(max_length=150, blank=True)
    at = models.DateTimeField(null=True, blank=True)
    note = models.CharField(max_length=500, blank=True)

    class Meta:
        ordering = ["order"]


class TimelineEntry(models.Model):
    incident = models.ForeignKey(Incident, on_delete=models.CASCADE, related_name="timeline")
    t = models.DateTimeField(default=timezone.now)
    ty = models.CharField(max_length=8)  # sys alert act note sla comms phase
    by = models.CharField(max_length=64, default="System")
    tx = models.TextField()

    class Meta:
        ordering = ["-t", "-id"]


class ResponseAction(models.Model):
    code = models.CharField(max_length=16, unique=True)
    alert = models.ForeignKey(Alert, on_delete=models.CASCADE, related_name="actions")
    method = models.SmallIntegerField()
    key = models.CharField(max_length=16)
    title = models.CharField(max_length=200)
    target = models.CharField(max_length=128)
    risk = models.CharField(max_length=10)
    needs_approval = models.BooleanField(default=False)
    status = models.CharField(max_length=24)
    t = models.DateTimeField(default=timezone.now)
    incident = models.ForeignKey(Incident, null=True, blank=True, on_delete=models.SET_NULL, related_name="actions")
    executed_at = models.DateTimeField(null=True, blank=True)
    executed_by = models.CharField(max_length=64, blank=True)
    auto_at = models.DateTimeField(null=True, blank=True)
    would_auto = models.BooleanField(default=False)  # held by observation mode: would have run automatically
    verify = models.JSONField(null=True, blank=True)  # {"ok":bool,"late":n,"bl":n}

    class Meta:
        ordering = ["-t", "-id"]


class BlockedIP(models.Model):
    ip = models.CharField(max_length=64, unique=True)
    reason = models.CharField(max_length=128)
    t = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField(null=True, blank=True, db_index=True)  # None = permanent; the engine lifts expired blocks

    class Meta:
        ordering = ["-t", "-id"]


class AuditQuerySet(models.QuerySet):
    def update(self, **kw):
        raise PermissionError("The audit log is append-only")

    def delete(self):
        raise PermissionError("The audit log is append-only")


class AuditLog(models.Model):
    """Append-only: rows can be added, never changed or removed (also enforced by a database trigger)."""
    t = models.DateTimeField(default=timezone.now, db_index=True)
    action = models.TextField()
    actor = models.CharField(max_length=150, default="system", db_index=True)  # account name, or system:*
    ip = models.GenericIPAddressField(null=True, blank=True)
    target = models.CharField(max_length=200, blank=True)

    objects = AuditQuerySet.as_manager()

    class Meta:
        ordering = ["-t", "-id"]

    def save(self, *a, **kw):
        if self.pk and not kw.get("force_insert"):
            raise PermissionError("The audit log is append-only")
        super().save(*a, **kw)

    def delete(self, *a, **kw):
        raise PermissionError("The audit log is append-only")


class IOCFeed(models.Model):
    indicator = models.CharField(max_length=255, unique=True)
    type = models.CharField(max_length=16)
    category = models.CharField(max_length=64)
    confidence = models.PositiveSmallIntegerField()


class Vulnerability(models.Model):
    STATUS = ["Open", "Patching", "Patched"]
    cve = models.CharField(max_length=32)
    component = models.CharField(max_length=128)
    cvss = models.FloatField()
    asset = models.CharField(max_length=64)
    kev = models.BooleanField(default=False)
    status = models.PositiveSmallIntegerField(default=0)
    found_at = models.DateTimeField(default=timezone.now)
    patched_at = models.DateTimeField(null=True, blank=True)
    source = models.CharField(max_length=32, blank=True)  # "manual", "OpenVAS", "Nessus", "Trivy", "CSV" or "" (demo)

    class Meta:
        ordering = ["-cvss", "cve"]
        constraints = [models.UniqueConstraint(fields=["cve", "asset"], name="vuln_cve_asset")]


class ScanRun(models.Model):
    t = models.DateTimeField(default=timezone.now)
    found = models.IntegerField(default=0)
    duration = models.CharField(max_length=16)
    coverage = models.IntegerField(default=0)  # hosts in the scan
    source = models.CharField(max_length=80, blank=True)  # tool + file name for imports

    class Meta:
        ordering = ["-t"]


class Risk(models.Model):
    code = models.CharField(max_length=8, unique=True)
    title = models.CharField(max_length=200)
    likelihood = models.PositiveSmallIntegerField()
    impact = models.PositiveSmallIntegerField()
    treatment = models.CharField(max_length=16)
    control = models.CharField(max_length=128)
    owner = models.CharField(max_length=64)
    progress = models.PositiveSmallIntegerField(default=0)

    class Meta:
        ordering = ["code"]

    @property
    def score(self):
        return self.likelihood * self.impact


class SocUser(models.Model):
    uid = models.CharField(max_length=8, unique=True)
    name = models.CharField(max_length=64)
    role = models.CharField(max_length=16)
    mfa = models.CharField(max_length=32)
    last_login = models.DateTimeField(default=timezone.now)
    excess = models.JSONField(default=list)
    status = models.CharField(max_length=16, default="Active")

    class Meta:
        ordering = ["uid"]

    @property
    def is_service(self):
        return "N/A" in self.mfa


class UserSession(models.Model):
    code = models.CharField(max_length=8, unique=True)
    user = models.ForeignKey(SocUser, on_delete=models.CASCADE, related_name="sessions")
    ip = models.CharField(max_length=64)
    device = models.CharField(max_length=64)
    loc = models.CharField(max_length=4)
    risk = models.CharField(max_length=10)
    started = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["code"]


class FirewallRule(models.Model):
    order = models.IntegerField(default=0)
    name = models.CharField(max_length=128)
    src = models.CharField(max_length=64)
    dst = models.CharField(max_length=64)
    port = models.CharField(max_length=32)
    action = models.CharField(max_length=8)
    hits = models.IntegerField(default=0)
    enabled = models.BooleanField(default=True)
    is_default = models.BooleanField(default=False)

    class Meta:
        ordering = ["order", "id"]


class IpsSignature(models.Model):
    name = models.CharField(max_length=128)
    cat = models.CharField(max_length=16)
    sev = models.CharField(max_length=10)
    action = models.CharField(max_length=8)
    hits = models.IntegerField(default=0)

    class Meta:
        ordering = ["id"]


class Host(models.Model):
    name = models.CharField(max_length=64, unique=True)
    isolated = models.BooleanField(default=False)


class EncryptedAsset(models.Model):
    name = models.CharField(max_length=128)
    rest = models.CharField(max_length=64)
    transit = models.CharField(max_length=32)
    key = models.CharField(max_length=32)
    rotated_at = models.DateTimeField()

    class Meta:
        ordering = ["id"]

    @property
    def age(self):
        return (timezone.now() - self.rotated_at).days


class DlpPolicy(models.Model):
    pid = models.CharField(max_length=8, unique=True)
    name = models.CharField(max_length=128)
    channels = models.JSONField(default=list)
    action = models.CharField(max_length=8)
    enabled = models.BooleanField(default=True)
    hits = models.IntegerField(default=0)

    class Meta:
        ordering = ["id"]


class DlpIncident(models.Model):
    t = models.DateTimeField(default=timezone.now)
    user = models.CharField(max_length=64)
    channel = models.CharField(max_length=16)
    policy = models.CharField(max_length=200)
    file = models.CharField(max_length=128)
    action = models.CharField(max_length=8)

    class Meta:
        ordering = ["-t"]


class LogSource(models.Model):
    name = models.CharField(max_length=64)
    connected = models.BooleanField(default=True)
    eps = models.IntegerField(default=0)
    parsed = models.IntegerField(default=0)

    class Meta:
        ordering = ["id"]


class PlaybookCheck(models.Model):
    key = models.CharField(max_length=8, primary_key=True)
    checked = models.BooleanField(default=False)


class Profile(models.Model):
    """SOC role attached to a sign-in account. Permissions come from catalog.PERM."""
    ROLES = [(r, r) for r in ("Admin", "Analyst", "Engineer", "Viewer", "Vendor")]
    user = models.OneToOneField("auth.User", on_delete=models.CASCADE, related_name="soc")
    role = models.CharField(max_length=16, choices=ROLES, default="Viewer")
    soc_lead = models.BooleanField(default=False, help_text="May approve/reject response actions and change response policy")
    mfa_enabled = models.BooleanField(default=False)
    mfa_secret = EncryptedCharField(max_length=255, blank=True)  # encrypted at rest (soc.crypto)
    mfa_last_step = models.BigIntegerField(default=0)  # last accepted TOTP step (replay protection)
    mfa_since = models.DateTimeField(null=True, blank=True)
    backup_codes = models.JSONField(default=list, blank=True)  # sha256 hashes
    must_change_password = models.BooleanField(default=False, help_text="Set for admin-issued temporary passwords; cleared when the user picks their own")

    def __str__(self):
        return f"{self.user.username} ({self.role}{', SOC Lead' if self.soc_lead else ''})"


class LoginSession(models.Model):
    """Metadata for a real sign-in session (django_session holds the session itself)."""
    session_key = models.CharField(max_length=40, unique=True)
    user = models.ForeignKey("auth.User", on_delete=models.CASCADE, related_name="login_sessions")
    ip = models.GenericIPAddressField(null=True, blank=True)
    agent = models.CharField(max_length=255, blank=True)
    mfa = models.BooleanField(default=False)
    created = models.DateTimeField(auto_now_add=True)
    last_seen = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-last_seen"]

    @property
    def device(self):
        a = self.agent
        os_ = next((n for k, n in [("iPhone", "iPhone"), ("iPad", "iPad"), ("Android", "Android"), ("Mac OS", "macOS"),
                                    ("Windows", "Windows"), ("Linux", "Linux")] if k in a), "Unknown OS")
        br = next((n for k, n in [("Edg/", "Edge"), ("Chrome/", "Chrome"), ("Firefox/", "Firefox"), ("Safari/", "Safari"),
                                   ("curl/", "curl")] if k in a), "Browser")
        return f"{br} on {os_}"


class PasswordResetRequest(models.Model):
    """'Forgot password' request from an account without MFA; handled by an Admin on the IAM page."""
    user = models.ForeignKey("auth.User", on_delete=models.CASCADE, related_name="reset_requests")
    ip = models.GenericIPAddressField(null=True, blank=True)
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created"]


class PendingPasswordReset(models.Model):
    """Self-service reset (authenticator/backup code) waiting out a cooling-off period.

    Signing in with the current password cancels it, so a stolen phone alone cannot
    take over an account. Admins can cancel or approve it early on the IAM page."""
    user = models.OneToOneField("auth.User", on_delete=models.CASCADE, related_name="pending_reset")
    password = models.CharField(max_length=256)  # already hashed (make_password)
    method = models.CharField(max_length=32)
    ip = models.GenericIPAddressField(null=True, blank=True)
    created = models.DateTimeField(auto_now_add=True)
    ready_at = models.DateTimeField()


class AlertRead(models.Model):
    """Per-user 'read' state for alerts and notifications."""
    user = models.ForeignKey("auth.User", on_delete=models.CASCADE, related_name="alert_reads")
    alert = models.ForeignKey(Alert, on_delete=models.CASCADE, related_name="reads")
    t = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["user", "alert"], name="uniq_alert_read")]



class NotificationLog(models.Model):
    """Every external notification APSOVIA tries to send: what, to whom, and whether it arrived.

    dedup_key is unique, so one incident can never produce the same notification twice."""
    STATUSES = [("pending", "Pending"), ("sending", "Sending"), ("sent", "Sent"), ("failed", "Failed")]
    dedup_key = models.CharField(max_length=128, unique=True)
    channel = models.CharField(max_length=16, default="email")
    kind = models.CharField(max_length=32)  # critical_incident | smtp_test
    incident = models.ForeignKey(Incident, null=True, blank=True, on_delete=models.SET_NULL, related_name="notifications")
    alert = models.ForeignKey(Alert, null=True, blank=True, on_delete=models.SET_NULL, related_name="notifications")
    recipients = models.JSONField(default=list)
    subject = models.CharField(max_length=255)
    body = models.TextField()
    status = models.CharField(max_length=10, choices=STATUSES, default="pending", db_index=True)
    attempts = models.PositiveSmallIntegerField(default=0)
    created = models.DateTimeField(default=timezone.now, db_index=True)  # when the engine confirmed the trigger
    next_attempt = models.DateTimeField(default=timezone.now)
    last_attempt = models.DateTimeField(null=True, blank=True)
    sent_at = models.DateTimeField(null=True, blank=True)
    errors = models.JSONField(default=list)  # [[iso time, message], ...]
    delivery = models.JSONField(default=dict)  # per recipient: {"status": "queued"/"failed", "id": provider id, "t": time}

    def per_recipient(self):
        return [(r, (self.delivery or {}).get(r, {}).get("status", "not tried")) for r in self.recipients]

    class Meta:
        ordering = ["-created"]



class DeviceCommand(models.Model):
    """A command for a real device (firewall, EDR, directory) caused by an APSOVIA action.

    Without a connector for its kind the command is recorded with status "local" (APSOVIA's own records
    changed, the device was not told). With a connector it is "queued", then sent by the engine with
    retries until "applied" or "failed". See soc/connectors.py."""
    STATUSES = [("local", "Recorded in APSOVIA only"), ("queued", "Queued"), ("sending", "Sending"),
                ("applied", "Applied on device"), ("failed", "Failed")]
    created = models.DateTimeField(default=timezone.now, db_index=True)
    kind = models.CharField(max_length=32)  # block_ip, unblock_ip, isolate_host, release_host, disable_account, ...
    target = models.CharField(max_length=200)
    device = models.CharField(max_length=40)  # firewall, EDR, directory (AD/Entra ID)
    requested_by = models.CharField(max_length=150)
    params = models.JSONField(default=dict, blank=True)
    status = models.CharField(max_length=10, choices=STATUSES, default="local", db_index=True)
    attempts = models.PositiveSmallIntegerField(default=0)
    next_attempt = models.DateTimeField(default=timezone.now)
    last_attempt = models.DateTimeField(null=True, blank=True)
    applied_at = models.DateTimeField(null=True, blank=True)
    log = models.JSONField(default=list)  # [[iso time, message], ...]
    response_action = models.ForeignKey(ResponseAction, null=True, blank=True, on_delete=models.SET_NULL, related_name="commands")
    incident = models.ForeignKey(Incident, null=True, blank=True, on_delete=models.SET_NULL, related_name="commands")

    class Meta:
        ordering = ["-created", "-id"]


class IngestSource(models.Model):
    """A device or agent allowed to send logs (soc/ingest). HTTP senders prove themselves with a token
    (only its hash is stored); syslog senders by their IP address."""
    PARSERS = [("auto", "Detect automatically"), ("fortigate", "FortiGate (key=value)"), ("cef", "CEF (Palo Alto, Check Point, Imperva, ...)"),
               ("windows", "Windows Security events (JSON)"), ("wazuh", "Wazuh alerts (JSON)"), ("json", "APSOVIA JSON")]
    name = models.CharField(max_length=64, unique=True)
    parser = models.CharField(max_length=16, choices=PARSERS, default="auto")
    token_hash = models.CharField(max_length=64, blank=True)
    token_hint = models.CharField(max_length=8, blank=True)          # last characters, to recognise a token
    allowed_ips = models.JSONField(default=list, blank=True)          # syslog senders / optional HTTP restriction
    enabled = models.BooleanField(default=True)
    created = models.DateTimeField(default=timezone.now)
    last_seen = models.DateTimeField(null=True, blank=True)
    received = models.BigIntegerField(default=0)    # lines/records received
    parsed = models.BigIntegerField(default=0)      # turned into a known security event
    unmapped = models.BigIntegerField(default=0)    # read, but not a type the rules use (stored as a plain log)
    failed = models.BigIntegerField(default=0)      # could not be read at all
    duplicates = models.BigIntegerField(default=0)  # exact re-sends dropped
    last_error = models.CharField(max_length=300, blank=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name


class Asset(models.Model):
    """Device inventory: what the organisation owns and how much it matters. Its name is the host name that logs
    and incidents use; its IPs link firewall/network logs to it. Protected assets go on the protected list."""
    KINDS = [("server", "Server"), ("database", "Database server"), ("workstation", "Workstation / PC"), ("laptop", "Laptop"),
             ("firewall", "Firewall"), ("network", "Switch / router / Wi-Fi"), ("security", "Security device (WAF, IPS, EDR)"),
             ("cloud", "Cloud service / VM"), ("iot", "Printer / CCTV / IoT"), ("other", "Other")]
    CRIT = [("critical", "Critical"), ("high", "High"), ("medium", "Medium"), ("low", "Low")]
    name = models.CharField(max_length=64, unique=True)
    ips = models.JSONField(default=list, blank=True)
    kind = models.CharField(max_length=16, choices=KINDS, default="server")
    os = models.CharField(max_length=64, blank=True)
    owner = models.CharField(max_length=64, blank=True)
    location = models.CharField(max_length=64, blank=True)
    criticality = models.CharField(max_length=10, choices=CRIT, default="medium")
    protected = models.BooleanField(default=False)
    notes = models.CharField(max_length=300, blank=True)
    created = models.DateTimeField(default=timezone.now)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name
