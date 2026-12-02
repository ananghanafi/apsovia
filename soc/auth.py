"""Sign-in (password + TOTP MFA), sign-out, session tracking and the access middleware."""
import ipaddress
import time
from contextlib import contextmanager

from django.conf import settings
from django.contrib.auth import authenticate, get_user_model, login, logout
from django.contrib.sessions.models import Session
from django.core.cache import cache
from django.db import connection, transaction
from django.http import HttpResponse, JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST

from soc import mfa, rbac
from soc.audit import acting
from soc.models import LoginSession, Profile, Setting

MAX_ATTEMPTS = getattr(settings, "LOGIN_MAX_ATTEMPTS", 5)
LOCK_MINUTES = getattr(settings, "LOGIN_LOCK_MINUTES", 15)
MFA_PENDING_SECONDS = 300
PUBLIC = ("/login/", "/static/", "/api/ingest/")  # /api/ingest/ authenticates with its own per-source token
# Paths a signed-in user may still open while MFA enrolment is required.
MFA_SETUP_OK = ("/account/", "/logout/", "/static/", "/api/tick/")


# ------------------------------------------------------------------ helpers
@contextmanager
def _exclusive(key):
    """Serialise read-modify-write of one cache counter across all processes.

    cache.get() followed by cache.set() is not atomic: parallel wrong guesses would all read the same
    count and the lockout would trigger late. A PostgreSQL advisory lock held until the end of the
    transaction makes concurrent attempts on the same key queue up."""
    with transaction.atomic():
        with connection.cursor() as c:
            c.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", [key])
        yield


def _key(u):
    return "login-fail:" + u.strip().lower()


def _fail(username, request, reason):
    """Count a failed attempt for the account and the client IP, and record it in the audit log."""
    from soc.services.engine import aud
    name = (username or "").strip()[:150]
    with _exclusive(_key(username)):
        fails = cache.get(_key(username), 0) + 1
        cache.set(_key(username), fails, LOCK_MINUTES * 60)
    aud(f"Failed sign-in for '{name[:60]}': {reason} (from {client_ip(request)})", target=name)
    if fails == MAX_ATTEMPTS:
        aud(f"Account '{name[:60]}' locked for {LOCK_MINUTES} min after {MAX_ATTEMPTS} failed attempts "
            f"(last from {client_ip(request)})", target=name)
    _ip_hit(request)
    return MAX_ATTEMPTS - fails


# Per-IP limit across all usernames (stops password spraying: a few guesses against many accounts).
def _ip_key(request):
    return "ip-fail:" + (client_ip(request) or "unknown")


def _ip_hit(request):
    from soc.services.engine import aud
    now, win = time.time(), settings.LOGIN_IP_WINDOW_MINUTES * 60
    with _exclusive(_ip_key(request)):
        v = cache.get(_ip_key(request))
        if not v or now - v["t"] > win:
            v = {"n": 0, "t": now}
        v["n"] += 1
        cache.set(_ip_key(request), v, win)
    if v["n"] == settings.LOGIN_IP_MAX_ATTEMPTS:
        ip = client_ip(request)
        aud(f"IP {ip} blocked from signing in for up to {settings.LOGIN_IP_WINDOW_MINUTES} min after "
            f"{settings.LOGIN_IP_MAX_ATTEMPTS} failed attempts", target=ip or "")


def _ip_blocked(request):
    v = cache.get(_ip_key(request))
    return bool(v) and v["n"] >= settings.LOGIN_IP_MAX_ATTEMPTS and time.time() - v["t"] <= settings.LOGIN_IP_WINDOW_MINUTES * 60


def _ip_msg():
    return (f"Too many failed attempts from your network. Try again in up to "
            f"{settings.LOGIN_IP_WINDOW_MINUTES} minutes.")


def _locked(username):
    return cache.get(_key(username), 0) >= MAX_ATTEMPTS


def _trusted(ip):
    return any(ip in net for net in settings.TRUSTED_PROXIES)


def client_ip(request):
    """The client's address. X-Forwarded-For is believed only when the request really came from a
    configured trusted proxy (DJANGO_TRUSTED_PROXIES); then the right-most address that is not itself a
    trusted proxy is used, so a client cannot choose its own IP by sending the header."""
    remote = request.META.get("REMOTE_ADDR")
    if not settings.TRUSTED_PROXIES or not remote:
        return remote
    try:
        if not _trusted(ipaddress.ip_address(remote)):
            return remote
        for part in reversed(request.META.get("HTTP_X_FORWARDED_FOR", "").split(",")):
            part = part.strip()
            if not part:
                continue
            addr = ipaddress.ip_address(part)
            if not _trusted(addr):
                return str(addr)
    except ValueError:
        return remote  # malformed header: do not let it pick the key
    return remote


def profile(user):
    p = getattr(user, "soc", None)
    if p is None:
        p, _ = Profile.objects.get_or_create(
            user=user, defaults={"role": "Admin" if user.is_superuser else "Viewer", "soc_lead": user.is_superuser})
        user.soc = p
    return p


def mfa_required(user):
    """True when the Zero Trust policy on the IAM page requires MFA for this account."""
    z = Setting.get("zt", {})
    role = rbac.role_of(user)[0]
    return bool(z.get("mfaAll") or (z.get("mfaAdm") and role == "Admin"))


def _safe_next(request, nxt):
    return nxt if nxt and url_has_allowed_host_and_scheme(nxt, {request.get_host()}, request.is_secure()) else None


def track_session(request, user, via_mfa=False):
    if not request.session.session_key:
        request.session.save()
    LoginSession.objects.update_or_create(
        session_key=request.session.session_key,
        defaults={"user": user, "ip": client_ip(request), "agent": request.META.get("HTTP_USER_AGENT", "")[:255],
                  "mfa": via_mfa, "last_seen": timezone.now()})


def active_sessions():
    """Sign-in sessions with activity within the idle limit (others are signed out on their next request)."""
    from datetime import timedelta
    return LoginSession.objects.filter(last_seen__gte=timezone.now() - timedelta(minutes=settings.SESSION_IDLE_MINUTES))


def purge_stale_sessions():
    """Remove sessions nobody can use any more: idle past the limit (e.g. browser closed without
    signing out) and expired Django sessions. Run by the engine about once a minute."""
    from datetime import timedelta
    from soc.services.engine import aud
    cutoff = timezone.now() - timedelta(minutes=settings.SESSION_IDLE_MINUTES)
    stale = list(LoginSession.objects.filter(last_seen__lt=cutoff).select_related("user"))
    for s in stale:
        aud(f"Session of {s.user.username} ended after {settings.SESSION_IDLE_MINUTES} min without activity "
            f"({s.device}, {s.ip or 'unknown IP'})", target=s.user.username)
    if stale:
        keys = [s.session_key for s in stale]
        Session.objects.filter(session_key__in=keys).delete()
        LoginSession.objects.filter(session_key__in=keys).delete()
    expired, _ = Session.objects.filter(expire_date__lt=timezone.now()).delete()
    return len(stale), expired


def end_sessions(user=None, keys=None, keep=None):
    """Sign out sessions immediately by deleting them from the session store."""
    qs = LoginSession.objects.all()
    if user is not None:
        qs = qs.filter(user=user)
    if keys is not None:
        qs = qs.filter(session_key__in=keys)
    if keep:
        qs = qs.exclude(session_key=keep)
    k = list(qs.values_list("session_key", flat=True))
    Session.objects.filter(session_key__in=k).delete()
    qs.delete()
    return len(k)


def _finish(request, user, remember, nxt, via_mfa):
    from soc.services.engine import aud
    login(request, user)
    if not remember:
        request.session.set_expiry(0)
    request.session["_act"] = time.time()
    track_session(request, user, via_mfa)
    with acting(user.username, client_ip(request)):
        aud(f"Sign-in: {user.username} from {client_ip(request)}" + (" (MFA)" if via_mfa else ""), target=user.username)
    if profile(user).must_change_password:
        return redirect(reverse("account") + "?change=1")
    if mfa_required(user) and not profile(user).mfa_enabled:
        return redirect(reverse("account") + "?setup=1")
    return redirect(_safe_next(request, nxt) or home_url(user))


def apply_pending_reset(username):
    """Make a scheduled self-service reset take effect once its cooling-off period has passed."""
    from soc.models import PendingPasswordReset
    from soc.services.engine import aud
    x = PendingPasswordReset.objects.select_related("user").filter(
        user__username=username, ready_at__lte=timezone.now()).first()
    if not x:
        return False
    u = x.user
    u.password = x.password
    u.save(update_fields=["password"])
    Profile.objects.filter(user=u).update(must_change_password=False)  # they chose this password themselves
    x.delete()
    end_sessions(user=u)
    with acting("system", None):
        aud(f"Scheduled password reset applied for {u.username} (requested via {x.method} from {x.ip})", target=u.username)
    return True


def cancel_pending_reset(user, why):
    from soc.models import PendingPasswordReset
    from soc.services.engine import aud
    n, _ = PendingPasswordReset.objects.filter(user=user).delete()
    if n:
        aud(f"Scheduled password reset for {user.username} cancelled: {why}", target=user.username)
    return bool(n)


# ------------------------------------------------------------------ views
def login_view(request):
    if request.user.is_authenticated:
        return redirect(home_url(request.user))
    nxt = request.POST.get("next") or request.GET.get("next") or ""
    ctx = {"next": nxt, "username": "", "error": None, "locked": False}
    if request.GET.get("reset") == "done":
        ctx["info"] = "Password changed. Sign in with your new password."
    if request.GET.get("expired"):
        ctx["info"] = "Verification timed out. Sign in again."
    if request.GET.get("idle"):
        ctx["info"] = f"You were signed out after {settings.SESSION_IDLE_MINUTES} minutes without activity."
    elif request.GET.get("ended"):
        ctx["info"] = "Your session has ended. Sign in again."
    if request.method == "POST":
        u = request.POST.get("username", "")
        ctx["username"] = u
        if _ip_blocked(request):
            ctx["error"] = _ip_msg()
        elif _locked(u):
            ctx["locked"] = True
            _ip_hit(request)
        else:
            pw = request.POST.get("password", "")
            apply_pending_reset(u)
            user = authenticate(request, username=u, password=pw)
            if user is not None:
                cache.delete(_key(u))
                cancel_pending_reset(user, "signed in with the current password")
                remember = bool(request.POST.get("remember"))
                if profile(user).mfa_enabled:
                    request.session["pre_mfa"] = {"uid": user.pk, "t": time.time(), "remember": remember, "next": nxt}
                    return redirect("login_verify")
                return _finish(request, user, remember, nxt, False)
            inactive = get_user_model().objects.filter(username=u, is_active=False).first()
            if inactive and inactive.check_password(pw):
                ctx["error"] = "This account is suspended. Contact your SOC administrator."
            else:
                left = _fail(u, request, "wrong username or password")
                if left <= 0:
                    ctx["locked"] = True
                else:
                    ctx["error"] = f"Incorrect username or password. {left} attempt{'s' if left != 1 else ''} left."
    ctx["lock_minutes"] = LOCK_MINUTES
    return render(request, "soc/auth/login.html", ctx)


def login_verify(request):
    """Step 2: TOTP code (or a one-time backup code) after a correct password."""
    pend = request.session.get("pre_mfa")
    if not pend or time.time() - pend["t"] > MFA_PENDING_SECONDS:
        request.session.pop("pre_mfa", None)
        return redirect(reverse("login") + "?expired=1" if pend else reverse("login"))
    user = get_user_model().objects.filter(pk=pend["uid"], is_active=True).first()
    if user is None:
        request.session.pop("pre_mfa", None)
        return redirect("login")
    p = profile(user)
    ctx = {"username": user.username, "backup": request.GET.get("backup") == "1" or request.POST.get("mode") == "backup",
           "error": None, "locked": False, "lock_minutes": LOCK_MINUTES, "left_codes": len(p.backup_codes)}
    if _locked(user.username):
        ctx["locked"] = True
    elif request.method == "POST" and _ip_blocked(request):
        ctx["error"] = _ip_msg()
    elif request.method == "POST":
        ok = False
        if request.POST.get("mode") == "backup":
            rest = mfa.use_backup_code(p.backup_codes, request.POST.get("backup_code", ""))
            if rest is not None:
                p.backup_codes = rest
                p.save(update_fields=["backup_codes"])
                ok = True
        else:
            code = request.POST.get("code") or "".join(request.POST.get(f"d{i}", "") for i in range(1, 7))
            st = mfa.verify(p.mfa_secret, code, p.mfa_last_step)
            if st:
                p.mfa_last_step = st
                p.save(update_fields=["mfa_last_step"])
                ok = True
        if ok:
            cache.delete(_key(user.username))
            del request.session["pre_mfa"]
            return _finish(request, user, pend["remember"], pend["next"], True)
        left = _fail(user.username, request, "wrong backup code" if ctx["backup"] else "wrong MFA code")
        if left <= 0:
            ctx["locked"] = True
        else:
            what = "backup code" if ctx["backup"] else "verification code"
            ctx["error"] = f"Incorrect {what}. {left} attempt{'s' if left != 1 else ''} left."
    return render(request, "soc/auth/verify.html", ctx)


def forgot_view(request):
    """Self-service reset with an authenticator/backup code; otherwise a request to the Admins.

    The response never reveals whether a username exists or has MFA."""
    from django.contrib.auth.password_validation import ValidationError, validate_password
    from soc.models import PasswordResetRequest
    from soc.services.engine import aud
    if request.user.is_authenticated:
        return redirect("account")
    ctx = {"username": "", "error": None, "sent": False, "pw_errors": [], "lock_minutes": LOCK_MINUTES}
    if request.method == "POST":
        un = request.POST.get("username", "").strip()
        code = request.POST.get("code", "").strip()
        p1, p2 = request.POST.get("new_password1", ""), request.POST.get("new_password2", "")
        ctx["username"] = un
        user = get_user_model().objects.filter(username=un, is_active=True).first()
        if _ip_blocked(request):
            ctx["error"] = _ip_msg()
        elif _locked(un):
            ctx["locked"] = True
            _ip_hit(request)
        elif code:
            p = profile(user) if user else None
            st = rest = None
            if p and p.mfa_enabled:
                if "-" in code or len(code) == 9:
                    rest = mfa.use_backup_code(p.backup_codes, code)
                else:
                    st = mfa.verify(p.mfa_secret, code, p.mfa_last_step)
            if st or rest is not None:
                if p1 != p2:
                    ctx["pw_errors"] = ["The two passwords do not match."]
                else:
                    try:
                        validate_password(p1, user)
                    except ValidationError as e:
                        ctx["pw_errors"] = list(e.messages)
                if not ctx["pw_errors"]:
                    from datetime import timedelta
                    from django.contrib.auth.hashers import make_password
                    from soc.models import PendingPasswordReset
                    if st:
                        p.mfa_last_step = st
                    else:
                        p.backup_codes = rest
                    p.save()
                    method = "MFA code" if st else "backup code"
                    ready = timezone.now() + timedelta(minutes=settings.RESET_DELAY_MINUTES)
                    PendingPasswordReset.objects.update_or_create(
                        user=user, defaults={"password": make_password(p1), "method": method,
                                             "ip": client_ip(request), "ready_at": ready})
                    cache.delete(_key(un))
                    aud(f"Password reset scheduled (self-service, {method}) for {un}, effective "
                        f"{timezone.localtime(ready):%H:%M} unless cancelled", target=un)
                    ctx["scheduled"] = timezone.localtime(ready)
                    ctx["delay"] = settings.RESET_DELAY_MINUTES
                    return render(request, "soc/auth/forgot.html", ctx)
            else:
                left = _fail(un, request, "password reset with an invalid code")
                ctx["locked"] = left <= 0
                ctx["error"] = None if ctx["locked"] else f"Username or code is not valid. {left} attempt{'s' if left != 1 else ''} left."
        else:
            _ip_hit(request)  # reset requests count too, so the form cannot be used to flood Admins
            if user and not PasswordResetRequest.objects.filter(user=user).exists():
                PasswordResetRequest.objects.create(user=user, ip=client_ip(request))
                aud(f"Password reset requested: {un} from {client_ip(request)}", target=un)
            ctx["sent"] = True
    return render(request, "soc/auth/forgot.html", ctx)


def tab_url(tab):
    if tab == "dashboard":
        return "/"
    if tab.startswith("std"):
        return f"/std/{tab[3:]}/"
    return f"/{tab}/"


def home_url(user):
    t = rbac.home_for(user)
    return tab_url(t) if t else reverse("account")


def no_access(request):
    return render(request, "soc/auth/no_access.html", {"role": rbac.role_of(request.user)[0]}, status=403)


@require_POST
def logout_view(request):
    from soc.services.engine import aud
    if request.user.is_authenticated:
        aud(f"Sign-out: {request.user.username}", target=request.user.username)
        LoginSession.objects.filter(session_key=request.session.session_key).delete()
    logout(request)
    return redirect("login")


# ------------------------------------------------------------------ middleware
class LoginRequiredMiddleware:
    """Login required, MFA enrolment when policy demands it, idle sign-out, and audit context."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        actor = request.user.username if request.user.is_authenticated else "anonymous"
        with acting(actor, client_ip(request)):
            return self._handle(request)

    def _handle(self, request):
        p = request.path
        if request.user.is_authenticated and self._idle_out(request):
            if p.startswith(("/api/", "/partials/")):
                return JsonResponse({"error": "Session expired"}, status=401)
            return redirect(f"{reverse('login')}?idle=1&next={p}")
        if not request.user.is_authenticated:
            if not p.startswith(PUBLIC):
                if p.startswith(("/api/", "/partials/")):
                    return JsonResponse({"error": "Authentication required"}, status=401)
                return redirect(f"{reverse('login')}?next={p}")
            return self.get_response(request)
        self._touch(request)
        if not p.startswith(MFA_SETUP_OK) and profile(request.user).must_change_password:
            if p.startswith(("/api/", "/partials/")):
                return JsonResponse({"ok": False, "flash": "Change your temporary password first"}, status=403)
            return redirect(reverse("account") + "?change=1")
        if not p.startswith(MFA_SETUP_OK) and mfa_required(request.user) and not profile(request.user).mfa_enabled:
            if p.startswith(("/api/", "/partials/")):
                return JsonResponse({"ok": False, "flash": "Set up MFA first"}, status=403)
            return redirect(reverse("account") + "?setup=1")
        return self.get_response(request)

    @staticmethod
    def _idle_out(request):
        """Sign out after SESSION_IDLE_MINUTES without user activity. Background polls
        (header X-Background: 1) do not count as activity, so an open tab still times out."""
        from soc.services.engine import aud
        now, limit = time.time(), settings.SESSION_IDLE_MINUTES * 60
        last = request.session.get("_act")
        if last and now - last > limit:
            u = request.user.username
            aud(f"Signed out after {settings.SESSION_IDLE_MINUTES} min without activity: {u}", target=u)
            LoginSession.objects.filter(session_key=request.session.session_key).delete()
            logout(request)
            return True
        if request.headers.get("X-Background") != "1" or last is None:
            request.session["_act"] = now
        return False

    @staticmethod
    def _touch(request):
        """Keep LoginSession.last_seen fresh (at most once a minute per session)."""
        now = time.time()
        if now - request.session.get("_seen", 0) < 60:
            return
        request.session["_seen"] = now
        k = request.session.session_key
        if k and not LoginSession.objects.filter(session_key=k).update(last_seen=timezone.now(), ip=client_ip(request)):
            track_session(request, request.user)

    def process_view(self, request, view_func, args, kwargs):
        m = request.resolver_match
        res = rbac.PAGE_RES.get(m.url_name if m else None)
        if res and not rbac.can_read(request.user, res):
            if m.url_name == "dashboard":
                return redirect(home_url(request.user))
            if m.url_name == "notifications":
                return HttpResponse("", status=403)
            return render(request, "soc/auth/no_access.html",
                          {"role": rbac.role_of(request.user)[0], "res": res, "home": home_url(request.user)}, status=403)
        return None
