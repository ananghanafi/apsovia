"""My Account: self-service MFA enrolment, backup codes, password and own sessions."""
from django.contrib.auth import update_session_auth_hash
from django.contrib.auth.forms import PasswordChangeForm
from django.shortcuts import redirect
from django.utils import timezone

from soc import mfa
from soc.auth import active_sessions, end_sessions, mfa_required, profile
from soc.models import LoginSession
from soc.services.engine import aud
from soc.views import page


def account(request):
    u, p = request.user, profile(request.user)
    s = request.session
    msg = err = None
    pw_form = PasswordChangeForm(u)
    if request.method == "POST":
        a = request.POST.get("a")
        if a == "mfa_start":
            s["mfa_setup"] = mfa.new_secret()
        elif a == "mfa_cancel":
            s.pop("mfa_setup", None)
        elif a == "mfa_confirm":
            sec = s.get("mfa_setup")
            st = mfa.verify(sec, request.POST.get("code"), 0) if sec else None
            if st:
                plain, hashed = mfa.new_backup_codes()
                p.mfa_secret, p.mfa_enabled, p.mfa_last_step, p.mfa_since, p.backup_codes = sec, True, st, timezone.now(), hashed
                p.save()
                s.pop("mfa_setup", None)
                s["show_codes"] = plain
                LoginSession.objects.filter(session_key=s.session_key).update(mfa=True)
                aud(f"MFA enabled: {u.username}")
                msg = "MFA is on. Save your backup codes now."
            else:
                err = "That code is not valid. Check the time on your phone and try the newest code."
        elif a in ("mfa_disable", "codes"):
            if not u.check_password(request.POST.get("password", "")):
                err = "Incorrect password."
            elif a == "mfa_disable":
                if mfa_required(u):
                    err = "Your organisation's policy requires MFA for this account, so it cannot be turned off."
                else:
                    p.mfa_enabled, p.mfa_secret, p.backup_codes, p.mfa_since = False, "", [], None
                    p.save()
                    aud(f"MFA disabled: {u.username}")
                    msg = "MFA is off."
            else:
                plain, p.backup_codes = mfa.new_backup_codes()
                p.save(update_fields=["backup_codes"])
                s["show_codes"] = plain
                aud(f"Backup codes regenerated: {u.username}")
                msg = "New backup codes created. The old ones no longer work."
        elif a == "password":
            pw_form = PasswordChangeForm(u, request.POST)
            if pw_form.is_valid():
                pw_form.save()
                update_session_auth_hash(request, u)
                if p.must_change_password:
                    p.must_change_password = False
                    p.save(update_fields=["must_change_password"])
                n = end_sessions(user=u, keep=s.session_key)
                aud(f"Password changed: {u.username} ({n} other session{'s' if n != 1 else ''} signed out)")
                msg = "Password changed. Your other sessions were signed out."
                pw_form = PasswordChangeForm(u)
            else:
                err = "Password not changed. See the messages below."
        elif a == "end":
            k = request.POST.get("k", "")
            if k != s.session_key and LoginSession.objects.filter(user=u, session_key=k).exists():
                end_sessions(keys=[k])
                aud(f"Session ended by {u.username}")
                msg = "Session signed out."
        elif a == "end_others":
            n = end_sessions(user=u, keep=s.session_key)
            aud(f"{u.username} signed out {n} other session(s)")
            msg = f"{n} other session{'s' if n != 1 else ''} signed out."
        if msg or err:
            s["acct_flash"] = {"msg": msg, "err": err}
        if a != "password" or pw_form.is_bound is False:
            q = "?setup=1" if request.GET.get("setup") else ("?change=1" if p.must_change_password else "")
            return redirect(request.path + q)
    flash = s.pop("acct_flash", None) or {}
    setup = s.get("mfa_setup")
    qr = ""
    if setup:
        import segno
        qr = segno.make(mfa.uri(setup, u.username), error="m").svg_inline(scale=6, border=4, omitsize=True, dark="#000000", light="#FFFFFF")
    return page(request, "account", prof=p, setup=setup, setup_key=mfa.pretty(setup) if setup else "", qr=qr,
                setup_uri=mfa.uri(setup, u.username) if setup else "", codes=s.pop("show_codes", None),
                required=mfa_required(u), force=bool(request.GET.get("setup")) and not p.mfa_enabled, must_change=p.must_change_password,
                pw_form=pw_form, msg=msg or flash.get("msg"), err=err or flash.get("err"),
                sessions=active_sessions().filter(user=u), current=s.session_key)
