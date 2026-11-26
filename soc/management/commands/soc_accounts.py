"""Manage sign-in accounts and their SOC roles.

  python manage.py soc_accounts list
  python manage.py soc_accounts set <username> --role Analyst [--lead | --no-lead] [--password]
  python manage.py soc_accounts rename <old> <new>
  python manage.py soc_accounts demo        # one account per role, random passwords printed once
"""
import secrets

from django.contrib.auth.models import User
from django.core.management.base import BaseCommand, CommandError

from soc import rbac
from soc.models import Profile

ROLES = [r for r, _ in Profile.ROLES]
DEMO = [("rina", "Rina", "Putri", "Admin", True), ("dimas", "Dimas", "Pratama", "Analyst", False),
        ("ayu", "Ayu", "Lestari", "Engineer", False), ("budi", "Budi", "Santoso", "Viewer", False),
        ("vendor", "Vendor", "Support", "Vendor", False)]


class Command(BaseCommand):
    help = "List accounts, assign SOC roles, or create one demo account per role."

    def add_arguments(self, p):
        p.add_argument("cmd", choices=["list", "set", "rename", "demo"])
        p.add_argument("username", nargs="?")
        p.add_argument("new_name", nargs="?")
        p.add_argument("--role", choices=ROLES)
        p.add_argument("--lead", dest="lead", action="store_true", default=None)
        p.add_argument("--no-lead", dest="lead", action="store_false")
        p.add_argument("--password", action="store_true", help="Generate and print a new password")

    def handle(self, cmd, username=None, new_name=None, role=None, lead=None, password=False, **o):
        if cmd == "list":
            for u in User.objects.order_by("username"):
                r, ld = rbac.role_of(u)
                src = "" if hasattr(u, "soc") else "  (no profile: default)"
                self.stdout.write(f"{u.username:<12} {r:<9} {'SOC Lead' if ld else '':<9}{'active' if u.is_active else 'disabled'}{src}")
            return
        if cmd == "rename":
            if not (username and new_name):
                raise CommandError("usage: soc_accounts rename <old> <new>")
            try:
                u = User.objects.get(username=username)
            except User.DoesNotExist:
                raise CommandError(f"No account named {username}")
            if User.objects.filter(username__iexact=new_name).exclude(pk=u.pk).exists():
                raise CommandError(f"{new_name} is already taken")
            u.username = new_name
            u.full_clean(exclude=["password"])
            u.save(update_fields=["username"])
            self.stdout.write(self.style.SUCCESS(f"{username} -> {new_name} (role and password unchanged)"))
            return
        if cmd == "set":
            if not username:
                raise CommandError("username is required")
            u, made = User.objects.get_or_create(username=username)
            p, _ = Profile.objects.get_or_create(user=u, defaults={"role": role or "Viewer"})
            if role:
                p.role = role
            if lead is not None:
                p.soc_lead = lead
            p.save()
            msg = f"{u.username}: {p.role}{' + SOC Lead' if p.soc_lead else ''}"
            if made or password:
                pw = secrets.token_urlsafe(9)
                u.set_password(pw)
                u.save()
                msg += f"  password: {pw}"
            self.stdout.write(self.style.SUCCESS(msg))
            return
        self.stdout.write(f"{'username':<10} {'role':<9} {'SOC Lead':<9} password")
        for un, fn, ln, r, ld in DEMO:
            u, _ = User.objects.get_or_create(username=un, defaults={"first_name": fn, "last_name": ln})
            pw = secrets.token_urlsafe(9)
            u.set_password(pw)
            u.save()
            Profile.objects.update_or_create(user=u, defaults={"role": r, "soc_lead": ld})
            self.stdout.write(f"{un:<10} {r:<9} {'yes' if ld else '':<9} {pw}")
