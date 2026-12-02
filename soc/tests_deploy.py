"""Production settings (B6 steps 1-3). Settings are read once per process, so each check starts Django in a
separate process with a production environment (DEBUG off, a throw-away random SECRET_KEY) against the test DB.

    python manage.py test soc.tests_deploy
"""
import json
import os
import secrets
import subprocess
import sys
from pathlib import Path

from django.db import connection
from django.test import TransactionTestCase

ROOT = Path(__file__).resolve().parents[1]

PROBE = r"""
import json, os, sys
sys.path.insert(0, os.environ["APSOVIA_ROOT"])
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
try:
    import django
    django.setup()
except Exception as e:
    print(json.dumps({"error": type(e).__name__, "msg": str(e)[:300]})); sys.exit(0)
from django.conf import settings
from django.test import Client
out = {"debug": settings.DEBUG, "secure_cookie": settings.SESSION_COOKIE_SECURE, "csrf_secure": settings.CSRF_COOKIE_SECURE,
       "ssl_redirect": settings.SECURE_SSL_REDIRECT, "hsts": settings.SECURE_HSTS_SECONDS,
       "hsts_sub": settings.SECURE_HSTS_INCLUDE_SUBDOMAINS, "proxy": bool(getattr(settings, "SECURE_PROXY_SSL_HEADER", None)),
       "sslmode": settings.DATABASES["default"].get("OPTIONS", {}).get("sslmode")}
c = Client(HTTP_HOST="soc.example.co.id")
r = c.get("/login/")
out["http"] = [r.status_code, r.get("Location", "")]
r = c.get("/login/", secure=True)
out["https"] = [r.status_code, r.get("Strict-Transport-Security", "")]
r = c.get("/login/", HTTP_X_FORWARDED_PROTO="https")
out["proxy_https"] = r.status_code
r = Client(HTTP_HOST="evil.example.com").get("/login/", secure=True)
out["bad_host"] = r.status_code
r = c.get("/no-such-page/", secure=True)
out["err"] = [r.status_code, "Traceback" in r.content.decode() or "Django" in r.content.decode()]
c.post("/login/", {"username": "x", "password": "y"}, secure=True)
from django.test import Client as C2
r = C2(enforce_csrf_checks=False, HTTP_HOST="soc.example.co.id").get("/login/", secure=True)
ck = r.cookies.get("csrftoken")
out["csrf_cookie_secure"] = bool(ck and ck["secure"])
print(json.dumps(out))
"""


class ProductionSettings(TransactionTestCase):
    def run_prod(self, **env):
        e = {k: v for k, v in os.environ.items() if not k.startswith(("DJANGO_", "POSTGRES_SSLMODE"))}
        e.update(APSOVIA_ROOT=str(ROOT), DJANGO_DEBUG="0", DJANGO_SECRET_KEY=secrets.token_urlsafe(48),
                 DJANGO_ALLOWED_HOSTS="soc.example.co.id", DJANGO_CSRF_TRUSTED_ORIGINS="https://soc.example.co.id",
                 POSTGRES_DB=connection.settings_dict["NAME"])
        e.update({k: v for k, v in env.items() if v is not None})
        for k, v in env.items():
            if v is None:
                e.pop(k, None)
        # not "manage.py test": the probe must see production settings, not the test runner's
        out = subprocess.run([sys.executable, "-c", PROBE], env=e, capture_output=True, text=True, timeout=120, cwd="/")
        self.assertTrue(out.stdout.strip(), out.stderr[-2000:])
        return json.loads(out.stdout.strip().splitlines()[-1])

    def test_production_refuses_to_start_without_a_real_secret_key(self):
        for bad in ("", "change-me", "short-key", "dev-only-insecure-key-change-me"):  # (unset falls back to .env)
            r = self.run_prod(DJANGO_SECRET_KEY=bad)
            self.assertEqual(r.get("error"), "ImproperlyConfigured", bad)

    def test_production_refuses_wildcard_hosts(self):
        self.assertEqual(self.run_prod(DJANGO_ALLOWED_HOSTS="*").get("error"), "ImproperlyConfigured")

    def test_https_cookies_hsts_and_errors(self):
        r = self.run_prod()
        self.assertFalse(r["debug"])
        self.assertTrue(r["secure_cookie"] and r["csrf_secure"] and r["ssl_redirect"])
        self.assertEqual(r["http"][0], 301, "plain http must be redirected")
        self.assertTrue(r["http"][1].startswith("https://soc.example.co.id/"), r["http"])
        self.assertEqual(r["https"][0], 200)
        self.assertIn("max-age=31536000", r["https"][1])
        self.assertNotIn("includeSubDomains", r["https"][1], "subdomains only on request")
        self.assertEqual(r["bad_host"], 400, "unknown Host header refused")
        self.assertIn(r["err"][0], (302, 404), "unknown page: sign-in redirect or 404")
        self.assertFalse(r["err"][1], "no debug details")
        self.assertTrue(r["csrf_cookie_secure"])
        self.assertEqual(r["proxy_https"], 301, "X-Forwarded-Proto is ignored unless DJANGO_BEHIND_PROXY=1")

    def test_behind_nginx(self):
        r = self.run_prod(DJANGO_BEHIND_PROXY="1", DJANGO_TRUSTED_PROXIES="127.0.0.1")
        self.assertTrue(r["proxy"])
        self.assertEqual(r["proxy_https"], 200, "nginx terminates TLS: X-Forwarded-Proto https is trusted")

    def test_optional_hardening_switches(self):
        r = self.run_prod(DJANGO_HSTS_INCLUDE_SUBDOMAINS="1", POSTGRES_SSLMODE="prefer")
        self.assertTrue(r["hsts_sub"])
        self.assertIn("includeSubDomains", r["https"][1])
        self.assertEqual(r["sslmode"], "prefer")

    def test_django_deploy_check_is_clean_with_full_hardening(self):
        e = dict(os.environ, DJANGO_DEBUG="0", DJANGO_SECRET_KEY=secrets.token_urlsafe(48), DJANGO_ALLOWED_HOSTS="soc.example.co.id",
                 DJANGO_HSTS_INCLUDE_SUBDOMAINS="1", DJANGO_HSTS_PRELOAD="1", POSTGRES_DB=connection.settings_dict["NAME"])
        out = subprocess.run([sys.executable, str(ROOT / "manage.py"), "check", "--deploy", "--fail-level", "WARNING"],
                             env=e, capture_output=True, text=True, timeout=120)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
