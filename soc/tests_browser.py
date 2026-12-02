"""Browser smoke tests: every page, as every role, in headless Chrome, with no JavaScript errors.

Each page is rendered by Django for that role, saved to a file that loads the real
static files (app.js, CSS) from a live test server, and opened in Chrome. A small
probe records JavaScript errors, then exercises common UI: a click in the content
area, the sidebar toggle, the notification bell and the Standards flyout (when the
role has them) and Escape.

    python manage.py test soc.tests_browser

Skipped automatically when Chrome is not installed (set CHROME_BIN to point at it).
"""
import os
import re
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from unittest import skipUnless

from django.contrib.staticfiles.testing import StaticLiveServerTestCase
from django.core.management import call_command
from django.test import Client

from soc import rbac

CHROME = os.environ.get("CHROME_BIN") or next(
    (p for p in ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", shutil.which("google-chrome") or "",
                 shutil.which("chromium") or "", shutil.which("chromium-browser") or "") if p and os.path.exists(p)), "")

PAGES = {  # url name -> path
    "dashboard": "/", "flow": "/flow/", "events": "/events/", "engine": "/engine/", "alerts": "/alerts/",
    "cases": "/cases/", "resp": "/resp/", "verify": "/verify/", "threat": "/threat/", "iam": "/iam/", "fw": "/fw/",
    "dlp": "/dlp/", "siem": "/siem/", "vuln": "/vuln/", "intel": "/intel/", "risk": "/risk/", "mitre": "/mitre/",
    "std": "/std/0/", "ir": "/ir/", "audit": "/audit/", "sources": "/sources/", "assets": "/assets/",
}
ROLES = ["Admin", "Analyst", "Engineer", "Viewer", "Vendor"]

PROBE_HEAD = """<script>window.__errs=[];
window.addEventListener("error",function(e){window.__errs.push(e.message||"error")});
window.addEventListener("unhandledrejection",function(e){var m=String(e.reason&&e.reason.message||e.reason);
  if(!/fetch|NetworkError|Load failed/i.test(m))window.__errs.push("promise: "+m)});</script>"""
PROBE_END = """<script>setTimeout(function(){
  function q(s){return document.querySelector(s)}
  function click(s){var e=q(s);if(e)e.dispatchEvent(new MouseEvent("click",{bubbles:true,cancelable:true}))}
  click("#v .card h2"); click("#sbtg"); click("#sbtg"); click("#bb"); click("#bb"); click("[data-fly]");
  document.dispatchEvent(new KeyboardEvent("keydown",{key:"Escape",bubbles:true}));
  setTimeout(function(){document.title="PROBE:"+(window.__errs.length?window.__errs.join(" | "):"ok")},300);
},700)</script>"""


@skipUnless(CHROME, "Chrome not found (set CHROME_BIN)")
class BrowserSmokeTests(StaticLiveServerTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tmp = tempfile.mkdtemp(prefix="apsovia-browser-")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)
        super().tearDownClass()

    def setUp(self):
        call_command("seed_demo", verbosity=0)
        from django.contrib.auth.models import User
        from soc.models import Profile, Setting
        z = Setting.get("zt", {})
        z.update(mfaAll=False, mfaAdm=False)
        Setting.put("zt", z)
        self.users = {}
        for r in ROLES:
            u = User.objects.create_user(f"t_{r.lower()}", password="x")
            Profile.objects.create(user=u, role=r, soc_lead=(r == "Admin"))
            self.users[r] = u

    def _page_file(self, client, role, path):
        r = client.get(path)
        self.assertEqual(r.status_code, 200, f"{role} {path}")
        html = r.content.decode()
        html = html.replace('"/static/', f'"{self.live_server_url}/static/')
        html = html.replace("<head>", "<head>" + PROBE_HEAD, 1).replace("</body>", PROBE_END + "</body>", 1)
        name = re.sub(r"\W+", "_", f"{role}{path}") + ".html"
        fp = os.path.join(self.tmp, name)
        with open(fp, "w") as f:
            f.write(html)
        return fp

    @staticmethod
    def _run_chrome(fp):
        cmd = [CHROME, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
               f"--user-data-dir={fp}.profile", "--virtual-time-budget=4000", "--window-size=1280,900",
               "--dump-dom", "file://" + fp]
        for attempt in range(2):  # a busy machine can stall one Chrome start; retry once before failing
            try:
                out = subprocess.run(cmd, capture_output=True, text=True, timeout=180).stdout
                break
            except subprocess.TimeoutExpired:
                out = ""
        else:
            return "Chrome did not finish within 180 s (machine too busy?)"
        m = re.search(r"<title>PROBE:([^<]*)</title>", out)
        return m.group(1) if m else "probe did not finish (script stopped?)"

    def test_every_page_every_role_has_no_js_errors(self):
        jobs = []
        for role in ROLES:
            c = Client()
            c.force_login(self.users[role])
            for name, path in PAGES.items():
                if rbac.can_read(self.users[role], rbac.PAGE_RES[name]):
                    jobs.append((role, path, self._page_file(c, role, path)))
            jobs.append((role, "/account/", self._page_file(c, role, "/account/")))
        with ThreadPoolExecutor(max_workers=3) as ex:
            results = list(ex.map(lambda j: (j[0], j[1], self._run_chrome(j[2])), jobs))
        failures = [f"{role} {path}: {res}" for role, path, res in results if res != "ok"]
        self.assertGreater(len(results), 40)
        self.assertEqual(failures, [], "JavaScript errors:\n" + "\n".join(failures))
