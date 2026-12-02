"""Screenshot setiap halaman menu APSOVIA dan beri nomor pada setiap komponen (card).

Pemakaian (dari folder proyek):

    # 1) Login sekali. Jendela Chrome terbuka; username & password diisi dari environment
    #    (APSOVIA_USER / APSOVIA_PASS) bila ada, lalu Anda mengetik kode MFA sendiri.
    #    Sesi disimpan di docs/integrasi/.auth/state.json (tidak masuk git).
    .venv/bin/python docs/integrasi/capture.py login

    # 2) Ambil screenshot semua halaman memakai sesi tersebut.
    .venv/bin/python docs/integrasi/capture.py capture

Opsi: --base http://localhost:8080 (atau env APSOVIA_URL), --out docs/integrasi/screenshots

Hasil per halaman:
    NN-<halaman>.png            screenshot penuh
    NN-<halaman>-annotated.png  screenshot dengan kotak & nomor per komponen
    components.json             judul, selector, dan posisi (bounding box) setiap komponen

Kredensial tidak pernah ditulis ke file atau ke output.
"""
import argparse
import json
import os
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

HERE = Path(__file__).resolve().parent
AUTH = HERE / ".auth" / "state.json"

# (key, judul menu, grup menu, path) — urutan sesuai sidebar
PAGES = [
    ("dashboard", "Dashboard", "Summary", "/"),
    ("flow", "Security Flow", "Security Flow", "/flow/"),
    ("events", "Security Events", "Security Flow", "/events/"),
    ("engine", "Detection Engine", "Security Flow", "/engine/"),
    ("alerts", "Security Alerts", "Security Flow", "/alerts/"),
    ("cases", "Security Incident", "Security Flow", "/cases/"),
    ("resp", "Response Center", "Security Flow", "/resp/"),
    ("verify", "Verification & Reporting", "Security Flow", "/verify/"),
    ("threat", "Threat Incident", "Security Flow", "/threat/"),
    ("iam", "IAM & MFA", "Core Features", "/iam/"),
    ("fw", "Firewall & IPS", "Core Features", "/fw/"),
    ("dlp", "Encryption & DLP", "Core Features", "/dlp/"),
    ("siem", "SIEM", "Core Features", "/siem/"),
    ("vuln", "Vulnerability Scan", "Core Features", "/vuln/"),
    ("intel", "Threat Intel", "Intelligence & Governance", "/intel/"),
    ("risk", "Risk", "Intelligence & Governance", "/risk/"),
    ("mitre", "MITRE ATT&CK", "Intelligence & Governance", "/mitre/"),
    ("std0", "Standards · ISO/IEC 27001:2022", "Intelligence & Governance", "/std/0/"),
    ("std1", "Standards · NIST CSF 2.0", "Intelligence & Governance", "/std/1/"),
    ("std2", "Standards · CIS Controls v8", "Intelligence & Governance", "/std/2/"),
    ("std3", "Standards · OWASP Top 10", "Intelligence & Governance", "/std/3/"),
    ("ir", "Incident Playbook", "Intelligence & Governance", "/ir/"),
    ("audit", "Audit Log", "Intelligence & Governance", "/audit/"),
]

# Komponen = setiap card di area konten (#v), urut dari atas ke bawah, kiri ke kanan.
COLLECT_JS = r"""
() => {
  const els = Array.from(document.querySelectorAll('#v .card'))
    .filter(e => !e.parentElement.closest('#v .card'));          // hanya card terluar
  const out = els.map(e => {
    const r = e.getBoundingClientRect();
    const h = e.querySelector('h2, h3, .kt');
    let title = h ? h.innerText.trim().split('\n')[0] : '';
    if (e.classList.contains('chip') || !title) {                   // card KPI kecil: angka + label
      const lab = e.querySelector('span, small'); title = lab ? lab.innerText.trim() : title;
    }
    if (/^[\d\s.,:%/+-]*$/.test(title)) {                         // judul hanya angka/timer: pakai teks label
      const lines = e.innerText.split('\n').map(t => t.trim()).filter(t => t && !/^[\d\s.,:%/+-]*$/.test(t));
      title = lines[0] || title;
    }
    return {title: title.slice(0, 80), cls: e.className, id: e.id || '',
            x: Math.round(r.left + scrollX), y: Math.round(r.top + scrollY),
            w: Math.round(r.width), h: Math.round(r.height)};
  }).filter(c => c.w > 20 && c.h > 20);
  out.sort((a, b) => (Math.abs(a.y - b.y) < 12 ? a.x - b.x : a.y - b.y));
  out.forEach((c, i) => c.no = i + 1);
  return out;
}
"""

OVERLAY_JS = r"""
(comps) => {
  const layer = document.createElement('div');
  layer.id = '__annot'; layer.style.cssText = 'position:absolute;left:0;top:0;width:0;height:0;z-index:99999;pointer-events:none';
  comps.forEach(c => {
    const box = document.createElement('div');
    box.style.cssText = `position:absolute;left:${c.x - 3}px;top:${c.y - 3}px;width:${c.w + 6}px;height:${c.h + 6}px;` +
      'border:3px solid #E53935;border-radius:12px;box-sizing:border-box';
    const tag = document.createElement('div');
    tag.textContent = c.no;
    tag.style.cssText = `position:absolute;left:${c.x - 14}px;top:${c.y - 14}px;min-width:30px;height:30px;padding:0 6px;` +
      'border-radius:15px;background:#E53935;color:#fff;font:700 16px/30px Arial,sans-serif;text-align:center;' +
      'box-shadow:0 2px 6px rgba(0,0,0,.35);box-sizing:border-box';
    layer.appendChild(box); layer.appendChild(tag);
  });
  document.body.appendChild(layer);
}
"""

FREEZE_CSS = "*,*::before,*::after{animation:none!important;transition:none!important;caret-color:transparent!important}"


def browser(p, headless):
    return p.chromium.launch(channel="chrome", headless=headless)  # memakai Google Chrome yang terpasang


def do_login(base):
    AUTH.parent.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        b = browser(p, headless=False)
        ctx = b.new_context(viewport={"width": 1440, "height": 900})
        page = ctx.new_page()
        page.goto(base + "/login/")
        user, pw = os.environ.get("APSOVIA_USER"), os.environ.get("APSOVIA_PASS")
        if user and pw:
            page.fill("#id_username", user)
            page.fill("#id_password", pw)
            page.click("button[type=submit]")
        print("Selesaikan login (termasuk kode MFA) di jendela Chrome. Menunggu maksimal 5 menit…", flush=True)
        page.wait_for_url(lambda u: "/login" not in u and "/account" not in u, timeout=300_000)
        ctx.storage_state(path=str(AUTH))
        os.chmod(AUTH, 0o600)
        print(f"Sesi tersimpan: {AUTH}", flush=True)
        b.close()


def do_capture(base, out):
    if not AUTH.exists():
        sys.exit("Belum login. Jalankan dulu: capture.py login")
    out.mkdir(parents=True, exist_ok=True)
    report = []
    with sync_playwright() as p:
        b = browser(p, headless=True)
        ctx = b.new_context(storage_state=str(AUTH), viewport={"width": 1440, "height": 900}, device_scale_factor=1)
        page = ctx.new_page()
        for n, (key, title, group, path) in enumerate(PAGES, 1):
            page.goto(base + path, wait_until="load")
            if "/login" in page.url:
                sys.exit("Sesi sudah habis (logout otomatis). Jalankan ulang: capture.py login")
            page.add_style_tag(content=FREEZE_CSS)
            page.wait_for_timeout(1500)  # grafik & data awal selesai dimuat
            page.evaluate("document.documentElement.classList.remove('sb-c')")  # sidebar dalam keadaan lebar
            stem = f"{n:02d}-{key}"
            page.screenshot(path=str(out / f"{stem}.png"), full_page=True)
            comps = page.evaluate(COLLECT_JS)
            page.evaluate(OVERLAY_JS, comps)
            page.screenshot(path=str(out / f"{stem}-annotated.png"), full_page=True)
            report.append({"no": n, "key": key, "title": title, "group": group, "path": path,
                           "image": f"{stem}.png", "annotated": f"{stem}-annotated.png", "components": comps})
            print(f"{stem}: {len(comps)} komponen", flush=True)
        b.close()
    (out / "components.json").write_text(json.dumps(report, indent=1, ensure_ascii=False))
    print(f"Selesai: {len(report)} halaman → {out}", flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["login", "capture"])
    ap.add_argument("--base", default=os.environ.get("APSOVIA_URL", "http://localhost:8080"))
    ap.add_argument("--out", default=str(HERE / "screenshots"))
    a = ap.parse_args()
    (do_login if a.mode == "login" else lambda base: do_capture(base, Path(a.out)))(a.base.rstrip("/"))
