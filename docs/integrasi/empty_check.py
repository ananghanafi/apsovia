"""Uji tampilan setiap halaman saat database KOSONG (tanpa data dummy), tanpa menyentuh database asli.

Pemakaian (lihat README di folder ini untuk langkah lengkap):
    1. Buat database kosong terpisah, migrate, dan jalankan server kedua:
         createdb apsovia_emptycheck
         POSTGRES_DB=apsovia_emptycheck DEMO_MODE=0 .venv/bin/python manage.py migrate
         POSTGRES_DB=apsovia_emptycheck DEMO_MODE=0 .venv/bin/python manage.py createcachetable
         POSTGRES_DB=apsovia_emptycheck DEMO_MODE=0 .venv/bin/python manage.py runserver 127.0.0.1:8091
    2. Buat satu akun Admin di database itu, simpan password-nya di docs/integrasi/.auth/emptycheck.pw
    3. .venv/bin/python docs/integrasi/empty_check.py
    4. Hapus database uji: dropdb apsovia_emptycheck

Hasil: docs/integrasi/screenshots/empty/NN-<halaman>.png dan empty_report.json
(status HTTP, error JavaScript, teks "empty state" yang tampil per halaman).
"""
import json
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))
from capture import FREEZE_CSS, PAGES  # noqa: E402

HERE = Path(__file__).resolve().parent
BASE = "http://127.0.0.1:8091"
OUT = HERE / "screenshots" / "empty"

SCAN_JS = r"""
() => {
  const cards = Array.from(document.querySelectorAll('#v .card')).filter(e => !e.parentElement.closest('#v .card'));
  return cards.map(c => {
    const t = (c.querySelector('h2, .kt, b') || {}).innerText || '';
    const txt = c.innerText.replace(/\s+/g, ' ').trim();
    const empty = /no |none|not yet|belum|nothing|empty|0 /i.test(txt);
    return {title: t.trim().split('\n')[0].slice(0, 60), text: txt.slice(0, 160), hasEmptyText: empty,
            h: Math.round(c.getBoundingClientRect().height)};
  });
}
"""


def main():
    pw = (HERE / ".auth" / "emptycheck.pw").read_text().strip()
    OUT.mkdir(parents=True, exist_ok=True)
    report = []
    with sync_playwright() as p:
        b = p.chromium.launch(channel="chrome", headless=True)
        ctx = b.new_context(viewport={"width": 1440, "height": 900})
        page = ctx.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(BASE + "/login/")
        page.fill("#id_username", "emptycheck")
        page.fill("#id_password", pw)
        page.click("button[type=submit]")
        page.wait_for_load_state("load")
        for n, (key, title, group, path) in enumerate(PAGES, 1):
            errors.clear()
            resp = page.goto(BASE + path, wait_until="load")
            status = resp.status if resp else None
            page.add_style_tag(content=FREEZE_CSS)
            page.wait_for_timeout(1200)
            stem = f"{n:02d}-{key}"
            page.screenshot(path=str(OUT / f"{stem}.png"), full_page=True)
            server_error = page.locator("text=Traceback").count() > 0 or (status or 0) >= 500
            cards = page.evaluate(SCAN_JS) if status == 200 else []
            report.append({"no": n, "key": key, "title": title, "path": path, "status": status,
                           "server_error": server_error, "js_errors": list(errors), "cards": cards,
                           "image": f"empty/{stem}.png"})
            print(f"{stem}: HTTP {status}  js_errors={len(errors)}  cards={len(cards)}", flush=True)
        b.close()
    (OUT / "empty_report.json").write_text(json.dumps(report, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
