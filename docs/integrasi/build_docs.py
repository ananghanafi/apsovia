"""Bangun dokumen Word analisis integrasi dari screenshot + analysis.py.

    .venv/bin/python docs/integrasi/build_docs.py

Input : screenshots/components.json, screenshots/*-annotated.png, screenshots/empty/empty_report.json, analysis.py
Output: diagrams/*.png dan Analisis_Integrasi_Data_APSOVIA.docx
"""
import json
from datetime import date
from html import escape
from pathlib import Path

from docx import Document
from docx.enum.section import WD_ORIENT
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor
from playwright.sync_api import sync_playwright

import analysis as A

HERE = Path(__file__).resolve().parent
SHOTS = HERE / "screenshots"
DIAG = HERE / "diagrams"
OUT = HERE / "Analisis_Integrasi_Data_APSOVIA.docx"
NAVY, ORANGE, RED = RGBColor(0x0E, 0x16, 0x30), RGBColor(0xC7, 0x7A, 0x00), RGBColor(0xC6, 0x28, 0x28)

# ------------------------------------------------------------------ diagrams (HTML rendered by Chrome)
DIAG_CSS = """
body{margin:0;font-family:Arial,sans-serif;background:#fff}
.wrap{display:flex;align-items:stretch;gap:0;padding:18px;width:max-content}
.col{display:flex;flex-direction:column;justify-content:center;gap:8px;min-width:190px;max-width:230px}
.h{font:700 12px Arial;color:#555;text-transform:uppercase;letter-spacing:.06em;text-align:center;margin-bottom:2px}
.b{border:2px solid #2B4A9C;border-radius:10px;padding:8px 10px;font-size:13px;color:#0E1630;background:#EEF2FB;text-align:center}
.b.src{border-color:#C77A00;background:#FFF5E5}.b.todo{border-style:dashed;border-color:#C62828;background:#FFF0EF}
.b.db{border-color:#2E7D32;background:#EDF7EE}.b.ui{border-color:#0E1630;background:#E8EAF0}
.arr{display:flex;align-items:center;justify-content:center;width:46px;font-size:28px;color:#2B4A9C}
.note{font-size:11px;color:#666;margin-top:4px;text-align:center}
"""


def col(title, items, cls=""):
    return (f'<div class="col"><div class="h">{escape(title)}</div>'
            + "".join(f'<div class="b {cls}">{escape(i)}</div>' for i in items) + "</div>")


def page_diagram_html(key, spec):
    srcs, tables, view, tpl = spec["flow"]
    internal = all(s.startswith(("Konfigurasi", "Mesin", "soc_", "Analis", "Akun", "Aplikasi", "Input manual", "Penilaian")) for s in srcs)
    ingest = ["Sudah ada: dihitung di dalam APSOVIA"] if internal else \
        ["Ingest API / syslog receiver (BELUM ADA)", "Parser + normalisasi + GeoIP (BELUM ADA)"]
    return ('<div class="wrap">' + col("Sumber data", srcs, "src") + '<div class="arr">→</div>'
            + col("Penerimaan di server Django", ingest, "" if internal else "todo") + '<div class="arr">→</div>'
            + col("Database (model / tabel)", tables, "db") + '<div class="arr">→</div>'
            + col("View / API", [view, "+ /api/tick (status, 1,5 dtk)"]) + '<div class="arr">→</div>'
            + col("Tampilan", [tpl, "auto-refresh halaman"], "ui") + "</div>")


OVERALL_HTML = ('<div class="wrap">'
    + col("Sumber data", ["S1 Firewall / WAF / IPS", "S3 AD / Entra / VPN", "S4 EDR / antivirus", "S5 Vulnerability scanner",
                          "S6 Threat intel feed", "S9 KMS / CMDB", "S10 CDN anti-DDoS", "S11 NetFlow / SNMP"], "src")
    + '<div class="arr">→</div>'
    + col("Pengumpul (opsional)", ["Wazuh / Elastic (S2)", "rsyslog / Fluent Bit"], "src")
    + '<div class="arr">→</div>'
    + col("Server Django (BELUM ADA)", ["POST /api/ingest (token per sumber)", "Syslog receiver 514/6514",
                                         "Konektor API terjadwal", "Parser · normalisasi · GeoIP · intel"], "todo")
    + '<div class="arr">→</div>'
    + col("PostgreSQL", ["soc_securityevent (origin=ingested)", "soc_vulnerability, soc_iocfeed", "soc_firewallrule, soc_logsource",
                          "soc_alert · soc_incident · soc_responseaction", "soc_auditlog · soc_notificationlog"], "db")
    + '<div class="arr">→</div>'
    + col("Mesin (run_engine, 1 dtk)", ["10 aturan deteksi", "Alert → Incident → Aksi", "Verifikasi · SLA",
                                         "Email Critical (Blast Gateway)", "Konektor aksi (BELUM ADA)"])
    + '<div class="arr">→</div>'
    + col("Tampilan", ["23 halaman konsol", "/api/tick status", "Audit log & laporan"], "ui")
    + "</div>")


def render_diagrams():
    DIAG.mkdir(exist_ok=True)
    jobs = [(k, page_diagram_html(k, s)) for k, s in A.PAGES.items()] + [("_overall", OVERALL_HTML)]
    with sync_playwright() as p:
        b = p.chromium.launch(channel="chrome", headless=True)
        pg = b.new_page(device_scale_factor=2)
        for k, html in jobs:
            pg.set_content(f"<style>{DIAG_CSS}</style>{html}")
            pg.locator(".wrap").screenshot(path=str(DIAG / f"{k}.png"))
        b.close()


# ------------------------------------------------------------------ docx helpers
def shade(cell, hex_):
    tcPr = cell._tc.get_or_add_tcPr()
    s = OxmlElement("w:shd")
    s.set(qn("w:val"), "clear")
    s.set(qn("w:color"), "auto")
    s.set(qn("w:fill"), hex_)
    tcPr.append(s)


def repeat_header(row):
    trPr = row._tr.get_or_add_trPr()
    h = OxmlElement("w:tblHeader")
    h.set(qn("w:val"), "true")
    trPr.append(h)


def set_cell(cell, text, size=7.5, bold=False, color=None):
    cell.text = ""
    p = cell.paragraphs[0]
    p.paragraph_format.space_after = Pt(0)
    r = p.add_run(text)
    r.font.size = Pt(size)
    r.bold = bold
    if color:
        r.font.color.rgb = color


def table(doc, headers, rows, widths, size=7.5, status_col=None):
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    for i, h in enumerate(headers):
        c = t.rows[0].cells[i]
        set_cell(c, h, size, True, RGBColor(0xFF, 0xFF, 0xFF))
        shade(c, "0E1630")
    repeat_header(t.rows[0])
    for row in rows:
        cells = t.add_row().cells
        for i, v in enumerate(row):
            col_ = None
            if status_col is not None and i == status_col:
                col_ = RED if v.startswith(("MENYESATKAN", "BAHAYA", "PERBAIKI")) else RGBColor(0x2E, 0x7D, 0x32) if v.startswith("OK") else None
            set_cell(cells[i], str(v), size, color=col_)
    for row in t.rows:
        for i, w in enumerate(widths):
            row.cells[i].width = Inches(w)
    # Word uses the table grid and table width, not only cell widths
    tblPr = t._tbl.tblPr
    tw = OxmlElement("w:tblW")
    tw.set(qn("w:w"), str(int(sum(widths) * 1440)))
    tw.set(qn("w:type"), "dxa")
    for old in tblPr.findall(qn("w:tblW")):
        tblPr.remove(old)
    tblPr.append(tw)
    lay = OxmlElement("w:tblLayout")
    lay.set(qn("w:type"), "fixed")
    tblPr.append(lay)
    for gc, w in zip(t._tbl.tblGrid.findall(qn("w:gridCol")), widths):
        gc.set(qn("w:w"), str(int(w * 1440)))
    return t


def para(doc, text, size=10, bold=False, italic=False, color=None, after=4):
    p = doc.add_paragraph()
    r = p.add_run(text)
    r.font.size = Pt(size)
    r.bold, r.italic = bold, italic
    if color:
        r.font.color.rgb = color
    p.paragraph_format.space_after = Pt(after)
    return p


def bullet(doc, text, size=10):
    p = doc.add_paragraph(style="List Bullet")
    r = p.add_run(text)
    r.font.size = Pt(size)
    p.paragraph_format.space_after = Pt(2)
    return p


def numbered(doc, text, size=10):
    p = doc.add_paragraph(style="List Number")
    r = p.add_run(text)
    r.font.size = Pt(size)
    p.paragraph_format.space_after = Pt(2)
    return p


def code(doc, lines):
    for ln in lines:
        p = doc.add_paragraph()
        r = p.add_run(ln)
        r.font.name = "Courier New"
        r.font.size = Pt(8)
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.left_indent = Inches(0.3)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def picture_nopil(doc, path, max_w=10.3, max_h=6.6):
    import struct
    with open(path, "rb") as f:
        head = f.read(24)
    w, h = struct.unpack(">II", head[16:24])
    if w / h > max_w / max_h:
        doc.add_picture(str(path), width=Inches(max_w))
    else:
        doc.add_picture(str(path), height=Inches(max_h))
    doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER


# ------------------------------------------------------------------ document
def build():
    report = json.loads((SHOTS / "components.json").read_text())
    empty = {p["key"]: p for p in json.loads((SHOTS / "empty" / "empty_report.json").read_text())}
    doc = Document()
    st = doc.styles["Normal"]
    st.font.name, st.font.size = "Arial", Pt(10)
    for lvl, size in ((1, 16), (2, 13), (3, 11)):
        hs = doc.styles[f"Heading {lvl}"]
        hs.font.name, hs.font.size, hs.font.color.rgb = "Arial", Pt(size), NAVY
        hs.paragraph_format.keep_with_next = True
        hs.paragraph_format.space_before, hs.paragraph_format.space_after = Pt(10 if lvl > 1 else 14), Pt(4)
    sec = doc.sections[0]
    sec.orientation = WD_ORIENT.LANDSCAPE
    sec.page_width, sec.page_height = Inches(11.69), Inches(8.27)
    for m in ("left_margin", "right_margin"):
        setattr(sec, m, Inches(0.6))
    sec.top_margin = sec.bottom_margin = Inches(0.55)
    fp = sec.footer.paragraphs[0]
    fp.text = "APSOVIA — Analisis Integrasi Data Asli · dokumen internal"
    fp.runs[0].font.size = Pt(8)

    # ---- cover
    para(doc, "APSOVIA — Cyber Security System", 12, color=ORANGE, after=2)
    para(doc, "Analisis Integrasi Data Asli & Rencana Pengosongan Data Dummy", 22, True, color=NAVY, after=6)
    para(doc, f"Tanggal: {date.today():%d %B %Y}  ·  Lingkungan: http://localhost:8080 (data dummy masih ada)  ·  "
              f"Kode: commit 61ff632", 10, after=10)
    para(doc, "Tujuan dokumen", 12, True)
    for t in ["Menjelaskan, untuk setiap komponen di 23 halaman menu, data apa yang ditampilkan, dari mana data aslinya nanti "
              "diambil, bagaimana cara pengambilannya, aturan pengolahannya, dan seberapa sering diperbarui.",
              "Menunjukkan lokasi data dummy saat ini (tabel database dan baris kode) dan cara mengosongkannya dengan aman.",
              "Menilai tampilan setiap komponen setelah dummy dikosongkan, berdasarkan uji nyata pada database kosong terpisah."]:
        bullet(doc, t)
    para(doc, "Cara dokumen ini dibuat", 12, True)
    for t in ["Screenshot diambil otomatis dengan Playwright (docs/integrasi/capture.py) memakai akun Admin; kredensial tidak dicatat.",
              "Nomor merah pada screenshot ditentukan dari posisi (bounding box) setiap card di DOM.",
              "Kolom 'Kondisi Saat Dikosongkan' berasal dari uji di database kosong terpisah (apsovia_emptycheck, docs/integrasi/empty_check.py): "
              "ke-23 halaman terbuka tanpa error server (HTTP 200) dan tanpa error JavaScript. Database asli tidak diubah.",
              "Tidak ada kode aplikasi atau data yang diubah atau dihapus untuk membuat dokumen ini."]:
        bullet(doc, t)
    doc.add_page_break()

    # ---- key findings
    doc.add_heading("Temuan Utama (baca sebelum mengosongkan data)", 1)
    findings = [
        ("BAHAYA", "Jangan mengosongkan tabel soc_detectionrule. Isinya status 10 aturan deteksi. Bila kosong, mesin tetap berjalan "
                   "tetapi tidak mendeteksi apa pun dan tidak ada pesan error (halaman Detection Engine menampilkan 0/10)."),
        ("BAHAYA", "Jangan menghapus akun (auth_user, soc_profile) dan konfigurasi (soc_setting). Itu data asli, bukan dummy."),
        ("PENTING", "Sebagian data dummy ada di KODE, bukan di database, sehingga tidak hilang saat database dikosongkan: grafik trafik "
                    "Firewall (views.py:591), grafik EPS SIEM (views.py:724), hasil IOC Reputation Check (views.py:758), dan skor kepatuhan "
                    "Standards (catalog.py:172). Lihat bagian 'Daftar Lokasi Data Dummy'."),
        ("PENTING", "Simulator harus dimatikan dulu (DEMO_MODE=0 di .env + restart mesin). Bila tidak, event palsu akan langsung terisi lagi."),
        ("PENTING", "Belum ada jalur penerimaan data asli (ingest API, syslog receiver, konektor). Setelah dikosongkan, semua angka 0 sampai jalur itu dibangun."),
        ("TAMPILAN", "Tidak ada halaman yang error saat kosong, tetapi beberapa komponen menampilkan angka menyesatkan (mis. '100% encrypted', "
                     "'75% compliant', panah '▲ 0.0%') atau kotak kosong tanpa pesan. Daftarnya ada di bagian 'Komponen yang Perlu Empty State'."),
        ("KONFIRMASI", "Tool keamanan organisasi belum ditentukan. Setiap komponen diberi opsi sumber (kode S1–S11) beserta kelebihan/kekurangannya; "
                       "komponen dengan sumber belum jelas ditandai 'PERLU KONFIRMASI'."),
    ]
    table(doc, ["Tingkat", "Temuan"], findings, [1.2, 9.2], size=9)
    doc.add_paragraph()

    # ---- legend & sources
    doc.add_heading("Cara Membaca Tabel", 1)
    for t in ["Kolom 'Sumber Data' memakai kode S1–S11 (tabel di bawah). Bila ada beberapa opsi, semua disebut.",
              "Kolom 'Frekuensi Update': mesin deteksi memproses event baru setiap 1 detik; halaman memperbarui diri otomatis setiap 2–6 detik "
              "(mekanisme polling, bukan push instan).",
              "Kolom 'Kondisi Saat Dikosongkan': OK = sudah rapi; PERBAIKI = perlu tampilan kosong (empty state); MENYESATKAN = angka/visual salah "
              "saat kosong; BAHAYA = fungsi berhenti."]:
        bullet(doc, t)
    doc.add_heading("Opsi Sumber Data (S1–S11)", 2)
    table(doc, ["Kode", "Sumber", "Contoh produk / data", "Kelebihan", "Kekurangan"],
          [list(s) for s in A.SOURCES], [0.5, 1.6, 3.0, 2.6, 2.7], size=8)
    doc.add_page_break()

    # ---- per screen
    head = ["No", "Komponen", "Data", "Sumber Data", "Metode Pengambilan", "Logika / Aturan", "Frekuensi Update",
            "Lokasi Dummy di Kode", "Kondisi Saat Dikosongkan"]
    widths = [0.32, 1.05, 1.5, 1.25, 1.1, 1.25, 0.8, 1.55, 1.63]
    for p in report:
        spec = A.PAGES[p["key"]]
        doc.add_heading(f"{p['no']}. {p['title']}  ({p['path']})", 1)
        para(doc, f"Menu: {p['group']}. {spec['intro']}", 10, after=6)
        doc.add_heading("Screenshot bernomor", 3)
        picture_nopil(doc, SHOTS / p["annotated"])
        doc.add_heading("Tabel komponen", 3)
        rows = [[str(c["no"])] + list(r) for c, r in zip(p["components"], spec["rows"])]
        table(doc, head, rows, widths, size=7.5, status_col=8)
        e = empty[p["key"]]
        para(doc, f"Uji database kosong: HTTP {e['status']}, error JavaScript: {len(e['js_errors'])}.", 8.5, italic=True, after=6)
        doc.add_heading("Diagram alur data", 3)
        picture_nopil(doc, DIAG / f"{p['key']}.png", max_w=10.3, max_h=3.2)
        doc.add_page_break()

    # ---- overall
    doc.add_heading("Diagram Alur Integrasi Keseluruhan", 1)
    picture_nopil(doc, DIAG / "_overall.png", max_w=10.3, max_h=4.2)
    para(doc, "Kotak bergaris putus merah = belum ada dan harus dibangun. Hanya event dengan origin='ingested' yang dapat memicu email Critical.",
         9, italic=True)
    for t in ["Sumber data mengirim log (syslog/agent) atau ditarik lewat API secara terjadwal.",
              "Server Django menerima, memvalidasi token, mem-parsing ke format SecurityEvent, menambah negara (GeoIP) dan reputasi (intel), "
              "lalu menyimpan dengan origin='ingested'.",
              "Mesin run_engine (sudah ada) memproses event setiap detik: 10 aturan deteksi → alert → incident → aksi respons → verifikasi, "
              "serta email Critical lewat Blast Gateway.",
              "Halaman konsol membaca tabel tersebut dan memperbarui diri setiap 2–6 detik."]:
        numbered(doc, t)
    doc.add_page_break()

    # ---- dummy locations
    doc.add_heading("Daftar Lengkap Lokasi Data Dummy", 1)
    doc.add_heading("A. Di database (PostgreSQL, diisi oleh seed_demo.py dan simulator)", 2)
    table(doc, ["Tabel", "Isi", "Kategori", "Catatan"], [list(t) for t in A.TABLES], [2.6, 2.4, 2.6, 2.8], size=8)
    doc.add_heading("B. Di kode (tidak ikut hilang saat database dikosongkan)", 2)
    table(doc, ["Lokasi", "Isi dummy", "Saran"], [list(t) for t in A.CODE_DUMMY], [2.2, 4.4, 3.8], size=8)
    doc.add_heading("C. Langkah aman mengosongkan data dummy", 2)
    steps = [
        "Backup terenkripsi: scripts/backup_db.sh. Pastikan file .dump.enc baru ada di ~/APSOVIA-backups dan uji pulihkan ke database terpisah "
        "(lihat docs/LAPORAN_PERUBAHAN.md bagian 2). Simpan BACKUP_ENCRYPTION_KEY dan MFA_ENCRYPTION_KEY di password manager.",
        "Arsipkan audit log: Audit Log → Export CSV (audit log hanya bisa dikosongkan dengan TRUNCATE, dan biasanya sebaiknya dipertahankan).",
        "Matikan simulator: set DEMO_MODE=0 di .env, lalu hentikan dan jalankan ulang web server dan run_engine.",
        "Hentikan run_engine selama pengosongan agar tidak ada data baru yang ditulis.",
        "Kosongkan HANYA tabel berkategori 'DUMMY' (tabel A), dengan urutan anak → induk (contoh perintah di bawah). Jangan menyentuh "
        "soc_detectionrule, soc_setting, auth_user, soc_profile.",
        "Reset penghitung soc_counter untuk 'evn', 'eval', 'fired' ke 0 (nomor kode ALR/INC/EV boleh dibiarkan berlanjut).",
        "Perbaiki komponen di daftar 'Komponen yang Perlu Empty State' dan dummy di kode (tabel B) — idealnya sebelum langkah 5.",
        "Jalankan run_engine lagi, buka ke-23 halaman, dan jalankan python manage.py test soc.",
    ]
    for s in steps:
        numbered(doc, s)
    para(doc, "Contoh perintah (jalankan setelah langkah 1–4; periksa dulu, jangan dijalankan pada database yang salah):", 9, True)
    code(doc, [
        "cd /path/ke/APSOVIA && scripts/backup_db.sh",
        ".venv/bin/python manage.py shell",
        ">>> from soc.models import *",
        ">>> for M in (AlertRead, NotificationLog, ResponseAction, TimelineEntry, IncidentTask, Alert, Incident, SecurityEvent,",
        "...           BlockedIP, IOCFeed, Vulnerability, ScanRun, Risk, UserSession, SocUser, FirewallRule, IpsSignature,",
        "...           Host, EncryptedAsset, DlpPolicy, DlpIncident, LogSource):",
        "...     M.objects.all().delete()",
        ">>> Counter.objects.filter(name__in=['evn', 'eval', 'fired']).update(value=0)",
        "# soc_detectionrule, soc_setting, auth_user, soc_profile, soc_auditlog: JANGAN dihapus",
    ])
    para(doc, "Catatan: perintah ini belum pernah dijalankan pada database asli. Nama model dan field sudah dicocokkan dengan "
              "soc/models.py (commit 61ff632).", 8.5, italic=True)
    doc.add_page_break()

    # ---- empty states
    doc.add_heading("Komponen yang Perlu Empty State Sebelum Dummy Dihapus", 1)
    need = []
    for p in report:
        for c, r in zip(p["components"], A.PAGES[p["key"]]["rows"]):
            if r[7].startswith(("PERBAIKI", "MENYESATKAN", "BAHAYA")):
                need.append([f"{p['no']}. {p['title']}", f"#{c['no']} {r[0]}", r[7].split(":")[0], r[7].split(":", 1)[-1].strip()])
    order = {"BAHAYA": 0, "MENYESATKAN": 1, "PERBAIKI": 2, "PERBAIKI kecil": 3}
    need.sort(key=lambda x: order.get(x[2], 9))
    para(doc, f"{len(need)} komponen. Urut dari yang paling berisiko.", 10)
    table(doc, ["Halaman", "Komponen", "Status", "Masalah & saran"], need, [2.2, 2.3, 1.2, 4.7], size=8, status_col=2)
    doc.add_page_break()

    # ---- server prep
    doc.add_heading("Persiapan di Server", 1)
    table(doc, ["Area", "Yang disiapkan", "Catatan"], [
        ["Port masuk", "443/TCP (HTTPS konsol, lewat nginx)", "Konsol tidak boleh terbuka langsung di port 8000/8080"],
        ["Port log", "514/UDP+TCP atau 6514/TCP (syslog TLS) dari firewall/WAF", "Batasi hanya IP perangkat sumber (firewall host)"],
        ["Port agent", "1514–1515/TCP bila memakai Wazuh agent", "Hanya bila opsi S2 Wazuh dipilih"],
        ["Port database", "5432 hanya localhost/jaringan internal", "Jangan dibuka ke internet"],
        ["Port keluar", "443 ke Blast Gateway, API threat intel, API vendor", "IP server harus didaftarkan di Blast Gateway"],
        ["Service", "gunicorn (web), run_engine (systemd, restart otomatis), nginx, syslog receiver (rsyslog/Fluent Bit → ingest)",
         "run_engine wajib berjalan terus: tanpa itu tidak ada deteksi/email"],
        ["Terjadwal (cron/systemd timer)", "Backup DB 02:00; update GeoIP mingguan; feed threat intel per jam; feed CISA KEV harian; "
         "scan kerentanan sesuai jadwal; sinkron AD/firewall", "Mesin sudah membersihkan sesi kedaluwarsa tiap menit"],
        ["Database", "PostgreSQL dengan disk untuk retensi (perkirakan jutaan event/hari dari firewall); indeks waktu+jenis; "
         "kebijakan retensi (saat ini 8 hari di kode, regulasi umumnya 90–365 hari)", "Tabel ringkasan per jam untuk dashboard bila volume besar"],
        ["Konfigurasi .env", "DEBUG=0, DEMO_MODE=0, ALLOWED_HOSTS, DJANGO_TRUSTED_PROXIES, APSOVIA_BASE_URL, kunci enkripsi", "File .env izin 600"],
        ["Waktu", "NTP aktif di server dan semua perangkat sumber", "Aturan deteksi berbasis jendela waktu"],
    ], [1.6, 5.2, 3.6], size=8.5)

    # ---- order
    doc.add_heading("Urutan Integrasi yang Disarankan", 1)
    for t in [
        "Siapkan server produksi (HTTPS, DEBUG=0, gunicorn+nginx, run_engine sebagai service), backup terjadwal, dan simpan kunci.",
        "Perbaiki empty state & dummy di kode (daftar di atas), lalu set DEMO_MODE=0 dan kosongkan data dummy dengan langkah aman.",
        "Bangun jalur ingest: endpoint /api/ingest dengan token per sumber + syslog receiver + parser + GeoIP; semua event disimpan origin='ingested'.",
        "Sambungkan SATU sumber dulu — disarankan log autentikasi (S3) atau firewall (S1) — lalu jalankan mode observasi 1–2 minggu (auto-response mati).",
        "Setel ambang aturan & daftar pengecualian; ganti logika acak 50% untuk incident High (engine.py:510) dengan aturan pasti.",
        "Tambah sumber berikutnya: WAF/CDN (serangan web, DDoS), EDR (malware), lalu scanner kerentanan (S5) dan threat intel (S6).",
        "Sinkron direktori (S3) untuk IAM, inventaris kunci (S9), DLP tool, NetFlow (S11) untuk grafik trafik.",
        "Konektor aksi (block IP ke firewall, disable akun di AD, isolasi di EDR) — mulai dengan persetujuan SOC Lead, baru otomatis untuk risiko rendah.",
        "Ganti skor kepatuhan & risk register dengan data penilaian nyata (form input atau GRC tool).",
    ]:
        numbered(doc, t)

    # ---- questions
    doc.add_heading("Pertanyaan yang Perlu Dikonfirmasi", 1)
    for t in ["Merek firewall/WAF/IPS yang dipakai dan apakah bisa mengirim syslog (S1)?",
              "Apakah memakai SIEM/collector (Wazuh, Elastic) atau log dikirim langsung ke APSOVIA (S2)?",
              "Direktori pengguna: Active Directory on-premise, Entra ID, atau lainnya (S3)?",
              "Antivirus/EDR yang dipakai dan apakah punya API (S4)?",
              "Scanner kerentanan yang dipakai atau akan dipakai (S5)?",
              "Sumber risk register dan penilaian kepatuhan ISO/NIST/CIS/OWASP: input manual di APSOVIA atau tool GRC?",
              "Apakah ada layanan anti-DDoS/CDN dan NetFlow/SNMP di perangkat jaringan (untuk grafik trafik)?",
              "Berapa lama data event wajib disimpan (retensi) menurut kebijakan/regulasi?"]:
        bullet(doc, t)
    doc.save(OUT)
    print(f"Saved {OUT}")


if __name__ == "__main__":
    render_diagrams()
    build()
