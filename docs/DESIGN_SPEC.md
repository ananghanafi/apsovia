# APSOVIA — Spesifikasi Visual (hasil inspeksi referensi)

Sumber kebenaran desain: artifact `claude.ai/artifact/UYnvw7DLn7fcxdcM9Yei32`
("APSOVIA – Cyber Security System"). Source HTML/CSS/JS-nya dibaca utuh (923 baris).
CSS referensi disalin **apa adanya** ke `soc/static/soc/css/apsovia.css`. Tambahan
khusus Django ada di `django.css` (hanya pagination, focus ring, dan `[hidden]` flyout).

## 1. Layout
| Area | Spesifikasi |
|---|---|
| App shell | `display:flex; min-height:100vh` |
| Sidebar (`aside`) | lebar 244px, sticky, tinggi 100vh, padding 22px 14px, gradien `--side` → 80% + hitam |
| Brand | ikon 42×42 radius 13px, judul 19px "APSOVIA" + subjudul 12px |
| Nav | tombol 8px 12px, radius 10px, aktif: `rgba(255,255,255,.15)` + garis bawah inset 3px `--color-accent`; label grup 10.5px uppercase, letter-spacing .12em |
| Flyout Standards | `position:fixed; left:252px`, min-width 236px, radius 16px, shadow `0 12px 32px rgba(20,30,60,.16)` |
| Footer sidebar | SOC STATUS SECURE + jam 20px (live) |
| Header (`.hd`) | sticky, padding 14px 24px, `--color-header`, border bawah; Live toggle, lonceng (badge merah), toggle tema, avatar 40px |
| Main | `max-width:1240px; margin:0 auto; padding:22px` |
| Page header (`.ph`) | ikon 38×38 radius 11px + judul 22px, "Updated hh:mm:ss", pill "Simulated data" |
| Mobile ≤800px | sidebar menjadi blok atas, nav horizontal wrap, flyout statis |

## 2. Token warna (light / dark)
| Token | Light | Dark |
|---|---|---|
| `--color-primary` | `#2B4A9C` | `#8FA8F0` |
| `--color-accent` | `#F5A623` | `#F5A623` |
| `--color-bg` | `#F3F4F8` | `#0d1520` |
| `--color-surface` | `#FFFFFF` | `#152030` |
| `--color-header` | `#F7F8FB` | `#111c2b` |
| `--color-hover` | `#EEF1FB` | `#1d2c44` |
| `--color-text` / muted | `#1F2533` / `#6B7280` | `#e6edf5` / `#93a4b8` |
| `--color-border` | `#E5E7EF` | `#25354a` |
| Severity crit/high/med/low | `#c62828 #e65100 #b8860b #2e7d32` | `#ff6b6b #ff9f4a #e8c15a #5fcf80` |
| `--pu` (purple) | `#7B5BC9` | — |

Tema mengikuti `prefers-color-scheme`, bisa di-override tombol matahari (disimpan di localStorage).

## 3. Tipografi
Font **Outfit** (Google Fonts 400/500/600/700), body 14px / line-height 1.5.
KPI besar 34px/600, judul kartu 14–15px dengan border-kiri 4px accent, catatan 12px muted,
tag 11px, angka chip 22–26px.

## 4. Komponen (file reusable)
| Komponen | Implementasi |
|---|---|
| Sidebar / navbar | `components/sidebar.html`, `components/header.html` |
| Page header | `components/page_header.html` |
| KPI chip / kartu kc / mini | `{% chip %}`, `{% mini %}` (inclusion tags), kartu `.kc` dengan sparkline |
| Card | radius 14px, padding 16px, shadow `0 2px 10px rgba(10,27,51,.07)` → hover `0 8px 24px` |
| Tabel | `.tbl` overflow-x, min-width 620px, header 12px muted, row hover |
| Search bar + filter | `.fb` + `data-filter-target` (debounce 250 ms, partial render dari server) |
| Pagination | `components/pagination.html` (Alerts 25/hal, Vulnerability 10/hal) |
| Badge severity / aksi | filter `sev`, `ab`, `svl` |
| Switch | `{% sw %}` 40×22px, on = `--ok` |
| Notification panel + toast | `components/notifications.html`, toast `.ts` kanan-bawah, flash `.fl2` tengah-bawah |
| Timer SLA live | `{% tk %}` (diperbarui tiap detik oleh `app.js`) |
| Chart | `soc/charts.py`: port 1:1 `lineChart`, `stackChart`, `donut`, `spark`, `heat`, `mapSvg`, `legend` → SVG identik |

## 5. Halaman (22)
Dashboard, Security Flow, Security Events, Detection Engine, Security Alerts, Security Incident,
Response Center, Verification & Reporting, Threat Incident, IAM & MFA, Firewall & IPS,
Encryption & DLP, SIEM, Vulnerability Scan, Threat Intel, Risk, MITRE ATT&CK,
Standards (ISO 27001, NIST CSF 2.0, CIS v8, OWASP Top 10), Incident Playbook.

## 6. State & interaksi
- Hover: kartu naik shadow, baris tabel `--color-hover`, nav putih 8%.
- Active: nav `.on`, baris `tr.sel`, stepper `.sz.cur` dengan ring 4px.
- Disabled: switch 45% opacity; tombol mengikuti referensi (tanpa redup).
- Empty state: "No alerts match the filter.", "Blocklist is empty.", "None yet.", dsb.
- Success/error: flash pill (3 s) + toast severity (6 s) untuk alert High/Critical baru.
- Animasi: arc peta (dash), pulse sumber, dot alir Security Flow, indikator Live berkedip;
  dimatikan saat `prefers-reduced-motion`.

## 7. Hasil perbandingan screenshot (Chrome headless, viewport sama)
| Halaman | Viewport | Hasil |
|---|---|---|
| Dashboard | 1440×1800 | Layout, warna, tipografi, semua chart identik; angka berbeda karena data nyata dari DB |
| Security Incident | 1440×1300 | Identik (stepper, SLA, checklist, timeline) |
| Response Center | 1440×1300 | Identik (setelah menghapus style tombol disabled yang tidak ada di referensi) |
| Firewall & IPS | 1440×1300 | Identik |
| Security Alerts (mobile) | 390×1400 | Identik, termasuk perilaku overflow tabel referensi |

Perbedaan yang tersisa hanya pada **nilai data** (berasal dari PostgreSQL, bukan angka acak di browser).
