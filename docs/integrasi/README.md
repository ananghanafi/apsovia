# docs/integrasi

Analisis integrasi data asli APSOVIA: screenshot bernomor per halaman, tabel per komponen, diagram alur, lokasi data dummy, dan rencana pengosongan.

| File | Isi |
|---|---|
| `Analisis_Integrasi_Data_APSOVIA.docx` | Dokumen hasil (bahasa Indonesia) |
| `capture.py` | Login sekali (Chrome terbuka, Anda mengetik kode MFA), lalu screenshot 23 halaman + kotak bernomor + `components.json` |
| `empty_check.py` | Uji tampilan setiap halaman pada database **kosong terpisah** (tidak menyentuh database asli) |
| `analysis.py` | Isi analisis per komponen (ubah di sini bila tampilan berubah) |
| `build_docs.py` | Membuat diagram (`diagrams/`) dan file .docx |
| `screenshots/` | Screenshot asli, versi bernomor, dan `empty/` (hasil uji database kosong) |

## Menjalankan ulang

```
# server berjalan di http://localhost:8080 (scripts/run_dev.sh)
.venv/bin/python docs/integrasi/capture.py login      # isi kode MFA di jendela Chrome
.venv/bin/python docs/integrasi/capture.py capture
.venv/bin/python docs/integrasi/build_docs.py
```

Untuk uji database kosong, ikuti langkah di docstring `empty_check.py`. Setelah selesai, hapus database ujinya dengan `dropdb apsovia_emptycheck`.

Setelah tampilan berubah, jumlah komponen per halaman bisa ikut berubah. Sesuaikan barisnya di `analysis.py` agar urutannya sama dengan nomor di screenshot. `build_docs.py` memakai nomor dari `components.json`.

`.auth/state.json` berisi cookie sesi login dan tidak masuk git. Hapus file ini bila tidak diperlukan lagi.
