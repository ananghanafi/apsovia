# Laporan Perubahan APSOVIA

**Tanggal:** 26 November 2026
**Cakupan:** semua perubahan setelah konsol SOC selesai dibangun ulang dengan Django + PostgreSQL, sampai commit pertama di Git.
**Status uji:** 39 tes otomatis lulus (`python manage.py test soc`).

---

## 1. Ringkasan

| Area | Sebelum | Sesudah |
|---|---|---|
| Version control | Tidak ada | Repositori Git lokal, branch `main`, commit pertama berisi seluruh kode |
| Backup database | Tidak ada | Skrip backup dan restore. Hasil backup sudah diuji restore ke database terpisah |
| Login | Tidak ada, semua halaman terbuka | Login wajib, lockout 5 kali gagal selama 15 menit, MFA (TOTP) dengan QR dan kode cadangan |
| Hak akses | Pilihan peran bebas di layar | RBAC dengan 5 role dan penanda SOC Lead, dicek di server untuk setiap halaman dan aksi |
| IAM & MFA | 7 user fiktif | Mengelola akun APSOVIA sungguhan: buat, ubah role, suspend, reset, hapus, dan putus sesi |
| Dashboard | Angka tanpa penjelasan, tidak bisa diklik | Setiap angka dijelaskan, dihitung ulang dengan benar, dan bisa diklik sampai ke datanya |

---

## 2. Version control dan backup (hari ini)

### 2.1 Git
- Repositori Git **lokal** di folder proyek, branch `main`. Belum ada yang dikirim ke GitHub atau server lain.
- Penulis commit: Alia.
- `.gitignore` sekarang juga mengecualikan file backup (`*.dump`) dan folder `backups/`. `.env`, `.venv/`, dan cache Python sudah dikecualikan sejak awal.
- Sebelum commit, isi repositori diperiksa: tidak ada `.env`, file backup, kunci rahasia Django, maupun password akun.

### 2.2 Backup database
| File | Fungsi |
|---|---|
| `scripts/backup_db.sh` | Backup sekarang. Membaca pengaturan dari `.env`, menyimpan dump terkompresi ke `~/APSOVIA-backups`, memastikan dump bisa dibaca, lalu menghapus backup lebih dari 14 hari. Tiga backup terbaru selalu disimpan |
| `scripts/restore_db.sh` | Menampilkan daftar backup, atau me-restore satu backup. Wajib mengetik nama database sebagai konfirmasi |
| `scripts/com.apsovia.backup.plist` | Jadwal backup harian pukul 02.00 lewat launchd. **Belum terpasang**, perlu dipasang manual (lihat 2.3) |

**Hasil uji:**
- Backup pertama: `apsovia-20261126-111103.dump` (424 KB).
- Backup di-restore ke database sementara `apsovia_restore_test`. Isinya sama dengan database aktif: 5 akun, 11.936 event, 252 alert, 486 catatan audit, 2 akun dengan MFA. Database sementara sudah dihapus lagi.
- Folder backup hanya bisa dibaca oleh akun Mac pemiliknya (izin `700`, file `600`).

### 2.3 Yang perlu dilakukan pemilik sistem
Memasang jadwal harian. Ini sengaja tidak dilakukan otomatis karena mengubah pengaturan macOS:
```
cp scripts/com.apsovia.backup.plist ~/Library/LaunchAgents/
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.apsovia.backup.plist
```

---

## 3. Login dan keamanan akun

- **Halaman login** mengikuti desain mockup Opsi 1. Opsi SSO dihapus.
- **Lockout:** 5 kali gagal, akun terkunci 15 menit. Bisa diatur di `.env` lewat `LOGIN_MAX_ATTEMPTS` dan `LOGIN_LOCK_MINUTES`.
- **MFA (TOTP, RFC 6238)** memakai library bawaan Python dan sudah cocok dengan test vector resmi RFC:
  - Langkah verifikasi 6 digit mengikuti desain mockup Opsi 4.
  - Kode yang sudah dipakai tidak bisa dipakai ulang.
  - Ada 8 kode cadangan sekali pakai.
  - Pendaftaran memakai kode QR (library `segno`) atau kunci manual.
- **Kebijakan MFA dipaksakan.** Kebijakan *MFA required for all users* dan *for Admin* di IAM benar-benar diberlakukan. Akun yang wajib MFA tapi belum mendaftar hanya bisa membuka My Account.
- **My Account:** mengaktifkan atau mematikan MFA, membuat kode cadangan baru, mengganti password (sesi lain otomatis keluar), dan melihat atau memutus sesi sendiri.
- **Forgot password:**
  - Pengguna dengan MFA bisa reset sendiri memakai kode authenticator atau kode cadangan.
  - Pengguna tanpa MFA mengirim permintaan ke Admin.
  - Halaman tidak pernah membocorkan apakah sebuah username terdaftar.
- **Pencatatan sesi:** setiap sesi login dicatat (perangkat, IP, waktu aktif terakhir) dan bisa diputus seketika.

## 4. Hak akses (RBAC)

- **Lima role:** Admin, Analyst, Engineer, Viewer, dan Vendor, sesuai matriks di `soc/catalog.py`.
- **Penanda SOC Lead** untuk menyetujui atau menolak aksi respons.
- **Halaman tanpa izin baca** disembunyikan dari menu dan mengembalikan 403. Aksi tanpa izin tulis ditolak di server, dan tombolnya dinonaktifkan di layar.
- **Pengaman Admin:** Admin tidak bisa menghapus, men-suspend, atau menurunkan role dirinya sendiri, dan minimal harus tersisa satu Admin aktif.

**Akun saat ini:**

| Akun | Role | SOC Lead | MFA |
|---|---|---|---|
| Alia | Admin | ya | aktif |
| Fachrizal | Analyst | – | aktif |
| Engineer | Engineer | – | belum |
| Viewer | Viewer | – | belum |
| Vendor | Vendor | – | belum |

Akun Rina dihapus permanen atas permintaan pemilik sistem.

## 5. IAM & MFA

- **Tabel APSOVIA Accounts** berisi akun sungguhan: ubah role dan SOC Lead, suspend/activate, reset password (password sementara ditampilkan sekali), reset MFA, hapus akun (dengan konfirmasi), dan buat akun baru.
- **Card Signed-in Sessions** menampilkan semua sesi aktif, dan Admin bisa mengeluarkan sesi mana pun.
- **Card Password reset requests** menampung permintaan dari halaman Forgot password.
- **Masih simulasi, dan diberi label begitu di halaman:** tabel *Organization Directory*, Access Decision Test, dan tiga kebijakan Zero Trust lainnya.

## 6. Dashboard dan halaman data

| Bagian | Perubahan |
|---|---|
| 4 card KPI | Angka sekarang benar-benar 7 hari terakhir. Vulnerabilities menghitung yang masih terbuka. Setiap card punya penjelasan (ikon ⓘ) dan bisa diklik |
| Attacks Over Time | Setiap batang (4 jam) bisa diklik: rincian SQLi/XSS/DDoS, trend, dan link ke event terkait |
| Total Security Events (baru) | Event 7 hari terakhir, terbagi Blocked dan Not blocked, bisa diklik |
| Live Attack Map & Top Threat Sources | Persentase dihitung dari semua event luar negeri. Negara bisa diklik dan diberi label |
| Threat Overview | Setiap titik jam bisa diklik: rincian severity dan link ke alert |
| Threat Severity | Dipindah ke baris bawah, legenda menampilkan jumlah, bisa diklik |
| Top Attack Types | Dihapus atas permintaan |
| Security Events | Filter baru: kategori, negara, status blocked, dan rentang waktu |
| Security Alerts | Filter baru: taktik MITRE, rentang waktu, dan N jam terakhir |

Setiap link dari dashboard menghasilkan jumlah data yang sama dengan angka di card. Ini dibuktikan oleh tes otomatis.

---

## 7. Yang belum dikerjakan (urut prioritas)

**Sebaiknya segera, tidak bergantung pada data asli:**
1. Memasang jadwal backup harian (lihat 2.3).
2. Mesin deteksi berjalan di latar belakang. Saat ini mesin hanya berjalan ketika ada browser yang membuka konsol, dan setiap tab menjalankannya secara bersamaan.
3. Simulator dipisah menjadi "mode demo" yang bisa dimatikan lewat `.env`.
4. Audit log dengan kolom pelaku, IP, dan target, serta tidak bisa diedit.
5. Wajib ganti password sementara, aturan password yang lebih ketat, dan logout otomatis saat tidak aktif.
6. Penghitung lockout disimpan di database. Saat ini reset setiap kali server restart.
7. Rahasia MFA dienkripsi di database. Saat ini tersimpan sebagai teks biasa, termasuk di dalam file backup.

**Saat integrasi data asli:** pipeline ingest log, GeoIP, konektor aksi (firewall, EDR, AD), notifikasi, pembaruan tampilan langsung (SSE), dan tabel ringkasan dashboard. Simulator dan data `seed_demo` harus dimatikan lebih dulu.

**Sebelum konsol dibuka untuk jaringan lain:** HTTPS, `DEBUG=0`, gunicorn + nginx, dan cookie aman.
