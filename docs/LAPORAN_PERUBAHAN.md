# Laporan Perubahan APSOVIA

**Tanggal:** 26 November 2026
**Cakupan:** semua perubahan setelah konsol SOC selesai dibangun ulang dengan Django + PostgreSQL.
**Status uji:** 104 tes otomatis lulus (`python manage.py test soc`), termasuk uji browser untuk kelima role.

**Pembaruan terbaru:** bagian 11, yaitu perbaikan nomor 1–4 dari screening ketiga dan penghapusan backup lama yang tidak terenkripsi.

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

## 8. Mesin latar belakang, mode demo, dan pengamanan (commit kedua)

### 8.1 Mesin deteksi berjalan sendiri
| Sebelum | Sesudah |
|---|---|
| Mesin hanya berjalan saat ada browser yang membuka konsol. Setiap tab menjalankannya setiap 1,5 detik, secara bersamaan | Mesin berjalan sebagai proses terpisah (`python manage.py run_engine`) setiap 1 detik, walaupun tidak ada yang membuka konsol |
| Lima tab terbuka berarti mesin berjalan 5 kali, dengan risiko alert dobel | Kunci PostgreSQL (advisory lock) memastikan hanya satu mesin yang bekerja. Salinan kedua menunggu dan mengambil alih kalau yang pertama berhenti |
| Browser menjalankan mesin lewat `/api/tick` | `/api/tick` hanya membaca status dan pesan terbaru dari mesin |
| Tidak ada tanda kalau mesin berhenti | Header menampilkan **Engine running** atau **Engine offline**. Mesin yang error tidak ikut mati: kesalahannya dicatat, lalu dicoba lagi |

Cara menjalankan APSOVIA sekarang: `scripts/run_dev.sh` menjalankan mesin dan web server sekaligus, dan Ctrl+C menghentikan keduanya.

### 8.2 Mode demo
- Pengaturan baru `DEMO_MODE` di `.env`. Nilainya `1` untuk demo dan `0` untuk produksi.
- Dengan `DEMO_MODE=0`:
  - Tidak ada lalu lintas simulasi, dan tidak ada catatan acak di timeline incident.
  - Simulasi serangan (Run random attack, Threat Incident) ditolak.
  - `seed_demo` menolak dijalankan, sehingga data tidak bisa terhapus tanpa sengaja.
- Toggle **Live** di header diganti menjadi switch **Simulator** khusus Admin, yang berlaku untuk seluruh sistem, bukan per browser. Pengguna non-Admin melihat label "Demo".
- Label "Simulated data" diganti menjadi **"Demo data"** dan hanya muncul saat mode demo menyala.

### 8.3 Audit log
- **Kolom baru:** pelaku (`actor`: nama akun, `anonymous`, atau `system:engine`), IP, dan target.
  - Pelaku dan IP diambil otomatis dari setiap request.
  - Target diisi untuk tindakan akun, sign-in/out, reset password, eksekusi aksi respons, dan block IP.
- **Tidak bisa diubah atau dihapus (append-only):**
  - Aplikasi menolak perubahan dan penghapusan.
  - **Trigger PostgreSQL** menolak `UPDATE` dan `DELETE` langsung di database. Ini sudah diuji di database asli.
  - Satu-satunya pengecualian: `seed_demo` di mode demo boleh mengosongkan audit log dengan `TRUNCATE`.
- Card Audit Trail di Security Incident sekarang menampilkan pelaku dan IP.

**Batasan:** pemilik database, dengan akses superuser PostgreSQL, tetap bisa mematikan trigger. Untuk perlindungan penuh, audit log perlu dikirim juga ke tempat terpisah, misalnya SIEM atau penyimpanan WORM. Ini masuk pekerjaan integrasi.

### 8.4 Logout otomatis saat tidak aktif
- Pengguna otomatis keluar setelah **30 menit** tanpa aktivitas. Bisa diatur di `.env` lewat `SESSION_IDLE_MINUTES`.
- Polling latar belakang (status mesin, auto-refresh, notifikasi) **tidak** dihitung sebagai aktivitas, jadi tab yang dibiarkan terbuka tetap keluar setelah 30 menit.
- Halaman login menampilkan alasannya, dan kejadiannya tercatat di audit log.

### 8.5 Lockout disimpan di database
Penghitung gagal login dan gagal kode MFA sekarang disimpan di tabel cache PostgreSQL (`apsovia_cache`). Penghitung tidak lagi reset saat server restart, dan tetap benar walaupun server menjalankan lebih dari satu proses.

### 8.6 Rahasia MFA dienkripsi
- **Enkripsi:** rahasia MFA disimpan terenkripsi dengan Fernet (AES + HMAC) dari library `cryptography`, berupa teks `fernet:…` di database.
- **Kunci:** `MFA_ENCRYPTION_KEY` ada di `.env`, tidak di database dan tidak di Git. File backup database tidak lagi berisi rahasia MFA yang bisa dipakai.
- **Akun yang sudah ada:** rahasia MFA milik Alia dan Fachrizal dienkripsi saat migrasi. Sebelum migrasi, database di-backup dulu (`apsovia-20261126-114354.dump`). Kode MFA keduanya tetap berlaku tanpa perlu mendaftar ulang.
- **Rotasi kunci:** beberapa kunci bisa diisi dipisah koma. Kunci pertama dipakai untuk enkripsi, dan semua kunci bisa mendekripsi.

**Wajib:** simpan salinan `MFA_ENCRYPTION_KEY` di password manager. Kalau kunci ini hilang, semua pengguna MFA perlu reset MFA. Untuk restore database di komputer lain, kunci ini juga harus ikut dipindahkan.

### 8.7 Library baru
`cryptography` 50.0.2 (beserta `cffi` dan `pycparser`), sudah dicatat di `requirements.txt`.

---

## 10. Perbaikan celah keamanan, screening ketiga (commit ketiga)

| No | Celah | Perbaikan |
|---|---|---|
| 7 | Reset password lewat kode MFA langsung berlaku. HP yang dicuri sudah cukup untuk mengambil alih akun. | Reset **tertunda 60 menit** (`RESET_DELAY_MINUTES`). Selama jeda, password lama tetap berlaku, dan login dengan password lama **membatalkan** reset. Admin melihat card *Scheduled password resets* di IAM dan bisa menekan **Cancel** atau **Approve now**. Semua langkah tercatat di audit log. |
| 8 | Alert ditandai "sudah dibaca" lewat GET, dan statusnya berlaku untuk semua pengguna. | Status baca disimpan **per pengguna** (model `AlertRead`) dan ditandai lewat POST. Membuka halaman tidak lagi mengubah data. Alert yang naik level menjadi "belum dibaca" lagi untuk semua pengguna. Badge notifikasi menghitung alert 7 hari terakhir yang belum dibuka pengguna itu. |
| 9 | Tidak ada halaman audit log lengkap. | Halaman baru **Audit Log** di sidebar (Intelligence & Governance), untuk role dengan akses Audit, yaitu Admin dan Analyst sesuai matriks RBAC. Ada filter pelaku, teks, target, IP, dan rentang tanggal, ditambah halaman 50 entri dan **ekspor CSV**. Setiap ekspor ikut tercatat di audit log, dan sel CSV dilindungi dari *formula injection*. |
| 10 | Header keamanan browser belum lengkap. | **Content-Security-Policy** dengan *nonce* per request (skrip hanya dari server sendiri, font hanya dari Google Fonts, halaman tidak bisa di-embed situs lain), **Permissions-Policy** (kamera, mikrofon, lokasi, pembayaran, dan USB dimatikan), dan cookie CSRF **HttpOnly**. Satu `onclick` inline dipindahkan ke `app.js`. Semua 22 halaman sudah dipindai, dan tidak ada yang diblokir CSP. |
| 11 | File backup tidak terenkripsi. | Backup dienkripsi dengan **AES-256-GCM** (`scripts/backup_crypt.py`). Kunci `BACKUP_ENCRYPTION_KEY` di `.env` terpisah dari kunci MFA. Skrip backup memastikan file terenkripsi bisa didekripsi kembali dengan isi identik, lalu menghapus salinan tidak terenkripsi. Restore mendekripsi ke file sementara. Sudah diuji: file yang dipotong, diubah, atau dibuka dengan kunci salah ditolak. Backup terenkripsi pertama (`apsovia-20261126-133554.dump.enc`) sudah berhasil di-restore ke database sementara. |

**Tambahan:** izin file `.env` diubah menjadi `600`, sehingga hanya bisa dibaca pemiliknya. Ini perlu karena `.env` sekarang menyimpan kunci backup.

**Perlu tindakan pemilik sistem:**
- Simpan `BACKUP_ENCRYPTION_KEY` (dan `MFA_ENCRYPTION_KEY`) di password manager.
- Putuskan nasib dua backup lama yang belum terenkripsi, yang dibuat sebelum enkripsi MFA, yaitu `apsovia-20261126-111103.dump` dan `apsovia-20261126-114354.dump`.

---

## 11. Perbaikan nomor 1–4 dari screening ketiga (commit keempat)

| No | Celah | Perbaikan | Bukti |
|---|---|---|---|
| 1 | Kunci tunggal mesin bisa terlepas diam-diam saat terjadi error, sehingga dua mesin bisa berjalan bersamaan. | Mesin memeriksa kuncinya **setiap langkah**. Kalau kunci hilang (koneksi database terputus), mesin mencatatnya di log, lalu mengambil kunci kembali, atau menunggu kalau kunci sudah dipegang mesin lain. Koneksi hanya ditutup kalau benar-benar rusak. | Uji langsung di database asli: koneksi mesin diputus paksa (`pg_terminate_backend`) sementara mesin kedua menunggu. Pemegang kunci selalu tepat satu. Log: "Engine lock lost … / Engine lock acquired". |
| 2 | Tombol DDoS mitigation dan Run scan membuat data palsu walaupun mode demo mati. | Dengan `DEMO_MODE=0`, keduanya **ditolak** dengan pesan bahwa layanan anti-DDoS atau scanner belum tersambung. Scan yang tertinggal dari mode demo dihentikan tanpa membuat temuan. | Tes otomatis: jumlah event, kerentanan, dan riwayat scan tidak berubah. |
| 3 | Login gagal tidak tercatat di audit log. | Tercatat: password salah, kode MFA atau kode cadangan salah, kode reset tidak valid, **akun terkunci**, dan **IP diblokir**, lengkap dengan IP dan target. Password yang dicoba **tidak pernah** dicatat. | Tes otomatis. Entri bisa dilihat di halaman Audit Log (filter pelaku `anonymous`). |
| 4 | Tidak ada batas percobaan per IP, sehingga password spraying masih mungkin. | Maksimal **20 percobaan gagal per IP dalam 15 menit**, dihitung dari semua username sekaligus. Berlaku untuk login, kode MFA, dan Forgot password (termasuk permintaan reset, supaya Admin tidak dibanjiri). Selama diblokir, password yang benar pun ditolak. Bisa diatur lewat `LOGIN_IP_MAX_ATTEMPTS` dan `LOGIN_IP_WINDOW_MINUTES`. | Tes otomatis: satu tebakan ke masing-masing 20 akun membuat IP itu diblokir, sementara IP lain tidak terpengaruh. |

**Backup lama dihapus:** `apsovia-20261126-111103.dump` dan `apsovia-20261126-114354.dump`, yang belum terenkripsi dan berisi rahasia MFA dalam teks biasa, dihapus atas persetujuan pemilik sistem. Sebelum dihapus, backup terenkripsi penggantinya sudah dipastikan bisa didekripsi dan dibaca.

**Catatan:** kalau nanti APSOVIA dipasang di belakang nginx atau proxy, IP klien harus diambil dari header proxy. Kalau tidak, semua pengguna akan tercatat dengan satu IP, dan batas per IP bisa memblokir semua orang sekaligus.

---

## 12. Perbaikan bug yang dilaporkan pengguna (commit kelima)

| Bug | Penyebab | Perbaikan |
|---|---|---|
| Switch **Simulator** tidak langsung berubah warna saat diklik | Server langsung menyimpan status baru, tapi setelah aksi berhasil, browser hanya me-refresh area konten, bukan header. Switch baru terlihat berubah setelah pindah halaman. | Semua switch sekarang **langsung berubah** saat diklik, dan dikembalikan ke posisi semula kalau server menolak. Pesan juga menjelaskan efeknya ("simulated traffic starts within a second"). |
| Card **Blocked Attacks** (5.137) tidak sama dengan **Blocked** di Total Security Events (4.232) | 1) **Bug data:** event `fw_deny`/`waf_block` dari simulator dan `seed_demo` tersimpan sebagai "tidak diblokir", padahal event itu sendiri adalah pemblokiran (1.183 event). 2) **Definisi berbeda:** Total ikut menghitung login brute-force yang dihentikan dan malware yang dikarantina, sedangkan Blocked Attacks tidak. | Event penolakan selalu ditandai diblokir sejak dibuat, dan data lama diperbaiki lewat migrasi (setelah backup). Blocked Attacks sekarang memakai definisi yang **sama** dengan bagian Blocked: semua event yang dihentikan pertahanan. Jendela waktu dashboard dibulatkan ke detik, sehingga angka card dan daftar event dari link-nya juga sama persis. Di data asli: **5.415 = 5.415**. |

---

## 13. Sidebar bisa diciutkan (collapsible)

- **Tombol « / »** di samping logo menciutkan sidebar menjadi **76px**, hanya berisi ikon, sehingga area konten lebih lebar. Pintasan keyboard: **`[`**.
- **Saat diciutkan:**
  - Nama menu muncul sebagai **tooltip** saat ikon disorot atau dipilih dengan Tab.
  - Nama menu tetap terbaca oleh **screen reader**, karena teksnya hanya disembunyikan secara visual.
  - Judul grup menu berubah menjadi garis pemisah, dan menu aktif tetap ditandai.
  - Flyout Standards tetap muncul di samping sidebar.
- **Pilihan diingat** oleh browser (`localStorage`), dan diterapkan sebelum halaman tampil sehingga tidak ada kedipan.
- **Di layar kecil (≤800px):** tombol yang sama menyembunyikan atau menampilkan seluruh menu, sementara logo tetap terlihat.
- **Aksesibilitas:** tombol punya `aria-expanded` dan `aria-controls`, menu aktif ditandai `aria-current="page"`, ada outline fokus oranye, dan animasi dimatikan kalau pengguna memilih *reduce motion*.

Dicek dengan screenshot dalam tiga keadaan: desktop lebar, desktop ciut, dan mobile ciut.

---

## 14. Screening keempat: bug JavaScript, uji browser, dan sesi tidak aktif

**Bug yang diperbaiki (commit `88ff865`):** role **Vendor** tidak punya lonceng notifikasi maupun menu Standards, karena Vendor tidak punya akses SIEM dan Alert. JavaScript mengasumsikan kedua elemen itu selalu ada, sehingga **seluruh JavaScript berhenti saat halaman dimuat**: tidak ada status mesin, tidak ada auto-refresh, tombol aksi dan sidebar tidak berfungsi. Viewer dan Engineer ternyata tidak terkena, karena menu Standards mereka tetap ada (berisi MITRE ATT&CK).

**Uji browser otomatis (`soc/tests_browser.py`):**
- Setiap halaman dibuka sebagai **kelima role** di Chrome headless, totalnya lebih dari 40 kombinasi.
- Tes mencoba klik di area konten, menciutkan sidebar, lonceng, flyout Standards, dan tombol Esc, lalu gagal kalau ada error JavaScript.
- Tes ini **terbukti menangkap** bug Vendor di atas: dengan `app.js` versi lama, tes gagal tepat di halaman Vendor.
- Tes dilewati otomatis kalau Chrome tidak terpasang.

**Sesi tidak aktif:**
- Sesi dari browser yang ditutup tanpa logout sebelumnya tetap tampil sebagai *signed-in* sampai 2 minggu.
- Sekarang **mesin membersihkannya setiap menit**. Sesi yang lebih dari 30 menit tanpa aktivitas dihapus (cookie-nya tidak bisa dipakai lagi), dan sesi Django yang kedaluwarsa juga dihapus. Setiap pembersihan tercatat di audit log.
- My Account dan IAM hanya menampilkan sesi yang benar-benar aktif.

**Juga:** ikon profil sekarang hanya menampilkan huruf pertama username (commit `dc23dc5`).

---

## 15. Notifikasi email untuk incident Critical (real-time)

**Audit sebelum implementasi:**
- Semua event saat itu berasal dari simulator, `seed_demo`, atau demo, dan **belum ada jalur ingest log asli**.
- Event belum punya penanda asal.
- Mesin mendeteksi setiap 1 detik.
- Incident Critical dibuat atau dinaikkan levelnya oleh mesin di 3 titik.
- IP tujuan tidak tersimpan.
- SMTP belum ada.

**Yang dibangun:**
- **Penanda asal** (`origin`) di event, alert, dan incident: `simulated` atau `ingested`. Semua data lama ditandai `simulated`. Alert hanya dianggap asli kalau **semua** event buktinya asli. Kolom baru `dst_ip` diisi oleh sumber log.
- **Pemicu** hanya dari mesin, di 3 titik tersebut, dan hanya untuk **Critical** yang **asli**. Incident buatan analis atau severity yang diubah manual tidak memicu email. Severity High, Medium, Low, dan Informational tidak pernah mengirim email.
- **Deduplikasi:** kunci unik `email:critical:<incident>`, jadi satu incident menghasilkan satu email.
- **Isi email** diambil dari PostgreSQL: Incident ID, Attack Type, Source IP, Destination IP, Detection Time, Detection Rule, Affected Asset, Threat Description, bukti, dan Recommended Actions. Subjeknya `[APSOVIA] CRITICAL SECURITY ALERT — {Attack Type}`, dalam format teks dan HTML.
- **Pengiriman:** thread terpisah di `run_engine`, sehingga SMTP yang lambat tidak menahan deteksi. Percobaan gagal diulang setelah 1, 5, 15, dan 60 menit, lalu dinyatakan gagal permanen.
- **Riwayat** (status, jumlah percobaan, waktu, dan semua error) tersimpan di tabel `NotificationLog`, dan ditampilkan di **Audit Log → Email notification history**.
- **`python manage.py notify_test`** untuk menguji SMTP. Email tes diberi label jelas sebagai tes, bukan peringatan.

**Waktu:** near-real-time, bukan push instan. Mesin dan pengirim masing-masing memeriksa setiap 1 detik, jadi email biasanya keluar sekitar 1–2 detik setelah event pemicu tersimpan. Setelah itu, kecepatan sampainya tergantung server SMTP.

**Status saat ini:** 0 email terkirim, dan itu memang benar karena 0 event asli. Email baru akan terkirim setelah (1) jalur ingest log asli dibangun dan (2) SMTP dikonfigurasi di `.env`.

**Catatan audit:** untuk alert **High** (bukan Critical), mesin masih memutuskan secara **acak (50%)** apakah membuat incident baru. Ini sisa perilaku demo. Tidak memengaruhi email Critical, tapi harus dibuat deterministik sebelum data asli masuk.

---

## 16. Pengiriman email lewat Blast Gateway

- **Transport baru `blast`.** Email dikirim lewat API Blast Gateway (`/api/v1/notify/email-external`). Kredensial disimpan di `.env`, yang tidak masuk Git dan hanya bisa dibaca pemiliknya.
- **Penerima:** `aliapatriciaaa@gmail.com` dan `fachrizal@wikagedung.id`.
- **Satu request untuk setiap penerima**, dengan status yang dicatat per penerima. Kalau satu penerima gagal, hanya penerima itu yang dicoba ulang, sehingga tidak ada penerima yang menerima email ganda.
- **Identitas pengirim:** isi email menampilkan "APSOVIA Security Operations Center". Alamat pengirimnya ditentukan oleh gateway.
- **Masalah yang ditemukan:** verifikasi TLS gagal karena Python dari python.org di macOS tidak membawa daftar CA. Sertifikat gateway sendiri sah (Sectigo/USERTrust). Perbaikannya: APSOVIA memakai daftar CA sistem, dan **verifikasi sertifikat tetap wajib**, tidak dimatikan.
- **Uji sungguhan:** satu email tes berlabel *"SMTP test (not a security alert)"* dikirim **hanya ke aliapatriciaaa@gmail.com**. Gateway menerimanya (HTTP 202, ID `01a21b2d-908f-72e5-b54e-3d70a33ae22f`) dan mencatatnya **sent** pada 27 Nov 2026 11:05 WIB. IP laptop ini sudah diizinkan gateway.
- **Pengaman tes:** semua tes otomatis dipaksa memakai transport lokal, sehingga tidak pernah mengirim email sungguhan. Perilaku Blast diuji dengan respons gateway palsu, termasuk kegagalan sebagian dan percobaan ulang.

**Catatan keamanan:** client key dan secret token gateway sempat tertulis di percakapan. Sebaiknya minta admin Blast Gateway menggantinya sebelum dipakai untuk produksi, lalu perbarui `.env`.

---

## 17. Output action: perbaikan sebelum integrasi data asli (nomor 1–15)

Hasil audit tombol tindakan menunjukkan beberapa tombol menyesatkan, tidak bisa dibatalkan, atau belum punya pengaman. Perbaikannya dikerjakan dalam tiga putaran.

**Putaran 1, nomor 1–6 (commit `5845469`)**
| No | Perbaikan |
|---|---|
| 1 | **Escalate** dan **Update management** sekarang benar-benar mengirim email ke `NOTIFY_ESCALATION_EMAILS` (saat ini aliapatriciaaa@gmail.com), hanya untuk incident dari data asli. Teks palsu "CISO and management notified" dihapus, dan timeline mencatat apa yang benar-benar terjadi. |
| 2 | **Reset credentials** diganti menjadi **"Record manual credential reset"**, karena Apsovia belum bisa mereset password di AD/Entra ID. |
| 3 | Semua tindakan ke perangkat (block, isolate, suspend, firewall, IPS, patch, DLP, execute) menyatakan dengan jujur bahwa tindakan hanya tercatat di Apsovia. Catatan yang sama tampil di kartu-kartu tindakan. |
| 4 | **Protected list** (IP/rentang, host, akun) di halaman Threat Intel, khusus Admin. Berlaku untuk tindakan manual, tindakan yang disetujui SOC Lead, dan tindakan otomatis. **Belum diisi**, menunggu keputusan pemilik sistem. |
| 5 | Logika acak 50% untuk alert High diganti aturan pasti: setiap alert High/Critical yang belum punya incident terbuka selalu dibuatkan incident. |
| 6 | Owner incident dipilih dari akun Apsovia yang aktif (Admin/Analyst). Acknowledge otomatis menetapkan pengguna sebagai owner. |

**Putaran 2, nomor 7–12 (commit `e8dc046`)**
| No | Perbaikan |
|---|---|
| 7 | Status **False positive** untuk alert, dengan alasan wajib. Tindakan yang masih menunggu ditarik, dan jumlah false positive tampil per aturan di Detection Engine. |
| 8 | **Buka kembali incident** yang sudah ditutup, dengan alasan. Incident kembali ke tahap Containment. |
| 9 | **Lepas isolasi host** (tombol Release). |
| 10 | **Masa berlaku blokir IP**: blokir otomatis, respons, dan incident berlaku 24 jam (`BLOCK_TTL_HOURS`). Blokir manual bisa memilih 1 jam, 24 jam, 7 hari, atau permanen. Mesin mencabut blokir yang habis. |
| 11 | **Perintah perangkat** (`DeviceCommand`, `soc/connectors.py`) untuk setiap tindakan perangkat. Tanpa konektor statusnya "Recorded in APSOVIA only". Konektor yang didaftarkan nanti langsung dipakai, dengan percobaan ulang dan status Applied/Failed. |
| 12 | Catatan incident, centang tugas, dan langkah playbook masuk Audit Log. |

**Putaran 3, nomor 14–15 (commit berikutnya)**
| No | Perbaikan |
|---|---|
| 14 | **Mode observasi** (khusus SOC Lead): deteksi dan usulan tetap berjalan, tapi tidak ada yang dijalankan otomatis, dan perintah perangkat ditahan. Usulan yang seharusnya berjalan dihitung dan dibandingkan dengan false positive. Header menampilkan penanda "Observation mode". |
| 15 | **Pemutus arus**: maksimal 20 blokir otomatis dan 3 isolasi otomatis per jam (bisa diatur di `.env`). Kalau batas terlewati, otomatisasi kelompok itu berhenti selama 1 jam, usulan menunggu persetujuan, kejadian dicatat di audit log, dan email dikirim (data asli saja). Penanda "Auto-actions paused" muncul di header. |

**Tidak dikerjakan atas keputusan pemilik sistem:** nomor 13, aturan dua orang. Alia tetap satu-satunya Admin.

**Belum dikerjakan:** konektor sungguhan ke firewall, EDR, dan AD/Entra ID (tahap integrasi).

---

## 9. Yang belum dikerjakan (urut prioritas)

**Sebaiknya segera:**
1. Memasang jadwal backup harian (lihat 2.3).
2. Menyimpan salinan `MFA_ENCRYPTION_KEY` di password manager (lihat 8.6).

**Sudah selesai di commit kedua:** mesin latar belakang, mode demo, audit log, logout otomatis, lockout di database, dan enkripsi rahasia MFA.

**Ditunda atas keputusan pemilik sistem:** wajib ganti password sementara saat login pertama, dan aturan password yang lebih ketat.

**Saat integrasi data asli:** pipeline ingest log, GeoIP, konektor aksi (firewall, EDR, AD), notifikasi, pembaruan tampilan langsung (SSE), dan tabel ringkasan dashboard. Simulator dan data `seed_demo` harus dimatikan lebih dulu.

**Sebelum konsol dibuka untuk jaringan lain:** HTTPS, `DEBUG=0`, gunicorn + nginx, dan cookie aman.

## 18. Tampilan saat data kosong (tanpa data dummy)

Tujuan: saat data dummy dihapus dan DEMO_MODE=0, setiap halaman harus jujur. Tidak boleh ada angka karangan, dan setiap bagian yang kosong harus menjelaskan bahwa datanya belum ada.

| Area | Sebelum | Sesudah |
|---|---|---|
| Tabel & daftar (±30 loop) | Kosong tanpa keterangan | Menampilkan pesan "No data yet." atau pesan khusus |
| KPI & delta di dashboard | "▲ 0.0%" padahal belum ada data | "—" jika kedua periode 0, "new" jika periode sebelumnya 0 |
| Donut | Grafik hilang saat total 0 | Cincin abu-abu tetap tampil |
| Peta serangan | Kosong tanpa keterangan | "No attacks from outside Indonesia in the last 7 days" |
| Grafik garis | Label sumbu Y berulang saat nilainya kecil | Minimal 4 label sumbu yang berbeda |
| DLP "Data at rest encrypted" | Angka 100% ditulis mati di template | Dihitung dari EncryptedAsset, "—" jika belum ada aset |
| Firewall | Grafik Mbps dibuat dari gelombang sinus, ditambah lonjakan DDoS palsu | Event per jam (allowed/blocked) dari SecurityEvent, dengan catatan bahwa Mbps butuh NetFlow/SNMP |
| SIEM | Sumber log, EPS dan parse rate dari data seed, filter sumber ditulis mati | Diukur dari event yang benar-benar masuk; sumber dianggap senyap setelah 15 menit; parse rate "—" (belum diukur) |
| IOC lookup | Skor reputasi dikarang dari hash | Di luar demo hanya mencocokkan ke IOC feed, selain itu "Unknown" dan dijelaskan alasannya |
| Standards | Skor kepatuhan ditulis mati | Di luar demo "Not assessed"; di demo diberi label ilustratif |
| Vuln patch coverage | 0% saat belum ada data | "—" (belum ada data scan) |
| Detection rules | Tabel kosong berarti tidak ada deteksi sama sekali | `ensure_rules()` membuat ulang 10 aturan (aktif) saat engine start dan saat halaman Engine dibuka, lalu dicatat di audit |
| Fitur khusus demo | Selalu tampil | Kartu Attack Simulation, tombol Simulate, DDoS dan Run scan, serta label "(simulated)" hanya tampil jika DEMO_MODE=1 |
| Teks & default di kode | Teks "simulation or devices"; insiden default INC-5001 | Teks mengikuti mode; default memakai insiden terbaru yang masih aktif |
| Security Flow trail | Kosong tanpa keterangan | Ada pesan penjelasan |

Pengujian:
- `soc/tests_empty.py` berisi 7 test: database kosong dengan DEMO_MODE=0, semua halaman 200, tidak ada angka karangan, pesan kosong tampil, aturan deteksi dipulihkan, IOC tidak dikarang, serta helper delta dan grafik. Seluruh suite 111 test lulus, termasuk smoke test browser.
- `docs/integrasi/empty_check.py` dijalankan pada database terpisah `apsovia_emptycheck`, yang kemudian dihapus. Hasilnya: 23 halaman HTTP 200, 0 error JavaScript, dan tidak ditemukan lagi "▲ 0", "100%", INC-5001, Cloudflare atau label simulasi. Aturan deteksi dibuat ulang otomatis menjadi 10/10.

## 19. Performa dari hasil uji beban (`scripts/loadtest.py`)

Diukur di database uji `apsovia_load` berisi ~5,7 juta event (8 hari × 625 ribu/hari), ditambah lonjakan 100 ribu event dalam satu jam (sekitar 125 ribu event di 60 menit terakhir). Database uji sudah dihapus setelah pengukuran.

| Yang diukur | Sebelum | Sesudah |
|---|---|---|
| Mesin deteksi per putaran (target < 1 detik) | 4,1 detik | 0,24–0,34 detik (putaran terberat, saat ~300 alert baru dibuat: 0,96 detik) |
| Dashboard | 3,8 detik, 133 query | 0,9 detik tanpa cache, 29 query; 0,02 detik dari cache |
| Retensi | 1,6–2,7 detik menahan putaran mesin | Maksimal 0,3 detik per menit, berjalan di housekeeping |

Perubahan:
- **Mesin** hanya memuat jenis event yang dibaca aturan (`RULE_WINDOWS`), hanya rentang waktu yang dibutuhkan setiap jenis, dan hanya kolom yang dipakai. Event diindeks per jenis sekali per putaran.
- **Impossible travel** (aturan R-1007) dihitung dalam satu lintasan. Sebelumnya semua pasangan login dibandingkan, sehingga beban naik kuadratik.
- **Pencocokan temuan dengan alert yang ada** memakai set. Sebelumnya dibandingkan elemen demi elemen.
- **Ketahanan:** jika satu aturan gagal karena log yang tidak lengkap, sembilan aturan lain tetap berjalan dan errornya dicatat di log.
- **Retensi** dipindah dari putaran mesin ke `purge_old_events()`: dijalankan dalam potongan 5.000 baris, dibatasi 0,3 detik per menit. Lama retensi diatur lewat `EVENT_RETENTION_DAYS` (default 8).
- **Dashboard:**
  - Setiap KPI dihitung dalam satu query `COUNT … FILTER`, dan 42 bucket grafik serangan dalam satu query.
  - Angka event di-cache `DASHBOARD_CACHE_SECONDS` detik (default 15, 0 saat test) dan dipakai bersama semua pengguna.
  - Link dashboard membawa waktu yang sama dengan angka yang di-cache, sehingga tetap membuka tepat event di balik angkanya.

Tes baru di `soc/tests_uat.py`: kecocokan `RULE_WINDOWS` dengan semua aturan, hasil impossible travel yang sama dengan definisi lama (300 kasus acak), retensi yang hanya menghapus data lama, dan ketahanan mesin terhadap log tidak lengkap. Seluruh suite 124 test lulus.

## 20. Ketahanan operasional (`scripts/crash_test.py`, latihan restore)

**Latihan restore**
- Backup terenkripsi database asli dibuat dengan `backup_db.sh` (2,6 MB, 1 detik).
- Backup itu didekripsi dan di-restore ke database terpisah `apsovia_drill` (1 detik).
- Hasilnya:
  - Isi semua tabel sama persis dengan database asli: events, alerts, incidents, actions, users, audit, MFA.
  - Trigger yang membuat audit log tidak bisa diubah ikut terbawa.
  - Rahasia MFA bisa didekripsi dengan `MFA_ENCRYPTION_KEY`, dan halaman-halaman terbuka normal.
  - Dengan kunci MFA yang salah, aplikasi menolak dengan pesan jelas; MFA tidak diam-diam dimatikan.
- Kesimpulan: untuk restore ke server lain dibutuhkan file backup **dan** kedua kunci (`BACKUP_ENCRYPTION_KEY`, `MFA_ENCRYPTION_KEY`). Simpan salinan kedua kunci di password manager.

**Uji matikan paksa**: 15/15 pemeriksaan lulus, dijalankan di database `apsovia_crash` dengan engine dan web server sungguhan.
- Engine dimatikan dengan `kill -9` di tengah kerja: kunci engine terlepas, heartbeat berhenti (konsol menampilkan "Engine offline"), dan tidak ada data yang hilang.
- Dua engine dinyalakan bersamaan: hanya satu yang bekerja, yang lain menunggu.
- Koneksi database engine yang aktif diputus paksa (seperti PostgreSQL restart): engine mengambil kunci lagi sendiri, dan deteksi berlanjut.
- Tidak ada tindakan yang dikirim ke perangkat dua kali, dan tidak ada alert ganda untuk bukti yang sama.
- Web server dimatikan dengan `kill -9`: pengguna yang sedang login tetap login setelah server hidup lagi.
- Notifikasi yang tertinggal di status "sending" karena crash kembali ke antrean.

**Jam**
- Selisih jam laptop terhadap NTP hanya 0,03 detik.
- Penyimpanan memakai UTC dan tampilan memakai WIB secara konsisten di Django, PostgreSQL, dan template.

**Temuan yang diperbaiki: serangan selama engine mati tidak terdeteksi.** Aturan hanya melihat 5–60 menit ke belakang, sehingga serangan yang terjadi saat engine mati lebih dari ~10 menit tidak pernah menjadi alert. Sekarang:
- Saat engine mendapat kunci, ia mengejar periode sejak heartbeat terakhir: deteksi dijalankan per menit, maksimal 24 jam (`catch_up()`).
- Hasilnya dicatat di audit log.
- Tindakan hanya diusulkan; tidak ada yang dieksekusi untuk masa lalu.
- Pengejaran 2 jam selesai dalam 0,3 detik.
- Ada 3 test baru di `soc/tests_uat.py`. Seluruh suite 127 test lulus.

## 21. Uji penetrasi ringan (B6 tahap 5, `soc/tests_pentest.py`)

Ada 29 skenario serangan, masing-masing harus gagal. Semua dijalankan di database uji sementara terhadap kode APSOVIA sendiri. Hasil akhirnya: semua serangan gagal (pertahanan bekerja), setelah 2 temuan diperbaiki.

| Area | Serangan yang dicoba | Hasil |
|---|---|---|
| Login | Brute force, enumerasi username, password spraying dari satu IP, memalsukan `X-Forwarded-For`, open redirect lewat `next`, session fixation, cookie curian setelah logout, akun yang di-suspend, enumerasi lewat Forgot password | Semua ditolak |
| MFA | Masuk dengan password saja (halaman dan API), brute force kode, replay kode yang sudah dipakai, sesi MFA yang kedaluwarsa | Semua ditolak |
| Hak akses | Setiap aksi API dicoba oleh setiap role (>100 kombinasi), halaman lewat URL langsung, menaikkan role sendiri, mengubah atau menghapus audit log lewat database, API tanpa login, nama aksi aneh, SQL injection di ID | Semua ditolak (403/401/404), data tidak berubah |
| CSRF | Aksi, login, dan logout dari situs lain | Ditolak (403) |
| XSS | Script di isi log (pesan, user, host, negara, jenis serangan), di input analis (catatan, PIR, false positive, judul insiden, Protected list), dan di parameter URL | Selalu tampil sebagai teks |
| Header dan kebocoran | CSP tanpa `unsafe-inline`, X-Frame-Options, nosniff, Referrer-Policy, cookie HttpOnly/SameSite, halaman error tanpa traceback atau path, hash password dan rahasia MFA tidak pernah sampai ke browser | Sesuai |
| Fuzzing | Semua parameter URL yang dibaca aplikasi diisi nilai rusak di 21 halaman | Tidak ada error 500 (setelah perbaikan) |

**Temuan yang diperbaiki**
1. Halaman Engine (`?r=`) dan Threat (`?t=`) crash dengan error 500 jika parameternya bukan angka. Sekarang memakai `_int_param()` dengan nilai default.
2. Byte NUL (`%00` di URL, `\u0000` di JSON, `0x00` di form) membuat PostgreSQL menolak query, sehingga halaman crash dengan error 500. Sekarang `RejectNulBytesMiddleware` menolak request seperti itu dengan 400 sebelum sampai ke database.

Pemeriksaan kode tambahan: semua HTML yang disusun di Python (`charts.py`, templatetags) meng-escape data dari log, dan JavaScript memasukkan data server lewat `textContent` atau `esc()`. Seluruh suite 156 test lulus.

## 22. Kesiapan server produksi (B6 tahap 1–3)

**Tahap 1: pengaturan produksi**
- `manage.py check --deploy` dengan pengaturan produksi hanya menyisakan 2 peringatan, tentang HSTS untuk subdomain dan preload. Keduanya sengaja dijadikan pilihan (`DJANGO_HSTS_INCLUDE_SUBDOMAINS`, `DJANGO_HSTS_PRELOAD`, default mati), karena bisa memutus subdomain lain milik organisasi yang belum memakai HTTPS. Dengan keduanya dinyalakan, hasil pemeriksaan bersih.
- Ditambahkan:
  - Tolak `DJANGO_ALLOWED_HOSTS=*` di produksi.
  - `POSTGRES_SSLMODE` untuk koneksi terenkripsi ke database di server lain.
  - SameSite eksplisit untuk cookie sesi dan CSRF.
- Sudah ada sebelumnya: `DEBUG` mati secara default, dan aplikasi menolak start tanpa `SECRET_KEY` yang kuat.

**Tahap 2: HTTPS dan cookie**: dibuktikan oleh `soc/tests_deploy.py` (6 test, proses Django terpisah dengan environment produksi):
- HTTP dialihkan (301) ke HTTPS.
- HSTS satu tahun.
- Cookie sesi dan CSRF hanya dikirim lewat HTTPS.
- Host tak dikenal ditolak (400).
- Halaman error tanpa detail teknis.
- `X-Forwarded-Proto` hanya dipercaya jika `DJANGO_BEHIND_PROXY=1`.
- Secret kosong, placeholder, atau terlalu pendek membuat aplikasi menolak start.

**Tahap 3: nginx + gunicorn + systemd** (`deploy/`):
- Berkas yang dibuat: konfigurasi gunicorn (hanya di 127.0.0.1, batas ukuran request), situs nginx (redirect ke HTTPS, TLS 1.2/1.3, batas login 30/menit dengan status 429, blokir `.env`/`.git`, maksimal body 2 MB, menolak Host tak dikenal), unit systemd untuk web dan engine (restart otomatis, sandbox), `production.env.example` tanpa secret, dan `deploy/README.md` (langkah deploy plus checklist keamanan server untuk tahap 6).
- gunicorn 27.0.1 ditambahkan ke `requirements.txt`.
- Diuji di laptop dengan susunan sungguhan (nginx 1.31 → gunicorn → APSOVIA, sertifikat self-signed, database uji terpisah yang kemudian dihapus):
  - HTTP dialihkan (301) ke HTTPS, dan header HSTS serta CSP ada.
  - Header Server tanpa versi.
  - `/.env` dan `/.git` mendapat 403.
  - File statis disajikan nginx.
  - Host palsu diputus.
  - Body 3 MB ditolak dengan 413.
  - Login lewat HTTPS dengan cookie Secure berhasil.
  - `X-Forwarded-For` palsu diabaikan, dan audit mencatat IP sebenarnya.
  - Batas login bekerja (21 request lolos, berikutnya 429).
  - gunicorn hanya mendengar di loopback.
  - Engine berjalan dalam mode produksi.
- **Penyesuaian dari pengujian:** batas login semula 10 per menit dengan kode 503. Itu terlalu ketat untuk kantor yang memakai satu IP publik bersama, dan 503 menyesatkan karena terlihat seperti server rusak. Sekarang 30 per menit, cadangan 20, kode 429.

## 23. Jalur penerima log asli (B7, `soc/ingest/`, panduan di `docs/INGEST.md`)

Akses ke perangkat kantor belum tersedia. Karena itu jalurnya dibangun dan diuji memakai sampel log yang ditulis mengikuti dokumentasi resmi tiap vendor. Sampel ada di `docs/samples/`, memakai IP blok dokumentasi dan nama pengguna fiktif.

**Pintu masuk**
- **HTTP** `POST /api/ingest/`, untuk agent seperti Fluent Bit, NXLog, Wazuh, atau skrip.
  - Autentikasi dengan token per sumber; yang disimpan hanya hash-nya.
  - Pembatasan IP opsional.
  - Batas 1 MB dan 5.000 record per kiriman.
  - Menerima JSON tunggal, array JSON, NDJSON, atau teks per baris.
- **Syslog** UDP/TCP 5514 (`manage.py run_syslog`). Pengirim dikenali dari IP-nya, dan pengirim yang tidak terdaftar ditolak.
- **File** (`manage.py ingest_file`).
- **Pengelolaan sumber:** `manage.py ingest_source add/list/token/enable/disable/delete`, semuanya tercatat di audit log.

**Format yang dipahami:** FortiGate (key=value), CEF (Palo Alto, Check Point, Imperva, dan lainnya), Windows Security Event (Winlogbeat, NXLog, Wazuh), alert Wazuh, dan JSON APSOVIA. Ada juga deteksi format otomatis.

**Pipeline**
- Setiap log diubah menjadi event yang dipahami mesin deteksi dan diberi tanda `ingested` beserta sumbernya.
- Log yang terbaca tetapi tidak dipakai aturan disimpan sebagai log biasa. Baris yang gagal dibaca dihitung, beserta kesalahan terakhirnya.
- Duplikat persis (agent yang mengirim ulang) dibuang memakai sidik jari.
- Waktu perangkat yang meleset lebih dari 24 jam atau lebih dari 5 menit ke depan diganti waktu terima; waktu aslinya disimpan.
- IP di blocklist ditandai.
- Negara diambil dari log jika ada; jaringan internal dikenali eksplisit (RFC 1918, CGNAT); selain itu "XX" (tidak diketahui).

**Halaman SIEM:** kartu baru *Ingest Sources* menampilkan per sumber status (Receiving/Silent), log terakhir, jumlah diterima, persentase terbaca, event keamanan, gagal, duplikat, dan kesalahan terakhir. **Parse rate** kini terukur sungguhan.

**Temuan dan perbaikan selama pembangunan**
1. Negara "tidak diketahui" (XX) tidak dihitung sebagai *impossible travel*. Tanpa ini, setiap karyawan yang login di kantor lalu lewat VPN akan memicu alert palsu.
2. Pesan event dari log asli memakai teks vendor sendiri. Sebelumnya setiap deny firewall tertulis "from blocklisted IPs", dan malware dari Palo Alto tertulis "Endpoint Agent". Tanda blocklist hanya muncul jika IP-nya memang ada di blocklist APSOVIA.
3. Alert dari bukti asli tidak lagi diberi IP karangan dari nama host (kebiasaan simulator), sehingga tombol Block IP tidak menyasar IP yang tidak ada.
4. `run_engine --once` di database baru tidak mendeteksi apa pun karena 10 aturan belum dibuat. Sekarang aturan dipastikan ada di mode ini juga.
5. Python menganggap blok IP dokumentasi sebagai "private". Pengenalan jaringan internal kini memakai daftar eksplisit.

**Pengujian**
- `soc/tests_ingest.py` (28 test):
  - setiap parser terhadap setiap sampel dan deteksi otomatis;
  - endpoint: tanpa token, token salah, sumber nonaktif, sesi login bukan pengganti token, token tidak membuka API lain, pembatasan IP, batas ukuran;
  - format teks, NDJSON, dan array;
  - penghitung gagal dan duplikat, penjaga waktu, blocklist, XSS dari isi log;
  - penerima syslog lewat UDP sungguhan, dengan pengirim tak terdaftar ditolak;
  - end-to-end sampai alert, incident, dan email Critical masuk antrean;
  - log biasa tidak memicu alert; login kantor lalu VPN bukan impossible travel; tanpa IP karangan.
- **Uji langsung lewat jaringan** di database uji terpisah, dengan penerima email dikosongkan:
  - 35 log masuk lewat syslog UDP dan HTTP;
  - 11 alert dan 4 incident terbentuk, termasuk brute force Critical dari Windows dan dari VPN FortiGate;
  - email Critical masuk antrean dan tidak terkirim karena daftar penerima kosong.
- Database uji dihapus setelahnya.

**Belum bisa diuji:** log dari perangkat kantor sungguhan. Langkah ujinya ada di `docs/INGEST.md` bagian 3. Field log asli bisa berbeda menurut firmware dan pengaturan perangkat.

## 24. Data demo dikosongkan (2 Desember 2026)

- Perintah baru `manage.py purge_demo`:
  - Tanpa `--yes` hanya menampilkan apa yang akan dihapus.
  - Menolak jalan saat `DEMO_MODE=1`, karena simulator akan mengisi ulang tabel.
  - Semua penghapusan dalam satu transaksi: jika gagal di tengah, tidak ada yang terhapus.
- Diuji dua kali di salinan database asli yang di-restore dari backup. Uji pertama menemukan bug di perintah itu sendiri; berkat transaksi, tidak ada yang terhapus. Setelah diperbaiki: semua tabel demo kosong, data yang disimpan tetap utuh, dan 20 halaman terbuka normal.
- **Eksekusi di database asli:**
  - Server dan engine dihentikan, `DEMO_MODE=0` di `.env` (salinan `.env` sebelumnya: `.env.bak-before-golive`, diabaikan git), lalu backup terakhir dibuat (`apsovia-20261202-123859.dump.enc`).
  - 369.226 baris demo dihapus: event, alert, incident beserta timeline dan tugasnya, tindakan, perintah perangkat, riwayat email, IP diblokir, dan data contoh firewall/IPS, kerentanan, DLP, IOC, risiko, direktori simulasi, dan host.
  - **Disimpan:** 5 akun konsol beserta MFA, kebijakan MFA, pengaturan otomatisasi, 10 aturan deteksi (penghitung di-nol-kan), sumber log, dan audit log (1.088 entri, termasuk entri pengosongan ini).
- Engine kini berjalan dengan `demo mode: off`, dan simulator tidak lagi membuat data.
- **Kembali ke data demo** hanya bisa dengan memulihkan backup di atas (`scripts/restore_db.sh`) dan `DEMO_MODE=1`.

## 25. Backup harian otomatis lewat engine (retensi 7 hari)

- **Retensi:** backup terenkripsi yang lebih tua dari **7 hari** dihapus (`BACKUP_KEEP_DAYS=7` di `.env`); 3 backup terbaru selalu disimpan.
- **Kenapa lewat engine:** jadwal macOS (launchd) ditolak sistem ("Operation not permitted"), karena proses latar belakang tidak boleh membaca folder Documents tempat APSOVIA berada. Backup harian sekarang dimulai oleh engine (`daily_backup()` di `run_engine`), tanpa izin tambahan dari macOS.
- **Jadwal:**
  - Mulai pukul `BACKUP_HOUR` (default 02.00 WIB), sekali per hari.
  - Jika laptop mati atau tidur pada jam itu, backup dijalankan begitu engine menyala lagi pada hari yang sama.
  - Berjalan di thread terpisah, sehingga deteksi tidak tertahan.
  - Jika gagal, dicoba ulang setelah 1 jam.
  - Hasilnya disimpan di pengaturan `backup` dan dicatat di Audit Log.
  - `BACKUP_DAILY=0` mematikannya; nonaktif selama test.
- **Isi backup** (`scripts/backup_db.sh`): seluruh database, yaitu akun, hash password, rahasia MFA (terenkripsi), event 8 hari, alert, incident, audit log, aset, sumber log, dan pengaturan. File dienkripsi AES-256-GCM dan diverifikasi bisa didekripsi sebelum salinan polosnya dihapus. `.env` dan kode tidak ikut.
- **Diuji:** 5 test baru (`DailyBackup`); seluruh suite 212 test lulus. Uji langsung: engine yang dinyalakan pukul 15.20 menjalankan backup hari itu (152 KB) dan mencatatnya di Audit Log.
- **Di server Linux**, cara yang sama berlaku selama layanan `apsovia-engine` berjalan.
