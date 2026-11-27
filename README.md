# SENTINEL SECURITY INTELLIGENCE

Platform keamanan digital pribadi — pusat analisis intelijen keamanan, deteksi ancaman, perlindungan privasi, dan edukasi anti-penyadapan.

Dibangun dengan **HTML5 · CSS3 · JavaScript ES6+ · Supabase (PostgreSQL + Auth + Edge Functions)**. Tanpa framework frontend — siap di-deploy ke **Vercel** atau **GitHub Pages**.

> **Etika penggunaan:** aplikasi ini hanya untuk perlindungan, pemeriksaan, dan analisis keamanan yang SAH. Tidak ada fitur penyadapan komunikasi orang lain, pengaksesan perangkat tanpa izin, pengambilan OTP/password, pemasangan spyware, aktivasi kamera/mikrofon diam-diam, pelacakan lokasi orang lain, atau intersepsi komunikasi pribadi.

---

## 1. Fitur

| Modul | Fungsi utama |
|---|---|
| Security Command Center | Security Health Score (GREEN/YELLOW/ORANGE/RED), KPI ancaman, grafik interaktif, riwayat peringatan & pemeriksaan |
| Anti-Surveillance Analyzer | Indikator kompromi perangkat, izin berlebihan, diagnostik browser yang sah, panduan Android/iOS |
| Message Intelligence Analyzer | Phishing, social engineering, OTP/PIN, investasi, pemerasan, hadiah palsu — dengan alasan per temuan |
| Link & Website Scanner | Typosquatting (Levenshtein), TLD berisiko, penyingkat URL, kata kunci phishing, anatomi URL |
| Application Security Audit | Izin berlebihan, kombinasi berbahaya (overlay+SMS), indikasi aplikasi palsu, panduan 7 titik Android & 5 titik iOS |
| Network Security Monitor | HTTPS, IP publik, DNS via DoH, kebocoran WebRTC, skor Wi-Fi, panduan Wi-Fi publik |
| Account Security Intelligence | Pencatatan akun + 2FA, penguji password lokal, k-anonymity Pwned Passwords, checklist, panduan pemulihan |
| File Security Analyzer | SHA-256, magic bytes, makro Office, JS/Launch PDF, entropi, reputasi VirusTotal (hash-only) |
| SENTINEL AI | Asisten keamanan dengan disiplin FAKTA / INDIKASI / ASUMSI |
| Security Incident Report | CRUD insiden + bukti (≤1MB), export PDF & Excel, alur pelaporan resmi |
| Security Alert Center | 6 kategori alert, tingkat risiko, status tindak lanjut |
| Knowledge Center | 10 materi edukasi keamanan lengkap (Bahasa Indonesia) |
| Tambahan | Global Search (Ctrl+K), Dark/Light mode, Notification Center, Admin Dashboard (4 role), Backup JSON, PWA (installable) |

**Mode Demo:** tanpa konfigurasi Supabase, aplikasi berjalan penuh dengan penyimpanan `localStorage` (ditandai chip **DEMO**) agar seluruh fitur dapat diuji. Ini mode uji — untuk data permanen multi-perangkat, hubungkan Supabase.

Akun demo bawaan: `demo@sentinel.id` / `demo1234` (USER) · `admin@sentinel.id` / `admin1234` (SUPER ADMIN).

---

## 2. Struktur Proyek

```
sentinel-security/
├── index.html                  # Landing page
├── login.html / register.html  # Autentikasi
├── dashboard.html              # Security Command Center
├── message-analyzer.html       # Analisis pesan
├── link-scanner.html           # Pemindai tautan
├── anti-surveillance.html      # Anti-penyadapan
├── application-audit.html      # Audit aplikasi
├── network-monitor.html        # Monitor jaringan
├── account-security.html       # Keamanan akun
├── file-analyzer.html          # Analisis file
├── incident-report.html        # Laporan insiden
├── alert-center.html           # Pusat peringatan
├── knowledge-center.html       # Pusat pengetahuan
├── ai-assistant.html           # SENTINEL AI
├── settings.html               # Pengaturan (identitas, koneksi, tema, hak akses, data)
├── admin.html                  # Admin dashboard
├── manifest.json / sw.js       # PWA
├── assets/
│   ├── css/  (style, dashboard, settings, responsive)
│   ├── js/   (config, supabase, auth, app, dashboard, analyzer,
│   │          security, files, reports, ai, knowledge, admin, settings)
│   └── images/
├── supabase/
│   ├── schema.sql              # 12 tabel + RLS + trigger + index
│   ├── seed.sql                # Seed opsional
│   └── functions/              # Edge Functions (Deno)
│       ├── _shared/ai.ts
│       ├── analyze-message/  analyze-link/  analyze-file/
│       ├── analyze-application/  analyze-incident/
│       └── security-assistant/
└── README.md
```

---

## 3. Setup Supabase (Production Mode)

1. Buat project di [supabase.com](https://supabase.com).
2. **SQL Editor** → New query → tempel seluruh isi `supabase/schema.sql` → **Run**.
   - Membuat 12 tabel, enum, index, trigger `handle_new_user` (auto-profile), dan seluruh kebijakan RLS.
3. **Authentication → Providers → Email**: aktif (default). Untuk produksi, matikan *Confirm email* jika ingin login instan, atau biarkan aktif untuk verifikasi email.
4. **Authentication → URL Configuration**: tambahkan URL aplikasi Anda (mis. `https://username.github.io/sentinel-security/`) ke *Redirect URLs* agar reset password berfungsi.
5. (Opsional) Jalankan `supabase/seed.sql` hanya jika ingin data contoh.
6. Edit **`assets/js/config.js`** atau — lebih mudah — biarkan kosong dan gunakan halaman **Pengaturan**:

```js
const SENTINEL_CONFIG = {
  SUPABASE_URL: 'https://xxxxx.supabase.co',     // Project Settings → API
  SUPABASE_ANON_KEY: 'eyJhbGciOi...',            // anon public key (aman untuk frontend)
  ...
};
```

> **Konfigurasi tanpa edit kode:** buka **Pengaturan → Koneksi Supabase**, isi Project URL +
> anon key, klik **Uji Koneksi** (ada diagnosa otomatis: URL/key salah, skema belum dijalankan,
> atau berhasil penuh), lalu **Simpan & Aktifkan**. Konfigurasi tersimpan di localStorage browser
> (`sentinel_config_override`) dan dipakai sebelum nilai `config.js`. Tombol **Putuskan Koneksi**
> menghapusnya dan kembali ke mode demo.

7. Promosi admin pertama (setelah mendaftar lewat UI):

```sql
update public.profiles set role = 'super_admin' where email = 'email-anda@contoh.com';
```

> **Keamanan:** hanya **anon key** yang berada di frontend. **Service role key** tidak pernah ditulis di HTML/JS — hanya dipakai di dalam Edge Functions melalui environment bawaan Supabase.

### RLS yang diterapkan
- Setiap tabel data: `select/insert/update/delete` hanya untuk `user_id = auth.uid()`.
- `profiles`: pemilik dapat membaca/mengubah profil sendiri; `admin/super_admin` dapat membaca semua profil; perubahan **role** hanya oleh `super_admin` (dipaksa di policy).
- `security_analyst` mendapat akses **read-only** pada insiden & alert (investigasi).
- `app_settings`: semua pengguna terautentikasi dapat **membaca**; hanya `admin/super_admin` dapat **menulis** (identitas organisasi).
- Client juga selalu menyaring `user_id` pada setiap query (defence in depth).

---

## 3.1 Modul Pengaturan (settings.html)

Modul Pengaturan memusatkan konfigurasi aplikasi dalam 5 tab:

| Tab | Fungsi | Disimpan di |
|---|---|---|
| **Identitas & Logo** | Upload logo (PNG/JPG/WebP/SVG, otomatis di-resize 256px), nama aplikasi, nama singkat, organisasi, tagline, pratinjau langsung, sinkronisasi identitas organisasi | `localStorage sentinel_branding` + tabel `app_settings` (bila disinkronkan admin) |
| **Koneksi Supabase** | Isi URL + anon key tanpa edit kode, **uji koneksi berdiagnosis** (URL salah / key salah / skema belum dibuat / berhasil), salin SQL skema, putuskan koneksi | `localStorage sentinel_config_override` |
| **Tampilan & Warna** | Mode gelap/terang, 5 tema aksen bawaan (Cyan/Green/Amber/Violet/Rose), **warna aksen kustom** (kontras teks tombol dihitung otomatis), pratinjau komponen. Status risiko SAFE–CRITICAL tetap konsisten | `localStorage sentinel_theme`, `sentinel_accent`, `sentinel_accent_custom` |
| **Hak Akses & Peran** | Deskripsi 4 role, **matriks hak akses** per fitur, kelola pengguna (ubah role — hanya SUPER ADMIN, dijaga RLS juga di server) | tabel `profiles.role` |
| **Data & Notifikasi** | Preferensi notifikasi/AI/ambang alert, backup JSON + **impor backup** (hanya menambah baris baru), reset tampilan, reset data demo | tabel `security_settings` |

Sinkronisasi identitas: saat ADMIN/SUPER ADMIN menekan **Sinkronkan ke Semua Pengguna**, identitas
disimpan ke `app_settings (id='global')`. Seluruh klien memuatnya saat boot (`Branding.syncFromServer`)
sehingga logo/nama di sidebar, halaman login, dan favicon mengikuti identitas organisasi.

---

## 4. Deploy Supabase Edge Functions

Prasyarat: [Supabase CLI](https://supabase.com/docs/guides/cli) terinstal, login (`supabase login`), lalu `supabase link --project-ref <ref>`.

```bash
# 1. Simpan secret (API key TIDAK di frontend)
supabase secrets set AI_API_KEY=sk-xxxxxxxx \
  AI_API_URL=https://api.openai.com/v1/chat/completions \
  AI_MODEL=gpt-4o-mini \
  AI_MODEL_FALLBACK=gpt-4o \
  VT_API_KEY=xxxxxxxx \
  SAFE_BROWSING_API_KEY=xxxxxxxx \
  HIBP_API_KEY=xxxx-xxxx
```

Catatan: `AI_API_URL`/model kompatibel dengan API OpenAI (OpenAI, GLM, dsb.). `VT_API_KEY` (VirusTotal), `SAFE_BROWSING_API_KEY` (Google Safe Browsing), `HIBP_API_KEY` (Have I Been Pwned) opsional — tanpa key-nya fitur terkait memakai heuristik lokal dan menampilkan pesan yang jujur.

```bash
# 2. Deploy semua fungsi
supabase functions deploy analyze-message
supabase functions deploy analyze-link
supabase functions deploy analyze-file
supabase functions deploy analyze-application
supabase functions deploy analyze-incident
supabase functions deploy security-assistant
```

Frontend otomatis mendeteksi konfigurasi: begitu `config.js` terisi, tombol **Analisis Mendalam (AI)** memanggil Edge Function dengan JWT pengguna.

---

## 5. Deployment

### Vercel (direkomendasikan)
1. Push folder `sentinel-security/` ke repo GitHub.
2. [vercel.com](https://vercel.com) → Add New Project → import repo.
3. Framework Preset: **Other** (static). Root Directory: `sentinel-security` (atau taruh isi folder di root repo).
4. Deploy. Selesai — tambahkan URL Vercel ke Supabase Redirect URLs.

### GitHub Pages
1. Push repo (folder aplikasi di root).
2. Settings → Pages → Deploy from branch → `main` / root.
3. Jika diakses di subpath (`username.github.io/repo/`), seluruh referensi aset di aplikasi sudah **relatif** sehingga bekerja tanpa perubahan.

### PWA
Aplikasi dapat di-*install* ke layar beranda (Android/iOS/desktop) via menu browser → *Add to Home Screen*, dengan ikon di `assets/images/icon-*.png`.

---

## 6. Keamanan yang Diterapkan

- **RLS Supabase** — isolasi data per pengguna di level database.
- **Secure authentication** — Supabase Auth + session persist + auto refresh.
- **Input sanitization** — `U.sanitizeText()` + batas panjang di semua input.
- **XSS protection** — semua render HTML melewati `U.esc()`; tanpa `innerHTML` dari input mentah; CSP ketat (`script-src 'self' https://cdn.jsdelivr.net`, tanpa inline script).
- **CSRF** — auth memakai JWT bearer (bukan cookie otomatis), sehingga vektor CSRF login tidak berlaku.
- **Rate limiting** — sisi klien (12 req/5 menit ke AI) dan sisi Edge Function/proxy (per pengguna/IP per menit).
- **File upload validation** — batas 10 MB, whitelist MIME/ekstensi bukti, hash-only ke VirusTotal, tanpa eksekusi file.
- **SQL injection** — tidak ada string SQL dinamis di frontend; semua lewat Supabase client (parameterized); SQL di schema.sql statis.
- **Session management** — logout menghapus sesi; guard di semua halaman privat; redirect otomatis.
- **Audit logging** — `ai_analysis_logs` + `security_scans` merekam aktivitas.
- **Pembatasan informasi** — tidak ada penyimpanan password/OTP/PIN/recovery code; pemeriksaan password via k-anonymity (5 karakter pertama SHA-1 saja).

---

## 7. Batas Kemampuan (Kejujuran Analisis)

- Browser **tidak dapat** membaca sistem operasi: tidak ada klaim mendeteksi seluruh penyadapan/spyware. Hasil modul perangkat adalah **penilaian indikasi** + panduan pemeriksaan resmi (Play Protect, Safety Check).
- HTTPS **bukan** bukti situs aman — dijelaskan eksplisit di UI.
- Analisis heuristik bersifat **INDIKASI**, bukan vonis. SENTINEL AI dipaksa memisahkan FAKTA/INDIKASI/ASUMSI dan tidak menyimpulkan "disadap" tanpa bukti.
- Tanpa `VT_API_KEY`/`SAFE_BROWSING_API_KEY`/`HIBP_API_KEY`, layanan reputasi eksternal menampilkan status "belum dikonfigurasi" — tidak dipalsukan.

---

## 8. Pengembangan & Uji

- Buka `index.html` via server statis (`python3 -m http.server` / live server) — jangan via `file://` agar PWA & crypto.subtle berfungsi.
- Uji cepat: daftar → tambah akun di Keamanan Akun → analisis pesan phishing sampel → cek Command Center & Alert Center → export PDF insiden.
- Lint CSS/JS tidak diperlukan; kode modular per modul.

## 9. Lisensi & Tanggung Jawab

Gunakan secara bertanggung jawab dan sesuai hukum setempat. Pengembang tidak bertanggung jawab atas penyalahgunaan aplikasi di luar tujuan perlindungan pribadi yang sah.
