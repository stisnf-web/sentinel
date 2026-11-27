/* ============================================================
   SENTINEL SECURITY INTELLIGENCE — config.js
   ------------------------------------------------------------
   KONFIGURASI UTAMA APLIKASI
   ------------------------------------------------------------
   1. Isi SUPABASE_URL & SUPABASE_ANON_KEY dari project Supabase
      Anda (Dashboard > Project Settings > API) untuk mode
      PRODUCTION (database + auth asli).
   2. Jika dibiarkan kosong, aplikasi berjalan pada DEMO MODE:
      data disimpan lokal di browser (localStorage) agar seluruh
      fitur tetap dapat diuji tanpa backend.
   3. API key rahasia (AI API, VirusTotal, Google Safe Browsing)
      TIDAK PERNAH ditaruh di file ini. Semua key tersebut
      disimpan di Supabase Secrets dan hanya dipakai oleh
      Supabase Edge Functions (lihat supabase/functions/).
   ============================================================ */

const SENTINEL_CONFIG = {
  // ===== Supabase (wajib diisi untuk production) =====
  // CATATAN TAHAP LANJUTAN: nilai di bawah ini dapat DITIMPA lewat halaman
  // Pengaturan > Koneksi Supabase tanpa mengedit file (tersimpan di
  // localStorage kunci 'sentinel_config_override'). Isi di sini bila Anda
  // ingin mengunci konfigurasi bawaan untuk semua pengunjung.
  SUPABASE_URL: '',           // contoh: 'https://xxxxx.supabase.co'
  SUPABASE_ANON_KEY: '',      // anon public key (AMAN untuk frontend)

  // ===== Identitas aplikasi =====
  // Dapat diganti lewat Pengaturan > Identitas & Logo (localStorage
  // 'sentinel_branding'). Nilai di bawah = default pabrik.
  APP_NAME: 'SENTINEL SECURITY INTELLIGENCE',
  APP_SHORT: 'SENTINEL',
  APP_VERSION: '1.1.0',

  // ===== Batas keamanan sisi klien =====
  MAX_FILE_SIZE_MB: 10,               // pembatasan ukuran file analisis
  MESSAGE_MAX_CHARS: 20000,           // batas karakter pesan yang dianalisis
  EVIDENCE_MAX_KB: 1024,              // maksimal bukti insiden (base64) 1 MB
  MAX_LOGO_KB: 300,                   // batas ukuran logo kustom (dataURL)

  // ===== Endpoint AI (opsional untuk preview tanpa Supabase) =====
  // Jika Supabase belum dikonfigurasi, SENTINEL AI memakai
  // proxy /api/sentinel-ai (khusus lingkungan preview sandbox).
  PREVIEW_AI_ENDPOINT: '/api/sentinel-ai',

  // ===== Layanan eksternal publik tanpa API key (browser-safe) =====
  IP_INFO_API: 'https://ipapi.co/json/',
  DOH_API: 'https://cloudflare-dns.com/dns-query',
  PWNED_PASSWORD_API: 'https://api.pwnedpasswords.com/range/'
};

/* ------------------------------------------------------------
   OVERRIDE RUNTIME (dipuat oleh modul Pengaturan)
   Dijalankan SEKARANG (sinkron, sebelum supabase.js dievaluasi)
   sehingga pemilihan backend Supabase/Demo mengikuti nilai yang
   disimpan pengguna di halaman Pengaturan.
   ------------------------------------------------------------ */
(function applySentinelRuntimeOverrides() {
  try {
    const ov = JSON.parse(localStorage.getItem('sentinel_config_override') || 'null');
    if (ov && typeof ov === 'object') {
      if (typeof ov.SUPABASE_URL === 'string' && ov.SUPABASE_URL.trim()) {
        SENTINEL_CONFIG.SUPABASE_URL = ov.SUPABASE_URL.trim();
      }
      if (typeof ov.SUPABASE_ANON_KEY === 'string' && ov.SUPABASE_ANON_KEY.trim()) {
        SENTINEL_CONFIG.SUPABASE_ANON_KEY = ov.SUPABASE_ANON_KEY.trim();
      }
    }
  } catch (_) { /* override rusak -> abaikan, pakai nilai pabrik */ }
})();
