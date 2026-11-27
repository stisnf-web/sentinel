/* ============================================================
   SENTINEL — security.js
   ------------------------------------------------------------
   Empat modul keamanan: Anti-Penyadapan, Audit Aplikasi,
   Monitor Jaringan, dan Keamanan Akun.
   Semua pemeriksaan memakai diagnostik yang sah & tersedia
   di browser, plus daftar periksa mandiri yang diisi pengguna.
   Aplikasi TIDAK mengklaim mendeteksi spyware tingkat sistem
   dan TIDAK melakukan intersepsi lalu lintas jaringan.
   ============================================================ */

'use strict';

window.PageModulesShared = window.PageModulesShared || {};

/* ============================================================
   MODUL 1 — ANTI-SURVEILLANCE & ANTI-TAPPING ANALYZER
   ============================================================ */
window.PageModulesShared.AntiSurveillance = function () {
  const GROUPS = [
    {
      name: 'Aplikasi & Izin Berlebihan', icon: 'app',
      items: [
        { id: 'unknown-app', w: 20, t: 'Ada aplikasi yang saya tidak kenali / tidak pernah saya instal', d: 'Aplikasi asing di daftar aplikasi perangkat (terutama dengan nama generik seperti "Sistem Service", "Update") dapat berupa spyware.', r: 'Cek daftar aplikasi, cari di internet, uninstall bila asing.' },
        { id: 'accessibility', w: 18, t: 'Ada layanan Accessibility aktif untuk aplikasi non-aksesibilitas', d: 'Akses Accessibility dapat membaca isi layar & merekam ketikan. Spyware banking sering menyalahgunakannya.', r: 'Android: Setelan > Accessibility. iOS: Safety Check.' },
        { id: 'device-admin', w: 18, t: 'Ada aplikasi dengan hak Device Administrator / MDM yang tidak saya setel', d: 'Device Admin membuat aplikasi sulit di-uninstall dan dapat mengontrol perangkat.', r: 'Setelan > Security > Device admin apps.' },
        { id: 'notif-access', w: 8, t: 'Aplikasi asing memiliki Notification Access', d: 'Pemegang notifikasi dapat membaca SMS/OTP yang masuk sebagai notifikasi.', r: 'Setelan > Notifikasi > Notification access.' },
        { id: 'excess-perm', w: 12, t: 'Ada aplikasi dengan izin berlebihan (kamera/mikrofon/lokasi tanpa relevansi)', d: 'Izin tidak relevan = sinyal aplikasi berisiko.', r: 'Tinjau App Permissions; cabut izin yang tidak wajar.' },
        { id: 'unknown-install', w: 10, t: 'Saya pernah menginstal APK / aplikasi dari luar toko resmi', d: 'APK luar toko dapat membawa spyware yang tidak terdeteksi Play Protect.', r: 'Hindari install unknown apps; uninstall bila ragu.' }
      ]
    },
    {
      name: 'Perilaku Perangkat', icon: 'cpu',
      items: [
        { id: 'battery', w: 10, t: 'Baterai terkuras sangat cepat tanpa alasan', d: 'Proses spyware berjalan terus dan membebani baterai. (INDIKASI, bukan bukti — baterai tua juga penyebab umum.)' },
        { id: 'restart', w: 12, t: 'Perangkat sering restart sendiri / gagal matikan', d: 'Beberapa spyware mencegah shutdown atau crash saat berkonflik dengan sistem.' },
        { id: 'idle-activity', w: 14, t: 'Perangkat terlihat aktif (layar/LED/data) saat tidak digunakan', d: 'Aktivitas gelap bisa berupa proses penyadapan yang mengirim data.' },
        { id: 'call-noise', w: 14, t: 'Ada bunyi janggal (echo/gemuruh) saat panggilan', d: 'Dapat mengindikasikan perekaman/konferensi tersembunyi — namun juga bisa masalah jaringan operator.' },
        { id: 'data-spike', w: 12, t: 'Pemakaian data meningkat drastis tanpa aktivitas baru', d: 'Data naik bisa berarti perekaman mikrofon/kamera sedang diunggah. (INDIKASI)' },
        { id: 'overheat', w: 6, t: 'Perangkat panas berlebihan saat idle', d: 'CPU dipakai proses tersembunyi. (INDIKASI lemah)' }
      ]
    },
    {
      name: 'Akun & Jejak Login', icon: 'key',
      items: [
        { id: 'login-alert', w: 16, t: 'Saya menerima notifikasi login dari perangkat/lokasi asing', d: 'Tanda akun sedang diakses orang lain — cek riwayat login & sesi aktif segera.', r: 'Keluarkan sesi asing, ganti password, aktifkan 2FA.' },
        { id: 'unknown-sessions', w: 16, t: 'Ada sesi/perangkat aktif yang tidak saya kenali (WhatsApp/Google/Facebook)', d: 'WhatsApp Linked Devices & Google "Perangkat Anda" adalah tempat utama cek.', r: 'Logout semua perangkat asing.' },
        { id: 'reset-email', w: 12, t: 'Saya menerima email/SMS reset password yang tidak saya minta', d: 'Penipu mencoba merebut akun Anda. Jangan klik tautan; ganti password lewat aplikasi resmi.' },
        { id: 'forward-rule', w: 14, t: 'Ada aturan forwarding/filter email yang tidak saya buat', d: 'Penyadap sering menyiapkan penerusan otomatis seluruh email Anda ke akunnya.', r: 'Gmail: Setelan > Forwarding. Cek juga filter otomatis.' }
      ]
    },
    {
      name: 'Konfigurasi Keamanan Perangkat', icon: 'lock',
      items: [
        { id: 'weak-lock', w: 8, t: 'Kunci layar lemah (tanpa PIN/biometrik atau pola gampang ditebak)', d: 'Akses fisik = akses data.' },
        { id: 'no-update', w: 8, t: 'Sistem operasi / aplikasi belum diperbarui', d: 'Update menambal celah yang dipakai spyware untuk masuk.' },
        { id: 'no-encryption', w: 6, t: 'Enkripsi perangkat tidak aktif', d: 'Perangkat modern default terenkripsi; pastikan di setelan keamanan.' },
        { id: 'no-2fa', w: 10, t: '2FA belum aktif di akun utama (email/bank/sosmed)', d: '2FA menghentikan mayoritas pembajakan akun walau password bocor.' },
        { id: 'public-wifi', w: 6, t: 'Saya sering memakai Wi-Fi publik tanpa VPN', d: 'Wi-Fi publik memungkinkan sniffing & evil twin. Gunakan VPN tepercaya.' }
      ]
    }
  ];

  const DIAG = [
    { k: 'secure-context', label: 'Konteks aman (HTTPS)', run: () => ({ val: window.isSecureContext ? 'AKTIF' : 'TIDAK', cls: window.isSecureContext ? 'text-green' : 'text-red', note: 'Diagnostik ini membutuhkan koneksi aman.' }) },
    { k: 'online', label: 'Status koneksi', run: () => ({ val: navigator.onLine ? 'Online' : 'Offline', cls: navigator.onLine ? 'text-green' : 'text-red' }) },
    { k: 'cookies', label: 'Cookies diaktifkan', run: () => ({ val: navigator.cookieEnabled ? 'Ya' : 'Tidak', cls: 'text-cyan' }) },
    { k: 'platform', label: 'Platform', run: () => ({ val: navigator.platform || navigator.userAgentData?.platform || 'tidak diketahui', cls: '' }) },
    { k: 'lang', label: 'Bahasa & zona waktu', run: () => ({ val: `${navigator.language} · ${Intl.DateTimeFormat().resolvedOptions().timeZone}`, cls: '', note: 'Zona waktu yang tidak cocok dengan lokasi Anda bisa jadi sinyal VPN/proxy aktif.' }) },
    { k: 'dnt', label: 'Do Not Track', run: () => ({ val: navigator.doNotTrack === '1' ? 'AKTIF' : 'Non-aktif', cls: navigator.doNotTrack === '1' ? 'text-green' : 'text-muted', note: 'DNT adalah permintaan ke situs untuk tidak melacak; dukungannya bervariasi.' }) },
    { k: 'core', label: 'CPU core & memori (perkiraan)', run: () => ({ val: `${navigator.hardwareConcurrency || '?'} core · ${(navigator.deviceMemory || '?') + ' GB'}`, cls: '' }) }
  ];

  async function checkPermissions() {
    const rows = [];
    const names = ['camera', 'microphone', 'geolocation', 'notifications'];
    for (const n of names) {
      try {
        const st = await navigator.permissions.query({ name: n });
        const map = { granted: ['d-yellow', 'DIBERIKAN'], denied: ['d-green', 'DITOLAK'], prompt: ['d-gray', 'BELUM DIMINTA'] };
        const m = map[st.state] || map.prompt;
        rows.push({ name: n, cls: m[0], state: m[1], note: st.state === 'granted' ? 'Beberapa situs diizinkan mengakses.' : '' });
      } catch (_) {
        rows.push({ name: n, cls: 'd-gray', state: 'TIDAK TERSEDIA', note: '' });
      }
    }
    return rows;
  }

  function checkWebRTCLocalIP() {
    return new Promise(resolve => {
      try {
        const pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] });
        let found = null;
        pc.createDataChannel('x');
        pc.onicecandidate = e => {
          if (!e.candidate) { pc.close(); resolve(found); return; }
          const m = e.candidate.candidate.match(/(\d+\.\d+\.\d+\.\d+)/);
          if (m && !found) found = m[1];
        };
        pc.createOffer().then(o => pc.setLocalDescription(o));
        setTimeout(() => { try { pc.close(); } catch (_) {} resolve(found); }, 2500);
      } catch (_) { resolve(null); }
    });
  }

  let lastScore = null;

  function renderChecklist() {
    const box = document.getElementById('as-checklist');
    box.innerHTML = GROUPS.map(g => `
      <div class="card mb-1">
        <div class="card-head"><h3><span data-icon="${g.icon}"></span> ${g.name}</h3><span class="card-sub">Centang yang terjadi di perangkat Anda</span></div>
        ${g.items.map(it => `<label class="check-row"><input type="checkbox" data-as-item data-w="${it.w}" data-t="${U.esc(it.t)}"><span><b>${U.esc(it.t)}</b><br><span class="small text-muted">${U.esc(it.d)} ${it.r ? '<span class="text-cyan">→ ' + U.esc(it.r) + '</span>' : ''}</span></span></label>`).join('')}
      </div>`).join('');
    hydrateIcons(box);
  }

  function analyze() {
    const checked = [...document.querySelectorAll('[data-as-item]:checked')];
    const risk = U.clamp(checked.reduce((s, c) => s + Number(c.dataset.w), 0), 0, 100);
    lastScore = risk;
    const verdict = risk >= 60 ? 'critical' : risk >= 35 ? 'high' : risk >= 15 ? 'medium' : 'low';
    const cls = { safe: 'v-safe', low: 'v-low', medium: 'v-medium', high: 'v-high', critical: 'v-critical' }[verdict];
    const label = { low: 'LOW RISK — Tidak ada indikasi kuat penyadapan', medium: 'MEDIUM RISK — Ada beberapa indikasi perlu ditinjau', high: 'HIGH RISK — Banyak indikasi berbahaya, tinjau segera', critical: 'CRITICAL — Indikasi berat, lakukan respons insiden' }[verdict];
    const zone = document.getElementById('as-result');
    zone.innerHTML = `
      <div class="verdict ${cls} fade-in"><div class="v-icon">${icon(verdict === 'low' ? 'check' : 'warn')}</div>
        <div style="flex:1"><h3>${label}</h3>
          <div class="small">Skor indikasi risiko: <span class="v-score mono">${risk}/100</span> · ${checked.length} indikator dicentang · ${new Date().toLocaleString('id-ID')}</div>
          <div class="small mt-1">${verdict === 'low' ? 'Pertahankan kebiasaan aman: update rutin, 2FA, dan tinjau izin aplikasi tiap bulan.' : 'Baca rekomendasi di bawah, lakukan pemeriksaan perangkat bawaan (Play Protect / Safety Check), dan catat temuan di Laporan Insiden bila perlu.'}</div>
        </div></div>
      ${checked.length ? `<div class="card mb-1"><div class="card-head"><h3>Indikator yang Anda laporkan & Rekomendasi</h3></div>
        ${checked.map(c => `<div class="finding"><span class="f-dot d-orange"></span><div style="flex:1"><div class="f-title">${U.esc(c.dataset.t)}</div><div class="f-desc">${GROUPS.flatMap(g => g.items).find(i => i.t === c.dataset.t)?.r ? '<span class="text-cyan">→ ' + U.esc(GROUPS.flatMap(g => g.items).find(i => i.t === c.dataset.t).r) + '</span>' : 'Tinjau di panduan perangkat (tab Panduan Android/iOS).'}</div></div><span class="f-weight">+${c.dataset.w}</span></div>`).join('')}
      </div>` : ''}
      <div class="banner bn-info"><span data-icon="info"></span><div><b>Batas kemampuan yang jujur:</b> aplikasi browser <u>tidak dapat dan tidak mengklaim</u> mendeteksi seluruh penyadapan, spyware, atau malware pada tingkat sistem operasi. Hasil di atas adalah <b>penilaian indikasi</b> dari jawaban Anda. Untuk pemeriksaan tingkat sistem, gunakan Play Protect (Android), Safety Check &amp; App Privacy Report (iOS), atau antivirus tepercaya.</div></div>`;
  }

  async function runDiagnostics() {
    const box = document.getElementById('as-diag');
    box.innerHTML = '<div class="loading-block"><div class="spin"></div>Menjalankan diagnostik...</div>';
    const perms = await checkPermissions();
    const localIP = await checkWebRTCLocalIP();
    box.innerHTML = `
      <div class="card mb-1"><div class="card-head"><h3><span data-icon="eye"></span> Status Izin Browser Situs Ini</h3></div>
        <div class="stat-list">${perms.map(p => `<div class="stat-row"><span>${U.esc(p.name)}</span><span><span class="status-dot ${p.cls}"></span>${p.state} ${p.note ? `<span class="tiny text-muted">· ${U.esc(p.note)}</span>` : ''}</span></div>`).join('')}</div>
        <div class="tiny text-muted mt-1">Izin kamera/mikrofon/lokasi di sini adalah izin <b>untuk situs web ini</b>, bukan izin aplikasi perangkat. Pemeriksaan izin aplikasi dilakukan di modul Audit Aplikasi / setelan perangkat.</div>
      </div>
      <div class="card mb-1"><div class="card-head"><h3><span data-icon="cpu"></span> Informasi Lingkungan</h3></div>
        <div class="stat-list">${DIAG.map(d => { const r = d.run(); return `<div class="stat-row"><span>${d.label}</span><span class="${r.cls}">${U.esc(r.val)}${r.note ? ` <span class="tiny text-muted">· ${U.esc(r.note)}</span>` : ''}</span></div>`; }).join('')}</div>
      </div>
      <div class="card"><div class="card-head"><h3><span data-icon="wifi"></span> Uji Kebocoran IP Lokal (WebRTC)</h3></div>
        ${localIP
          ? `<div class="banner bn-warn"><span data-icon="warn"></span><div><b>IP lokal terdeteksi: <code>${U.esc(localIP)}</code></b>. Browser dapat mengungkap alamat IP privat perangkat Anda melalui WebRTC walau memakai VPN (kecuali VPN menblokir WebRTC). Nonaktifkan WebRTC atau gunakan VPN yang menyaring ICE lokal bila ini masalah bagi Anda.</div></div>`
          : `<div class="banner bn-success"><span data-icon="check"></span><div>Tidak ada IP lokal yang terekspos lewat WebRTC dari halaman ini. Baik.</div></div>`}
        <div class="tiny text-muted">Uji ini memakai server STUN publik Google hanya untuk mengumpulkan kandidat ICE lokal — tidak ada trafik pihak lain yang disadap.</div>
      </div>`;
    hydrateIcons(box);
  }

  async function saveScan() {
    if (lastScore === null) { SentUI.toast('warn', 'Jalankan analisis dulu', 'Centang indikator lalu klik Analisis.'); return; }
    const verdict = lastScore >= 60 ? 'critical' : lastScore >= 35 ? 'high' : lastScore >= 15 ? 'medium' : 'low';
    try {
      await SB.db.insert('security_scans', { scan_type: 'anti_surveillance', target: 'Perangkat pribadi (mandiri)', verdict, risk_score: lastScore, details: { checked: document.querySelectorAll('[data-as-item]:checked').length } });
      await SentinelAlerts.create({ category: 'Device Security Warning', severity: verdict === 'critical' ? 'critical' : verdict === 'high' ? 'high' : 'info', title: `Pemeriksaan anti-penyadapan: ${verdict.toUpperCase()}`, description: `Skor indikasi ${lastScore}/100 dari pemeriksaan mandiri perangkat.`, source: 'Anti-Surveillance Analyzer', recommendation: 'Ikuti rekomendasi pada hasil pemeriksaan.' });
      SentUI.toast('ok', 'Hasil tersimpan', 'Tercatat di Command Center & riwayat.');
    } catch (e) { SentUI.toast('err', 'Gagal menyimpan', e.message); }
  }

  function renderGuides() {
    const android = [
      ['Play Protect', ['Buka aplikasi Play Store', 'Ketik ikon profil → Play Protect', 'Pindai → Pindai (Scan)', 'Hapus aplikasi berlabel berbahaya', 'Jangan matikan Play Protect di aplikasi asing']],
      ['Accessibility Services', ['Setelan → Aksesibilitas', 'Tinjau setiap layanan yang terpasang', 'Layanan dari aplikasi biasa (bukan pilihan aksesibilitas nyata) = red flag', 'Nonaktifkan & uninstall aplikasi terkait']],
      ['Device Administrator', ['Setelan → Keamanan → Aplikasi admin perangkat', 'Lepas admin dari aplikasi tidak dikenal', 'Jika gagal dilepas, aktifkan Mode Aman lalu uninstall']],
      ['Notification Access', ['Setelan → Notifikasi → Akses notifikasi', 'Hanya izinkan aplikasi yang benar-benar perlu (jam, smartwatch)', 'Cabut akses aplikasi asing']],
      ['VPN terpasang', ['Setelan → Koneksi → VPN', 'Hapus profil VPN yang tidak Anda buat sendiri', 'Jika tidak pernah pasang VPN, ada profil = red flag']],
      ['Install Unknown Apps', ['Setelan → Aplikasi → Akses khusus → Instal aplikasi tak dikenal', 'Pastikan tidak ada aplikasi yang diizinkan sembarangan', 'Nonaktifkan semua kecuali yang Anda butuh sengaja']],
      ['App Permissions', ['Setelan → Privasi → Izin (Permission manager)', 'Periksa Kamera, Mikrofon, Lokasi, SMS, Kontak', 'Cabut izin pada aplikasi yang tidak relevan', 'Aktifkan "Izin sekali pakai" bila tersedia']]
    ];
    const ios = [
      ['Safety Check', ['Setelan → Privasi & Keamanan → Safety Check', 'Gunakan "Panic Reset" bila Anda yakin ada orang lain mengontrol akun/perangkat Anda', 'Tinjau Berbagi dengan Orang (Sharing With People) & Aplikasi']],
      ['Device Management', ['Setelan → Umum → VPN & Manajemen Perangkat (Device Management)', 'Profil MDM asing = sangat berbahaya, hapus', 'Jika profil tidak bisa dihapus, hubungi Apple Support']],
      ['App Privacy Report', ['Setelan → Privasi & Keamanan → Laporan Privasi Aplikasi', 'Tinjau "Akses Jaringan & Situs Web" aplikasi asing', 'Periksa akses kamera/mikrofon yang tidak wajar']],
      ['Apple Account Security', ['Setelan → [Nama Anda] → Login & Keamanan', 'Aktifkan Two-Factor Authentication', 'Tinjau Perangkat yang Login — hapus perangkat asing', 'Ganti password + cek Alamat Email pemulihan & nomor telepon']],
      ['Laporan Kebocoran', ['Cek email Anda: Pemberitahuan login Apple ID tak diminta = red flag', 'Gunakan verifikasi dua langkah email utama', 'Tinjau setelan "Lokasi Berbagi" (Find My)']]
    ];
    const mk = (title, steps, tone) => `
      <details class="acc"><summary class="acc-head"><span class="acc-ic" style="${tone}">${icon('phone')}</span> ${title} <svg class="chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 9l6 6 6-6"/></svg></summary>
      <div class="acc-body"><ol class="steps">${steps.map(s => `<li>${U.esc(s)}</li>`).join('')}</ol></div></details>`;
    const box = document.getElementById('as-guides');
    box.innerHTML = `
      <div class="grid grid-2">
        <div><h3 class="mb-1"><span data-icon="phone"></span> Pemeriksaan Android</h3>${android.map(([t, s]) => mk(t, s, '')).join('')}</div>
        <div><h3 class="mb-1"><span data-icon="phone"></span> Pemeriksaan iPhone (iOS)</h3>${ios.map(([t, s]) => mk(t, s, '')).join('')}</div>
      </div>`;
    hydrateIcons(box);
  }

  return {
    init() {
      SentUI.bindTabs();
      renderChecklist(); renderGuides();
      document.getElementById('btn-as-analyze').addEventListener('click', analyze);
      document.getElementById('btn-as-diag').addEventListener('click', runDiagnostics);
      document.getElementById('btn-as-save').addEventListener('click', saveScan);
    }
  };
}();

/* ============================================================
   MODUL 2 — APPLICATION SECURITY AUDIT
   ============================================================ */
window.PageModulesShared.ApplicationAudit = function () {
  const PERMS = [
    { id: 'accessibility', t: 'Accessibility Service', w: 18, risky: 'Membaca isi layar & ketikan — paling disalahkan spyware' },
    { id: 'device-admin', t: 'Device Administrator / MDM', w: 16, risky: 'Kontrol perangkat, sulit dihapus' },
    { id: 'notification', t: 'Notification Access', w: 10, risky: 'Dapat membaca SMS/OTP dari notifikasi' },
    { id: 'sms', t: 'SMS (baca/kirim)', w: 14, risky: 'Membaca OTP langsung dari SMS' },
    { id: 'camera', t: 'Kamera', w: 8, risky: 'Rekam diam-diam bila disalahkan' },
    { id: 'mic', t: 'Mikrofon', w: 8, risky: 'Rekam audio sekitar' },
    { id: 'location', t: 'Lokasi', w: 6, risky: 'Melacak pergerakan' },
    { id: 'contacts', t: 'Kontak', w: 4, risky: 'Menyalin daftar kontak' },
    { id: 'storage', t: 'Penyimpanan/File', w: 4, risky: 'Membaca dokumen & gambar' },
    { id: 'overlay', t: 'Display Overlay', w: 12, risky: 'Menimpa layar login bank (screen phishing)' },
    { id: 'vpn', t: 'VPN Service', w: 14, risky: 'Menyedot seluruh trafik jaringan' },
    { id: 'phone', t: 'Telepon/State', w: 4, risky: 'Mengetahui nomor & status panggilan' }
  ];
  const ANDROID_CHECKS = [
    ['Accessibility Services', ['Setelan → Aksesibilitas → layanan terpasang', 'Pastikan tidak ada aplikasi biasa yang aktif']],
    ['Device Administrator', ['Setelan → Keamanan → Device admin apps', 'Lepas aplikasi asing']],
    ['Notification Access', ['Setelan → Notifikasi → Notification access', 'Cabut aplikasi asing']],
    ['VPN', ['Setelan → VPN → hapus profil asing', 'Cek juga "Aplikasi VPN" di Play Store akun Anda']],
    ['Install Unknown Apps', ['Setelan → Aplikasi → Akses khusus → Install unknown apps', 'Nonaktifkan izin instal dari aplikasi browser/file manager']],
    ['App Permissions', ['Setelan → Privasi → Permission manager', 'Tinjau per kategori izin']],
    ['Play Protect', ['Play Store → profil → Play Protect → Pindai', 'Jangan matikan peringatan']]
  ];
  const IOS_CHECKS = [
    ['Safety Check', ['Setelan → Privasi & Keamanan → Safety Check', 'Untuk situasi kontrol akun oleh orang lain']],
    ['Device Management', ['Setelan → Umum → VPN & Device Management', 'Hapus profil MDM asing']],
    ['VPN & Device Management', ['Cek profil VPN yang tak dikenal', 'Hapus bila tidak Anda buat']],
    ['App Privacy Report', ['Setelan → Privasi & Keamanan → App Privacy Report', 'Periksa akses jaringan & sensor']],
    ['Apple Account Security', ['Setelan → Login & Keamanan → 2FA, perangkat terdaftar, email pemulihan']]
  ];

  let lastResult = null;

  function analyze() {
    const name = U.sanitizeText(document.getElementById('app-name').value, 80);
    const dev = U.sanitizeText(document.getElementById('app-dev').value, 80);
    const platform = document.getElementById('app-platform').value;
    const source = document.getElementById('app-source').value;
    const perms = [...document.querySelectorAll('[data-app-perm]:checked')].map(c => c.dataset.appPerm);
    const notes = U.sanitizeText(document.getElementById('app-notes').value, 500);
    if (!name) { SentUI.toast('warn', 'Nama aplikasi wajib', 'Isi nama aplikasi yang ingin diaudit.'); return; }

    const findings = [];
    const add = (t, d, w, level) => findings.push({ title: t, desc: d, weight: w, level });

    if (source === 'unknown') add('Sumber instalasi tidak terverifikasi', 'Aplikasi diinstal dari luar Play Store/App Store (APK/tautan/berbagi). Vektor utama malware Android di Indonesia.', 25, 'high');
    if (source === 'apk-share') add('Instalasi via APK berbagi', 'APK dari chat/website bisa dimodifikasi menyuntikkan kode jahat.', 22, 'high');
    if (perms.includes('accessibility')) add('Meminta Accessibility Service', PERMS.find(p => p.id === 'accessibility').risky + '. Aplikasi non-aksesibilitas yang minta ini = red flag berat.', 18, 'high');
    if (perms.includes('device-admin')) add('Meminta Device Administrator', PERMS.find(p => p.id === 'device-admin').risky + '.', 16, 'high');
    if (perms.includes('overlay') && (perms.includes('sms') || perms.includes('notification'))) add('Kombinasi Overlay + SMS/Notifikasi', 'Pola malware banking palsu: menimpa layar login sambil membaca SMS/notifikasi OTP.', 24, 'critical');
    if (perms.includes('vpn') && source !== 'play-store' && source !== 'app-store') add('VPN Service + sumber tidak resmi', 'Aplikasi VPN non-resmi dapat menyedot seluruh trafik Anda (kredensial, OTP email).', 20, 'high');
    if (perms.includes('sms') && perms.includes('contacts') && perms.includes('storage')) add('Pola akses data luas', 'SMS + Kontak + Penyimpanan = kapabilitas pencurian identitas menyeluruh.', 14, 'medium');
    if (perms.length >= 6) add(`Izin berlebihan (${perms.length} izin)`, 'Jumlah izin yang tidak proporsional dengan fungsi aplikasi umumnya menandakan pengumpulan data agresif.', 10, 'medium');
    if (dev && /apk|mod|gratisan|free|tips|hack/i.test(dev)) add('Nama pengembang mencurigakan', `"${dev}" mengandung kata kunci mod/gratisan/hack — ciri aplikasi bajakan yang dimodifikasi.`, 14, 'high');
    if (platform === 'android' && source === 'play-store') add('Dari Play Store (bukan jaminan)', 'Play Store pernah berisi aplikasi berbahaya yang lolos review. Tetap cek nama pengembang resmi, jumlah unduhan, ulasan, dan tanggal rilis.', 4, 'low');
    if (platform === 'ios' && source === 'unknown') add('iOS + sumber luar App Store', 'iPhone resmi tidak bisa instal di luar App Store kecuali via profil khusus/TestFlight — profil MDM asing sangat berbahaya.', 20, 'high');

    const score = U.clamp(findings.reduce((s, f) => s + f.weight, 0), 0, 100);
    const verdict = score >= 75 ? 'critical' : score >= 50 ? 'high' : score >= 25 ? 'medium' : 'low';
    lastResult = { app_name: name, developer: dev, platform, source, permissions: perms, notes, score, verdict, findings, analyzed_at: U.now() };
    render(lastResult);
  }

  function render(r) {
    const cls = { low: 'v-low', medium: 'v-medium', high: 'v-high', critical: 'v-critical' }[r.verdict];
    const label = { low: 'LOW RISK — Tidak ada red flag berarti', medium: 'MEDIUM RISK — Perlu pemeriksaan lanjutan', high: 'HIGH RISK — Berbagai indikasi aplikasi berisiko/palsu', critical: 'CRITICAL — Pola malware, uninstall segera' }[r.verdict];
    const zone = document.getElementById('aa-result');
    zone.innerHTML = `
      <div class="verdict ${cls} fade-in"><div class="v-icon">${icon(r.verdict === 'low' ? 'check' : 'warn')}</div>
        <div style="flex:1"><h3>${label}</h3>
          <div class="small">${U.esc(r.app_name)} ${r.developer ? '(oleh ' + U.esc(r.developer) + ')' : ''} · ${U.esc(r.platform)} · skor <span class="v-score mono">${r.score}/100</span> · ${new Date(r.analyzed_at).toLocaleString('id-ID')}</div>
        </div></div>
      <div class="card mb-1"><div class="card-head"><h3>Temuan Audit (${r.findings.length})</h3></div>
        ${r.findings.sort((a, b) => b.weight - a.weight).map(f => `
          <div class="finding"><span class="f-dot d-${f.level === 'critical' ? 'red' : f.level === 'high' ? 'orange' : f.level === 'medium' ? 'yellow' : 'gray'}"></span>
          <div style="flex:1"><div class="f-title">${U.esc(f.title)}</div><div class="f-desc">${U.esc(f.desc)}</div></div>
          <span class="f-weight">+${f.weight}</span></div>`).join('')}
      </div>
      <div class="card mb-1"><div class="card-head"><h3>Rekomendasi Pemeriksaan Lanjutan</h3></div>
        <ul class="small">
          <li>Bandingkan nama pengembang di toko aplikasi dengan situs resmi aplikasi tersebut.</li>
          <li>Cek jumlah unduhan, tanggal rilis, dan pola ulasan (ulasan seragam aneh = palsu).</li>
          ${r.platform === 'android'
            ? '<li>Verifikasi 7 titik pemeriksaan Android di bawah (Accessibility, Device Admin, Notification Access, VPN, Install Unknown Apps, Permissions, Play Protect).</li><li>Uninstall aplikasi bila pola malware ditemukan, lalu jalankan Play Protect scan.</li>'
            : '<li>Verifikasi profil di VPN & Device Management, App Privacy Report, dan Safety Check (di bawah).</li>'}
          <li>Catat temuan Anda di modul Laporan Insiden bila terjadi indikasi penyalahgunaan.</li>
        </ul>
      </div>
      <div class="grid grid-2">
        <div><h4 class="mb-1">Panduan pemeriksaan Android</h4>${ANDROID_CHECKS.map(([t, s]) => `<details class="acc"><summary class="acc-head"><span class="acc-ic">${icon('phone')}</span> ${U.esc(t)}<svg class="chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 9l6 6 6-6"/></svg></summary><div class="acc-body"><ol class="steps">${s.map(x => `<li>${U.esc(x)}</li>`).join('')}</ol></div></details>`).join('')}</div>
        <div><h4 class="mb-1">Panduan pemeriksaan iPhone</h4>${IOS_CHECKS.map(([t, s]) => `<details class="acc"><summary class="acc-head"><span class="acc-ic">${icon('phone')}</span> ${U.esc(t)}<svg class="chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 9l6 6 6-6"/></svg></summary><div class="acc-body"><ol class="steps">${s.map(x => `<li>${U.esc(x)}</li>`).join('')}</ol></div></details>`).join('')}</div>
      </div>`;
    hydrateIcons(zone);
  }

  async function saveAudit() {
    if (!lastResult) { SentUI.toast('warn', 'Jalankan audit dulu'); return; }
    try {
      const r = lastResult;
      await SB.db.insert('application_audits', { app_name: r.app_name, developer: r.developer, platform: r.platform, install_source: r.source, permissions: r.permissions, risk_score: r.score, verdict: r.verdict, findings: r.findings, notes: r.notes });
      await SB.db.insert('security_scans', { scan_type: 'application_audit', target: r.app_name, verdict: r.verdict, risk_score: r.score, details: { perms: r.permissions.length } });
      if (['high', 'critical'].includes(r.verdict)) {
        await SentinelAlerts.create({ category: 'Device Security Warning', severity: r.verdict === 'critical' ? 'critical' : 'high', title: `Aplikasi berisiko: ${r.app_name}`, description: `Skor audit ${r.score}/100. ${r.findings[0]?.title || ''}`, source: 'Application Security Audit', recommendation: 'Pertimbangkan uninstall dan jalankan Play Protect / Safety Check.' });
      }
      SentUI.toast('ok', 'Audit tersimpan');
      loadHistory();
    } catch (e) { SentUI.toast('err', 'Gagal menyimpan', e.message); }
  }

  async function loadHistory() {
    const tb = document.querySelector('#aa-history tbody');
    try {
      const rows = await SB.db.list('application_audits', { limit: 20 });
      tb.innerHTML = rows.length ? rows.map(r => `<tr><td class="td-muted">${U.fmtDate(r.created_at)}</td><td class="td-strong">${U.esc(r.app_name)}</td><td>${U.esc(r.platform)}</td><td>${U.esc(r.install_source)}</td><td>${SentUI.riskBadge(r.verdict)} <span class="mono small">${r.risk_score}</span></td></tr>`).join('')
        : `<tr><td colspan="5">${SentUI.emptyRow('Belum ada audit aplikasi tersimpan.')}</td></tr>`;
    } catch (e) { tb.innerHTML = `<tr><td colspan="5">${U.esc(e.message)}</td></tr>`; }
  }

  return {
    init() {
      SentUI.bindTabs();
      const pg = document.getElementById('perm-grid');
      pg.innerHTML = PERMS.map(p => `<label class="check-row"><input type="checkbox" data-app-perm="${p.id}"><span><b>${p.t}</b><br><span class="tiny text-muted">${p.risky}</span></span></label>`).join('');
      document.getElementById('btn-aa-analyze').addEventListener('click', analyze);
      document.getElementById('btn-aa-save').addEventListener('click', saveAudit);
      loadHistory();
    }
  };
}();

/* ============================================================
   MODUL 3 — NETWORK SECURITY MONITOR
   Pemeriksaan koneksi, IP publik, DNS via DoH, WebRTC, dan
   daftar periksa Wi-Fi. TIDAK melakukan packet sniffing.
   ============================================================ */
window.PageModulesShared.NetworkMonitor = function () {

  async function fetchIP() {
    try {
      const r = await fetch(SENTINEL_CONFIG.IP_INFO_API, { timeout: 8000 });
      if (r.ok) return await r.json();
    } catch (_) {}
    try {
      const r2 = await fetch('https://ipwho.is/', { timeout: 8000 });
      if (r2.ok) { const j = await r2.json(); return { ip: j.ip, city: j.city, region: j.region, country: j.country, org: j.connection?.org, timezone: j.timezone?.id }; }
    } catch (_) {}
    return null;
  }

  async function dohResolve(domain) {
    try {
      const r = await fetch(SENTINEL_CONFIG.DOH_API + '?name=' + encodeURIComponent(domain) + '&type=A', { headers: { accept: 'application/dns-json' }, timeout: 8000 });
      if (!r.ok) return null;
      const j = await r.json();
      return (j.Answer || []).filter(a => a.type === 1).map(a => a.data);
    } catch (_) { return null; }
  }

  function connInfo() {
    const c = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
    return c ? { type: c.effectiveType || '-', down: c.downlink != null ? c.downlink + ' Mbps' : '-', rtt: c.rtt != null ? c.rtt + ' ms' : '-', saveData: c.saveData ? 'AKTIF' : 'non-aktif' } : null;
  }

  async function run() {
    const box = document.getElementById('nm-result');
    box.innerHTML = '<div class="loading-block"><div class="spin"></div>Memeriksa jaringan (IP publik, DNS, keamanan)... Tidak ada trafik Anda yang disadap.</div>';
    const rows = [];
    const add = (label, val, cls, note) => rows.push({ label, val, cls, note });

    add('Status koneksi', navigator.onLine ? 'Online' : 'OFFLINE', navigator.onLine ? 'text-green' : 'text-red');
    add('Konteks aman (HTTPS halaman ini)', window.isSecureContext ? 'AKTIF' : 'TIDAK AKTIF', window.isSecureContext ? 'text-green' : 'text-red');
    const ci = connInfo();
    if (ci) add('Info jaringan (Network Information API)', `${ci.type} · ${ci.down} · RTT ${ci.rtt} · Save-Data ${ci.saveData}`, '');

    const ip = await fetchIP();
    if (ip) {
      add('IP publik', ip.ip || '-', '');
      add('Lokasi kira-kira', [ip.city, ip.region, ip.country].filter(Boolean).join(', ') || '-', '', 'Estimasi geolokasi dari layanan IP publik — bukan posisi persis Anda.');
      if (ip.org) add('Operator / ASN', ip.org, '', 'Periksa: bila Anda memakai VPN, nama operator harus milik layanan VPN.');
      if (ip.timezone) add('Zona waktu IP', ip.timezone, '', 'Beda dengan zona waktu perangkat dapat menandakan VPN/proxy aktif (bukan selalu masalah).');
    } else {
      add('IP publik', 'Gagal memuat (layanan tidak dapat dijangkau)', 'text-muted', 'IP diperiksa via layanan eksternal terpercaya tanpa identitas Anda; koneksi bisa dibatasi jaringan.');
    }

    const dnsA = await dohResolve('example.com');
    add('Uji DNS (DoH Cloudflare)', dnsA && dnsA.length ? `example.com → ${dnsA[0]}` : 'Tidak dapat menyelesaikan resolusi', dnsA && dnsA.length ? 'text-green' : 'text-yellow', 'Resolusi DNS diuji via DNS over HTTPS terenkripsi. Jika situs umum gagal diresolusi, DNS Anda mungkin diblokir/disalahkan.');

    box.innerHTML = `
      <div class="card mb-1"><div class="card-head"><h3><span data-icon="globe"></span> Hasil Pemeriksaan Koneksi</h3>
        <button class="btn btn-sm" id="btn-nm-rerun"><span data-icon="refresh"></span> Periksa Ulang</button></div>
        <div class="stat-list">${rows.map(r => `<div class="stat-row"><span>${r.label}</span><span class="${r.cls || ''}">${U.esc(r.val)}${r.note ? `<div class="tiny text-muted">${U.esc(r.note)}</div>` : ''}</span></div>`).join('')}</div>
      </div>
      <div class="grid grid-2">
        <div class="card"><div class="card-head"><h3>Daftar Periksa Wi-Fi</h3></div>
          ${[['wifi-wpa', 'Jaringan memakai WPA2/WPA3 (bukan WEP/WPA lama)', 20], ['wifi-open', 'Saya tidak memakai jaringan TERBUKA tanpa password saat login banking', 20], ['wifi-evil', 'Tidak ada SSID kembar/mirip (indikasi Evil Twin)', 18], ['wifi-dns', 'DNS tidak diarahkan manual ke server asing yang tidak saya kenal', 14], ['wifi-vpn', 'Saya memakai VPN tepercaya di Wi-Fi publik', 16], ['wifi-auto', 'Auto-connect ke jaringan publik dimatikan', 12]]
            .map(([id, t, w]) => `<label class="check-row"><input type="checkbox" data-nm-item data-w="${w}" data-t="${U.esc(t)}"><span><b>${U.esc(t)}</b></span></label>`).join('')}
          <button class="btn btn-primary btn-block mt-2" id="btn-nm-score">Hitung Skor Wi-Fi</button>
          <div id="nm-wifi-result" class="mt-2"></div>
        </div>
        <div class="card"><div class="card-head"><h3>Panduan Keamanan Wi-Fi Publik</h3></div>
          <ol class="steps">
            <li>Prioritaskan jaringan seluler (hotspot pribadi) untuk transaksi penting.</li>
            <li>Konfirmasi nama SSID resmi ke petugas — penipu menaruh SSID kembar (Evil Twin).</li>
            <li>Hindari jaringan terbuka tanpa kata sandi untuk login akun penting.</li>
            <li>Aktifkan VPN tepercaya saat terpaksa memakai Wi-Fi publik.</li>
            <li>Pastikan situs memakai HTTPS; hindari unduhan di jaringan publik.</li>
            <li>Matikan auto-connect &amp; "berbagi file" (AirDrop/Nearby Share ke semua orang).</li>
            <li>Setelah selesai, lupakan (forget) jaringan tersebut.</li>
          </ol>
          <div class="banner bn-info mt-2"><span data-icon="info"></span><div><b>Batas kemampuan:</b> monitor ini memakai data diagnostik browser yang sah. Kami TIDAK melakukan packet sniffing, TIDAK memindai perangkat lain, dan TIDAK mengintersepsi lalu lintas Anda. Pemeriksaan router (admin panel, firmware, WPS) dilakukan manual lewat aplikasi/router Anda.</div></div>
        </div>
      </div>`;
    hydrateIcons(box);
    box.querySelector('#btn-nm-rerun').addEventListener('click', run);
    box.querySelector('#btn-nm-score').addEventListener('click', scoreWifi);
  }

  async function scoreWifi() {
    const checked = [...document.querySelectorAll('[data-nm-item]:checked')];
    const total = [...document.querySelectorAll('[data-nm-item]')].reduce((s, c) => s + Number(c.dataset.w), 0);
    const got = checked.reduce((s, c) => s + Number(c.dataset.w), 0);
    const score = Math.round(got / Math.max(total, 1) * 100);
    const verdict = score >= 80 ? 'low' : score >= 60 ? 'medium' : score >= 40 ? 'high' : 'critical';
    const box = document.getElementById('nm-wifi-result');
    box.innerHTML = `
      <div class="verdict v-${verdict === 'low' ? 'safe' : verdict === 'medium' ? 'medium' : verdict === 'high' ? 'high' : 'critical'}"><div class="v-icon">${icon(verdict === 'low' ? 'check' : 'warn')}</div>
      <div style="flex:1"><h3>Skor Wi-Fi: ${score}/100</h3><div class="small">${checked.length}/${document.querySelectorAll('[data-nm-item]').length} poin keamanan terpenuhi. ${verdict === 'low' ? 'Kebiasaan jaringan Anda baik.' : 'Perbaiki poin yang belum dicentang.'}</div></div></div>`;
    try {
      await SB.db.insert('network_audits', { connection_type: (navigator.connection?.effectiveType) || 'unknown', is_secure: window.isSecureContext, wifi_score: score, findings: checked.map(c => c.dataset.t) });
      await SB.db.insert('security_scans', { scan_type: 'network', target: 'Koneksi & Wi-Fi', verdict, risk_score: 100 - score, details: { wifi_score: score } });
      SentUI.toast('ok', 'Audit jaringan tersimpan');
    } catch (e) { SentUI.toast('err', 'Gagal menyimpan', e.message); }
  }

  return { init() { run(); } };
}();

/* ============================================================
   MODUL 4 — ACCOUNT SECURITY INTELLIGENCE
   TIDAK meminta/menyimpan password asli, OTP, PIN, atau
   recovery code. Pemeriksaan password memakai k-anonymity
   (hanya 5 karakter pertama hash SHA-1 yang dikirim).
   ============================================================ */
window.PageModulesShared.AccountSecurity = function () {
  const TYPES = { email: 'Email Utama', social: 'Media Sosial', finance: 'Keuangan / Banking', marketplace: 'Marketplace', comms: 'Komunikasi (Chat)' };
  const COMMON_PASS = ['password', '123456', '12345678', 'qwerty', 'satu dua tiga', 'indonesia', 'sayang', 'jakarta', 'football', 'iloveyou', 'admin', 'login', 'abc123', '123456789', 'password1', 'sunshine', 'princess', 'welcome', 'nurul', 'bismillah'];

  const CHECKLIST = [
    { id: 'unique-pass', t: 'Password unik, tidak dipakai di layanan lain', w: 18 },
    { id: 'long-pass', t: 'Panjang minimal 12 karakter, kombinasi huruf/angka/simbol', w: 12 },
    { id: '2fa', t: 'Autentikasi dua faktor (2FA) aktif', w: 22 },
    { id: 'recovery', t: 'Email/telepon pemulihan terbarui & milik saya', w: 10 },
    { id: 'alerts', t: 'Notifikasi login/login baru diaktifkan', w: 12 },
    { id: 'sessions', t: 'Riwayat & sesi login rutin ditinjau (perangkat asing dihapus)', w: 14 },
    { id: 'app-pass', t: 'Tidak tersimpan password di browser perangkat bersama', w: 8 },
    { id: 'phish-ready', t: 'Saya selalu login lewat aplikasi/situs resmi, bukan tautan pesan', w: 14 }
  ];

  let accounts = [];

  async function loadAccounts() {
    accounts = await SB.db.list('account_security', { limit: 100 });
    renderAccounts();
  }

  function renderAccounts() {
    const tb = document.querySelector('#acc-table tbody');
    if (!accounts.length) { tb.innerHTML = `<tr><td colspan="6">${SentUI.emptyRow('Belum ada akun tercatat. Tambahkan akun untuk mulai memantau.')}</td></tr>`; return; }
    tb.innerHTML = accounts.map(a => `
      <tr>
        <td class="td-strong">${U.esc(a.label)}<div class="tiny text-muted">${U.esc(TYPES[a.type] || a.type)}</div></td>
        <td>${a.two_factor_enabled ? '<span class="badge b-green">2FA AKTIF</span>' : '<span class="badge b-red">TANPA 2FA</span>'}</td>
        <td>${U.esc(a.password_age || '-')}</td>
        <td>${U.esc(a.last_login_review ? U.fmtDay(a.last_login_review) : '-')}</td>
        <td>${a.suspicious_logins > 0 ? `<span class="badge b-orange">${a.suspicious_logins} login mencurigakan</span>` : '<span class="badge b-gray">tidak ada laporan</span>'}</td>
        <td><div class="actions">
          <button class="icon-btn" title="Checklist keamanan" onclick="window.__accCheck('${a.id}')">${icon('list')}</button>
          <button class="icon-btn" title="Edit" onclick="window.__accEdit('${a.id}')">${icon('edit')}</button>
          <button class="icon-btn" title="Hapus" onclick="window.__accDel('${a.id}')">${icon('trash')}</button>
        </div></td>
      </tr>`).join('');
    // Ringkasan
    const with2fa = accounts.filter(a => a.two_factor_enabled).length;
    document.getElementById('acc-summary').innerHTML = `
      <div class="stat-list">
        <div class="stat-row"><span>Total akun tercatat</span><span class="s-val">${accounts.length}</span></div>
        <div class="stat-row"><span>2FA aktif</span><span class="s-val ${with2fa === accounts.length ? 'text-green' : 'text-yellow'}">${with2fa}</span></div>
        <div class="stat-row"><span>Login mencurigakan dilaporkan</span><span class="s-val ${accounts.some(a => a.suspicious_logins > 0) ? 'text-orange' : 'text-green'}">${accounts.reduce((s, a) => s + (a.suspicious_logins || 0), 0)}</span></div>
      </div>`;
  }

  function accForm(acc) {
    return `<div class="form-grid">
      <div class="field"><label class="req">Jenis akun</label>
        <select id="f-type" class="input">${Object.entries(TYPES).map(([k, v]) => `<option value="${k}" ${acc?.type === k ? 'selected' : ''}>${v}</option>`).join('')}</select></div>
      <div class="field"><label class="req">Label (nama akun)</label><input id="f-label" class="input" maxlength="60" placeholder="cth: Gmail Utama / BCA m-banking" value="${U.esc(acc?.label || '')}"></div>
      <div class="field"><label class="req">Email/username publik</label><input id="f-ident" class="input" maxlength="120" placeholder="username/email (tidak wajib)" value="${U.esc(acc?.identifier || '')}"><div class="hint">JANGAN isi password, OTP, PIN, atau recovery code.</div></div>
      <div class="field"><label>Umur password saat ini</label>
        <select id="f-age" class="input">${['< 1 bulan', '1-3 bulan', '3-6 bulan', '6-12 bulan', '> 1 tahun', 'tidak tahu'].map(v => `<option ${acc?.password_age === v ? 'selected' : ''}>${v}</option>`).join('')}</select></div>
      <div class="field"><label class="req">2FA (autentikasi dua faktor)</label>
        <select id="f-2fa" class="input"><option value="true" ${acc?.two_factor_enabled ? 'selected' : ''}>Aktif</option><option value="false" ${!acc?.two_factor_enabled ? 'selected' : ''}>Belum aktif</option></select></div>
      <div class="field"><label>Jumlah login mencurigakan yang pernah Anda lihat</label><input id="f-susp" type="number" min="0" max="99" class="input" value="${acc?.suspicious_logins || 0}"></div>
      <div class="field full"><label>Terakhir meninjau riwayat login</label><input id="f-review" type="date" class="input" value="${acc?.last_login_review ? acc.last_login_review.slice(0, 10) : ''}"></div>
      <div class="field full"><label>Catatan</label><textarea id="f-notes" class="input" rows="2" maxlength="400" placeholder="cth: pernah menerima email reset aneh">${U.esc(acc?.notes || '')}</textarea></div>
    </div>`;
  }

  function openAdd(acc) {
    const isEdit = !!acc;
    const m = SentUI.modal({
      title: isEdit ? 'Edit Akun' : 'Tambah Akun', icon: 'key',
      body: accForm(acc),
      foot: `<button class="btn" data-modal-close>Batal</button><button class="btn btn-primary" id="acc-save-btn"><span data-icon="save"></span> Simpan</button>`
    });
    hydrateIcons(m.el);
    m.el.querySelector('#acc-save-btn').addEventListener('click', async () => {
      const label = U.sanitizeText(m.el.querySelector('#f-label').value, 60);
      if (!label) { SentUI.toast('warn', 'Label wajib diisi'); return; }
      const row = {
        type: m.el.querySelector('#f-type').value, label,
        identifier: U.sanitizeText(m.el.querySelector('#f-ident').value, 120),
        password_age: m.el.querySelector('#f-age').value,
        two_factor_enabled: m.el.querySelector('#f-2fa').value === 'true',
        suspicious_logins: Math.max(0, parseInt(m.el.querySelector('#f-susp').value || '0', 10)),
        last_login_review: m.el.querySelector('#f-review').value || null,
        notes: U.sanitizeText(m.el.querySelector('#f-notes').value, 400)
      };
      try {
        if (isEdit) await SB.db.update('account_security', acc.id, row);
        else await SB.db.insert('account_security', row);
        m.close(); SentUI.toast('ok', 'Akun tersimpan'); loadAccounts();
      } catch (e) { SentUI.toast('err', 'Gagal', e.message); }
    });
  }

  async function delAcc(id) {
    if (!(await SentUI.confirm('Hapus akun ini dari daftar pemantauan?'))) return;
    await SB.db.remove('account_security', id); loadAccounts(); SentUI.toast('ok', 'Akun dihapus');
  }

  function showChecklist(acc) {
    const m = SentUI.modal({
      title: 'Checklist Keamanan — ' + acc.label, icon: 'list', large: true,
      body: CHECKLIST.map(c => `<label class="check-row"><input type="checkbox" data-cl="${c.id}"><span><b>${U.esc(c.t)}</b></span></label>`).join('') +
        `<div id="cl-score" class="mt-2"></div>`,
      foot: `<button class="btn" data-modal-close>Tutup</button><button class="btn btn-primary" id="cl-calc">Hitung Skor Akun</button>`
    });
    m.el.querySelector('#cl-calc').addEventListener('click', () => {
      const done = [...m.el.querySelectorAll('[data-cl]:checked')];
      const score = Math.round(done.reduce((s, c) => s + CHECKLIST.find(x => x.id === c.dataset.cl).w, 0));
      m.el.querySelector('#cl-score').innerHTML = `${SentUI.meter(score)}<div class="small mt-1">Skor keamanan akun <b>${score}/100</b> — ${score >= 80 ? 'kondisi baik' : score >= 60 ? 'perlu perbaikan di beberapa poin' : 'segera lengkapi poin yang belum dicentang'}</div>`;
    });
    return m;
  }

  /* Pemeriksa password (tidak menyimpan password) */
  function checkPassword(pw) {
    const out = { score: 0, notes: [], pwned: null };
    if (pw.length >= 12) out.score += 30; else if (pw.length >= 8) { out.score += 15; out.notes.push('Panjang 8-11 karakter: disarankan 12+.'); } else out.notes.push('Terlalu pendek (<8) — sangat mudah diretas.');
    const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter(r => r.test(pw)).length;
    out.score += classes * 12;
    if (classes < 3) out.notes.push('Campur huruf besar/kecil, angka, dan simbol.');
    if (COMMON_PASS.some(c => pw.toLowerCase() === c)) { out.score -= 40; out.notes.push('Password ada dalam daftar kata sandi paling umum.'); }
    if (/^(\d+)\1+$/.test(pw) || /^(.)\1+$/.test(pw)) { out.score -= 25; out.notes.push('Pola berulang mudah ditebak.'); }
    if (/(0123|1234|2345|qwert|abcd|asdf|ilove|sayang)/i.test(pw)) { out.score -= 15; out.notes.push('Berisi urutan/kata yang mudah ditebak.'); }
    out.score = U.clamp(out.score, 0, 100);
    return out;
  }

  async function pwnedCheck(pw) {
    // K-anonymity: hanya 5 karakter pertama hash SHA-1 dikirim. Password tidak pernah dikirim.
    const enc = new TextEncoder().encode(pw);
    const buf = await crypto.subtle.digest('SHA-1', enc);
    const hash = [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
    const prefix = hash.slice(0, 5), suffix = hash.slice(5);
    const res = await fetch(SENTINEL_CONFIG.PWNED_PASSWORD_API + prefix, { timeout: 10000 });
    if (!res.ok) throw new Error('Layanan Pwned Passwords tidak dapat dijangkau.');
    const text = await res.text();
    const line = text.split('\n').find(l => l.split(':')[0].trim() === suffix);
    return line ? parseInt(line.split(':')[1], 10) : 0;
  }

  function bindPasswordTool() {
    const inp = document.getElementById('pw-input');
    const btn = document.getElementById('btn-pw-check');
    const out = document.getElementById('pw-result');
    btn.addEventListener('click', async () => {
      const pw = inp.value;
      if (!pw) { SentUI.toast('warn', 'Masukkan password uji'); return; }
      const r = checkPassword(pw);
      out.innerHTML = `
        <div class="verdict ${r.score >= 70 ? 'v-safe' : r.score >= 45 ? 'v-medium' : 'v-critical'}"><div class="v-icon">${icon(r.score >= 70 ? 'check' : 'warn')}</div>
        <div style="flex:1"><h3>Kekuatan: ${r.score}/100</h3>
          ${r.notes.length ? '<ul class="small">' + r.notes.map(n => `<li>${U.esc(n)}</li>`).join('') + '</ul>' : '<div class="small">Tidak ada kelemahan struktural terdeteksi.</div>'}
          <div id="pw-pwned" class="small mt-1 text-muted">Memeriksa kebocoran (k-anonymity)...</div>
        </div></div>`;
      try {
        const n = await pwnedCheck(pw);
        document.getElementById('pw-pwned').innerHTML = n > 0
          ? `<span class="text-red"><b>Muncul di ${n.toLocaleString('id-ID')} kebocoran data.</b></span> Password ini WAJIB diganti di semua layanan yang memakainya.`
          : `<span class="text-green">Tidak ditemukan dalam database kebocoran yang diketahui (Pwned Passwords).</span>`;
      } catch (e) {
        document.getElementById('pw-pwned').textContent = 'Pemeriksaan kebocoran tidak tersedia: ' + e.message;
      }
    });
  }

  async function breachCheck() {
    const email = U.sanitizeText(document.getElementById('breach-email').value, 120);
    const out = document.getElementById('breach-result');
    if (!AuthUI.validEmail(email)) { SentUI.toast('warn', 'Email tidak valid'); return; }
    out.innerHTML = '<div class="small text-muted">Memeriksa melalui Edge Function (bila dikonfigurasi)...</div>';
    try {
      if (!SB.isDemo) {
        const user = await SB.auth.getUser();
        const { data: { session } } = await SB.client.auth.getSession();
        const res = await fetch(SENTINEL_CONFIG.SUPABASE_URL.replace(/\/$/, '') + '/functions/v1/analyze-incident?action=breach-check', {
          method: 'POST', headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + session.access_token, 'apikey': SENTINEL_CONFIG.SUPABASE_ANON_KEY },
          body: JSON.stringify({ email, mode: 'breach-check' })
        });
        if (!res.ok) throw new Error('Layanan kebocoran belum dikonfigurasi (butuh HIBP_API_KEY di Supabase Secrets).');
        const j = await res.json();
        renderBreach(j);
      } else {
        out.innerHTML = `<div class="banner bn-info"><span data-icon="info"></span><div>Pemeriksaan kebocoran email membutuhkan integrasi <b>Have I Been Pwned</b> (API key di Supabase Secrets — lihat README). Dalam mode demo layanan ini dinonaktifkan agar tidak menimbulkan kesan data nyata.</div></div>`;
      }
    } catch (e) { out.innerHTML = `<div class="banner bn-warn"><span data-icon="warn"></span><div>${U.esc(e.message)}</div></div>`; }
  }

  function renderBreach(j) {
    document.getElementById('breach-result').innerHTML = j.breached
      ? `<div class="verdict v-high"><div class="v-icon">${icon('warn')}</div><div><h3>Email ditemukan di ${j.count} kebocoran</h3><ul class="small">${(j.breaches || []).map(b => `<li><b>${U.esc(b.Title || b.Name || 'Breach')}</b> — ${U.esc(b.BreachDate || '')} · data: ${U.esc((b.DataClasses || []).join(', '))}</li>`).join('')}</ul><div class="small">Segera ganti password layanan terdampak + aktifkan 2FA.</div></div></div>`
      : `<div class="verdict v-safe"><div class="v-icon">${icon('check')}</div><div><h3>Tidak ada kebocoran tercatat</h3><div class="small">Email ini tidak muncul di database kebocoran yang diketahui (per tanggal pemeriksaan).</div></div></div>`;
  }

  function renderGuides() {
    const guides = [
      ['Pemulihan Akun Google/Email', ['Buka g.co/recover dari perangkat yang sering Anda pakai', 'Jawab pertanyaan pemulihan; cek email pemulihan', 'Setelah masuk: Keluar dari semua perangkat lain', 'Ganti password + aktifkan 2FA + hapus aturan forwarding asing']],
      ['Pemulihan Akun WhatsApp', ['WhatsApp → Setelan → Akun → Dua langkah verifikasi', 'Jika akun dibajak: uninstall → instal ulang → verifikasi nomor → "Keluar dari semua perangkat lain"', 'Aktifkan PIN dua langkah', 'Laporkan ke kontak yang dimintai uang atas nama Anda']],
      ['Pemulihan Akun Banking', ['Segera hubungi hotline resmi bank untuk blokir', 'Ganti password & PIN lewat aplikasi resmi', 'Cek mutasi; laporan polisi untuk transaksi tak sah', 'Aktifkan notifikasi transaksi']],
      ['Pemulihan Media Sosial', ['Gunakan fitur resmi (facebook.com/hacked, g.co/recover)', 'Keluarkan sesi asing, ganti password, 2FA', 'Tinjau email & nomor pemulihan', 'Tolak "jasa pembajakan akun" — mereka penipu juga']],
      ['Setelah Kebocoran Data Besar', ['Ganti password email utama dulu, lalu layanan lain', 'Aktifkan 2FA di semua layanan penting', 'Waspada phishing menyusul (penipu memakai data bocor)', 'Pantau mutasi bank & ikat OTP ke nomor aktif']]
    ];
    document.getElementById('acc-guides').innerHTML = guides.map(([t, s]) => `<details class="acc"><summary class="acc-head"><span class="acc-ic">${icon('key')}</span> ${U.esc(t)}<svg class="chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 9l6 6 6-6"/></svg></summary><div class="acc-body"><ol class="steps">${s.map(x => `<li>${U.esc(x)}</li>`).join('')}</ol></div></details>`).join('');
    hydrateIcons(document.getElementById('acc-guides'));
  }

  return {
    init() {
      SentUI.bindTabs();
      document.getElementById('btn-acc-add').addEventListener('click', () => openAdd(null));
      document.getElementById('btn-breach').addEventListener('click', breachCheck);
      bindPasswordTool(); renderGuides();
      loadAccounts();
      window.__accEdit = openAdd; window.__accDel = delAcc;
      window.__accCheck = id => showChecklist(accounts.find(a => a.id === id));
    }
  };
}();

/* ---------- Registrasi modul halaman (dipilih app.js via data-page) ---------- */
window.PageModules = window.PageModules || {};
window.PageModules['anti-surveillance'] = window.PageModulesShared.AntiSurveillance;
window.PageModules['application-audit'] = window.PageModulesShared.ApplicationAudit;
window.PageModules['network-monitor'] = window.PageModulesShared.NetworkMonitor;
window.PageModules['account-security'] = window.PageModulesShared.AccountSecurity;
