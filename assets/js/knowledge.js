/* ============================================================
   SENTINEL — knowledge.js (Security Knowledge Center)
   Materi edukasi keamanan digital dalam Bahasa Indonesia.
   Setiap artikel: ringkasan, langkah pencegahan, dan tindakan
   darurat. Konten bersifat edukatif, bukan nasihat hukum.
   ============================================================ */

'use strict';

window.SentinelKnowledge = [
  {
    id: 'mengenali-penyadapan', icon: 'eye', category: 'Perangkat',
    title: 'Cara Mengenali Penyadapan',
    tags: 'penyadapan spyware sadap gejala indikasi',
    summary: 'Penyadapan modern umumnya via aplikasi stalkerware, bukan "mendengarkan telepon secara langsung". Kenali pola gejalanya dan pemeriksaannya — tanpa menjadi paranoid.',
    sections: [
      { h: 'Gejala umum yang layak dicurigai', steps: [
        'Baterai terkuras sangat cepat padahal pemakaian normal (proses tersembunyi bekerja terus).',
        'Pemakaian data seluler naik drastis tanpa aktivitas baru (perekaman diunggah ke server).',
        'Perangkat panas saat idle / layar menyala sendiri / restart sendiri.',
        'Ada aplikasi yang tidak Anda instal, terutama nama generik: "Sistem Service", "Device Update", "Sync Manager".',
        'Aplikasi biasa memiliki izin aneh: layanan Accessibility, Device Admin, Notification Access.',
        'Bunyi janggal saat panggilan (echo/gemuruh) atau dengung saat panggilan matikan.',
        'Anda menerima SMS/email reset password atau kode verifikasi yang tidak Anda minta.'
      ]},
      { h: 'Yang TIDAK termasuk gejala penyadapan', steps: [
        'Baterai cepat pada perangkat tua/berumur — degradasi baterai alami.',
        'Lambat setelah update besar atau penuh storage.',
        'Iklan berlebihan hanya di browser — kemungkinan adware situs, bukan penyadapan.',
        'Panggilan putus di area sinyal buruk.'
      ]},
      { h: 'Langkah pemeriksaan', steps: [
        'Jalankan modul Anti-Penyadapan di aplikasi ini (checklist + diagnostik).',
        'Android: Play Store → Play Protect → Pindai; cek Accessibility & Device admin apps.',
        'iOS: Setelan → Privasi & Keamanan → App Privacy Report; cek Device Management.',
        'Cek pemakaian baterai & data per aplikasi di setelan perangkat.',
        'Bila banyak gejala kuat: cadangkan data penting, lakukan factory reset, lalu pasang ulang dari sumber resmi — dan ganti password + 2FA semua akun utama.'
      ]},
      { h: 'Batas kemampuan — jujur saja', steps: [
        'Aplikasi browser (termasuk SENTINEL) tidak dapat membaca sistem operasi Anda secara langsung; hasil pemeriksaan berupa INDIKASI, bukan bukti final.',
        'Spyware tingkat tinggi (zero-day, jailbreak/root) hanya terdeteksi oleh alat forensik profesional.',
        'Jangan gunakan "aplikasi anti-sadap" instan dari iklan — banyak yang justru spyware.'
      ]}
    ]
  },
  {
    id: 'amankan-whatsapp', icon: 'message', category: 'Komunikasi',
    title: 'Cara Mengamankan WhatsApp',
    tags: 'whatsapp dua langkah verifikasi web session sesi perangkat',
    summary: 'Vektor utama pembajakan WhatsApp: penipuan kode verifikasi dan WhatsApp Web tidak disadari. Amankan keduanya.',
    sections: [
      { h: 'Aktifkan pertahanan dasar', steps: [
        'Setelan → Akun → Verifikasi dua langkah → buat PIN 6 digit (ini menghentikan pemindahan akun tanpa PIN).',
        'Setelan → Privasi → aktifkan "Kunci Aplikasi" (Face/Fingerprint) bila tersedia.',
        'Setelan → Privasi → Last Seen / Foto / Status → batasi ke "Kontak Saya".',
        'Setelan → Akun → periksa "Sesi Tertaut" (Linked Devices) — keluarkan perangkat yang tidak Anda kenal.'
      ]},
      { h: 'Pertahanan anti-penipuan OTP', steps: [
        'ATURAN: kode verifikasi WhatsApp 6 digit TIDAK BOLEH diberikan ke siapa pun, termasuk "teman" yang memintanya lewat chat.',
        'Trik umum: penipu mendaftar nomor Anda di WhatsApp lain lalu meminta "kodenya salah kirim". Jangan balas.',
        'Jika akun Anda terambil: instal ulang WhatsApp → verifikasi nomor → masukkan PIN dua langkah → "Keluar dari semua perangkat lain".',
        'Bila penipu memakai akun Anda meminta uang: segera info kontak keluarga + laporkan nomor penipu.'
      ]},
      { h: 'Kebersihan konten', steps: [
        'Jangan klik tautan "unduan hadiah", "gaji online", atau tautan pendek dari grup asing.',
        'Nonaktifkan unduhan media otomatis untuk mengurangi risiko file jahat: Setelan → Penyimpanan & Data.',
        'Laporkan & blokir nomor penipuan; WhatsApp punya tombol Lapor pada chat.'
      ]}
    ]
  },
  {
    id: 'amankan-telegram', icon: 'message', category: 'Komunikasi',
    title: 'Cara Mengamankan Telegram',
    tags: 'telegram bot scam sesi cloud chat',
    summary: 'Telegram rentan penipuan lewat bot, channel palsu, dan sesi cloud yang banyak. Kendalikan sesi dan verifikasi bot resmi.',
    sections: [
      { h: 'Pengaturan keamanan', steps: [
        'Setelan → Privasi dan Keamanan → Verifikasi Dua Langkah → buat password.',
        'Privasi dan Keamanan → Sesi Aktif → hapus sesi yang tidak dikenal ( Telegram di berbagai perangkat ).',
        'Privasi → Telepon & Terakhir Terlihat → batasi ke Kontak / Tidak Ada.',
        'Matikan "Izinkan menambahkan saya ke grup" untuk orang asing.'
      ]},
      { h: 'Waspadai penipuan khas Telegram', steps: [
        'Bot "investasi" dengan profit harian = 100% penipuan; admin asli tidak chat Anda duluan.',
        'Akun tiruan kawan Anda (foto & nama sama, tanda centang beda) meminta dana darurat → verifikasi via panggilan video/telepon.',
        'Jangan pindai QR / masukkan kode login Telegram yang "terkirim salah" — pola sama seperti WhatsApp.',
        'Channel crypto/forex dengan testi screenshot profit = props penipuan.'
      ]}
    ]
  },
  {
    id: 'amankan-email', icon: 'mail', category: 'Komunikasi',
    title: 'Cara Mengamankan Email',
    tags: 'email gmail forwarding filter phishing 2fa',
    summary: 'Email adalah kunci pemulihan semua akun Anda — kalau email jatuh, semuanya jatuh. Amankan email sebagai prioritas #1.',
    sections: [
      { h: 'Pertahanan utama', steps: [
        'Aktifkan 2FA (lebih baik Authenticator App daripada SMS): Akun Google → Keamanan → Verifikasi 2 Langkah.',
        'Periksa email & nomor telepon pemulihan — pastikan milik Anda, bukan milik orang lain.',
        'Periksa "Perangkat Anda" / aktivitas login — keluarkan sesi asing.',
        'Ganti password bila: menerima notifikasi login asing, atau password sama dengan layanan lain.'
      ]},
      { h: 'Pemeriksaan anti-penyadapan (sering terlewat)', steps: [
        'Gmail: Setelan → Teruskan (Forwarding) dan POP/IMAP — hapus forwarding asing (penyadap suka meneruskan email Anda).',
        'Gmail: Setelan → Filter — hapus filter asing yang memindahkan/meneruskan email.',
        'Cek folder "Dikirim" — ada email yang tidak Anda kirim? Keluar dari semua sesi + ganti password.',
        'Periksa alias/izin aplikasi pihak ketiga yang punya akses email (Google Account → Security → Third-party access).'
      ]},
      { h: 'Membaca email dengan benar', steps: [
        'Selalu periksa alamat pengirim sebenarnya (bukan nama tampilan) — hover sebelum klik.',
        'Jangan pernah login via tautan di email "akun bermasalah"; buka aplikasi/situs resmi langsung.',
        'Lampiran .html/.zip/.exe dari email asing = jangan dibuka.',
        'Email resmi bank tidak pernah meminta password/OTP/verifikasi kartu penuh.'
      ]}
    ]
  },
  {
    id: 'kenali-spyware', icon: 'cpu', category: 'Perangkat',
    title: 'Cara Mengenali Aplikasi Spyware',
    tags: 'spyware stalkerware aplikasi asing izin tracking',
    summary: 'Stalkerware dipasang oleh orang yang dekat dengan Anda dan biasanya tersembunyi. Kenali ciri-cirinya dan tangani dengan aman.',
    sections: [
      { h: 'Ciri aplikasi stalkerware', steps: [
        'Aplikasi berjalan tersembunyi tanpa ikon, atau ikon menyerupai aplikasi sistem ("Update Service", "Device Health").',
        'Meminta izin luar biasa: Accessibility, Notification, Location, Camera, Mic sekaligus.',
        'Muncul setelah seseorang punya akses fisik ke ponsel Anda (pasangan/atasan/teman).',
        'Pada Android kadang muncul di "Device admin apps" dan sulit di-uninstall.'
      ]},
      { h: 'Pemeriksaan aman', steps: [
        'Android: Setelan → Aplikasi → urutkan "terbaru diinstal" — identifikasi aplikasi yang tidak Anda pasang.',
        'Setelan → Keamanan → Device admin apps; Setelan → Accessibility; Setelan → Notification access.',
        'iOS: cek profil di Setelan → Umum → VPN & Manajemen Perangkat; periksa App Privacy Report.',
        'Gunakan Play Protect / pemindai antivirus tepercaya untuk bantuan.'
      ]},
      { h: 'Jika Anda yakin ada stalkerware', steps: [
        'Jangan langsung konfrontasi atau uninstall jika ada risiko keselamatan Anda — prioritaskan keamanan fisik.',
        'Kumpulkan bukti (foto nama aplikasi, tangkapan layar).',
        'Jalankan Safety Check (iOS) atau factory reset dengan backup data aman di luar perangkat.',
        'Ganti password + 2FA semua akun penting dari perangkat lain yang bersih.',
        'Cari dukungan profesional (komunitas keamanan, polisi) bila konteksnya kekerasan/kejahatan.'
      ]}
    ]
  },
  {
    id: 'hindari-phishing', icon: 'link', category: 'Modus Penipuan',
    title: 'Cara Menghindari Phishing',
    tags: 'phishing tautan sms banking situs palsu otp',
    summary: 'Phishing = memancing Anda memasukkan data/OTP ke situs palsu. Kenali 4 tanda utamanya dan latih refleks verifikasi.',
    sections: [
      { h: '4 tanda pesan phishing', steps: [
        'URGENSI PALSU: "akun akan diblokir hari ini", "hadiah hangus dalam 1 jam".',
        'TAUTAN + LOGIN: selalu meminta Anda login/mengisi data lewat tautan.',
        'PENGIRIM TIDAK KONSISTEN: nama "BCA" tapi nomor pengirim pribadi, domain mirip (bca-klaim.xyz).',
        'MEMINTA RAHASIA: OTP, PIN, password, CVV — institusi resmi TIDAK PERNAH memintanya.'
      ]},
      { h: 'Refleks anti-phishing', steps: [
        'JANGAN klik tautan di pesan — buka aplikasi resmi / ketik sendiri alamat situs.',
        'Periksa domain utama di address bar: bca.co.id ≠ bca-klaim.xyz ≠ bca.co.id.pay-verify.top.',
        'HTTPS bukan jaminan; situs penipuan juga bisa HTTPS.',
        'Ragu? Telepon hotline resmi (dari kartu/situs resmi, BUKAN nomor di pesan).',
        'Gunakan modul Pemindai Tautan & Analisis Pesan di SENTINEL sebelum bertindak.'
      ]},
      { h: 'Jika sudah terlanjur mengisi data/OTP', steps: [
        'SEGERA (menit-menet): hubungi bank untuk blokir kartu/akun; ubah password email utama.',
        'Keluarkan semua sesi login (Google/WhatsApp/Sosmed) lewat setelan keamanan.',
        'Cek mutasi bank dan laporkan transaksi tak sah (waktu sangat menentukan).',
        'Laporkan ke polisi 110 / aduankonten.id; simpan tangkapan layar seluruh bukti.'
      ]}
    ]
  },
  {
    id: 'amankan-rekening', icon: 'database', category: 'Keuangan',
    title: 'Cara Mengamankan Rekening Bank',
    tags: 'rekening bank m-banking otp transfer penipuan cekrekening',
    summary: 'Uang digital hanya seaman kebiasaan Anda. Gunakan pencegahan berlapis dan tahu alur darurat saat dana nyaris kabur.',
    sections: [
      { h: 'Pencegahan berlapis', steps: [
        'Aktifkan biometrik + PIN kuat pada aplikasi m-banking; kunci layar perangkat.',
        'Aktifkan notifikasi transaksi real-time untuk setiap debit.',
        'Batasi limit transfer harian sesuai kebutuhan riil.',
        'Gunakan kartu virtual / nomor khusus untuk belanja online; pisahkan dari saldo utama.',
        'Jangan simpan username/password m-banking di catatan ponsel atau foto.'
      ]},
      { h: 'Modus penipuan rekening terpopuler', steps: [
        '"Salah transfer, tolong kembalikan" → uangnya dari penipuan lain (money mule). Jangan ikut urusan transfer.',
        '"Paket kurir tertahan, bayar bea" → semua biaya paket dibayar saat checkout, tidak ada "bea disita".',
        '"Pinjol tanpa survey" → minta biaya "administrasi/DP" = penipuan.',
        'CVV/OTP diminta "petugas bank" → petugas sungguhan tidak pernah meminta itu.',
        'Cek rekening penipu di cekrekening.id / lapor.go.id sebelum transfer barang online.'
      ]},
      { h: 'Alur darurat saat terjadi penipuan', steps: [
        'HENTIKAN: jangan transfer "biaya pembebasan" apa pun — itu bagian penipuan.',
        'Telepon bank → blokir rekening & kartu (beberapa bank punya tombol blokir di aplikasi).',
        'Laporkan ke polisi (110) & aduankonten.id; lampirkan bukti transfer.',
        'Cekrekening.id untuk memblokir/menandai rekening tujuan agar korban lain tidak jatuh.'
      ]}
    ]
  },
  {
    id: 'amankan-android', icon: 'phone', category: 'Perangkat',
    title: 'Cara Mengamankan Perangkat Android',
    tags: 'android play protect update lockscreen permission play store',
    summary: 'Android terbuka = fleksibel tapi rentan APK palsu. Kunci 7 titik: update, lockscreen, Play Protect, izin, Accessibility, admin, dan sumber instalasi.',
    sections: [
      { h: '7 titik keamanan wajib', steps: [
        'UPDATE: Setelan → Sistem → Update sistem — patch keamanan maksimal 3 bulan tertinggal.',
        'KUNCI LAYAR: PIN 6 digit+ / pola tidak mudah ditebak + biometrik; aktifkan temukan perangkat (Find My Device).',
        'PLAY PROTECT: Play Store → profil → Play Protect → pindai rutin, JANGAN dimatikan.',
        'IZIN: Setelan → Privasi → Permission manager — tinjau kamera/mikrofon/lokasi/SMS per aplikasi.',
        'ACCESSIBILITY: Setelan → Aksesibilitas — hanya aplikasi aksesibilitas asli yang aktif.',
        'DEVICE ADMIN: Setelan → Keamanan → Device admin apps — tanpa aplikasi asing.',
        'SUMBER INSTALASI: Setelan → Aplikasi → Install unknown apps — jangan izinkan browser/file manager.'
      ]},
      { h: 'Kebiasaan penting', steps: [
        'Unduh aplikasi hanya dari Play Store; cek nama pengembang resmi & jumlah unduhan.',
        'Hindari "mod APK", "gratis unlimited" — mayoritas berisi malware/dropper.',
        'Jangan root perangkat utama; root membuka pintu spyware.',
        'Aktifkan enkripsi (default pada versi baru) & auto-lock 30 detik.',
        'Backup otomatis ke Google Drive untuk pemulihan cepat.'
      ]}
    ]
  },
  {
    id: 'amankan-iphone', icon: 'phone', category: 'Perangkat',
    title: 'Cara Mengamankan iPhone (iOS)',
    tags: 'iphone ios safety check device management privacy report 2fa apple id',
    summary: 'iOS lebih tertutup, titik risikonya: Apple ID, profil MDM, dan akses akun oleh orang terdekat. Gunakan Safety Check.',
    sections: [
      { h: '5 titik keamanan wajib', steps: [
        'APPLE ID: Setelan → [Nama Anda] → Login & Keamanan → aktifkan 2FA, periksa email/telepon pemulihan.',
        'PERANGKAT TERDAFTAR: tinjau daftar perangkat Apple ID — hapus yang asing.',
        'SAFETY CHECK: Setelan → Privasi & Keamanan → Safety Check — menghentikan berbagi lokasi/foto/akun ke orang tertentu sekaligus (penting untuk kasus kekerasan/stalking).',
        'DEVICE MANAGEMENT: Setelan → Umum → VPN & Manajemen Perangkat — hapus profil MDM yang tidak Anda pasang.',
        'APP PRIVACY REPORT: Setelan → Privasi & Keamanan → Laporan Privasi Aplikasi — periksa akses sensor & jaringan aneh.'
      ]},
      { h: 'Kebiasaan penting', steps: [
        'iOS update rutin (Setelan → Umum → Pembaruan Perangkat Lunak) — patch zero-click penting.',
        'Jangan jailbreak; jangan instal profil enterprise/MDM dari pihak tidak resmi.',
        'Aktifkan Face ID + kunci layar; aktifkan "Protection" untuk aplikasi sensitif bila tersedia.',
        'Awas "panggilan Apple Support palsu" — Apple tidak menelepon meminta kode 2FA.',
        'Aktifkan Find My iPhone untuk penghapusan jarak jauh saat hilang.'
      ]}
    ]
  },
  {
    id: 'kebocoran-data', icon: 'database', category: 'Insiden',
    title: 'Cara Menghadapi Kebocoran Data',
    tags: 'kebocoran breach breach email password recovery data bocor',
    summary: 'Data Anda (email, nomor, NIK) bisa bocor dari layanan pihak ketiga. Yang menentukan bukan bocor atau tidak — tapi kecepatan Anda merespons.',
    sections: [
      { h: 'Tanda-tanda data Anda bocor', steps: [
        'Menerima spam/phishing yang menyebut data pribadi Anda (nama, alamat, transaksi).',
        'Notifikasi login gagal berulang di akun yang tidak Anda coba.',
        'Email pemulihan/password berubah tanpa Anda lakukan.',
        'Pemeriksaan kebocoran (Have I Been Pwned via modul Keamanan Akun) menandai email Anda.'
      ]},
      { h: 'Respons 24 jam pertama', steps: [
        'GANTI PASSWORD EMAIL UTAMA dulu (semua reset password lewat email).',
        'Aktifkan 2FA di email utama, lalu di bank, sosmed, marketplace, dompet digital.',
        'Keluarkan semua sesi login di setiap layanan penting.',
        'Periksa aturan forwarding/filter email (pintu masuk favorit penyadap).',
        'Pantau mutasi bank 2-4 minggu ke depan; berhenti memakai password lama di layanan mana pun.'
      ]},
      { h: 'Pencegahan berkelanjutan', steps: [
        'Gunakan password manager + password unik per layanan.',
        'Pakai alamat email alias untuk layanan tidak penting.',
        'Berhenti memasukkan NIK/KTP pada layanan yang tidak wajib legal.',
        'Periksa reputasi kebocoran email Anda 1-2 kali setahun.',
        'Saat layanan besar kabar bocor: ganti password di sana + di mana pun Anda memakai password sama.'
      ]}
    ]
  }
];
window.SentinelKnowledge.categories = [...new Set(window.SentinelKnowledge.map(k => k.category))];

/* Modul halaman Knowledge Center */
window.PageModulesShared = window.PageModulesShared || {};
window.PageModulesShared.KnowledgeCenter = function () {
  const el = sel => document.querySelector(sel);
  const DONE_KEY = 'sentinel_knowledge_done';
  const done = () => { try { return JSON.parse(localStorage.getItem(DONE_KEY) || '[]'); } catch (_) { return []; } };
  const setDone = arr => localStorage.setItem(DONE_KEY, JSON.stringify(arr));

  function render() {
    const q = (el('#kq-search').value || '').toLowerCase();
    const cat = el('#kq-cat').value;
    const list = window.SentinelKnowledge.filter(k =>
      (!cat || k.category === cat) &&
      (!q || (k.title + k.tags + k.summary).toLowerCase().includes(q)));
    const doneArr = done();
    el('#kq-list').innerHTML = list.length ? list.map(k => {
      const isDone = doneArr.includes(k.id);
      return `<details class="acc" id="art-${k.id}"><summary class="acc-head">
        <span class="acc-ic">${icon(k.icon)}</span>
        <span style="flex:1">${U.esc(k.title)}<div class="tiny text-muted">${U.esc(k.category)} · ${isDone ? '<span class="text-green">sudah dipelajari</span>' : 'belum selesai'}</div></span>
        <svg class="chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 9l6 6 6-6"/></svg></summary>
        <div class="acc-body">
          <p><i>${U.esc(k.summary)}</i></p>
          ${k.sections.map(s => `<h4 class="mt-2">${U.esc(s.h)}</h4><ol class="steps">${s.steps.map(x => `<li>${U.esc(x)}</li>`).join('')}</ol>`).join('')}
          <button class="btn btn-sm ${isDone ? 'btn-green' : ''}" data-kdone="${k.id}">${isDone ? icon('check') + ' Ditandai selesai' : 'Tandai sudah dipelajari'}</button>
        </div></details>`;
    }).join('') : `<div class="table-empty">${icon('book')}<div>Tidak ada artikel yang cocok.</div></div>`;
    el('#kq-list').querySelectorAll('[data-kdone]').forEach(b => b.addEventListener('click', () => {
      const arr = done(); const id = b.dataset.kdone;
      if (arr.includes(id)) { arr.splice(arr.indexOf(id), 1); } else arr.push(id);
      setDone(arr); render();
    }));
    // deep-link ?topic=
    const topic = new URLSearchParams(location.search).get('topic');
    if (topic) { const d = document.getElementById('art-' + topic); if (d) d.open = true; }
    // progress
    el('#kq-progress').innerHTML = `${SentUI.meter(Math.round(doneArr.length / window.SentinelKnowledge.length * 100))}
      <div class="tiny text-muted mt-1">${doneArr.length}/${window.SentinelKnowledge.length} artikel selesai dipelajari</div>`;
  }

  return {
    init() {
      const sel = el('#kq-cat');
      sel.innerHTML = '<option value="">Semua kategori</option>' + window.SentinelKnowledge.categories.map(c => `<option>${c}</option>`).join('');
      el('#kq-search').addEventListener('input', render);
      sel.addEventListener('change', render);
      render();
    }
  };
}();

/* ---------- Registrasi modul halaman (dipilih app.js via data-page) ---------- */
window.PageModules = window.PageModules || {};
window.PageModules['knowledge-center'] = window.PageModulesShared.KnowledgeCenter;
