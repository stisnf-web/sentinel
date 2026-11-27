/* ============================================================
   SENTINEL — analyzer.js
   ------------------------------------------------------------
   1. MESIN HEURISTIK PESAN: mendeteksi indikasi phishing,
      social engineering, manipulasi psikologis, permintaan
      OTP/PIN, penipuan investasi, penyamaran identitas,
      ancaman/pemerasan, hadiah palsu, dan tautan mencurigakan.
   2. MESIN HEURISTIK TAUTAN: domain mencurigakan, typosquatting
      (koreksi Levenshtein terhadap merek populer), TLD berisiko,
      penyingkat URL, kata kunci phishing, indikasi situs palsu.
   ------------------------------------------------------------
   CATATAN KEJUJURAN ANALISIS: heuristik lokal memberi
   INDIKASI (bukan bukti pasti). Analisis AI opsional memperluas
   penilaian. HTTPS tidak pernah dianggap bukti keamanan.
   ============================================================ */

'use strict';

/* ============ 1. MESIN ANALISIS PESAN ============ */
const MessageEngine = {
  rules: [
    {
      id: 'otp-request', weight: 40, level: 'critical',
      title: 'Permintaan kode OTP / PIN / password',
      desc: 'Pesan meminta Anda mengirim atau memasukkan kode OTP, PIN, atau sandi. Lembaga resmi TIDAK PERNAH meminta kode ini. Menyerahkannya = penipuan.',
      test: t => [
        /(?:kode|otp|pin|sandi|password)[^\n]{0,40}(?:kirim|balas|beri|bagi|masukkan|input|konfirmasi|verifikasi)/i,
        /(?:kirim|balas|beri|bagi|masukkan|forward)[^\n]{0,30}(?:kode|otp|pin|sandi|password)/i,
        /(?:masukkan|input|ketik)\s+(?:kode|otp|pin)\s*(?:yg|yang)?\s*(?:kami|dari kita|diterima|masuk)/i,
        /\botp\b[^\n]{0,30}/i.test(t) && /(?:kirim|balas|beri|masukkan|verifikasi|konfirmasi)/i.test(t)
      ].some(r => r.test(t))
    },
    {
      id: 'auth-impersonation', weight: 26, level: 'high',
      title: 'Penyamaran sebagai institusi resmi',
      desc: 'Pesan mengaku dari bank/pemerintah/operator. Verifikasi lewat kanal resmi (aplikasi/halo bank) — jangan lewat nomor di pesan.',
      test: t => /(?:pihak\s+)?(?:bank\s+\w+|\b(?:bca|bri|mandiri|bni|btn|cimb|jenius|jago|bsi|nagari)\b)|kemenkeu|pajak.go|kominfo|komdigi|polisi|polri|bnpb|bpjs|satgas|cyber|menkominfo|palapa|grapari|telkomsel|indosat|xlsmart|tri|smartfren|pln|pdam/i.test(t) && /(?:akun|rekening|kartu|nomor|sim|pelanggan|identitas|blokir|blokir|verifikasi|aktivasi|pembaruan|update|bermasalah|ditangguhkan)/i.test(t)
    },
    {
      id: 'block-threat', weight: 22, level: 'high',
      title: 'Ancaman pemblokiran / suspensi akun',
      desc: 'Pola klasik phishing: menakuti korban agar akunnya "akan diblokir" kecuali segera bertindak melalui tautan/nomor yang diberikan.',
      test: t => /(?:akan|segera|dalam\s*\d+\s*(?:jam|hari|menit))?[^\n]{0,30}(?:diblokir|diblokir|diblok|blokir|suspensi|ditangguhkan|dinonaktifkan|nonaktif|tertutup|kadius?dit|kadaluarsa|kedaluwarsa)/i.test(t) || /(?:blokir|blok)[^\n]{0,40}(?:permanen|seumur hidup)/i.test(t)
    },
    {
      id: 'urgency-pressure', weight: 16, level: 'medium',
      title: 'Manipulasi urgensi / tekanan waktu',
      desc: 'Penipu menciptakan kepanikan ("segera", "hari ini", "batas waktu") agar Anda bertindak tanpa berpikir. Ini ciri social engineering.',
      test: t => {
        const hits = (t.match(/segera|sekarang juga|hari ini|dalam\s*\d+\s*(?:jam|menit|hari)|batas\s*waktu|terbatas|sebelum\s*(?:tgl|tanggal|pukul)|jangan\s*(?:sampai )?(?:terlambat|dihapus)|last\s*chance|hurry|urgent|immediately/gi) || []).length;
        return hits >= 2;
      }
    },
    {
      id: 'money-request', weight: 24, level: 'high',
      title: 'Permintaan transfer uang / pulsa',
      desc: 'Pesan meminta transfer uang, pulsa, atau top-up e-wallet. Selalu konfirmasi langsung ke orang/lembaga terkait lewat kanal resmi sebelum mengirim apa pun.',
      test: t => /(?:transfer|kirim|setor|deposito)[^\n]{0,40}(?:uang|dana|dana|rp|rupiah|pulsa|saldo|bitcoin|crypto|ovo|gopay|dana|shopeepay|linkaja|bsi|rekening)/i || /(?:bayar|setor)[^\n]{0,25}(?:dp|deposit|biaya admin|biaya proses|pajak jaminan)/i.test(t)
    },
    {
      id: 'investment-scam', weight: 22, level: 'high',
      title: 'Indikasi penipuan investasi',
      desc: 'Janji keuntungan tinggi, "profit harian", "pasti untung", modal kecil hasil besar — pola khas investment scam / skema piramida.',
      test: t => /(?:investasi|invest)[^\n]{0,60}(?:profit|untung|keuntungan|roi|return|bonus|dividen|hasil)/i || /(?:profit|untung|keuntungan)[^\n]{0,25}(?:harian|hri|per\s*hari|tiap\s*hari|\d+\s*%|dipastikan|dijamin|fixed)/i || /(?:join|gabung|daftar)[^\n]{0,40}(?:paket|poin|mitra|member|downline|bonus)/i.test(t) || /(?:penghasilan|income|turnover|omset)[^\n]{0,30}(?:\d+\s*(?:juta|miliar|jt))/i.test(t)
    },
    {
      id: 'prize-scam', weight: 20, level: 'high',
      title: 'Hadiah / undian / hibah palsu',
      desc: '"Selamat, Anda menang undian" padahal Anda tidak pernah ikut. Penipu lalu meminta biaya "pajak hadiah" atau data pribadi.',
      test: t => /(?:selamat|congrats|congratulations)[^\n]{0,60}(?:menang|pemenang|penerima|undian|hadiah|award|winner)/i || /(?:hadiah|undian|giveaway|hibah|bansos|bantuan sosial)[^\n]{0,50}(?:klaim|claim|terima|diterima|menang|dipilih|ditetapkan)/i.test(t)
    },
    {
      id: 'extortion', weight: 34, level: 'critical',
      title: 'Ancaman / pemerasan (sextortion & data)',
      desc: 'Ada ancaman menyebarkan data/video pribadi atau membahayakan Anda. JANGAN bayar. Simpan bukti, laporkan ke polisi / aduankonten.id.',
      test: t => /(?:sebar|sebarkan|viral|share|publikasikan)[^\n]{0,50}(?:video|foto|foto|data|ktp|rekaman|seksi|privat|pribadi)/i || /(?:aku|saya|kita)[^\n]{0,30}(?:punya|pegang|simpan)[^\n]{0,40}(?:video|foto|rekaman|data)[^\n]{0,50}(?:kamu|anda|loe|elu)/i || /(?:bayar|transfer|kirim)[^\n]{0,40}(?:atau|kalau tidak|jika tidak)[^\n]{0,40}(?:sebar|hajar|viral|scram|gebuk|mati|insaf|kutuk)/i.test(t)
    },
    {
      id: 'job-scam', weight: 16, level: 'medium',
      title: 'Indikasi penipuan lowongan kerja',
      desc: 'Lowongan dengan gaji besar tanpa wawancara lalu meminta "biaya pelatihan/seragam/DP" = penipuan. Perusahaan sah tidak memungut biaya pelamar.',
      test: t => /(?:lowongan|vacancy|hiring|rekruitment|rekrut|gaji|salary|penghasilan)[^\n]{0,60}(?:\d+\s*(?:juta|jt)|gaji\s*(?:besar|tinggi)|kerja\s*(?:dari\s*rumah|online)|per\s*hari)/i && /(?:bayar|biaya|dp|deposit|transfer|registrasi|pajak|seragam|pelatihan|training|admin)/i.test(t)
    },
    {
      id: 'suspicious-link', weight: 20, level: 'high',
      title: 'Tautan mencurigakan dalam pesan',
      desc: 'Pesan berisi tautan. Pindai tautan di modul "Pemindai Tautan" SEBELUM mengklik. Jangan login lewat tautan dari pesan.',
      test: t => /https?:\/\/|www\.|\b[a-z0-9-]+\.(?:xyz|top|click|link|tk|ml|ga|cf|gq|buzz|shop|site|online|icu|rest)\b/i.test(t)
    },
    {
      id: 'pii-fishing', weight: 18, level: 'medium',
      title: 'Minta data pribadi sensitif',
      desc: 'Permintaan KTP, nomor kartu, CVV, NIK, atau data login via pesan adalah pencurian identitas. Jangan pernah bagikan lewat chat.',
      test: t => /(?:ktp|nik|cvv|cvc|nomor\s*kartu|no\s*kartu|data\s*diri|foto\s*ktp|kk|kartu\s*keluarga|npwp|rekening\s*(?:korban|atas nama)|m-banking|mbanking|mobile\s*banking\s*(?:password|login))/i.test(t)
    },
    {
      id: 'fake-official-style', weight: 10, level: 'low',
      title: 'Gaya bahasa "resmi palsu"',
      desc: 'Bahasa formal kaku dengan nomor registrasi/kode acak, tekanan verifikasi data — gaya khas pesan phishing berkedok instansi.',
      test: t => /(?:no\.?\s?ref|kode\s*referensi|nomor\s*registrasi|ticket\s*number|case\s*id)[#: ]\s*[a-z0-9\-/]{4,}/i.test(t) && /(?:verifikasi|validasi|konfirmasi|aktivasi|pembaruan|keamanan)/i.test(t)
    },
    {
      id: 'known-scam-markers', weight: 14, level: 'medium',
      title: 'Penanda penipuan umum di Indonesia',
      desc: 'Pola penipuan yang banyak dilaporkan: "dana tidak masuk", "salah transfer", "kurir paket bermasalah", "paket menunggu pengambilan", "klaim garansi".',
      test: t => /(?:salah\s*transfer|keliru\s*transfer|dana\s*(?:tidak\s*)?(?:masuk|terpotong)|paket(?:\s*anda)?\s*(?:bermasalah|tertahan|menunggu)|kurir\s*(?:bermasalah|menunggu)|biaya\s*bea\s*nikah|bea\s*cukai\s*(?:belum|menunggu)|gadai|nomor\s*anda\s*(?:akan|dapat)\s*(?:dipakai|digunakan)|jangan\s*beri\s*kode|tidak\s*dikenal\s*transfer)/i.test(t)
    }
  ],

  analyze(text) {
    const t = String(text || '');
    const findings = [];
    this.rules.forEach(rule => {
      try { if (rule.test(t)) findings.push({ id: rule.id, title: rule.title, desc: rule.desc, weight: rule.weight, level: rule.level }); } catch (_) {}
    });
    // Deteksi tautan mentah untuk dipindai lanjutan
    const urls = t.match(/https?:\/\/[^\s<>"')\]]+|(?:www\.)[^\s<>"')\]]+/gi) || [];
    // Emoji berlebihan & huruf kapital ekstrem (penanda spam)
    const emojiCount = (t.match(/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/gu) || []).length;
    if (emojiCount >= 10) findings.push({ id: 'emoji-spam', title: 'Emoji berlebihan', desc: `Terdeteksi ${emojiCount} emoji — ciri khas spam promosi/penipuan massal.`, weight: 6, level: 'low' });
    const capsRatio = t.replace(/[^A-Z]/g, '').length / Math.max(t.replace(/[^A-Za-z]/g, '').length, 1);
    if (t.length > 60 && capsRatio > 0.5) findings.push({ id: 'caps-spam', title: 'Huruf kapital dominan', desc: 'Penggunaan KAPITAL berlebihan sering dipakai spam untuk memaksa perhatian.', weight: 5, level: 'low' });

    const rawScore = findings.reduce((s, f) => s + f.weight, 0);
    const score = U.clamp(Math.round(rawScore), 0, 100);
    const verdict = score >= 80 ? 'critical' : score >= 55 ? 'high' : score >= 30 ? 'medium' : score >= 12 ? 'low' : 'safe';
    return { score, verdict, findings, urls, analyzed_at: U.now() };
  }
};

/* ============ 2. MESIN ANALISIS TAUTAN ============ */
const LinkEngine = {
  RISK_TLDS: ['tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'buzz', 'click', 'link', 'work', 'rest', 'surf', 'fit', 'monster', 'icu', 'cyou', 'sbs', 'shop', 'vip', 'live', 'cam', 'bar', 'pw', 'info'],
  SHORTENERS: ['bit.ly', 'tinyurl.com', 'cutt.ly', 's.id', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'tiny.cc', 'shorturl.at', 'rb.gy', 'bl.ink', 'soo.gd', 's2r.ws', 'v.gd', 'bit.do', 'shrtco.de', 'lo.ee', 'kutt.it'],
  BRANDS: [
    'google', 'gmail', 'facebook', 'instagram', 'whatsapp', 'twitter', 'x', 'tiktok', 'tokopedia', 'shopee', 'lazada',
    'bca', 'bri', 'mandiri', 'bni', 'btn', 'cimbniaga', 'jenius', 'bsi', 'bankbsi', 'danamon', 'permata', 'panin',
    'gojek', 'grab', 'dana', 'ovo', 'linkaja', 'shopeepay', 'gopay', 'paypal', 'netflix', 'spotify', 'disney',
    'microsoft', 'apple', 'icloud', 'yahoo', 'outlook', 'linkedin', 'telegram', 'line', 'sicepat', 'jne', 'jnt',
    'kemenkeu', 'pajak', 'komdigi', 'kominfo', 'polri', 'aduan', 'espot', 'bpjs', 'pln', 'xlaxiata', 'telkomsel', 'indosat'
  ],
  PHISH_WORDS: ['login', 'verify', 'verify-account', 'secure', 'account', 'update', 'confirm', 'signin', 'sign-in', 'wallet', 'restore', 'unlock', 'klaim', 'claim', 'hadiah', 'daftar-hadiah', 'pencairan', 'pencairandana', 'dana-cair', 'resmi', 'rekening', 'verifikasi', 'aktifkan', 'keamanan-akun', 'security', 'support', 'helpdesk', 'recover', 'reset'],

  levenshtein(a, b) {
    if (a === b) return 0;
    const m = a.length, n = b.length;
    if (!m || !n) return Math.max(m, n);
    let prev = Array.from({ length: n + 1 }, (_, i) => i);
    for (let i = 1; i <= m; i++) {
      const cur = [i];
      for (let j = 1; j <= n; j++) {
        cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      }
      prev = cur;
    }
    return prev[n];
  },

  analyze(input) {
    const raw = String(input || '').trim();
    const findings = [];
    let url;
    try {
      url = new URL(/^https?:\/\//i.test(raw) ? raw : 'http://' + raw);
    } catch (_) {
      return { error: 'URL tidak valid. Masukkan alamat lengkap, contoh: https://contoh.com/halaman', score: 0, verdict: 'low', findings: [], analyzed_at: U.now() };
    }
    const host = url.hostname.toLowerCase();
    const scheme = url.protocol.replace(':', '');
    const path = (url.pathname + url.search).toLowerCase();
    const parts = host.split('.');
    const base = parts.length > 2 ? parts.slice(0, -2).concat(parts.at(-1)).join('.') : host;
    const domainRoot = parts.slice(-2).join('.');
    const tld = parts.at(-1);
    const add = (id, title, desc, weight, level) => findings.push({ id, title, desc, weight, level });

    if (scheme !== 'https' && scheme !== 'http') add('scheme', 'Skema tidak standar', `URL memakai skema "${scheme}:" yang tidak biasa (bukan http/https). Skema seperti javascript: atau data: berbahaya.`, 30, 'critical');
    if (scheme === 'http') add('no-https', 'Tidak mengenkripsi (HTTP)', 'Situs tanpa HTTPS. Data yang Anda kirim terlihat pihak lain. CATATAN: HTTPS hanya artinya terenkripsi — BUKAN bukti situs resmi.', 8, 'medium');

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add('ip-host', 'Menggunakan alamat IP langsung', 'Situs sah jarang memakai alamat IP mentah. Pola khas halaman phishing yang baru dibuat.', 22, 'high');
    if (host.startsWith('xn--') || parts.some(p => p.startsWith('xn--'))) add('punycode', 'Domain IDN/punycode', 'Domain memakai encoding xn-- yang bisa menyamarkan karakter (homograph attack), misal memakai huruf Cyrillic yang mirip huruf Latin.', 20, 'high');
    if (raw.includes('@')) add('at-sign', 'Tanda @ di URL', 'Teks sebelum "@" diabaikan browser; taktik untuk menyembunyikan domain sebenarnya.', 18, 'high');
    if (host.length > 30) add('long-host', 'Nama domain sangat panjang', `Domain sepanjang ${host.length} karakter — sering dipakai untuk memenuhi layar dengan merek palsu.`, 8, 'medium');
    if (parts.length - 2 >= 3) add('deep-sub', 'Subdomain sangat dalam', 'Banyak tingkat subdomain; penyusun phishing menaruh merek asli di subdomain palsu, mis. bca.amanklaim.id-contoh.xyz', 10, 'medium');
    if (this.RISK_TLDS.includes(tld)) add('risk-tld', `TLD berisiko tinggi ".${tld}"`, `Domain .${tld} banyak dipakai sementara untuk penipuan karena gratisan/murah dan mudah dibuang.`, 14, 'medium');
    if (this.SHORTENERS.includes(domainRoot)) add('shortener', 'Penyingkat URL', 'Tautan disingkat sehingga tujuan asli tersembunyi. Periksa dulu via penyingkat dengan preview (tambahkan + di akhir bit.ly) atau pindai di sini setelah diungkap.', 12, 'medium');
    if (url.port && !['80', '443', ''].includes(url.port)) add('odd-port', 'Port tidak biasa', `Memakai port ${url.port} alih-alih standar. Kadang dipakai server phishing improvisasi.`, 8, 'medium');
    if (raw.length > 140) add('long-url', 'URL sangat panjang', 'URL panjang berlapis parameter sering menyembunyikan pengalihan (redirect) palsu.', 5, 'low');

    // Typosquatting merek
    const core = parts[0] === 'www' ? parts[1] : parts[0];
    if (core && !this.BRANDS.includes(domainRoot)) {
      let best = null;
      for (const b of this.BRANDS) {
        const d = this.levenshtein(core.replace(/[^a-z0-9]/g, ''), b);
        if (d <= 2 && (!best || d < best.d)) best = { b, d };
      }
      if (best) add('typosquat', `Mengimitasi merek "${best.b}"`, `Domain "${core}" mirip "${best.b}" (jarak penyuntingan ${best.d}). Indikasi kuat situs palsu/typosquatting.`, 26, 'high');
      // Merek di subdomain tapi domain utama berbeda
      for (const b of this.BRANDS) {
        if (parts.length > 3 && parts.slice(0, -2).some(p => p === b) && domainRoot !== b && !domainRoot.endsWith(b + '.go.id')) {
          add('brand-subdomain', `Merek "${b}" di subdomain, bukan domain resmi`, `Merek muncul hanya di subdomain sedangkan domain utama "${domainRoot}" bukan milik merek tersebut. Contoh resmi WhatsApp hanya di whatsapp.com.`, 24, 'high');
          break;
        }
      }
    }
    // Kata kunci phishing
    const hits = this.PHISH_WORDS.filter(w => host.includes(w) || path.includes(w));
    if (hits.length >= 2) add('phish-words', 'Kata kunci phishing berlapis', `URL memuat kata: ${hits.slice(0, 5).join(', ')}. Kombinasi "login/verifikasi/hadiah + nama bank/merek" khas halaman penyedut kredensial.`, 16, 'high');
    else if (hits.length === 1) add('phish-word-1', 'Kata kunci phishing', `URL memuat kata "${hits[0]}". Wajar untuk situs asli, tapi menjadi sinyal bila digabung temuan lain.`, 5, 'low');
    // Ekstensi berbahaya
    if (/\.(exe|apk|scr|bat|cmd|msi|jar|vbs|ps1|dmg|iso)(\?|$)/i.test(url.pathname)) add('file-url', 'URL langsung ke file berisiko', 'Tautan mengarah langsung ke file executable/APK. Jangan unduh dari sumber tidak terverifikasi.', 24, 'high');
    if (path.includes('redirect') || /url=|next=|goto=|r=|out=/.test(url.search)) add('redirect-param', 'Parameter pengalihan', 'URL memuat parameter redirect (url=/next=/goto=). Situs sah kadang memakainya, tetapi juga dipakai untuk menyamarkan tujuan.', 8, 'medium');

    const score = U.clamp(findings.reduce((s, f) => s + f.weight, 0), 0, 100);
    const verdict = score >= 80 ? 'critical' : score >= 55 ? 'high' : score >= 30 ? 'medium' : score >= 12 ? 'low' : 'safe';
    return {
      input: raw, host, domain: domainRoot, scheme, path,
      score, verdict, findings, analyzed_at: U.now()
    };
  }
};

/* ============ KONTROLLER HALAMAN ============ */
window.PageModulesShared = window.PageModulesShared || {};

/* ---------- Analisis Pesan ---------- */
window.PageModulesShared.MessageAnalyzer = function () {
  const el = sel => document.querySelector(sel);
  const MAX = SENTINEL_CONFIG.MESSAGE_MAX_CHARS;
  let lastResult = null;

  function bind() {
    const ta = el('#msg-input'), counter = el('#char-count');
    ta.addEventListener('input', () => {
      counter.textContent = `${ta.value.length} / ${MAX} karakter`;
      if (ta.value.length > MAX) ta.value = ta.value.slice(0, MAX);
    });
    el('#btn-paste').addEventListener('click', async () => {
      try { ta.value = await navigator.clipboard.readText(); ta.dispatchEvent(new Event('input')); }
      catch (_) { SentUI.toast('warn', 'Tidak bisa membaca clipboard', 'Tempel manual dengan Ctrl+V.'); }
    });
    el('#btn-clear').addEventListener('click', () => { ta.value = ''; ta.dispatchEvent(new Event('input')); el('#result-zone').innerHTML = ''; lastResult = null; });
    el('#btn-analyze').addEventListener('click', analyze);
    el('#btn-deep').addEventListener('click', deepAnalyze);
    el('#source-type').addEventListener('change', () => {});
    SentUI.bindTabs();
    loadHistory();
  }

  async function analyze() {
    const text = el('#msg-input').value.trim();
    if (!text) { SentUI.toast('warn', 'Pesan kosong', 'Tempel pesan yang ingin dianalisis.'); return; }
    const btn = el('#btn-analyze');
    btn.disabled = true;
    const zone = el('#result-zone');
    zone.innerHTML = '<div class="loading-block"><div class="spin"></div>Menganalisis pola pesan...</div>';
    await new Promise(r => setTimeout(r, 350)); // UX: animasi analisis
    try {
      const res = MessageEngine.analyze(text);
      lastResult = res;
      render(res, text);
      await persist(res, text);
      if (['high', 'critical'].includes(res.verdict)) {
        await SentinelAlerts.create({
          category: 'Phishing Alert', severity: res.verdict,
          title: `Pesan berisiko ${res.verdict.toUpperCase()} terdeteksi`,
          description: `Skor ${res.score}. ${res.findings[0]?.title || 'Pola mencurigakan'} ditemukan dalam pesan (${el('#source-type').value}).`,
          source: 'Message Intelligence Analyzer',
          recommendation: 'Jangan balas pesan, jangan kirim OTP/data, dan blokir pengirim.'
        });
      }
    } catch (e) { SentUI.toast('err', 'Analisis gagal', e.message); zone.innerHTML = ''; }
    btn.disabled = false;
  }

  function render(res, text) {
    const zone = el('#result-zone');
    const cls = { safe: 'v-safe', low: 'v-low', medium: 'v-medium', high: 'v-high', critical: 'v-critical' }[res.verdict];
    const label = { safe: 'SAFE — Kemungkinan aman', low: 'LOW RISK — Risiko rendah', medium: 'MEDIUM RISK — Perlu kehati-hatian', high: 'HIGH RISK — Kemungkinan besar penipuan', critical: 'CRITICAL — Ancaman serius' }[res.verdict];
    const advise = {
      safe: 'Tidak ditemukan pola berbahaya. Tetap waspada terhadap tautan dan permintaan data.',
      low: 'Beberapa penanda lemah. Tetap jangan bagikan data pribadi bila ragu.',
      medium: 'Indikasi manipulasi terdeteksi. Jangan klik tautan; verifikasi pengirim lewat kanal resmi.',
      high: 'Pola penipuan kuat terdeteksi. JANGAN balas, JANGAN kirim kode/data, blokir & laporkan pengirim.',
      critical: 'Ancaman serius. Jangan penuhi permintaan apa pun. Simpan tangkapan layar sebagai bukti dan laporkan ke polisi/aduankonten.id bila terancam.'
    }[res.verdict];
    zone.innerHTML = `
      <div class="verdict ${cls} fade-in">
        <div class="v-icon">${icon(res.verdict === 'safe' || res.verdict === 'low' ? 'check' : 'warn')}</div>
        <div style="flex:1">
          <h3>${label}</h3>
          <div class="small">Skor risiko: <span class="v-score mono">${res.score}/100</span> · Jenis sumber: ${U.esc(el('#source-type').value)} · ${U.fmtTime ? '' : ''}${new Date(res.analyzed_at).toLocaleTimeString('id-ID')}</div>
          <div class="small mt-1">${advise}</div>
        </div>
      </div>
      <div class="card mb-1"><div class="card-head"><h3>Indikator yang Ditemukan (${res.findings.length})</h3></div>
        ${res.findings.length ? res.findings.sort((a, b) => b.weight - a.weight).map(f => `
          <div class="finding"><span class="f-dot d-${f.level === 'critical' ? 'red' : f.level === 'high' ? 'orange' : f.level === 'medium' ? 'yellow' : 'gray'}"></span>
          <div style="flex:1"><div class="f-title">${U.esc(f.title)}</div><div class="f-desc">${U.esc(f.desc)}</div></div>
          <span class="f-weight">+${f.weight}</span></div>`).join('')
        : '<div class="table-empty">Tidak ada indikator berbahaya ditemukan dalam pesan ini.</div>'}
      </div>
      ${res.urls.length ? `<div class="banner bn-warn"><span data-icon="link"></span><div><b>${res.urls.length} tautan terdeteksi dalam pesan.</b>
        Pindai melalui modul Pemindai Tautan sebelum mengklik: <code style="word-break:break-all">${U.esc(res.urls[0].slice(0, 80))}</code>
        <a href="link-scanner.html?url=${encodeURIComponent(res.urls[0])}" class="btn btn-sm mt-1" style="display:inline-flex">Buka di Pemindai Tautan</a></div></div>` : ''}
      <div id="ai-deep-zone"></div>`;
    hydrateIcons(zone);
  }

  async function deepAnalyze() {
    if (!lastResult) { SentUI.toast('warn', 'Analisis lokal dulu', 'Jalankan analisis standar sebelum analisis mendalam.'); return; }
    const zone = document.getElementById('ai-deep-zone');
    zone.innerHTML = '<div class="loading-block"><div class="spin"></div>SENTINEL AI sedang menelaah pesan...</div>';
    try {
      const ai = await SentinelAI.analyzeMessage(document.getElementById('msg-input').value, lastResult);
      zone.innerHTML = `
        <div class="card mt-2"><div class="card-head"><h3>Telaah SENTINEL AI</h3>${SentinelAI.badge()}</div>
          <p>${U.esc(ai.summary)}</p>
          <div class="grid grid-2">
            <div><b class="small text-green">FAKTA</b><ul class="small">${ai.facts.map(f => `<li>${U.esc(f)}</li>`).join('') || '<li class="text-muted">Tidak ada fakta teknis yang dapat dipastikan.</li>'}</ul></div>
            <div><b class="small text-yellow">INDIKASI</b><ul class="small">${ai.indications.map(f => `<li>${U.esc(f)}</li>`).join('') || '<li class="text-muted">Tidak ada indikasi tambahan.</li>'}</ul></div>
          </div>
          <b class="small">REKOMENDASI</b>
          <ul class="small">${ai.recommendations.map(f => `<li>${U.esc(f)}</li>`).join('')}</ul>
        </div>`;
    } catch (e) {
      zone.innerHTML = `<div class="banner bn-danger"><span data-icon="warn"></span><div>Analisis AI gagal: ${U.esc(e.message)}. Hasil heuristik lokal di atas tetap valid.</div></div>`;
    }
  }

  async function persist(res, text) {
    try {
      await SB.db.insert('message_analyses', {
        source_type: document.getElementById('source-type').value,
        message_excerpt: text.slice(0, 500),
        verdict: res.verdict, risk_score: res.score,
        findings: res.findings, ai_summary: ''
      });
      await SB.db.insert('security_scans', {
        scan_type: 'message', target: text.slice(0, 60), verdict: res.verdict, risk_score: res.score,
        details: { findings: res.findings.length, urls: res.urls.length }
      });
    } catch (e) { SentUI.toast('warn', 'Gagal menyimpan ke database', e.message); }
  }

  async function loadHistory() {
    const tb = document.querySelector('#history-table tbody');
    try {
      const rows = await SB.db.list('message_analyses', { limit: 20 });
      if (!rows.length) { tb.innerHTML = `<tr><td colspan="4">${SentUI.emptyRow('Belum ada riwayat analisis pesan.')}</td></tr>`; return; }
      tb.innerHTML = rows.map(r => `
        <tr><td class="td-muted">${U.fmtDate(r.created_at)}</td><td>${U.esc(r.source_type)}</td>
        <td>${U.esc((r.message_excerpt || '').slice(0, 40))}…</td>
        <td>${SentUI.riskBadge(r.verdict)} <span class="mono small text-muted">${r.risk_score}</span></td></tr>`).join('');
    } catch (e) { tb.innerHTML = `<tr><td colspan="4">${U.esc(e.message)}</td></tr>`; }
  }

  return { init: bind };
}();

/* ---------- Pemindai Tautan ---------- */
window.PageModulesShared.LinkScanner = function () {
  const el = sel => document.querySelector(sel);
  let lastResult = null;

  function bind() {
    el('#btn-scan').addEventListener('click', scan);
    el('#url-input').addEventListener('keydown', e => { if (e.key === 'Enter') scan(); });
    const prefill = new URLSearchParams(location.search).get('url');
    if (prefill) { el('#url-input').value = prefill; scan(); }
    el('#btn-deep').addEventListener('click', deepScan);
    loadHistory();
  }

  async function scan() {
    const url = el('#url-input').value.trim();
    if (!url) { SentUI.toast('warn', 'URL kosong', 'Masukkan tautan yang ingin diperiksa.'); return; }
    const btn = el('#btn-scan'); btn.disabled = true;
    const zone = el('#result-zone');
    zone.innerHTML = '<div class="loading-block"><div class="spin"></div>Membedah struktur tautan...</div>';
    await new Promise(r => setTimeout(r, 300));
    try {
      const res = LinkEngine.analyze(url);
      lastResult = res;
      if (res.error) {
        zone.innerHTML = `<div class="banner bn-danger"><span data-icon="warn"></span><div>${U.esc(res.error)}</div></div>`;
        btn.disabled = false; return;
      }
      render(res);
      await persist(res);
      if (['high', 'critical'].includes(res.verdict)) {
        await SentinelAlerts.create({
          category: 'Phishing Alert', severity: res.verdict === 'critical' ? 'critical' : 'high',
          title: `Tautan berisiko ${res.verdict.toUpperCase()} diperiksa`,
          description: `Domain ${res.host} — skor ${res.score}. ${res.findings[0]?.title || ''}`,
          source: 'Link & Website Security Scanner',
          recommendation: 'Jangan login atau memasukkan data di situs tersebut.'
        });
      }
    } catch (e) { SentUI.toast('err', 'Gagal', e.message); zone.innerHTML = ''; }
    btn.disabled = false;
  }

  function render(res) {
    const cls = { safe: 'v-safe', low: 'v-low', medium: 'v-medium', high: 'v-high', critical: 'v-critical' }[res.verdict];
    const label = { safe: 'SAFE — Tidak ada indikasi berbahaya', low: 'LOW RISK — Risiko rendah', medium: 'MEDIUM RISK — Hati-hati', high: 'HIGH RISK — Kemungkinan phishing', critical: 'CRITICAL — Sangat berbahaya' }[res.verdict];
    const advise = {
      safe: 'Tidak ada temuan struktural berbahaya. Ini bukan jaminan 100% — tetap cek reputasi situs.',
      low: 'Tidak ada red flag besar. Tetap hindari memasukkan data sensitif bila Anda tidak mengenali situsnya.',
      medium: 'Beberapa sinyal mencurigakan. Jangan login/membayar di situs ini sebelum memverifikasi ke sumber resmi.',
      high: 'Indikasi kuat phishing/situs palsu. JANGAN buka, JANGAN login, laporkan ke pengirim sebagai penipuan.',
      critical: 'Pola phishing ekstrem. Blokir situs ini dan laporkan ke penyedia browser Anda.'
    }[res.verdict];
    el('#result-zone').innerHTML = `
      <div class="verdict ${cls} fade-in">
        <div class="v-icon">${icon(res.verdict === 'safe' || res.verdict === 'low' ? 'check' : 'warn')}</div>
        <div style="flex:1">
          <h3>${label}</h3>
          <div class="small">Skor: <span class="v-score mono">${res.score}/100</span></div>
          <div class="small mt-1">${advise}</div>
        </div>
      </div>
      <div class="grid grid-2 mb-1">
        <div class="card"><div class="card-head"><h3>Anatomi URL</h3></div>
          <dl class="kv">
            <dt>Skema</dt><dd>${U.esc(res.scheme)}</dd>
            <dt>Host</dt><dd>${U.esc(res.host)}</dd>
            <dt>Domain utama</dt><dd>${U.esc(res.domain)}</dd>
            <dt>Path</dt><dd>${U.esc(res.path || '/')}</dd>
          </dl>
        </div>
        <div class="card"><div class="card-head"><h3>Temuan (${res.findings.length})</h3></div>
          ${res.findings.length ? res.findings.sort((a, b) => b.weight - a.weight).map(f => `
            <div class="finding"><span class="f-dot d-${f.level === 'critical' ? 'red' : f.level === 'high' ? 'orange' : f.level === 'medium' ? 'yellow' : 'gray'}"></span>
            <div style="flex:1"><div class="f-title">${U.esc(f.title)}</div><div class="f-desc">${U.esc(f.desc)}</div></div>
            <span class="f-weight">+${f.weight}</span></div>`).join('')
          : '<div class="table-empty">Tidak ada temuan struktural.</div>'}
        </div>
      </div>
      <div class="banner bn-info"><span data-icon="info"></span><div><b>Mengapa HTTPS bukan jaminan aman?</b>
        Sertifikat TLS hanya memastikan data terenkripsi — siapa pun bisa memasang HTTPS di situs penipuan. Selalu periksa domain utama (bagian sebelum slash pertama) dan reputasi situs.</div></div>
      <div id="ai-deep-zone"></div>`;
    hydrateIcons(el('#result-zone'));
  }

  async function deepScan() {
    if (!lastResult) { SentUI.toast('warn', 'Pindai dulu', 'Jalankan pemindaian standar terlebih dahulu.'); return; }
    const zone = document.getElementById('ai-deep-zone');
    zone.innerHTML = '<div class="loading-block"><div class="spin"></div>SENTINEL AI & layanan reputasi sedang menelaah...</div>';
    try {
      const ai = await SentinelAI.analyzeLink(lastResult.input, lastResult);
      zone.innerHTML = `
        <div class="card mt-2"><div class="card-head"><h3>Telaah SENTINEL AI</h3>${SentinelAI.badge()}</div>
          <p>${U.esc(ai.summary)}</p>
          <div class="grid grid-2">
            <div><b class="small text-green">FAKTA</b><ul class="small">${ai.facts.map(f => `<li>${U.esc(f)}</li>`).join('')}</ul></div>
            <div><b class="small text-yellow">INDIKASI</b><ul class="small">${ai.indications.map(f => `<li>${U.esc(f)}</li>`).join('')}</ul></div>
          </div>
          <b class="small">REKOMENDASI</b><ul class="small">${ai.recommendations.map(f => `<li>${U.esc(f)}</li>`).join('')}</ul>
        </div>`;
    } catch (e) {
      zone.innerHTML = `<div class="banner bn-danger"><span data-icon="warn"></span><div>Analisis AI gagal: ${U.esc(e.message)}. Temuan lokal tetap berlaku.</div></div>`;
    }
  }

  async function persist(res) {
    try {
      await SB.db.insert('link_analyses', {
        url: res.input.slice(0, 500), domain: res.domain, verdict: res.verdict,
        risk_score: res.score, findings: res.findings, safe_browsing: 'not_checked'
      });
      await SB.db.insert('security_scans', {
        scan_type: 'link', target: res.host, verdict: res.verdict, risk_score: res.score,
        details: { findings: res.findings.length }
      });
    } catch (e) { SentUI.toast('warn', 'Gagal menyimpan', e.message); }
  }

  async function loadHistory() {
    const tb = document.querySelector('#history-table tbody');
    try {
      const rows = await SB.db.list('link_analyses', { limit: 20 });
      if (!rows.length) { tb.innerHTML = `<tr><td colspan="4">${SentUI.emptyRow('Belum ada riwayat pemindaian tautan.')}</td></tr>`; return; }
      tb.innerHTML = rows.map(r => `
        <tr><td class="td-muted">${U.fmtDate(r.created_at)}</td><td class="mono small">${U.esc((r.url || '').slice(0, 44))}</td>
        <td>${U.esc(r.domain || '-')}</td><td>${SentUI.riskBadge(r.verdict)} <span class="mono small text-muted">${r.risk_score}</span></td></tr>`).join('');
    } catch (e) { tb.innerHTML = `<tr><td colspan="4">${U.esc(e.message)}</td></tr>`; }
  }

  return { init: bind };
}();

/* ---------- Registrasi modul halaman (dipilih app.js via data-page) ---------- */
window.PageModules = window.PageModules || {};
window.PageModules['message-analyzer'] = window.PageModulesShared.MessageAnalyzer;
window.PageModules['link-scanner'] = window.PageModulesShared.LinkScanner;
