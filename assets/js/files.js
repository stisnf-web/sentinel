/* ============================================================
   SENTINEL — files.js (File Security Analyzer)
   ------------------------------------------------------------
   Analisis file LOKAL di browser:
   - SHA-256 hash (crypto.subtle)
   - Deteksi tipe asli via magic bytes (bukan hanya ekstensi)
   - Pemeriksaan struktur: makro Office (vbaProject.bin),
     JavaScript/OpenAction/Launch di PDF, manifest APK
   - Estimasi entropi (konten terkompresi/terenkripsi)
   - Reputasi hash via VirusTotal (hanya HASH yang dikirim,
     lewat Supabase Edge Function; unggah sampel hanya bila
     pengguna memberi persetujuan eksplisit)
   File TIDAK dieksekusi. File pribadi TIDAK diunggah tanpa izin.
   ============================================================ */

'use strict';

window.PageModulesShared = window.PageModulesShared || {};
window.PageModulesShared.FileAnalyzer = function () {
  const el = sel => document.querySelector(sel);
  const MAX_MB = SENTINEL_CONFIG.MAX_FILE_SIZE_MB;
  let current = null; // { file, sha256, meta, findings, verdict, riskScore }

  const MAGIC = [
    { sig: [0x50, 0x4B, 0x03, 0x04], name: 'ZIP (DOCX/XLSX/PPTX/APK/JAR/ZIP)' },
    { sig: [0x50, 0x4B, 0x05, 0x06], name: 'ZIP kosong' },
    { sig: [0x25, 0x50, 0x44, 0x46], name: 'PDF', label: '%PDF' },
    { sig: [0x52, 0x61, 0x72, 0x21], name: 'RAR' },
    { sig: [0x37, 0x7A, 0xBC, 0xAF], name: '7-Zip' },
    { sig: [0x89, 0x50, 0x4E, 0x47], name: 'PNG' },
    { sig: [0xFF, 0xD8, 0xFF], name: 'JPEG' },
    { sig: [0x47, 0x49, 0x46, 0x38], name: 'GIF' },
    { sig: [0x1F, 0x8B], name: 'GZIP' },
    { sig: [0x4D, 0x5A], name: 'EXE Windows (MZ)', highRisk: true },
    { sig: [0x7F, 0x45, 0x4C, 0x46], name: 'ELF (Linux executable)', highRisk: true },
    { sig: [0x00, 0x00, 0x01, 0x00], name: 'ICO' },
    { sig: [0x42, 0x4D], name: 'BMP' },
    { sig: [0x49, 0x44, 0x33], name: 'MP3 (ID3)' },
    { sig: [0x1A, 0x45, 0xDF, 0xA3], name: 'MKV/WEBM' }
  ];

  const DANGEROUS_EXT = ['exe', 'scr', 'bat', 'cmd', 'com', 'pif', 'vbs', 'js', 'jse', 'wsf', 'wsh', 'ps1', 'msi', 'hta', 'jar', 'apk', 'lnk', 'iso', 'img', 'dmg', 'reg'];

  function magicMatch(bytes) {
    for (const m of MAGIC) {
      if (m.sig.every((b, i) => bytes[i] === b)) return m;
    }
    return null;
  }

  async function sha256(buf) {
    const digest = await crypto.subtle.digest('SHA-256', buf);
    return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
  }

  function entropy(bytes) {
    const sample = bytes.slice(0, 65536);
    const freq = new Array(256).fill(0);
    for (let i = 0; i < sample.length; i++) freq[sample[i]]++;
    let H = 0;
    for (const f of freq) { if (f) { const p = f / sample.length; H -= p * Math.log2(p); } }
    return H;
  }

  function bytesToAscii(bytes, max) {
    let s = '';
    const arr = bytes.slice(0, max);
    for (let i = 0; i < arr.length; i++) {
      const c = arr[i];
      s += (c >= 32 && c <= 126) ? String.fromCharCode(c) : ' ';
    }
    return s;
  }

  async function analyzeStructure(file, buf) {
    const findings = [];
    const add = (title, desc, weight, level) => findings.push({ title, desc, weight, level });
    const bytes = new Uint8Array(buf);
    const magic = magicMatch(bytes);
    const ext = file.name.split('.').pop().toLowerCase();
    const ascii = bytesToAscii(bytes, Math.min(bytes.length, 3 * 1024 * 1024)); // scan hingga 3MB

    // Ketidakcocokan ekstensi vs isi
    if (magic) {
      if (magic.name.includes('EXE') || magic.name.includes('ELF')) add('File executable', `Tipe asli: ${magic.name}. File executable TIDAK dianalisis lebih dalam dan TIDAK dijalankan. Hash hanya cocok dibandingkan dengan reputasi (VirusTotal).`, 30, 'high');
      if (['docx', 'xlsx', 'pptx', 'apk', 'jar', 'zip'].includes(ext) && !magic.name.includes('ZIP')) add('Ekstensi tidak cocok dengan isi', `Ekstensi .${ext} tetapi signature asli ${magic.name}. Umum dipakai untuk menyamarkan payload.`, 26, 'critical');
      if (ext === 'pdf' && magic.label !== '%PDF') add('Ekstensi PDF palsu', 'File tidak diawali %PDF.', 20, 'high');
    } else {
      add('Tidak ada signature dikenal', 'File bukan format populer yang dikenali; tidak berarti berbahaya, tetapi kehati-hatian tetap diperlukan.', 4, 'low');
    }

    // ZIP-based structure (docx/xlsx/apk/jar/zip)
    if (magic && magic.name.includes('ZIP')) {
      if (ext === 'docx' || ext === 'xlsx' || ext === 'pptx') {
        if (ascii.includes('vbaProject')) add('Makro VBA terdeteksi', 'Dokumen Office berisi proyek VBA (vbaProject.bin) — vektor malware klasik. Jangan aktifkan makro kecuali 100% yakin sumbernya.', 30, 'critical');
        if (ascii.includes('externalLink')) add('Tautan eksternal Office', 'Dokumen memuat referensi file eksternal; bisa dipakai menyedot data atau memuat payload.', 8, 'medium');
        if (ascii.includes('OLEObject')) add('OLE Object tertanam', 'Objek OLE tertanam dapat mengeksekusi program eksternal.', 12, 'medium');
      }
      if (ext === 'apk') {
        if (!ascii.includes('AndroidManifest')) add('Struktur APK janggal', 'AndroidManifest.xml tidak ditemukan pada 3MB pertama — APK bisa rusak/dipangkas atau bukan APK sah.', 12, 'medium');
        if (ascii.includes('classes.dex')) add('APK dengan DEX', 'Kode Java/Android terdeteksi (wajar untuk APK). Periksa reputasi hash & pengembang.', 4, 'low');
        if (ascii.includes('.dex') && (ascii.includes('refs.smali'))) add('Indikasi APK direpack', 'Artefak reverse-engineering (smali) bisa berarti APK dimodifikasi ulang.', 14, 'medium');
      }
      if (/\.(exe|scr|vbs|js|bat|cmd|ps1|hta|jar)\b/i.test(ascii)) add('Terdapat nama file executable dalam arsip', 'Arsip memuat file dengan ekstensi berbahaya. Jangan ekstrak kecuali terverifikasi.', 16, 'high');
      if (ascii.includes('AutoOpen') || ascii.includes('DocumentOpen')) add('Makro Auto-Open', 'Skrip otomatis jalan saat dokumen dibuka (AutoOpen/DocumentOpen).', 22, 'high');
    }

    // PDF structure
    if (magic && magic.label === '%PDF') {
      if (ascii.includes('/JavaScript') || ascii.includes('/JS ')) add('JavaScript tertanam di PDF', 'PDF memuat JavaScript — dipakai malware PDF untuk exploit/redirect.', 35, 'critical');
      if (ascii.includes('/OpenAction') || ascii.includes('/AA ')) add('Aksi otomatis PDF', 'PDF menjalankan aksi saat dibuka (OpenAction/AA).', 22, 'high');
      if (ascii.includes('/Launch')) add('Perintah Launch di PDF', 'PDF dapat meluncurkan aplikasi eksternal di komputer Anda.', 26, 'critical');
      if (ascii.includes('/EmbeddedFile')) add('Lampiran tertanam', 'PDF membawa file tertanam (EmbeddedFile).', 12, 'medium');
    }

    // Entropi
    const ent = entropy(bytes);
    if (ent > 7.9 && bytes.length > 4096) add('Entropi sangat tinggi', `≈${ent.toFixed(2)} bit/byte — isi terkompresi kuat/terenkripsi/packed. Wajar untuk arsip/gambar; mencurigakan untuk "dokumen" biasa.`, 10, 'medium');
    return { findings, magic: magic?.name || 'tidak dikenali', entropy: ent };
  }

  async function startAnalyze(file) {
    const zone = el('#file-progress');
    if (file.size > MAX_MB * 1024 * 1024) { SentUI.toast('err', 'File terlalu besar', `Maksimal ${MAX_MB} MB. Ini pembatasan keamanan standar.`); return; }
    const safeName = U.sanitizeText(file.name, 160);
    zone.innerHTML = '<div class="loading-block"><div class="spin"></div>Membaca & menghitung hash (lokal)...</div>';
    try {
      const buf = await file.arrayBuffer();
      const hash = await sha256(buf);
      const structure = await analyzeStructure(file, buf);
      const ext = (file.name.split('.').pop() || '').toLowerCase();
      let score = U.clamp(structure.findings.reduce((s, f) => s + f.weight, 0), 0, 70);
      if (DANGEROUS_EXT.includes(ext)) { score += 20; structure.findings.unshift({ title: 'Ekstensi berisiko tinggi', desc: `.${ext} adalah format yang kerap dipakai malware. Pastikan sumbernya terpercaya.`, weight: 20, level: 'high' }); }
      score = U.clamp(score, 0, 100);
      const verdict = score >= 75 ? 'critical' : score >= 50 ? 'high' : score >= 25 ? 'medium' : score >= 10 ? 'low' : 'safe';
      current = {
        file, sha256: hash,
        meta: { name: safeName, ext, size: file.size, mime: file.type || 'tidak diketahui', lastModified: new Date(file.lastModified).toISOString() },
        findings: structure.findings, magic: structure.magic, entropy: structure.entropy,
        riskScore: score, verdict, analyzed_at: U.now(), vt: null
      };
      render();
      // Log scan (tanpa menyimpan isi file)
      await SB.db.insert('security_scans', { scan_type: 'file', target: safeName, verdict, risk_score: score, details: { magic: structure.magic, hash: hash.slice(0, 16) + '…' } });
      if (['high', 'critical'].includes(verdict)) {
        await SentinelAlerts.create({ category: 'Device Security Warning', severity: verdict === 'critical' ? 'critical' : 'high', title: `File berisiko: ${safeName}`, description: `Skor ${score}/100 — ${structure.findings[0]?.title || 'indikasi berbahaya'}.`, source: 'File Security Analyzer', recommendation: 'Jangan buka file; periksa hash di VirusTotal dan hapus bila tak dikenal.' });
      }
      await persist();
      loadHistory();
    } catch (e) {
      SentUI.toast('err', 'Analisis gagal', e.message);
      zone.innerHTML = '';
    }
  }

  function render() {
    const c = current;
    const cls = { safe: 'v-safe', low: 'v-low', medium: 'v-medium', high: 'v-high', critical: 'v-critical' }[c.verdict];
    const label = { safe: 'SAFE — Tidak ada indikasi berbahaya', low: 'LOW RISK — Perlu kehati-hatian', medium: 'MEDIUM RISK — Ada indikasi mencurigakan', high: 'HIGH RISK — Indikasi kuat berbahaya', critical: 'CRITICAL — Pola malware terdeteksi' }[c.verdict];
    el('#file-progress').innerHTML = `
      <div class="verdict ${cls} fade-in"><div class="v-icon">${icon(c.verdict === 'safe' || c.verdict === 'low' ? 'check' : 'warn')}</div>
        <div style="flex:1"><h3>${label}</h3><div class="small">Skor <span class="v-score mono">${c.riskScore}/100</span> · Tipe asli: ${U.esc(c.magic)} · Entropi ≈ ${c.entropy.toFixed(2)} bit/byte</div></div></div>
      <div class="grid grid-2 mb-1">
        <div class="card"><div class="card-head"><h3>Metadata</h3></div>
          <dl class="kv">
            <dt>Nama file</dt><dd>${U.esc(c.meta.name)}</dd>
            <dt>Ekstensi</dt><dd>${U.esc(c.meta.ext || '-')}</dd>
            <dt>Ukuran</dt><dd>${(c.meta.size / 1024).toFixed(1)} KB</dd>
            <dt>MIME</dt><dd>${U.esc(c.meta.mime)}</dd>
            <dt>Terakhir diubah</dt><dd>${U.fmtDate(c.meta.lastModified)}</dd>
          </dl>
          <div class="card-sub mt-2">SHA-256 (lokal, file tidak diunggah):</div>
          <div class="hash-box mt-1" id="sha-box">${c.sha256}</div>
          <button class="btn btn-sm mt-1" id="btn-copy-hash"><span data-icon="copy"></span> Salin Hash</button>
        </div>
        <div class="card"><div class="card-head"><h3>Temuan Struktur (${c.findings.length})</h3></div>
          ${c.findings.length ? c.findings.map(f => `
            <div class="finding"><span class="f-dot d-${f.level === 'critical' ? 'red' : f.level === 'high' ? 'orange' : f.level === 'medium' ? 'yellow' : 'gray'}"></span>
            <div style="flex:1"><div class="f-title">${U.esc(f.title)}</div><div class="f-desc">${U.esc(f.desc)}</div></div>
            <span class="f-weight">+${f.weight}</span></div>`).join('')
          : '<div class="table-empty">Tidak ada temuan struktural berbahaya.</div>'}
        </div>
      </div>
      <div class="card mb-1"><div class="card-head"><h3>Reputasi Hash (VirusTotal)</h3>
        <div class="row">
          <label class="check-row" style="padding:4px 8px"><input type="checkbox" id="vt-consent"><span class="tiny">Setuju unggah sampel bila hash tidak dikenal (maks ${MAX_MB} MB)</span></label>
          <button class="btn btn-sm btn-primary" id="btn-vt"><span data-icon="database"></span> Cek Reputasi</button>
        </div></div>
        <div id="vt-result" class="small text-muted">Hanya <b>SHA-256 hash</b> yang dikirim ke layanan reputasi lewat Supabase Edge Function — isi file tidak ikut kecuali Anda centang izin unggah dan hash-nya belum dikenal.</div>
      </div>
      <div class="banner bn-info"><span data-icon="info"></span><div><b>Keamanan proses:</b> file dianalisis <b>sepenuhnya lokal di browser</b> — tidak dieksekusi, tidak diunggah ke server SENTINEL, tidak dibagikan ke pihak ketiga tanpa persetujuan eksplisit Anda. Hasil disimpan hanya sebagai metadata + hash.</div></div>`;
    el('#btn-copy-hash').addEventListener('click', () => { navigator.clipboard.writeText(c.sha256).then(() => SentUI.toast('ok', 'Hash disalin')); });
    el('#btn-vt').addEventListener('click', vtCheck);
  }

  async function vtCheck() {
    const c = current;
    if (!c) return;
    const out = el('#vt-result');
    if (SB.isDemo) {
      out.innerHTML = `<div class="banner bn-info"><span data-icon="info"></span><div>Integrasi VirusTotal aktif melalui Supabase Edge Function dengan <code>VT_API_KEY</code> di Secrets (lihat README). Dalam mode demo ini tidak dijalankan agar tidak ada file/hash yang dikirim tanpa konfigurasi aman.</div></div>`;
      return;
    }
    out.innerHTML = '<div class="loading-block"><div class="spin"></div>Menghubungi layanan reputasi...</div>';
    try {
      const consent = el('#vt-consent').checked;
      const res = await SentinelAI._call('analyze-file', { sha256: c.sha256, meta: c.meta, consent_upload: consent, file_b64: consent ? await fileToB64(c.file) : null });
      c.vt = res;
      out.innerHTML = res.found
        ? `<div class="verdict ${res.malicious > 0 ? 'v-high' : 'v-safe'}"><div class="v-icon">${icon(res.malicious > 0 ? 'warn' : 'check')}</div>
           <div style="flex:1"><h3>${res.malicious}/${res.total} engine menandai berbahaya</h3>
           <div class="small">${res.malicious > 0 ? 'File dikenal berbahaya — HAPUS dan jangan dibuka. Lindungi perangkat lain dari file ini.' : 'Tidak ada engine yang menandai hash ini berbahaya (bukan jaminan 100% untuk file baru).'}</div>
           <a class="btn btn-sm mt-1" href="${U.esc(res.permalink)}" target="_blank" rel="noopener noreferrer">Laporan lengkap ↗</a></div></div>`
        : `<div class="banner bn-warn"><span data-icon="warn"></span><div><b>Hash belum dikenal VirusTotal.</b> ${res.consent_used ? 'Sampel telah diunggah dengan persetujuan Anda — periksa laporan beberapa menit lagi.' : 'Centang izin unggah sampel bila Anda ingin berkontribusi pada analisis (file akan dikirim ke VirusTotal).'}</div></div>`;
      await persist();
    } catch (e) { out.innerHTML = `<div class="banner bn-danger"><span data-icon="warn"></span><div>${U.esc(e.message)}</div></div>`; }
  }

  function fileToB64(file) {
    return new Promise((res, rej) => {
      const r = new FileReader();
      r.onload = () => res(String(r.result).split(',')[1]);
      r.onerror = rej; r.readAsDataURL(file);
    });
  }

  async function persist() {
    if (!current) return;
    const c = current;
    try {
      await SB.db.insert('file_analyses', {
        file_name: c.meta.name, file_ext: c.meta.ext, file_size: c.meta.size,
        mime_type: c.meta.mime, sha256: c.sha256, verdict: c.verdict, risk_score: c.riskScore,
        findings: c.findings, vt_report: c.vt
      });
    } catch (e) { SentUI.toast('warn', 'Gagal menyimpan metadata', e.message); }
  }

  async function loadHistory() {
    const tb = document.querySelector('#fa-history tbody');
    try {
      const rows = await SB.db.list('file_analyses', { limit: 20 });
      tb.innerHTML = rows.length ? rows.map(r => `
        <tr><td class="td-muted">${U.fmtDate(r.created_at)}</td><td class="td-strong">${U.esc(r.file_name)}</td>
        <td>${((r.file_size || 0) / 1024).toFixed(0)} KB</td><td class="mono tiny">${U.esc((r.sha256 || '').slice(0, 16))}…</td>
        <td>${SentUI.riskBadge(r.verdict)} <span class="mono small">${r.risk_score}</span></td></tr>`).join('')
        : `<tr><td colspan="5">${SentUI.emptyRow('Belum ada riwayat analisis file.')}</td></tr>`;
    } catch (e) { tb.innerHTML = `<tr><td colspan="5">${U.esc(e.message)}</td></tr>`; }
  }

  return {
    init() {
      SentUI.bindTabs();
      const dz = el('#dropzone'), input = el('#file-input');
      dz.addEventListener('click', () => input.click());
      input.addEventListener('change', () => { if (input.files[0]) startAnalyze(input.files[0]); });
      ['dragover', 'dragenter'].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.add('drag'); }));
      ['dragleave', 'drop'].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.remove('drag'); }));
      dz.addEventListener('drop', e => { const f = e.dataTransfer.files[0]; if (f) startAnalyze(f); });
      loadHistory();
    }
  };
}();

/* ---------- Registrasi modul halaman (dipilih app.js via data-page) ---------- */
window.PageModules = window.PageModules || {};
window.PageModules['file-analyzer'] = window.PageModulesShared.FileAnalyzer;
