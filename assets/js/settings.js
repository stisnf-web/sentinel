/* ============================================================
   SENTINEL SECURITY INTELLIGENCE — settings.js
   ------------------------------------------------------------
   Modul Pengaturan (settings.html). Lima tab:
     1. Identitas & Logo     — nama aplikasi, organisasi, tagline,
                               logo kustom (auto-resize 256px),
                               sinkronisasi identitas organisasi.
     2. Koneksi Supabase     — URL + anon key via UI (tanpa edit
                               kode), uji koneksi berdiagnosis,
                               salin skema SQL, putuskan koneksi.
     3. Tampilan & Warna     — mode gelap/terang, 5 preset aksen,
                               warna aksen kustom.
     4. Hak Akses & Peran    — matriks izin per role, kelola
                               pengguna (SUPER ADMIN ubah role).
     5. Data & Notifikasi    — preferensi personal, backup/impor
                               JSON, reset tampilan/demo.

   KEAMANAN:
   - Hanya ANON KEY yang boleh diisi di sini; service_role key
     TIDAK PERNAH ditempatkan di frontend.
   - Hak akses pengguna tetap dipaksa oleh RLS di server; UI di
     halaman ini hanya mencerminkan kebijakan tersebut.
   ============================================================ */

'use strict';

window.PageModules = window.PageModules || {};
window.PageModules['settings'] = function () {
  const el = sel => document.querySelector(sel);
  const ALL_ROLES = ['super_admin', 'admin', 'security_analyst', 'user'];

  /* ==================== TAB 1 — IDENTITAS & LOGO ==================== */
  let brandingDraft = Branding.load();
  let pendingLogo; // undefined = tidak diubah, '' = hapus, 'data:...' = baru

  function renderLogoPreview() {
    const box = el('#logo-preview');
    const logo = pendingLogo !== undefined ? pendingLogo : brandingDraft.logo;
    if (logo) {
      box.classList.remove('default');
      box.innerHTML = `<img src="${logo}" alt="Pratinjau logo">`;
    } else {
      box.classList.add('default');
      box.innerHTML = icon('shield');
    }
    renderBrandPreview();
  }

  function renderBrandPreview() {
    const b = {
      logo: pendingLogo !== undefined ? pendingLogo : brandingDraft.logo,
      app_name: el('#brand-app-name').value,
      app_short: el('#brand-short').value,
      org: el('#brand-org').value,
      tagline: el('#brand-tagline').value
    };
    el('#bp-logo').src = b.logo || 'assets/images/logo.svg';
    el('#bp-name').textContent = (b.app_short || 'SENTINEL').toUpperCase();
    el('#bp-sub').textContent = b.org || b.tagline || 'SECURITY INTELLIGENCE';
    el('#bp-tagline').textContent = b.tagline || 'Pratinjau tampilan identitas aplikasi Anda.';
  }

  function readLogoFile(file) {
    return new Promise((resolve, reject) => {
      const okTypes = ['image/png', 'image/jpeg', 'image/webp', 'image/svg+xml'];
      if (!file) return reject(new Error('Tidak ada file yang dipilih.'));
      if (!okTypes.includes(file.type)) return reject(new Error('Format harus PNG, JPG, WebP, atau SVG.'));
      if (file.size > 3 * 1024 * 1024) return reject(new Error('Ukuran file maksimal 3 MB.'));
      const reader = new FileReader();
      reader.onerror = () => reject(new Error('Gagal membaca file.'));
      reader.onload = () => {
        const dataUrl = String(reader.result || '');
        if (file.type === 'image/svg+xml') {
          if (dataUrl.length > (SENTINEL_CONFIG.MAX_LOGO_KB || 300) * 1024) {
            return reject(new Error('SVG terlalu besar setelah di-encode (maks ' + (SENTINEL_CONFIG.MAX_LOGO_KB || 300) + ' KB).'));
          }
          return resolve(dataUrl); // SVG dipakai apa adanya (vektor)
        }
        const img = new Image();
        img.onerror = () => reject(new Error('Gambar tidak dapat dibaca.'));
        img.onload = () => {
          const MAX = 256; // disimpan kecil agar hemat localStorage
          const scale = Math.min(1, MAX / Math.max(img.width, img.height));
          const w = Math.max(1, Math.round(img.width * scale));
          const h = Math.max(1, Math.round(img.height * scale));
          const canvas = document.createElement('canvas');
          canvas.width = w; canvas.height = h;
          const ctx = canvas.getContext('2d');
          ctx.imageSmoothingQuality = 'high';
          ctx.drawImage(img, 0, 0, w, h);
          resolve(canvas.toDataURL('image/png'));
        };
        img.src = dataUrl;
      };
      reader.readAsDataURL(file);
    });
  }

  function bindBranding() {
    el('#brand-app-name').value = brandingDraft.app_name || '';
    el('#brand-short').value = brandingDraft.app_short || '';
    el('#brand-org').value = brandingDraft.org || '';
    el('#brand-tagline').value = brandingDraft.tagline || '';
    renderLogoPreview();

    ['#brand-app-name', '#brand-short', '#brand-org', '#brand-tagline'].forEach(sel =>
      el(sel).addEventListener('input', renderBrandPreview));

    const drop = el('#logo-drop'), input = el('#logo-file-input');
    drop.addEventListener('click', () => input.click());
    drop.addEventListener('dragover', e => { e.preventDefault(); drop.classList.add('drag'); });
    drop.addEventListener('dragleave', () => drop.classList.remove('drag'));
    drop.addEventListener('drop', async e => {
      e.preventDefault(); drop.classList.remove('drag');
      const f = e.dataTransfer?.files?.[0];
      try { pendingLogo = await readLogoFile(f); renderLogoPreview(); SentUI.toast('ok', 'Logo siap disimpan', 'Klik "Simpan Identitas" untuk menerapkan.'); }
      catch (err) { SentUI.toast('err', 'Logo ditolak', err.message); }
    });
    input.addEventListener('change', async () => {
      const f = input.files?.[0];
      try { pendingLogo = await readLogoFile(f); renderLogoPreview(); SentUI.toast('ok', 'Logo siap disimpan', 'Klik "Simpan Identitas" untuk menerapkan.'); }
      catch (err) { SentUI.toast('err', 'Logo ditolak', err.message); }
      finally { input.value = ''; }
    });
    el('#btn-logo-remove').addEventListener('click', () => {
      pendingLogo = ''; renderLogoPreview();
      SentUI.toast('info', 'Logo akan dikembalikan ke bawaan setelah disimpan');
    });

    el('#btn-brand-save').addEventListener('click', () => saveBranding(false));
    const syncBtn = el('#btn-brand-sync');
    if (syncBtn) syncBtn.addEventListener('click', () => saveBranding(true));
  }

  async function saveBranding(syncToOrg) {
    try {
      const draft = {
        logo: pendingLogo !== undefined ? pendingLogo : brandingDraft.logo,
        app_name: el('#brand-app-name').value,
        app_short: el('#brand-short').value,
        org: el('#brand-org').value,
        tagline: el('#brand-tagline').value
      };
      const saved = Branding.save(draft);
      brandingDraft = saved; pendingLogo = undefined;
      renderLogoPreview();
      if (syncToOrg) {
        await SB.appSettings.set({ branding: saved });
        SentUI.toast('ok', 'Identitas disinkronkan', 'Seluruh pengguna akan melihat identitas baru saat memuat ulang.');
      } else {
        SentUI.toast('ok', 'Identitas tersimpan', 'Diterapkan di perangkat ini.');
      }
    } catch (e) { SentUI.toast('err', 'Gagal menyimpan', e.message); }
  }

  function renderBrandingSyncArea() {
    const area = el('#brand-sync-area');
    if (SB.isDemo) {
      area.innerHTML = `<div class="banner bn-info" style="margin:0"><span data-icon="info"></span><div>
        <b>Mode demo:</b> identitas disimpan di browser ini saja. Untuk menerapkan satu identitas ke semua
        pengguna, hubungkan Supabase (tab Koneksi) lalu masuk sebagai ADMIN/SUPER ADMIN — tombol
        <b>Sinkronkan</b> akan muncul di sini.</div></div>`;
      hydrateIcons(area);
      return;
    }
    const role = SB.auth.getRole();
    if (['admin', 'super_admin'].includes(role)) {
      area.innerHTML = `<div class="row between" style="gap:12px">
        <div class="small text-muted" style="max-width:420px">Sebagai <b>${ROLE_LABEL[role]}</b>, Anda dapat menyimpan identitas ini ke tabel
        <code>app_settings</code> sehingga seluruh pengguna otomatis memakainya saat aplikasi dimuat.</div>
        <button class="btn btn-primary" id="btn-brand-sync"><span data-icon="upload"></span> Sinkronkan ke Semua Pengguna</button>
      </div>`;
      hydrateIcons(area);
      el('#btn-brand-sync').addEventListener('click', () => saveBranding(true));
    } else {
      area.innerHTML = `<div class="banner bn-info" style="margin:0"><span data-icon="lock"></span><div>
        <b>Identitas organisasi dikelola administrator.</b> Perubahan di tab ini hanya berlaku di perangkat Anda.
        ADMIN/SUPER ADMIN dapat menyinkronkannya ke semua pengguna.</div></div>`;
      hydrateIcons(area);
    }
  }

  /* ==================== TAB 2 — KONEKSI SUPABASE ==================== */
  function currentOverride() {
    try { return JSON.parse(localStorage.getItem('sentinel_config_override') || 'null'); } catch (_) { return null; }
  }

  function renderConnStatus() {
    const box = el('#conn-current');
    const ov = currentOverride();
    if (SB.isDemo) {
      box.innerHTML = `<div class="conn-status conn-idle">${icon('zap')}<div>
        <b>Mode Demo aktif</b> — data disimpan di localStorage browser ini (cocok untuk pengujian).<br>
        <span class="tiny text-muted">Hubungkan Supabase di bawah untuk mengaktifkan autentikasi &amp; database production.</span></div></div>`;
    } else {
      const url = SENTINEL_CONFIG.SUPABASE_URL || '';
      const viaOv = !!ov;
      box.innerHTML = `<div class="conn-status conn-ok">${icon('database')}<div>
        <b>Mode Production (Supabase)</b> — proyek: <code>${U.esc(url)}</code><br>
        <span class="tiny text-muted">Sumber konfigurasi: ${viaOv ? 'Pengaturan (localStorage, disimpan ' + U.fmtDate(ov.saved_at) + ')' : 'file assets/js/config.js'}</span></div></div>`;
    }
    hydrateIcons(box);
  }

  async function testConnection(rawUrl, rawKey) {
    const steps = [];
    const url = (rawUrl || '').trim().replace(/\/+$/, '');
    const key = (rawKey || '').trim();
    if (!/^https:\/\/[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/i.test(url)) {
      return { level: 'err', msg: 'URL tidak valid. Format yang benar: https://xxxxx.supabase.co (tanpa garis miring di akhir).', steps };
    }
    if (key.length < 30) {
      return { level: 'err', msg: 'Anon key terlihat salah (terlalu pendek). Salin seluruh nilai dari Dashboard Supabase > Settings > API.', steps };
    }
    steps.push('Format URL dan API key valid.');
    if (!window.supabase) return { level: 'err', msg: 'Library Supabase belum termuat. Periksa koneksi internet lalu muat ulang.', steps };
    let client;
    try { client = window.supabase.createClient(url, key, { auth: { persistSession: false } }); }
    catch (e) { return { level: 'err', msg: 'Gagal membuat klien: ' + e.message, steps }; }
    steps.push('Klien dibuat — menguji API key dan jaringan...');
    let pErr = null;
    try {
      const { error } = await client.from('profiles').select('id', { head: true, count: 'exact' });
      pErr = error || null;
    } catch (e) { pErr = e; }
    if (pErr) {
      const msg = pErr.message || String(pErr);
      const code = pErr.code || '';
      if (/Failed to fetch|NetworkError|Load failed/i.test(msg)) {
        return { level: 'err', msg: 'Tidak dapat menghubungi server. Periksa URL, koneksi internet, atau ekstensi pemblokir jaringan.', steps };
      }
      if (/Invalid API key|apikey|JWS|JWT/i.test(msg)) {
        return { level: 'err', msg: 'API key ditolak. Pastikan Anda menyalin ANON PUBLIC key — service_role key dilarang dipakai di frontend.', steps };
      }
      if (code === '42P01' || /does not exist|schema cache/i.test(msg)) {
        steps.push('Server Supabase dijangkau dan API key valid.');
        return { level: 'warn', msg: 'Koneksi BERHASIL, tetapi tabel skema belum dibuat. Jalankan supabase/schema.sql di SQL Editor Supabase (tombol salin ada di kartu Panduan).', steps };
      }
      return { level: 'err', msg: 'Pengujian gagal: ' + msg, steps };
    }
    steps.push('Autentikasi API valid — tabel profiles terbaca.');
    let appOk = true;
    try {
      const { error: aErr } = await client.from('app_settings').select('id', { head: true });
      if (aErr && (aErr.code === '42P01' || /does not exist|schema cache/i.test(aErr.message || ''))) appOk = false;
    } catch (_) { appOk = false; }
    if (!appOk) {
      return { level: 'warn', msg: 'Koneksi BERHASIL dan skema dasar terdeteksi, tetapi tabel app_settings (identitas organisasi) belum ada — jalankan ulang schema.sql versi terbaru agar sinkronisasi identitas berfungsi.', steps };
    }
    steps.push('Tabel app_settings terdeteksi.');
    return { level: 'ok', msg: 'Koneksi BERHASIL dan skema lengkap terdeteksi. Simpan konfigurasi, lalu masuk dengan akun Supabase Anda.', steps };
  }

  function showTestResult(r) {
    const box = el('#conn-test-result');
    const cls = { ok: 'conn-ok', warn: 'conn-warn', err: 'conn-err' }[r.level] || 'conn-idle';
    const ic = { ok: 'check', warn: 'warn', err: 'x' }[r.level] || 'info';
    box.innerHTML = `<div class="conn-status ${cls}">${icon(ic)}<div><b>${U.esc(r.msg)}</b>
      ${r.steps?.length ? `<ul class="conn-steps">${r.steps.map(s => `<li>${U.esc(s)}</li>`).join('')}</ul>` : ''}</div></div>`;
    hydrateIcons(box);
  }

  function bindConnection() {
    const ov = currentOverride();
    el('#conn-url').value = ov?.SUPABASE_URL || SENTINEL_CONFIG.SUPABASE_URL || '';
    el('#conn-key').value = ov?.SUPABASE_ANON_KEY || SENTINEL_CONFIG.SUPABASE_ANON_KEY || '';
    renderConnStatus();
    el('#conn-current-mode').textContent = SB.isDemo ? 'DEMO' : 'SUPABASE';

    const keyInput = el('#conn-key');
    el('#btn-key-eye').addEventListener('click', () => {
      keyInput.type = keyInput.type === 'password' ? 'text' : 'password';
      el('#btn-key-eye').innerHTML = icon(keyInput.type === 'password' ? 'eye' : 'lock');
    });

    el('#btn-conn-test').addEventListener('click', async () => {
      const btn = el('#btn-conn-test');
      btn.disabled = true;
      el('#conn-test-result').innerHTML = `<div class="conn-status conn-idle"><div class="spin" style="width:18px;height:18px;border-width:2px"></div><div>Menguji koneksi...</div></div>`;
      try { showTestResult(await testConnection(el('#conn-url').value, el('#conn-key').value)); }
      catch (e) { showTestResult({ level: 'err', msg: e.message, steps: [] }); }
      finally { btn.disabled = false; }
    });

    el('#btn-conn-save').addEventListener('click', async () => {
      const url = el('#conn-url').value.trim().replace(/\/+$/, '');
      const key = el('#conn-key').value.trim();
      const r = await testConnection(url, key);
      showTestResult(r);
      if (r.level === 'err') { SentUI.toast('err', 'Tidak dapat menyimpan', 'Perbaiki kesalahan koneksi terlebih dahulu.'); return; }
      if (!(await SentUI.confirm('Simpan konfigurasi Supabase dan muat ulang aplikasi pada mode production?', 'Aktifkan Supabase'))) return;
      localStorage.setItem('sentinel_config_override', JSON.stringify({ SUPABASE_URL: url, SUPABASE_ANON_KEY: key, saved_at: U.now() }));
      SentUI.toast('ok', 'Konfigurasi disimpan', 'Memuat ulang aplikasi...');
      setTimeout(() => location.reload(), 700);
    });

    const discBtn = el('#btn-conn-disconnect');
    if (!currentOverride()) { discBtn.classList.add('hidden'); }
    else {
      discBtn.classList.remove('hidden');
      discBtn.addEventListener('click', async () => {
        if (!(await SentUI.confirm('Hapus konfigurasi tersimpan dan kembali ke mode demo/konfigurasi file? Sesi Supabase aktif akan berakhir.', 'Putuskan Koneksi'))) return;
        localStorage.removeItem('sentinel_config_override');
        location.reload();
      });
    }

    el('#btn-schema-copy').addEventListener('click', async () => {
      const btn = el('#btn-schema-copy');
      btn.disabled = true;
      try {
        const text = await (await fetch('supabase/schema.sql')).text();
        try { await navigator.clipboard.writeText(text); SentUI.toast('ok', 'SQL disalin', 'Tempel ke SQL Editor Supabase lalu Run.'); }
        catch (_) { showSqlModal(text); }
      } catch (e) { SentUI.toast('err', 'Gagal memuat schema.sql', e.message); }
      finally { btn.disabled = false; }
    });
  }

  function showSqlModal(text) {
    const m = SentUI.modal({
      title: 'supabase/schema.sql', icon: 'database', large: true,
      body: `<p class="small text-muted">Salin seluruh isi di bawah ke <b>SQL Editor</b> Supabase, lalu klik Run.</p>
        <textarea class="input mono" readonly style="min-height:320px;font-size:.72rem" id="sql-modal-area"></textarea>`,
      foot: `<button class="btn btn-primary" id="btn-sql-select">Pilih Semua</button><button class="btn" data-modal-close>Tutup</button>`
    });
    m.el.querySelector('#sql-modal-area').value = text;
    m.el.querySelector('#btn-sql-select').addEventListener('click', () => {
      const ta = m.el.querySelector('#sql-modal-area'); ta.focus(); ta.select();
      try { document.execCommand('copy'); SentUI.toast('ok', 'SQL disalin'); } catch (_) {}
    });
  }

  /* ==================== TAB 3 — TAMPILAN & WARNA ==================== */
  const ACCENTS = [
    { key: 'cyan',   name: 'Cyber Cyan',    sub: 'Bawaan SENTINEL',  sw: ['#22d3ee', '#22c55e', '#0e1526'] },
    { key: 'green',  name: 'Sentinel Green', sub: 'Hijau taktis',    sw: ['#34d399', '#22c55e', '#0a0f1c'] },
    { key: 'amber',  name: 'Tactical Amber', sub: 'Kuning taktis',   sw: ['#fbbf24', '#f59e0b', '#0a0f1c'] },
    { key: 'violet', name: 'Recon Violet',   sub: 'Ungu operasi',    sw: ['#a78bfa', '#8b5cf6', '#0a0f1c'] },
    { key: 'rose',   name: 'Alert Rose',     sub: 'Merah operasi',   sw: ['#fb7185', '#f43f5e', '#0a0f1c'] }
  ];

  function renderAppearance() {
    const mode = Theme.get(), acc = Theme.accent();
    el('#mode-dark').classList.toggle('active', mode === 'dark');
    el('#mode-light').classList.toggle('active', mode === 'light');
    document.querySelectorAll('.theme-card').forEach(c => c.classList.toggle('active', c.dataset.accentKey === acc));
    el('#accent-custom-color').value = /^#[0-9a-fA-F]{6}$/.test(Theme.customAccent()) ? Theme.customAccent() : '#22d3ee';
    el('#accent-custom-hex').textContent = Theme.customAccent().toUpperCase() || '—';
    const customCard = el('#accent-custom-card');
    if (customCard) customCard.classList.toggle('active', acc === 'custom');
    // pratinjau kecil
    el('#pv-meter').style.width = '72%';
    el('#pv-btn').style.background = getComputedStyle(document.documentElement).getPropertyValue('--cyan');
    el('#pv-btn').style.color = getComputedStyle(document.documentElement).getPropertyValue('--on-accent') || '#03252c';
  }

  function bindAppearance() {
    el('#mode-dark').addEventListener('click', () => { Theme.setMode('dark'); renderAppearance(); });
    el('#mode-light').addEventListener('click', () => { Theme.setMode('light'); renderAppearance(); });
    const grid = el('#theme-grid');
    grid.innerHTML = ACCENTS.map(a => `
      <div class="theme-card" data-accent-key="${a.key}" role="button" tabindex="0" aria-label="Tema ${a.name}">
        <div class="swatches">${a.sw.map(c => `<span class="sw" style="background:${c}"></span>`).join('')}</div>
        <div class="tc-name">${a.name}</div><div class="tc-sub">${a.sub}</div>
        <span class="tc-check">${icon('check')}</span>
      </div>`).join('');
    grid.querySelectorAll('.theme-card').forEach(card => {
      const pick = () => { Theme.setAccent(card.dataset.accentKey); renderAppearance(); SentUI.toast('ok', 'Tema diterapkan', card.querySelector('.tc-name').textContent); };
      card.addEventListener('click', pick);
      card.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(); } });
    });
    el('#accent-custom-color').addEventListener('input', e => {
      Theme.setAccent('custom', e.target.value);
      renderAppearance();
    });
    el('#btn-accent-reset').addEventListener('click', () => { Theme.setAccent('cyan'); renderAppearance(); SentUI.toast('ok', 'Aksen kembali ke bawaan'); });
    renderAppearance();
  }

  /* ==================== TAB 4 — HAK AKSES & PERAN ==================== */
  const ROLE_INFO = [
    { key: 'super_admin', desc: 'Kontrol penuh: seluruh modul, kelola pengguna, mengubah role pengguna lain, sinkronisasi identitas organisasi, dan semua pengaturan sistem.' },
    { key: 'admin', desc: 'Mengelola Admin Dashboard (statistik, log AI), sinkronisasi identitas, serta membaca insiden & alert lintas pengguna untuk respons. Tidak dapat mengubah role pengguna.' },
    { key: 'security_analyst', desc: 'Seluruh modul analisis personal, ditambah hak membaca insiden & alert dari pengguna lain untuk keperluan investigasi (kebijakan RLS analyst).' },
    { key: 'user', desc: 'Penggunaan personal: seluruh modul analisis untuk data miliknya sendiri, pusat pengetahuan, dan pengaturan personal. Tidak dapat melihat data pengguna lain.' }
  ];

  const PERM_GROUPS = [
    { group: 'Modul Analisis (data pribadi)', rows: [
      ['Security Command Center', ALL_ROLES],
      ['SENTINEL AI Assistant', ALL_ROLES],
      ['Analisis Pesan', ALL_ROLES],
      ['Pemindai Tautan', ALL_ROLES],
      ['Analisis File', ALL_ROLES],
      ['Anti-Penyadapan', ALL_ROLES],
      ['Audit Aplikasi', ALL_ROLES],
      ['Monitor Jaringan', ALL_ROLES],
      ['Keamanan Akun', ALL_ROLES]
    ] },
    { group: 'Respons & Edukasi', rows: [
      ['Laporan Insiden — data pribadi', ALL_ROLES],
      ['Laporan Insiden — baca lintas pengguna', ['security_analyst', 'admin', 'super_admin']],
      ['Pusat Peringatan — data pribadi', ALL_ROLES],
      ['Pusat Peringatan — baca lintas pengguna', ['security_analyst', 'admin', 'super_admin']],
      ['Pusat Pengetahuan', ALL_ROLES]
    ] },
    { group: 'Administrasi & Sistem', rows: [
      ['Pengaturan personal (tampilan, data, logo perangkat)', ALL_ROLES],
      ['Sinkronkan identitas organisasi', ['admin', 'super_admin']],
      ['Admin Dashboard (statistik & log AI)', ['admin', 'super_admin']],
      ['Melihat daftar pengguna', ['admin', 'super_admin']],
      ['Mengubah role pengguna', ['super_admin']],
      ['Backup & impor data pribadi', ALL_ROLES],
      ['Membaca data pribadi pengguna lain', []]
    ] }
  ];

  function permIcon(roles, role) {
    return roles.includes(role)
      ? `<span class="perm-yes">${icon('check')}</span>`
      : `<span class="perm-no">${icon('x')}</span>`;
  }

  function renderPermMatrix() {
    const rows = PERM_GROUPS.map(g => `
      <tr class="perm-group"><td colspan="5">${U.esc(g.group)}</td></tr>
      ${g.rows.map(([label, roles]) => `
        <tr><td class="td-strong" style="font-weight:500">${U.esc(label)}</td>
        ${ALL_ROLES.map(r => `<td class="perm-cell">${permIcon(roles, r)}</td>`).join('')}</tr>`).join('')}`).join('');
    el('#perm-matrix-body').innerHTML = rows;
  }

  function renderRoleCards() {
    const myRole = SB.auth.getRole();
    el('#role-cards').innerHTML = ROLE_INFO.map(r => `
      <div class="role-card ${r.key === myRole ? 'me' : ''}">
        <div class="rc-badge"><span class="badge ${r.key === myRole ? 'b-cyan' : 'b-gray'}">${ROLE_LABEL[r.key] || r.key.toUpperCase()}${r.key === myRole ? ' · ANDA' : ''}</span></div>
        <div class="rc-desc">${U.esc(r.desc)}</div>
      </div>`).join('');
  }

  async function loadUsers() {
    const wrap = el('#users-wrap');
    const role = SB.auth.getRole();
    if (!['admin', 'super_admin'].includes(role)) {
      wrap.innerHTML = `<div class="banner bn-warn" style="margin:0"><span data-icon="lock"></span><div>
        <b>Akses terbatas.</b> Kelola pengguna hanya tersedia untuk ADMIN &amp; SUPER ADMIN. Role Anda saat ini:
        <b>${ROLE_LABEL[role] || 'USER'}</b>. ${SB.isDemo ? 'Coba masuk dengan akun demo <code>admin@sentinel.id</code> untuk melihat fitur ini.' : ''}</div></div>`;
      hydrateIcons(wrap);
      return;
    }
    try {
      const users = await SB.profiles.list();
      const isSuper = role === 'super_admin';
      const meId = (await SB.auth.getProfile())?.id;
      el('#users-body').innerHTML = users.map(u => `
        <tr>
          <td class="td-strong">${U.esc(u.full_name || '-')}<div class="tiny text-muted">${U.esc(u.email || '')}</div></td>
          <td>${isSuper
            ? `<select class="input user-row-sel" data-role-for="${u.id}" ${u.id === meId ? 'disabled title="Role sendiri tidak dapat diubah sendiri"' : ''}>
                ${ALL_ROLES.map(r => `<option value="${r}" ${u.role === r ? 'selected' : ''}>${ROLE_LABEL[r]}</option>`).join('')}</select>`
            : `<span class="badge ${u.role === 'super_admin' ? 'b-red' : u.role === 'admin' ? 'b-orange' : 'b-gray'}">${ROLE_LABEL[u.role] || u.role}</span>`}</td>
          <td class="td-muted">${U.fmtDate(u.created_at)}</td>
          <td class="td-muted">${u.last_sign_in_at ? U.fmtDate(u.last_sign_in_at) : '-'}</td>
        </tr>`).join('');
      el('#users-body').querySelectorAll('[data-role-for]').forEach(s => s.addEventListener('change', async () => {
        if (s.disabled) return; // baris sendiri — tidak boleh mengubah role diri
        try {
          await SB.profiles.setRole(s.dataset.roleFor, s.value);
          SentUI.toast('ok', 'Role diperbarui', ROLE_LABEL[s.value]);
          renderRoleCards();
        } catch (e) { SentUI.toast('err', 'Gagal mengubah role', e.message); loadUsers(); }
      }));
      el('#users-note').textContent = users.length + ' pengguna terdaftar.';
    } catch (e) {
      wrap.innerHTML = `<div class="banner bn-warn" style="margin:0"><span data-icon="warn"></span><div>Gagal memuat pengguna: ${U.esc(e.message)}</div></div>`;
      hydrateIcons(wrap);
    }
  }

  /* ==================== TAB 5 — DATA & NOTIFIKASI ==================== */
  async function loadPrefs() {
    try {
      const s = await SB.db.getSettings();
      el('#pref-notif').checked = s.settings?.notifications !== false;
      el('#pref-ai').checked = s.settings?.ai_deep_analysis !== false;
      el('#pref-threshold').value = s.settings?.risk_threshold || 'medium';
    } catch (_) {}
  }

  function bindData() {
    el('#btn-pref-save').addEventListener('click', async () => {
      try {
        await SB.db.saveSettings({
          notifications: el('#pref-notif').checked,
          ai_deep_analysis: el('#pref-ai').checked,
          risk_threshold: el('#pref-threshold').value
        });
        SentUI.toast('ok', 'Preferensi disimpan');
      } catch (e) { SentUI.toast('err', 'Gagal', e.message); }
    });

    el('#btn-backup-export').addEventListener('click', () => Backup.exportJSON());
    const impInput = el('#backup-import-input');
    el('#btn-backup-import').addEventListener('click', () => impInput.click());
    impInput.addEventListener('change', async () => {
      const f = impInput.files?.[0];
      impInput.value = '';
      if (!f) return;
      const btn = el('#btn-backup-import'); btn.disabled = true;
      try {
        const res = await Backup.importJSON(f);
        SentUI.toast('ok', 'Impor selesai', `${res.added} baris ditambahkan, ${res.skipped} dilewati (sudah ada).`);
      } catch (e) { SentUI.toast('err', 'Impor gagal', e.message); }
      finally { btn.disabled = false; }
    });

    const resetBtn = el('#btn-display-reset');
    resetBtn.addEventListener('click', async () => {
      if (!(await SentUI.confirm('Kembalikan tampilan bawaan? Logo, nama aplikasi, tema, dan aksen akan direset di perangkat ini.', 'Reset Tampilan'))) return;
      ['sentinel_branding', 'sentinel_accent', 'sentinel_accent_custom', 'sentinel_theme'].forEach(k => localStorage.removeItem(k));
      location.reload();
    });

    const demoBtn = el('#btn-demo-reset');
    if (SB.isDemo) {
      demoBtn.classList.remove('hidden');
      demoBtn.addEventListener('click', async () => {
        if (!(await SentUI.confirm('Hapus SEMUA data demo di browser ini (data analisis, akun demo, identitas organisasi)?', 'Reset Data Demo'))) return;
        SB.demoResetAll();
        ['sentinel_branding', 'sentinel_accent', 'sentinel_accent_custom', 'sentinel_theme', 'sentinel_config_override'].forEach(k => localStorage.removeItem(k));
        location.href = 'login.html';
      });
    }

    // Info penyimpanan & tentang
    el('#storage-mode').textContent = SB.isDemo ? 'Mode Demo (localStorage)' : 'Mode Production (Supabase PostgreSQL)';
    el('#about-version').textContent = 'v' + SENTINEL_CONFIG.APP_VERSION;
    el('#about-mode').textContent = SB.isDemo ? 'Demo — data di browser ini' : 'Supabase — data di PostgreSQL Anda';
    el('#about-accent').textContent = (ACCENTS.find(a => a.key === Theme.accent()) || { name: 'Kustom ' + Theme.customAccent() }).name;
    el('#about-theme').textContent = Theme.get() === 'light' ? 'Terang' : 'Gelap';
  }

  /* ==================== INIT ==================== */
  return {
    init() {
      SentUI.bindTabs(document);
      bindBranding();
      bindConnection();
      bindAppearance();
      renderBrandingSyncArea();
      renderRoleCards();
      renderPermMatrix();
      loadUsers();
      loadPrefs();
      bindData();
    }
  };
}();
