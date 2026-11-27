/* ============================================================
   SENTINEL SECURITY INTELLIGENCE — app.js
   ------------------------------------------------------------
   Kerangka aplikasi: sidebar, topbar, tema, global search,
   notification center, toast, modal, tab, PWA, ekspor,
   penjaga sesi (auth guard), dan pembuat alert keamanan.
   ============================================================ */

'use strict';

/* ================= ICON SET (SVG inline, tanpa CDN) ================= */
const ICONS = {
  shield: '<path d="M12 3l7 3v5c0 4.6-3 8.6-7 10-4-1.4-7-5.4-7-10V6z"/>',
  radar: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4.5"/><path d="M12 12L17.5 6.5"/><path d="M12 3v2.5M21 12h-2.5M12 21v-2.5M3 12h2.5"/>',
  message: '<path d="M21 15a2 2 0 0 1-2 2H8l-4 4V5a2 2 0 0 1 2-2h13a2 2 0 0 1 2 2z"/><path d="M8 9h8M8 12.5h5"/>',
  link: '<path d="M10 13.5a4.5 4.5 0 0 0 6.4 0l2.8-2.8a4.5 4.5 0 0 0-6.4-6.4l-1.4 1.4"/><path d="M14 10.5a4.5 4.5 0 0 0-6.4 0l-2.8 2.8a4.5 4.5 0 0 0 6.4 6.4l1.4-1.4"/>',
  app: '<rect x="3" y="3" width="7.5" height="7.5" rx="1.5"/><rect x="13.5" y="3" width="7.5" height="7.5" rx="1.5"/><rect x="13.5" y="13.5" width="7.5" height="7.5" rx="1.5"/><rect x="3" y="13.5" width="7.5" height="7.5" rx="1.5"/>',
  wifi: '<path d="M2.5 9a15 15 0 0 1 19 0"/><path d="M5.5 12.5a10.5 10.5 0 0 1 13 0"/><path d="M8.5 16a6 6 0 0 1 7 0"/><path d="M12 19.5h.01"/>',
  user: '<circle cx="12" cy="8" r="4"/><path d="M4.5 21c.7-3.6 3.9-5.5 7.5-5.5s6.8 1.9 7.5 5.5"/>',
  file: '<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6"/><path d="M8.5 13.5h7M8.5 17h4"/>',
  bot: '<rect x="4.5" y="8" width="15" height="11" rx="2.5"/><path d="M12 8V4.5"/><circle cx="12" cy="3.5" r="1"/><circle cx="9" cy="13" r=".9" fill="currentColor"/><circle cx="15" cy="13" r=".9" fill="currentColor"/><path d="M9.5 16.5h5"/>',
  clipboard: '<rect x="5" y="4.5" width="14" height="16.5" rx="2"/><path d="M9 4.5V3h6v1.5"/><path d="M8.5 11l2 2 4-4"/>',
  bell: '<path d="M18 8.5a6 6 0 1 0-12 0c0 6.5-2.5 8-2.5 8h17s-2.5-1.5-2.5-8"/><path d="M10.3 20.5a2 2 0 0 0 3.4 0"/>',
  book: '<path d="M4 19.5V5a2 2 0 0 1 2-2h13.5v16.5H6a2 2 0 0 0-2 2z"/><path d="M19.5 19.5H6a2 2 0 0 0-2 2"/><path d="M8 7.5h7"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2.5M12 19.5V22M2 12h2.5M19.5 12H22M4.6 4.6l1.8 1.8M17.6 17.6l1.8 1.8M4.6 19.4l1.8-1.8M17.6 6.4l1.8-1.8"/>',
  moon: '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>',
  menu: '<path d="M4 6h16M4 12h16M4 18h16"/>',
  logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="M16 17l5-5-5-5M21 12H9"/>',
  settings: '<path d="M4 7h10M18 7h2M4 12h4M12 12h8M4 17h13M20.5 17h.5"/><circle cx="16" cy="7" r="2"/><circle cx="10" cy="12" r="2"/><circle cx="19" cy="17" r="2"/>',
  chev: '<path d="M6 9l6 6 6-6"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  edit: '<path d="M17 3.5l3.5 3.5L8 19.5 3.5 20.5 4.5 16z"/>',
  trash: '<path d="M3.5 6.5h17M8.5 6.5v-2a1 1 0 0 1 1-1h5a1 1 0 0 1 1 1v2M6 6.5l1 14a1.5 1.5 0 0 0 1.5 1.4h7A1.5 1.5 0 0 0 17 20.5l1-14"/><path d="M10 11v6M14 11v6"/>',
  download: '<path d="M12 3v11M7.5 9.5L12 14l4.5-4.5"/><path d="M4 20.5h16"/>',
  upload: '<path d="M12 14V3M7.5 7.5L12 3l4.5 4.5"/><path d="M4 20.5h16"/>',
  check: '<path d="M20 6.5L9.5 17l-5.5-5"/>',
  x: '<path d="M18 6L6 18M6 6l12 12"/>',
  warn: '<path d="M12 3.5L22 20H2z"/><path d="M12 10v4.5M12 17.5h.01"/>',
  info: '<circle cx="12" cy="12" r="9.5"/><path d="M12 16.5v-5M12 8h.01"/>',
  lock: '<rect x="4.5" y="11" width="15" height="9.5" rx="2"/><path d="M8 11V7.5a4 4 0 0 1 8 0V11"/><path d="M12 15v2"/>',
  eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
  refresh: '<path d="M20.5 12a8.5 8.5 0 1 1-2.5-6"/><path d="M20.5 3.5V9H15"/>',
  arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  zap: '<path d="M13 2.5L4.5 14H11l-1 7.5L18.5 10H12z"/>',
  globe: '<circle cx="12" cy="12" r="9.5"/><path d="M2.5 12h19M12 2.5a14.5 14.5 0 0 1 0 19 14.5 14.5 0 0 1 0-19"/>',
  phone: '<rect x="7" y="2.5" width="10" height="19" rx="2.5"/><path d="M11 18.5h2"/>',
  key: '<circle cx="8" cy="15.5" r="4.5"/><path d="M11.2 12.3L20.5 3M16.5 7l3 3"/>',
  database: '<ellipse cx="12" cy="5" rx="8" ry="2.8"/><path d="M4 5v14c0 1.6 3.6 2.8 8 2.8s8-1.2 8-2.8V5"/><path d="M4 12c0 1.6 3.6 2.8 8 2.8s8-1.2 8-2.8"/>',
  users: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.6-3.3 3.2-5 6.5-5s5.9 1.7 6.5 5"/><circle cx="17.5" cy="9" r="2.5"/><path d="M17 15c2.9.3 4.3 2.2 4.7 4.8"/>',
  chart: '<path d="M4 20V10M10 20V4M16 20v-7M2.5 20.5h19"/>',
  terminal: '<path d="M4 17l6-5-6-5M12 19h8"/><rect x="2" y="2.5" width="20" height="19" rx="2.5"/>',
  mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7.5l9 6 9-6"/>',
  camera: '<rect x="3" y="7" width="18" height="13" rx="2"/><circle cx="12" cy="13.5" r="3.5"/><path d="M8.5 7l1.5-3h4l1.5 3"/>',
  mic: '<rect x="9" y="2.5" width="6" height="11" rx="3"/><path d="M5 11.5a7 7 0 0 0 14 0M12 18.5V21.5"/>',
  cpu: '<rect x="6" y="6" width="12" height="12" rx="2"/><rect x="9.5" y="9.5" width="5" height="5"/><path d="M9 2.5V6M15 2.5V6M9 18v3.5M15 18v3.5M2.5 9H6M2.5 15H6M18 9h3.5M18 15h3.5"/>',
  clock: '<circle cx="12" cy="12" r="9.5"/><path d="M12 7v5l3.5 2"/>',
  list: '<path d="M8.5 6h12M8.5 12h12M8.5 18h12M3.5 6h.01M3.5 12h.01M3.5 18h.01"/>',
  copy: '<rect x="9" y="9" width="11.5" height="11.5" rx="2"/><path d="M5.5 15H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v.5"/>',
  send: '<path d="M22 2L11 13M22 2l-7 20-4-9-9-4z"/>',
  filter: '<path d="M3 5h18l-7 8.5V19l-4 2.5v-8z"/>',
  save: '<path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><path d="M17 21v-8H7v8M7 3v5h8"/>',
  home: '<path d="M3 11l9-8 9 8M5.5 9.8V20h13V9.8"/>',
  help: '<circle cx="12" cy="12" r="9.5"/><path d="M9.2 9.2a2.8 2.8 0 1 1 4.2 2.4c-.9.55-1.4 1.1-1.4 2.1M12 17h.01"/>',
  wifiOff: '<path d="M2.5 9a15 15 0 0 1 19 0"/><path d="M5.5 12.5a10.5 10.5 0 0 1 13 0"/><path d="M8.5 16a6 6 0 0 1 7 0"/><path d="M12 19.5h.01M3 3l18 18"/>',
  db: '<ellipse cx="12" cy="5" rx="8" ry="2.8"/><path d="M4 5v14c0 1.6 3.6 2.8 8 2.8s8-1.2 8-2.8V5"/>',
  lang: '<circle cx="12" cy="12" r="9.5"/><path d="M2.5 12h19M12 2.5a14.5 14.5 0 0 1 0 19 14.5 14.5 0 0 1 0-19"/>'
};
function icon(name, cls) {
  const p = ICONS[name] || ICONS.info;
  return `<svg class="${cls || 'icon-ic'}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${p}</svg>`;
}

/* ================= UI HELPERS ================= */
const SentUI = {
  toast(type, title, desc) {
    let zone = document.getElementById('toast-zone');
    if (!zone) { zone = document.createElement('div'); zone.id = 'toast-zone'; document.body.appendChild(zone); }
    const t = document.createElement('div');
    t.className = 'toast t-' + type;
    t.setAttribute('role', 'status');
    const ic = { ok: 'check', err: 'x', warn: 'warn', info: 'info' }[type] || 'info';
    t.innerHTML = `${icon(ic)}<div><div class="tt">${U.esc(title)}</div><div class="td">${U.esc(desc || '')}</div></div>`;
    zone.appendChild(t);
    setTimeout(() => { t.style.opacity = '0'; t.style.transition = 'opacity .3s'; setTimeout(() => t.remove(), 320); }, 4200);
  },
  modal(opt) {
    const back = document.createElement('div');
    back.className = 'modal-backdrop open';
    back.innerHTML = `<div class="modal ${opt.large ? 'm-lg' : ''}" role="dialog" aria-modal="true">
      <div class="modal-head"><h3>${icon(opt.icon || 'info')} ${U.esc(opt.title)}</h3><button class="icon-btn" data-close aria-label="Tutup">${icon('x')}</button></div>
      <div class="modal-body">${opt.body || ''}</div>
      ${opt.foot ? `<div class="modal-foot">${opt.foot}</div>` : ''}</div>`;
    document.body.appendChild(back);
    const close = () => back.remove();
    back.querySelector('[data-close]').addEventListener('click', close);
    back.addEventListener('click', e => { if (e.target === back) close(); });
    back.querySelectorAll('[data-modal-close]').forEach(b => b.addEventListener('click', close));
    return { el: back, close };
  },
  confirm(msg, title) {
    return new Promise(res => {
      const m = SentUI.modal({
        title: title || 'Konfirmasi', icon: 'warn',
        body: `<p style="margin:0">${U.esc(msg)}</p>`,
        foot: `<button class="btn" data-modal-close>Batal</button><button class="btn btn-red" id="sent-cf-yes">${icon('check')} Ya, lanjutkan</button>`
      });
      m.el.querySelector('#sent-cf-yes').addEventListener('click', () => { m.close(); res(true); });
      m.el.querySelectorAll('[data-modal-close]').forEach(b => b.addEventListener('click', () => res(false)));
    });
  },
  bindTabs(scope) {
    (scope || document).querySelectorAll('.tabs').forEach(tabs => {
      tabs.querySelectorAll('.tab').forEach(tab => {
        tab.addEventListener('click', () => {
          tabs.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
          tab.classList.add('active');
          const target = tab.dataset.tab;
          const panels = (scope || document).querySelectorAll('.tab-panel');
          panels.forEach(p => p.classList.toggle('active', p.id === target));
        });
      });
    });
  },
  emptyRow(msg) {
    return `<div class="table-empty">${icon('clipboard')}<div>${U.esc(msg)}</div></div>`;
  },
  riskBadge(level) {
    const map = {
      safe: ['b-green', 'SAFE'], low: ['b-cyan', 'LOW RISK'], medium: ['b-yellow', 'MEDIUM RISK'],
      high: ['b-orange', 'HIGH RISK'], critical: ['b-red', 'CRITICAL'], info: ['b-cyan', 'INFO'],
      warning: ['b-yellow', 'WARNING'], suspicious: ['b-orange', 'SUSPICIOUS'], secure: ['b-green', 'SECURE']
    };
    const m = map[level] || ['b-gray', String(level).toUpperCase()];
    return `<span class="badge ${m[0]}">${m[1]}</span>`;
  },
  meter(score) {
    const v = U.clamp(Number(score) || 0, 0, 100);
    const cls = v >= 80 ? 'm-green' : v >= 60 ? 'm-cyan' : v >= 40 ? 'm-yellow' : v >= 25 ? 'm-orange' : 'm-red';
    return `<div class="meter"><span class="${cls}" style="width:${v}%"></span></div>`;
  }
};

/* ================= ALERT CREATOR (dipakai semua modul) ================= */
const SentinelAlerts = {
  async create({ category, severity, title, description, source, recommendation }) {
    try {
      await SB.db.insert('security_alerts', {
        category: category || 'Suspicious Activity',
        severity: severity || 'info',
        title: U.sanitizeText(title, 160),
        description: U.sanitizeText(description, 1500),
        source: U.sanitizeText(source || 'Sistem', 120),
        recommendation: U.sanitizeText(recommendation || '', 1200),
        status: 'open'
      });
      window.dispatchEvent(new CustomEvent('sentinel:alerts-changed'));
    } catch (e) { console.warn('Alert gagal:', e.message); }
  }
};

/* ================= EXPORT (PDF / EXCEL) ================= */
const SentinelExport = {
  toExcel(rows, columns, filename) {
    if (!window.XLSX) { SentUI.toast('err', 'Library Excel belum termuat', 'Muat ulang halaman lalu coba lagi.'); return; }
    const data = [columns.map(c => c.label)];
    rows.forEach(r => data.push(columns.map(c => {
      const v = typeof c.get === 'function' ? c.get(r) : r[c.key];
      return v == null ? '' : String(v);
    })));
    const ws = XLSX.utils.aoa_to_sheet(data);
    ws['!cols'] = columns.map(c => ({ wch: c.width || 18 }));
    const wb = XLSX.utils.book_new();
    XLSX.utils.book_append_sheet(wb, ws, 'Data');
    XLSX.writeFile(wb, filename.endsWith('.xlsx') ? filename : filename + '.xlsx');
    SentUI.toast('ok', 'Excel diekspor', filename);
  },
  async toPDF(title, subtitle, sections, filename) {
    if (!window.jspdf) { SentUI.toast('err', 'Library PDF belum termuat', 'Muat ulang halaman lalu coba lagi.'); return; }
    const { jsPDF } = window.jspdf;
    const doc = new jsPDF({ unit: 'pt', format: 'a4' });
    const W = doc.internal.pageSize.getWidth();
    let y = 54;
    doc.setFillColor(7, 11, 20); doc.rect(0, 0, W, 84, 'F');
    doc.setTextColor(34, 211, 238); doc.setFontSize(15); doc.setFont('helvetica', 'bold');
    doc.text('SENTINEL SECURITY INTELLIGENCE', 40, 38);
    doc.setTextColor(180, 195, 215); doc.setFontSize(9); doc.setFont('helvetica', 'normal');
    doc.text(String(title).substring(0, 90), 40, 58);
    doc.text(String(subtitle || U.fmtDate(new Date().toISOString())), 40, 72);
    y = 110;
    doc.setTextColor(20, 30, 45);
    sections.forEach(sec => {
      if (y > 760) { doc.addPage(); y = 54; }
      doc.setFontSize(12); doc.setFont('helvetica', 'bold'); doc.setTextColor(10, 25, 45);
      doc.text(String(sec.title).substring(0, 100), 40, y); y += 10;
      doc.setDrawColor(34, 211, 238); doc.line(40, y, W - 40, y); y += 16;
      doc.setFont('helvetica', 'normal'); doc.setFontSize(10); doc.setTextColor(45, 55, 70);
      (sec.rows || []).forEach(([k, v]) => {
        if (y > 790) { doc.addPage(); y = 54; }
        const lines = doc.splitTextToSize(String(v == null || v === '' ? '-' : v), W - 190);
        doc.setFont('helvetica', 'bold'); doc.text(String(k).substring(0, 34), 40, y);
        doc.setFont('helvetica', 'normal'); doc.text(lines, 155, y);
        y += 15 * lines.length + 3;
      });
      if (sec.paragraph) {
        const lines = doc.splitTextToSize(sec.paragraph, W - 80);
        doc.text(lines, 40, y); y += 15 * lines.length;
      }
      y += 16;
    });
    doc.setFontSize(8); doc.setTextColor(120, 130, 150);
    doc.text('Dokumen ini dihasilkan otomatis oleh SENTINEL SECURITY INTELLIGENCE', 40, doc.internal.pageSize.getHeight() - 24);
    doc.save(filename.endsWith('.pdf') ? filename : filename + '.pdf');
    SentUI.toast('ok', 'PDF diekspor', filename);
  }
};

/* ================= NAV CONFIG ================= */
const NAV = [
  { section: 'Utama' },
  { page: 'dashboard', label: 'Command Center', icon: 'radar', file: 'dashboard.html' },
  { page: 'ai-assistant', label: 'SENTINEL AI', icon: 'bot', file: 'ai-assistant.html' },
  { section: 'Analisis & Deteksi' },
  { page: 'message-analyzer', label: 'Analisis Pesan', icon: 'message', file: 'message-analyzer.html' },
  { page: 'link-scanner', label: 'Pemindai Tautan', icon: 'link', file: 'link-scanner.html' },
  { page: 'file-analyzer', label: 'Analisis File', icon: 'file', file: 'file-analyzer.html' },
  { section: 'Keamanan Perangkat' },
  { page: 'anti-surveillance', label: 'Anti-Penyadapan', icon: 'eye', file: 'anti-surveillance.html' },
  { page: 'application-audit', label: 'Audit Aplikasi', icon: 'app', file: 'application-audit.html' },
  { page: 'network-monitor', label: 'Monitor Jaringan', icon: 'wifi', file: 'network-monitor.html' },
  { section: 'Perlindungan Akun' },
  { page: 'account-security', label: 'Keamanan Akun', icon: 'key', file: 'account-security.html' },
  { section: 'Respons & Edukasi' },
  { page: 'incident-report', label: 'Laporan Insiden', icon: 'clipboard', file: 'incident-report.html' },
  { page: 'alert-center', label: 'Pusat Peringatan', icon: 'bell', file: 'alert-center.html', badge: true },
  { page: 'knowledge-center', label: 'Pusat Pengetahuan', icon: 'book', file: 'knowledge-center.html' },
  { section: 'Administrasi' },
  { page: 'settings', label: 'Pengaturan', icon: 'settings', file: 'settings.html' },
  { page: 'admin', label: 'Admin Dashboard', icon: 'users', file: 'admin.html', adminOnly: true }
];

/* ================= APP SHELL ================= */
const Shell = {
  currentPage: '',
  async render(page) {
    this.currentPage = page;
    const user = await SB.auth.getUser();
    if (!user) { location.href = 'login.html'; return false; }
    const profile = await SB.auth.getProfile().catch(() => null);
    const role = SB.auth.getRole();
    const ini = (profile?.full_name || user.email || 'U').trim().charAt(0).toUpperCase();
    const name = profile?.full_name || (user.email || 'Pengguna').split('@')[0];

    const sidebar = document.getElementById('sidebar');
    if (sidebar) {
      sidebar.innerHTML = `
        <div class="sidebar-head">
          <img src="assets/images/logo.svg" data-brand-logo alt="Logo aplikasi">
          <div><div class="brand-name" data-brand-name>SENTINEL</div><div class="brand-sub" data-brand-sub="Security Intel">Security Intel</div></div>
        </div>
        <nav class="sidebar-nav" aria-label="Navigasi utama">
          ${NAV.map(item => {
            if (item.section) return `<div class="nav-section">${item.section}</div>`;
            if (item.adminOnly && !['admin', 'super_admin'].includes(role)) return '';
            return `<a class="nav-item ${item.page === page ? 'active' : ''}" href="${item.file}" data-nav="${item.page}">
              ${icon(item.icon)}<span>${item.label}</span>
              ${item.badge ? '<span class="nav-badge hidden" id="nav-alert-badge">0</span>' : ''}</a>`;
          }).join('')}
        </nav>
        <div class="sidebar-foot">
          <div class="sidebar-user">
            <div class="avatar" aria-hidden="true">${ini}</div>
            <div style="min-width:0"><div class="u-name">${U.esc(name)}</div><div class="u-role">${ROLE_LABEL[role] || 'USER'}</div></div>
            <button class="icon-btn" id="btn-logout" title="Keluar" style="margin-left:auto;width:32px;height:32px">${icon('logout')}</button>
          </div>
        </div>`;
      sidebar.querySelector('#btn-logout').addEventListener('click', async () => {
        if (!(await SentUI.confirm('Keluar dari akun Anda?'))) return;
        await SB.auth.signOut(); location.href = 'login.html';
      });
    }

    const overlay = document.getElementById('sidebar-overlay');
    if (overlay) {
      overlay.addEventListener('click', () => {
        sidebar?.classList.remove('open'); overlay.classList.remove('show');
      });
    }

    const topbar = document.getElementById('topbar');
    if (topbar) {
      topbar.innerHTML = `
        <button class="icon-btn menu-btn" id="btn-menu" aria-label="Buka menu">${icon('menu')}</button>
        <div class="global-search">
          ${icon('search')}
          <input type="search" id="global-search" placeholder="Cari modul, artikel, insiden... (Ctrl+K)" aria-label="Pencarian global">
          <div class="search-results" id="search-results" role="listbox"></div>
        </div>
        <div class="topbar-actions">
          ${SB.isDemo ? `<span class="demo-chip" id="demo-chip" title="Mode demo aktif">${icon('zap')} DEMO</span>` : ''}
          <button class="icon-btn" id="btn-theme" title="Ganti tema" aria-label="Ganti tema">${icon(document.documentElement.dataset.theme === 'light' ? 'moon' : 'sun')}</button>
          <div class="dropdown" id="dd-notif">
            <button class="icon-btn" id="btn-notif" title="Notifikasi" aria-label="Notifikasi">${icon('bell')}<span class="dot hidden" id="notif-dot"></span></button>
            <div class="dropdown-menu" style="min-width:330px">
              <div class="dm-head row between">Notifikasi Keamanan <button class="btn btn-ghost btn-sm" id="btn-notif-clear">Tandai dibaca</button></div>
              <div id="notif-list" class="list-scroll" style="max-height:320px;padding:8px"></div>
            </div>
          </div>
          <div class="dropdown" id="dd-user">
            <button class="icon-btn" id="btn-user" title="Akun" aria-label="Menu akun" style="width:auto;padding:0 10px;gap:8px">${icon('user')}</button>
            <div class="dropdown-menu">
              <div class="dm-head">${U.esc(name)}<div class="tiny text-muted">${ROLE_LABEL[role] || 'USER'} · ${U.esc(user.email || '')}</div></div>
              <a class="dropdown-item" href="account-security.html">${icon('key')} Keamanan Akun</a>
              <a class="dropdown-item" href="settings.html">${icon('settings')} Pengaturan</a>
              <a class="dropdown-item" href="admin.html" data-admin-link>${icon('users')} Admin Dashboard</a>
              <button class="dropdown-item" id="btn-backup">${icon('download')} Backup Data (JSON)</button>
              <button class="dropdown-item danger" id="btn-logout2">${icon('logout')} Keluar</button>
            </div>
          </div>
        </div>`;

      // Mobile menu
      topbar.querySelector('#btn-menu').addEventListener('click', () => {
        sidebar?.classList.toggle('open'); overlay?.classList.add('show');
      });
      // Theme
      topbar.querySelector('#btn-theme').addEventListener('click', () => Theme.toggle());
      // Dropdowns
      const bindDD = id => {
        const dd = topbar.querySelector('#' + id);
        const btn = dd.querySelector('button');
        btn.addEventListener('click', e => {
          e.stopPropagation();
          document.querySelectorAll('.dropdown.open').forEach(d => { if (d !== dd) d.classList.remove('open'); });
          dd.classList.toggle('open');
          if (id === 'dd-notif' && dd.classList.contains('open')) NotifCenter.load();
        });
      };
      bindDD('dd-notif'); bindDD('dd-user');
      document.addEventListener('click', () => document.querySelectorAll('.dropdown.open').forEach(d => d.classList.remove('open')));
      topbar.querySelector('#btn-notif-clear').addEventListener('click', () => NotifCenter.markAllRead());
      topbar.querySelector('#btn-logout2').addEventListener('click', async () => {
        await SB.auth.signOut(); location.href = 'login.html';
      });
      topbar.querySelector('#btn-backup').addEventListener('click', () => Backup.exportJSON());
      const adminLink = topbar.querySelector('[data-admin-link]');
      if (adminLink && !['admin', 'super_admin'].includes(role)) adminLink.remove();
      if (SB.isDemo) topbar.querySelector('#demo-chip').addEventListener('click', () => showDemoInfo());
      Branding.apply();

      GlobalSearch.init();
      NotifCenter.init();
      window.addEventListener('sentinel:alerts-changed', () => NotifCenter.refreshBadge());
    }
    return true;
  }
};

/* ================= THEME (mode gelap/terang + aksen warna) =================
   Aksen disimpan di 'sentinel_accent' (cyan|green|amber|violet|rose|custom)
   dan 'sentinel_accent_custom' (hex) — dikelola dari Pengaturan > Tampilan. */
const ACCENT_VAR_KEYS = ['--cyan', '--cyan-bg', '--primary', '--primary-2', '--on-accent', '--accent-tint', '--accent-border', '--accent-focus'];
const Theme = {
  get() { return localStorage.getItem('sentinel_theme') || 'dark'; },
  accent() { return localStorage.getItem('sentinel_accent') || 'cyan'; },
  customAccent() { return localStorage.getItem('sentinel_accent_custom') || ''; },
  _hexToRgb(hex) {
    const m = /^#?([0-9a-f]{6})$/i.exec(hex || '');
    if (!m) return null;
    const n = parseInt(m[1], 16);
    return { r: (n >> 16) & 255, g: (n >> 8) & 255, b: n & 255 };
  },
  _shade(rgb, pct) {
    // pct positif = cerahkan ke putih, negatif = gelapkan ke hitam
    const t = pct < 0 ? 0 : 255, p = Math.abs(pct);
    const f = c => Math.round((t - c) * p) + c;
    return { r: f(rgb.r), g: f(rgb.g), b: f(rgb.b) };
  },
  _luma(rgb) { return (0.2126 * rgb.r + 0.7152 * rgb.g + 0.0722 * rgb.b) / 255; },
  applyCustomVars(hex) {
    const root = document.documentElement;
    const rgb = this._hexToRgb(hex);
    if (!rgb) { this.clearCustomVars(); return; }
    const dark = this._shade(rgb, -0.25), light = this._shade(rgb, 0.55);
    const rgba = (c, a) => `rgba(${c.r}, ${c.g}, ${c.b}, ${a})`;
    const vars = {
      '--cyan': hex, '--cyan-bg': rgba(rgb, .1),
      '--primary': hex, '--primary-2': `rgb(${dark.r}, ${dark.g}, ${dark.b})`,
      '--on-accent': this._luma(rgb) > 0.62 ? '#0b1015' : '#ffffff',
      '--accent-tint': rgba(light, .13), '--accent-border': rgba(light, .32),
      '--accent-focus': rgba(rgb, .14)
    };
    ACCENT_VAR_KEYS.forEach(k => root.style.setProperty(k, vars[k]));
  },
  clearCustomVars() {
    const root = document.documentElement;
    ACCENT_VAR_KEYS.forEach(k => root.style.removeProperty(k));
  },
  apply() {
    document.documentElement.dataset.theme = this.get();
    const acc = this.accent();
    if (acc === 'custom') {
      document.documentElement.dataset.accent = 'custom';
      this.applyCustomVars(this.customAccent());
    } else {
      document.documentElement.dataset.accent = acc;
      this.clearCustomVars();
    }
  },
  setMode(m) { localStorage.setItem('sentinel_theme', m); this.apply(); },
  setAccent(a, customHex) {
    localStorage.setItem('sentinel_accent', a);
    if (customHex) localStorage.setItem('sentinel_accent_custom', customHex);
    this.apply();
  },
  toggle() {
    this.setMode(this.get() === 'dark' ? 'light' : 'dark');
    const b = document.getElementById('btn-theme'); if (b) b.innerHTML = icon(this.get() === 'light' ? 'moon' : 'sun');
  }
};

/* ================= BRANDING (Pengaturan > Identitas & Logo) =================
   Identitas tersimpan di localStorage 'sentinel_branding'. Pada mode
   Supabase, ADMIN/SUPER ADMIN dapat menyinkronkannya ke seluruh pengguna
   lewat tabel app_settings (Brandings.syncFromServer dipanggil saat boot). */
const Branding = {
  KEY: 'sentinel_branding',
  DEFAULTS: { logo: '', app_name: SENTINEL_CONFIG.APP_NAME, app_short: SENTINEL_CONFIG.APP_SHORT, org: '', tagline: '' },
  load() {
    try { return Object.assign({}, this.DEFAULTS, JSON.parse(localStorage.getItem(this.KEY) || '{}')); }
    catch (_) { return Object.assign({}, this.DEFAULTS); }
  },
  save(b) {
    const clean = {
      logo: (typeof b.logo === 'string' && b.logo.startsWith('data:image/') && b.logo.length <= 420000) ? b.logo : '',
      app_name: U.sanitizeText(b.app_name || '', 60) || SENTINEL_CONFIG.APP_NAME,
      app_short: U.sanitizeText(b.app_short || '', 20) || SENTINEL_CONFIG.APP_SHORT,
      org: U.sanitizeText(b.org || '', 60),
      tagline: U.sanitizeText(b.tagline || '', 120)
    };
    localStorage.setItem(this.KEY, JSON.stringify(clean));
    this.apply();
    window.dispatchEvent(new CustomEvent('sentinel:branding', { detail: clean }));
    return clean;
  },
  apply() {
    const b = this.load();
    const short = b.app_short || 'SENTINEL';
    document.querySelectorAll('[data-brand-logo]').forEach(img => { img.src = b.logo || 'assets/images/logo.svg'; });
    const fav = document.querySelector('link[rel="icon"]');
    if (fav && b.logo) fav.href = b.logo;
    document.querySelectorAll('[data-brand-name]').forEach(el => { el.textContent = short; });
    document.querySelectorAll('[data-brand-full]').forEach(el => { el.textContent = b.app_name || SENTINEL_CONFIG.APP_NAME; });
    document.querySelectorAll('[data-brand-sub]').forEach(el => {
      const def = el.getAttribute('data-brand-sub') || '';
      const val = b.org || def;
      if (val) el.textContent = val;
    });
    if (short && short !== 'SENTINEL') {
      document.title = document.title.replace('SENTINEL', short);
    }
  },
  /* Adopsi identitas organisasi (mode Supabase) — dipanggil saat boot. */
  async syncFromServer() {
    if (SB.isDemo || typeof SB.appSettings?.get !== 'function') return;
    try {
      const org = await SB.appSettings.get();
      if (org && org.branding) {
        localStorage.setItem(this.KEY, JSON.stringify(Object.assign({}, this.DEFAULTS, org.branding)));
        this.apply();
      }
    } catch (_) { /* tabel belum ada / sesi habis — pakai branding lokal */ }
  }
};

/* ================= NOTIFICATION CENTER ================= */
const NotifCenter = {
  async init() { await this.refreshBadge(); },
  async load() {
    const box = document.getElementById('notif-list');
    if (!box) return;
    try {
      const alerts = await SB.db.list('security_alerts', { limit: 12 });
      if (!alerts.length) { box.innerHTML = '<div class="search-empty">Belum ada notifikasi.</div>'; return; }
      const colorMap = { critical: 'var(--red)', high: 'var(--orange)', warning: 'var(--yellow)', medium: 'var(--yellow)', info: '#22d3ee' };
      box.innerHTML = alerts.map(a => `
        <div class="alert-row ${a.status === 'open' ? 'unread' : ''}" style="--al-color:${colorMap[a.severity] || 'var(--muted)'}">
          <div class="a-icon">${icon(a.severity === 'critical' ? 'warn' : a.severity === 'info' ? 'info' : 'bell')}</div>
          <div style="min-width:0">
            <div class="a-title">${U.esc(a.title)}</div>
            <div class="a-desc">${U.esc((a.description || '').slice(0, 90))}</div>
            <div class="a-meta"><span>${U.timeAgo(a.created_at)}</span><span>${U.esc(a.category)}</span></div>
          </div>
        </div>`).join('');
      this.refreshBadge();
    } catch (e) { box.innerHTML = `<div class="search-empty">${U.esc(e.message)}</div>`; }
  },
  async refreshBadge() {
    try {
      const open = await SB.db.list('security_alerts', { eq: { status: 'open' } });
      const dot = document.getElementById('notif-dot');
      const badge = document.getElementById('nav-alert-badge');
      if (dot) dot.classList.toggle('hidden', open.length === 0);
      if (badge) { badge.textContent = open.length > 99 ? '99+' : open.length; badge.classList.toggle('hidden', open.length === 0); }
    } catch (_) {}
  },
  async markAllRead() {
    try {
      const open = await SB.db.list('security_alerts', { eq: { status: 'open' } });
      for (const a of open) await SB.db.update('security_alerts', a.id, { status: 'acknowledged', updated_at: U.now() });
      SentUI.toast('ok', 'Notifikasi ditandai dibaca');
      this.load(); this.refreshBadge();
      window.dispatchEvent(new CustomEvent('sentinel:alerts-changed'));
    } catch (e) { SentUI.toast('err', 'Gagal', e.message); }
  }
};

/* ================= GLOBAL SEARCH ================= */
const GlobalSearch = {
  init() {
    const input = document.getElementById('global-search');
    const box = document.getElementById('search-results');
    if (!input || !box) return;
    let timer;
    input.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => this.search(input.value, box), 220); });
    input.addEventListener('keydown', e => {
      if (e.key === 'Enter') { const first = box.querySelector('.search-item'); if (first) first.click(); }
      if ((e.ctrlKey || e.metaKey) && e.key === 'k') { e.preventDefault(); input.focus(); }
    });
    document.addEventListener('click', e => { if (!box.contains(e.target) && e.target !== input) box.classList.remove('open'); });
  },
  async search(q, box) {
    q = (q || '').trim().toLowerCase();
    if (q.length < 2) { box.classList.remove('open'); return; }
    const results = [];
    // 1. Modul aplikasi
    NAV.filter(n => n.file).forEach(n => {
      if (n.label.toLowerCase().includes(q)) results.push({ group: 'Modul', label: n.label, sub: n.file, go: n.file });
    });
    // 2. Artikel pengetahuan
    (window.SentinelKnowledge || []).forEach(k => {
      if ((k.title + ' ' + (k.tags || '')).toLowerCase().includes(q)) results.push({ group: 'Pusat Pengetahuan', label: k.title, sub: 'Artikel keamanan', go: 'knowledge-center.html?topic=' + encodeURIComponent(k.id) });
    });
    // 3. Data pengguna
    try {
      const incidents = await SB.db.list('security_incidents', { limit: 50 });
      incidents.forEach(i => {
        if ((i.title + ' ' + (i.threat_type || '')).toLowerCase().includes(q)) results.push({ group: 'Laporan Insiden', label: i.title, sub: U.fmtDay(i.created_at), go: 'incident-report.html' });
      });
    } catch (_) {}
    box.innerHTML = results.length
      ? Object.entries(results.reduce((acc, r) => { (acc[r.group] = acc[r.group] || []).push(r); return acc; }, {})).map(([g, items]) =>
          `<div class="search-group">${g}</div>` + items.slice(0, 5).map(r =>
            `<div class="search-item" data-go="${r.go}"><div>${U.esc(r.label)}</div><div class="si-sub">${U.esc(r.sub)}</div></div>`).join('')).join('')
      : '<div class="search-empty">Tidak ada hasil untuk "' + U.esc(q) + '"</div>';
    box.classList.add('open');
    box.querySelectorAll('.search-item').forEach(el => el.addEventListener('click', () => { location.href = el.dataset.go; }));
  }
};

/* ================= BACKUP (ekspor & impor JSON) ================= */
const Backup = {
  TABLES: ['security_scans', 'message_analyses', 'link_analyses', 'application_audits', 'network_audits',
    'account_security', 'file_analyses', 'security_incidents', 'security_alerts', 'ai_analysis_logs'],
  async exportJSON() {
    try {
      const dump = { app: SENTINEL_CONFIG.APP_NAME, version: SENTINEL_CONFIG.APP_VERSION, exported_at: U.now(), data: {} };
      for (const t of this.TABLES) { try { dump.data[t] = await SB.db.list(t, { limit: 1000 }); } catch (_) { dump.data[t] = []; } }
      const blob = new Blob([JSON.stringify(dump, null, 2)], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'sentinel-backup-' + new Date().toISOString().slice(0, 10) + '.json';
      a.click(); URL.revokeObjectURL(a.href);
      SentUI.toast('ok', 'Backup berhasil', 'File JSON berisi seluruh data Anda.');
    } catch (e) { SentUI.toast('err', 'Backup gagal', e.message); }
  },
  /* Impor backup: hanya baris dengan ID yang belum ada yang dimasukkan
     (data lama tidak ditimpa). Selalu tersaring user_id milik sesi ini. */
  async importJSON(file) {
    if (!file) throw new Error('Pilih file backup terlebih dahulu.');
    if (file.size > 8 * 1024 * 1024) throw new Error('File backup terlalu besar (maks 8 MB).');
    let dump;
    try { dump = JSON.parse(await file.text()); }
    catch (_) { throw new Error('File bukan JSON yang valid.'); }
    if (!dump || typeof dump !== 'object' || !dump.data || typeof dump.data !== 'object') {
      throw new Error('Format backup tidak dikenali (kunci "data" hilang).');
    }
    let added = 0, skipped = 0;
    for (const t of this.TABLES) {
      const rows = dump.data[t];
      if (!Array.isArray(rows) || !rows.length) continue;
      const existing = new Set((await SB.db.list(t, { limit: 1000 })).map(r => r.id));
      for (const raw of rows.slice(0, 1000)) {
        if (!raw || typeof raw !== 'object') continue;
        const row = Object.assign({}, raw);
        delete row.user_id; delete row.updated_at;
        if (!row.id || existing.has(row.id)) { skipped++; continue; }
        await SB.db.insert(t, row);
        existing.add(row.id);
        added++;
      }
    }
    window.dispatchEvent(new CustomEvent('sentinel:alerts-changed'));
    return { added, skipped };
  }
};

/* ================= DEMO INFO ================= */
function showDemoInfo() {
  SentUI.modal({
    title: 'Mode Demo Aktif', icon: 'zap',
    body: `<div class="banner bn-info">${icon('info')}<div><b>Mengapa mode demo?</b>
      Aplikasi berjalan tanpa koneksi Supabase sehingga data disimpan di localStorage browser ini.
      Semua fitur analisis tetap berfungsi penuh untuk pengujian.</div></div>
      <p><b>Aktifkan production mode:</b></p>
      <ol><li>Buat project di <b>supabase.com</b>.</li>
      <li>Jalankan <code>supabase/schema.sql</code> di SQL Editor Supabase.</li>
      <li>Buka halaman <b>Pengaturan &gt; Koneksi Supabase</b>, isi URL &amp; anon key, lalu uji koneksi.</li>
      <li>Simpan — auth dan database asli akan aktif otomatis setelah halaman dimuat ulang.</li></ol>
      <p class="small text-muted">Akun demo: <code>demo@sentinel.id</code> / <code>demo1234</code> (USER) dan <code>admin@sentinel.id</code> / <code>admin1234</code> (SUPER ADMIN).</p>`,
    foot: `<a class="btn btn-primary" href="settings.html">${icon('settings')} Buka Pengaturan</a><button class="btn" data-modal-close>Mengerti</button>`
  });
}

/* ================= IKON HIDRASI (dipakai HTML statis) ================= */
function hydrateIcons(root) {
  (root || document).querySelectorAll('[data-icon]').forEach(el => {
    el.innerHTML = icon(el.dataset.icon);
  });
}

/* ================= BOOTSTRAP HALAMAN ================= */
(async function bootApp() {
  Theme.apply();
  Branding.apply();
  hydrateIcons();
  const body = document.body;
  const page = body.dataset.page || '';
  const isPublic = body.dataset.public === 'true';
  try { await window.SentinelReady; } catch (_) { return; }

  if (isPublic) {
    // Halaman publik: hanya theme + status login (redirect tombol)
    const user = await SB.auth.getUser().catch(() => null);
    document.querySelectorAll('[data-auth-cta]').forEach(a => {
      if (user) { a.href = 'dashboard.html'; a.innerHTML = a.dataset.authCta || 'Buka Dashboard'; }
      else if (a.dataset.authGuest) { a.href = a.dataset.authGuest; }
    });
    document.querySelectorAll('[data-logged-in-only]').forEach(el2 => el2.classList.toggle('hidden', !user));
    document.querySelectorAll('[data-guest-only]').forEach(el2 => el2.classList.toggle('hidden', !!user));
    const demoChip = document.getElementById('landing-demo');
    if (demoChip && SB.isDemo) demoChip.classList.remove('hidden');
    window.dispatchEvent(new CustomEvent('sentinel:public-ready', { detail: { user } }));
    Branding.syncFromServer();
    registerPWA();
    return;
  }
  if (body.dataset.authOnly === 'true') { Branding.syncFromServer(); registerPWA(); return; }

  const ok = await Shell.render(page);
  if (!ok) return;
  Branding.syncFromServer();
  registerPWA();
  // Jalankan modul halaman setelah shell siap.
  // Catatan: skrip modul halaman (mis. dashboard.js) dieksekusi SETELAH app.js,
  // sedangkan await di atas bisa selesai sebelum skrip itu jalan — jadi init
  // ditunda sampai seluruh skrip halaman selesai (DOMContentLoaded).
  const startModule = () => {
    try {
      let inst = null;
      const reg = window.PageModules ? window.PageModules[page] : null;
      if (typeof reg === 'function') inst = reg();                 // factory
      else if (reg && typeof reg.init === 'function') inst = reg;  // objek ter-instantiate
      else if (window.PageModule && typeof window.PageModule.init === 'function') {
        inst = window.PageModule; // modul yang menginisialisasi dirinya (mis. dashboard.js)
      }
      if (inst && typeof inst.init === 'function') {
        Promise.resolve(inst.init()).catch(e => { console.error('PageModule error:', e); SentUI.toast('err', 'Kesalahan modul', e.message); });
      }
    } catch (e) { console.error('PageModule error:', e); SentUI.toast('err', 'Kesalahan modul', e.message); }
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', startModule);
  else startModule();
})();

function registerPWA() {
  if ('serviceWorker' in navigator && location.protocol.startsWith('http')) {
    navigator.serviceWorker.register('sw.js').catch(() => {});
  }
}
