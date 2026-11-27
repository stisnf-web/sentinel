/* ============================================================
   SENTINEL — reports.js
   ------------------------------------------------------------
   1. Security Incident Report: CRUD laporan insiden, bukti
      pendukung (base64 ≤ 1MB), Export PDF & Excel, filter,
      riwayat insiden.
   2. Security Alert Center: pusat notifikasi keamanan dengan
      kategori, tingkat risiko, status tindak lanjut.
   ============================================================ */

'use strict';

window.PageModulesShared = window.PageModulesShared || {};

/* ================= INCIDENT REPORT ================= */
window.PageModulesShared.IncidentReport = function () {
  const el = sel => document.querySelector(sel);
  const THREATS = ['Phishing / Penipuan Online', 'Social Engineering', 'Indikasi Penyadapan', 'Penipuan Investasi', 'Pemerasan / Sextortion', 'Kebocoran Data', 'Akses Akun Tidak Sah', 'Tautan / Situs Berbahaya', 'File Berbahaya', 'Lainnya'];
  const STATUSES = { open: 'Terbuka', in_progress: 'Ditangani', resolved: 'Selesai' };
  const SEV = { low: 'LOW', medium: 'MEDIUM', high: 'HIGH', critical: 'CRITICAL' };
  let incidents = [], filter = { status: 'all', severity: 'all' };

  async function load() {
    try {
      incidents = await SB.db.list('security_incidents', { limit: 300 });
      render();
    } catch (e) { SentUI.toast('err', 'Gagal memuat', e.message); }
  }

  function filtered() {
    return incidents.filter(i =>
      (filter.status === 'all' || i.status === filter.status) &&
      (filter.severity === 'all' || i.severity === filter.severity));
  }

  function render() {
    const tb = document.querySelector('#ir-table tbody');
    const rows = filtered();
    tb.innerHTML = rows.length ? rows.map(i => `
      <tr>
        <td><div class="td-strong">${U.esc(i.title)}</div><div class="tiny text-muted">${U.esc(THREATS.includes(i.threat_type) ? i.threat_type : i.threat_type || '-')}</div></td>
        <td class="td-muted">${U.fmtDay(i.incident_date)} ${U.esc(i.incident_time || '')}</td>
        <td>${SentUI.riskBadge(i.severity === 'critical' ? 'critical' : i.severity === 'high' ? 'high' : i.severity === 'medium' ? 'medium' : 'low')}</td>
        <td>${i.status === 'resolved' ? '<span class="badge b-green">SELESAI</span>' : i.status === 'in_progress' ? '<span class="badge b-yellow">DITANGANI</span>' : '<span class="badge b-red">TERBUKA</span>'}</td>
        <td>${i.evidence_name ? '<span class="badge b-cyan">' + icon('file') + ' bukti</span>' : '<span class="tiny text-muted">—</span>'}</td>
        <td><div class="actions">
          <button class="icon-btn" title="Detail" onclick="window.__irView('${i.id}')">${icon('eye')}</button>
          <button class="icon-btn" title="PDF" onclick="window.__irPDF('${i.id}')">${icon('download')}</button>
          <button class="icon-btn" title="Edit" onclick="window.__irEdit('${i.id}')">${icon('edit')}</button>
          <button class="icon-btn" title="Hapus" onclick="window.__irDel('${i.id}')">${icon('trash')}</button>
        </div></td>
      </tr>`).join('') : `<tr><td colspan="6">${SentUI.emptyRow('Belum ada laporan insiden. Gunakan "Tambah Laporan".')}</td></tr>`;

    // Ringkasan
    const open = incidents.filter(i => i.status !== 'resolved').length;
    el('#ir-summary').innerHTML = `
      <div class="stat-list">
        <div class="stat-row"><span>Total laporan</span><span class="s-val">${incidents.length}</span></div>
        <div class="stat-row"><span>Belum selesai</span><span class="s-val ${open ? 'text-orange' : 'text-green'}">${open}</span></div>
        <div class="stat-row"><span>Kritis</span><span class="s-val ${incidents.some(i => i.severity === 'critical') ? 'text-red' : ''}">${incidents.filter(i => i.severity === 'critical').length}</span></div>
        <div class="stat-row"><span>Dengan bukti</span><span class="s-val">${incidents.filter(i => i.evidence_name).length}</span></div>
      </div>`;
  }

  function form(i) {
    return `<div class="form-grid">
      <div class="field full"><label class="req">Judul insiden</label><input id="ir-title" class="input" maxlength="120" placeholder="cth: SMS phishing mengaku bank" value="${U.esc(i?.title || '')}"></div>
      <div class="field"><label class="req">Tanggal kejadian</label><input id="ir-date" type="date" class="input" value="${i?.incident_date || ''}"></div>
      <div class="field"><label>Waktu kejadian</label><input id="ir-time" type="time" class="input" value="${i?.incident_time || ''}"></div>
      <div class="field"><label class="req">Jenis ancaman</label><select id="ir-threat" class="input">${THREATS.map(t => `<option ${i?.threat_type === t ? 'selected' : ''}>${t}</option>`).join('')}</select></div>
      <div class="field"><label class="req">Tingkat risiko</label><select id="ir-sev" class="input">
        ${Object.entries(SEV).map(([k, v]) => `<option value="${k}" ${i?.severity === k ? 'selected' : ''}>${v}</option>`).join('')}</select></div>
      <div class="field"><label>Status penanganan</label><select id="ir-status" class="input">
        ${Object.entries(STATUSES).map(([k, v]) => `<option value="${k}" ${i?.status === k ? 'selected' : ''}>${v}</option>`).join('')}</select></div>
      <div class="field full"><label class="req">Kronologi</label><textarea id="ir-chrono" class="input" rows="4" maxlength="4000" placeholder="Tuliskan kronologi kejadian selengkap mungkin...">${U.esc(i?.chronology || '')}</textarea></div>
      <div class="field full"><label>Rekomendasi tindakan</label><textarea id="ir-rec" class="input" rows="2" maxlength="1500" placeholder="Tindakan yang disarankan / sudah dilakukan...">${U.esc(i?.recommendation || '')}</textarea></div>
      <div class="field full"><label>Bukti pendukung (gambar/PDF/maks 1 MB — disimpan terenkripsi di database Anda)</label>
        <input id="ir-evidence" type="file" class="input" accept="image/*,.pdf,.txt">
        ${i?.evidence_name ? `<div class="hint">Bukti saat ini: <b>${U.esc(i.evidence_name)}</b> <label class="check-row" style="display:inline"><input type="checkbox" id="ir-ev-del"> hapus bukti</label></div>` : ''}
      </div>
    </div>`;
  }

  function openForm(i) {
    const isEdit = !!i;
    if (!isEdit) {
      const d = new Date();
      i = { incident_date: d.toISOString().slice(0, 10), incident_time: d.toTimeString().slice(0, 5), status: 'open', severity: 'medium' };
    }
    const m = SentUI.modal({
      title: isEdit ? 'Edit Laporan Insiden' : 'Tambah Laporan Insiden', icon: 'clipboard', large: true,
      body: form(i),
      foot: `<button class="btn" data-modal-close>Batal</button>
        <button class="btn" id="ir-ai-btn"><span data-icon="bot"></span> Rekomendasi AI</button>
        <button class="btn btn-primary" id="ir-save"><span data-icon="save"></span> Simpan</button>`
    });
    hydrateIcons(m.el);
    m.el.querySelector('#ir-save').addEventListener('click', async () => {
      const title = U.sanitizeText(m.el.querySelector('#ir-title').value, 120);
      const chrono = U.sanitizeText(m.el.querySelector('#ir-chrono').value, 4000);
      const date = m.el.querySelector('#ir-date').value;
      if (!title || !date || !chrono) { SentUI.toast('warn', 'Lengkapi judul, tanggal, dan kronologi'); return; }
      const row = {
        title, chronology: chrono,
        incident_date: date, incident_time: m.el.querySelector('#ir-time').value,
        threat_type: m.el.querySelector('#ir-threat').value,
        severity: m.el.querySelector('#ir-sev').value,
        status: m.el.querySelector('#ir-status').value,
        recommendation: U.sanitizeText(m.el.querySelector('#ir-rec').value, 1500)
      };
      const f = m.el.querySelector('#ir-evidence').files[0];
      const delEv = m.el.querySelector('#ir-ev-del')?.checked;
      if (f) {
        if (f.size > SENTINEL_CONFIG.EVIDENCE_MAX_KB * 1024) { SentUI.toast('err', 'Bukti terlalu besar', 'Maksimal 1 MB.'); return; }
        const allowed = ['image/jpeg', 'image/png', 'image/webp', 'application/pdf', 'text/plain'];
        if (!allowed.includes(f.type) && !/\.(jpe?g|png|webp|pdf|txt)$/i.test(f.name)) { SentUI.toast('err', 'Tipe bukti tidak diizinkan', 'Gunakan gambar, PDF, atau teks.'); return; }
        row.evidence_name = U.sanitizeText(f.name, 120);
        row.evidence_type = f.type || 'application/octet-stream';
        row.evidence_b64 = await new Promise(r => { const fr = new FileReader(); fr.onload = () => r(fr.result); fr.readAsDataURL(f); });
      } else if (delEv) { row.evidence_name = null; row.evidence_b64 = null; row.evidence_type = null; }
      try {
        if (isEdit) await SB.db.update('security_incidents', i.id, row);
        else {
          const rec = await SB.db.insert('security_incidents', row);
          await SB.db.insert('security_scans', { scan_type: 'incident', target: title, verdict: row.severity === 'critical' ? 'critical' : row.severity, risk_score: row.severity === 'critical' ? 90 : row.severity === 'high' ? 70 : row.severity === 'medium' ? 45 : 20, details: { threat: row.threat_type } });
          if (['high', 'critical'].includes(row.severity)) {
            await SentinelAlerts.create({ category: row.threat_type.includes('Phishing') ? 'Phishing Alert' : 'Suspicious Activity', severity: row.severity, title: `Insiden baru: ${title}`, description: row.threat_type, source: 'Security Incident Report', recommendation: 'Tinjau kronologi dan lakukan tindakan pemulihan.' });
          }
        }
        m.close(); SentUI.toast('ok', 'Laporan tersimpan'); load();
      } catch (e) { SentUI.toast('err', 'Gagal menyimpan', e.message); }
    });
    m.el.querySelector('#ir-ai-btn').addEventListener('click', async () => {
      const title = U.sanitizeText(m.el.querySelector('#ir-title').value, 120);
      const chrono = U.sanitizeText(m.el.querySelector('#ir-chrono').value, 4000);
      if (!chrono) { SentUI.toast('warn', 'Isi kronologi dulu'); return; }
      const btn = m.el.querySelector('#ir-ai-btn');
      btn.disabled = true;
      try {
        const ai = await SentinelAI.analyzeIncident({ title, chronology: chrono, threat_type: m.el.querySelector('#ir-threat').value, severity: m.el.querySelector('#ir-sev').value });
        m.el.querySelector('#ir-rec').value = [ai.summary, ...ai.recommendations].join('\n');
        SentUI.toast('ok', 'Rekomendasi AI ditambahkan');
      } catch (e) { SentUI.toast('err', 'AI gagal', e.message); }
      btn.disabled = false;
    });
  }

  function view(i) {
    const m = SentUI.modal({
      title: i.title, icon: 'clipboard', large: true,
      body: `<div class="banner bn-warn">${SentUI.riskBadge(i.severity)} <b>${U.esc(THREATS.includes(i.threat_type) ? i.threat_type : i.threat_type || '-')}</b> · ${U.fmtDay(i.incident_date)} ${U.esc(i.incident_time || '')} · ${i.status === 'resolved' ? 'SELESAI' : i.status === 'in_progress' ? 'DITANGANI' : 'TERBUKA'}</div>
        <h4>Kronologi</h4><p class="small" style="white-space:pre-wrap">${U.esc(i.chronology || '-')}</p>
        ${i.recommendation ? `<h4>Rekomendasi</h4><p class="small" style="white-space:pre-wrap">${U.esc(i.recommendation)}</p>` : ''}
        ${i.evidence_name ? `<h4>Bukti: ${U.esc(i.evidence_name)}</h4>${i.evidence_type?.startsWith('image') ? `<img src="${i.evidence_b64}" alt="Bukti insiden" style="max-width:100%;border-radius:10px;border:1px solid var(--border)">` : i.evidence_type === 'application/pdf' ? `<iframe src="${i.evidence_b64}" style="width:100%;height:320px;border:1px solid var(--border);border-radius:10px"></iframe>` : '<p class="tiny text-muted">Bukti non-tampilan (unduh via Export).</p>'}` : ''}`,
      foot: `<button class="btn" data-modal-close>Tutup</button><button class="btn btn-primary" id="ir-pdf"><span data-icon="download"></span> Export PDF</button>`
    });
    m.el.querySelector('#ir-pdf').addEventListener('click', () => exportPDF(i));
  }

  async function exportPDF(i) {
    await SentinelExport.toPDF('LAPORAN INSIDEN KEAMANAN', `${i.title} · ${U.fmtDay(i.incident_date)} ${i.incident_time || ''}`, [
      { title: 'Informasi Insiden', rows: [
        ['Judul', i.title], ['Jenis ancaman', i.threat_type], ['Tanggal & waktu', `${U.fmtDay(i.incident_date)} ${i.incident_time || ''}`],
        ['Tingkat risiko', SEV[i.severity] || i.severity], ['Status penanganan', STATUSES[i.status] || i.status],
        ['Bukti pendukung', i.evidence_name || 'tidak ada'], ['Dibuat', U.fmtDate(i.created_at)]
      ]},
      { title: 'Kronologi', paragraph: i.chronology || '-' },
      { title: 'Rekomendasi Tindakan', paragraph: i.recommendation || '-' },
      { title: 'Catatan', paragraph: 'Dokumen dihasilkan otomatis oleh SENTINEL SECURITY INTELLIGENCE. Seluruh informasi merupakan laporan pengguna; verifikasi bukti independen diperlukan untuk proses hukum.' }
    ], 'insiden-' + (i.incident_date || 'laporan'));
  }

  async function del(i) {
    if (!(await SentUI.confirm('Hapus laporan insiden ini beserta buktinya?'))) return;
    await SB.db.remove('security_incidents', i.id); load(); SentUI.toast('ok', 'Laporan dihapus');
  }

  function bindFilters() {
    document.querySelectorAll('[data-ir-status]').forEach(b => b.addEventListener('click', () => {
      document.querySelectorAll('[data-ir-status]').forEach(x => x.classList.remove('active'));
      b.classList.add('active'); filter.status = b.dataset.irStatus; render();
    }));
    document.querySelectorAll('[data-ir-sev]').forEach(b => b.addEventListener('click', () => {
      document.querySelectorAll('[data-ir-sev]').forEach(x => x.classList.remove('active'));
      b.classList.add('active'); filter.severity = b.dataset.irSev; render();
    }));
  }

  return {
    init() {
      SentUI.bindTabs();
      bindFilters();
      el('#btn-ir-add').addEventListener('click', () => openForm(null));
      el('#btn-ir-excel').addEventListener('click', () => SentinelExport.toExcel(filtered(), [
        { label: 'Judul', key: 'title' }, { label: 'Jenis', key: 'threat_type' },
        { label: 'Tanggal', key: 'incident_date' }, { label: 'Waktu', key: 'incident_time' },
        { label: 'Risiko', key: 'severity' }, { label: 'Status', get: r => STATUSES[r.status] || r.status },
        { label: 'Kronologi', key: 'chronology' }, { label: 'Rekomendasi', key: 'recommendation' }
      ], 'sentinel-laporan-insiden'));
      window.__irEdit = id => openForm(incidents.find(x => x.id === id));
      window.__irDel = id => del(incidents.find(x => x.id === id));
      window.__irView = id => view(incidents.find(x => x.id === id));
      window.__irPDF = id => exportPDF(incidents.find(x => x.id === id));
      load();
    }
  };
}();

/* ================= ALERT CENTER ================= */
window.PageModulesShared.AlertCenter = function () {
  const el = sel => document.querySelector(sel);
  const CATS = ['Critical Alert', 'Suspicious Activity', 'Phishing Alert', 'Account Security Alert', 'Network Warning', 'Device Security Warning'];
  const COLORS = { critical: 'var(--red)', high: 'var(--orange)', warning: 'var(--yellow)', medium: 'var(--yellow)', info: 'var(--cyan)' };
  let alerts = [], filter = { cat: 'all', sev: 'all', status: 'all' };

  async function load() {
    try {
      alerts = await SB.db.list('security_alerts', { limit: 300 });
      render();
    } catch (e) { SentUI.toast('err', 'Gagal memuat', e.message); }
  }

  function render() {
    const rows = alerts.filter(a =>
      (filter.cat === 'all' || a.category === filter.cat) &&
      (filter.sev === 'all' || a.severity === filter.sev) &&
      (filter.status === 'all' || a.status === filter.status));
    el('#alert-list').innerHTML = rows.length ? rows.map(a => `
      <div class="alert-row" style="--al-color:${COLORS[a.severity] || 'var(--muted)'}">
        <div class="a-icon">${icon(a.severity === 'critical' || a.severity === 'high' ? 'warn' : 'info')}</div>
        <div style="flex:1;min-width:0">
          <div class="a-title">${U.esc(a.title)} ${SentUI.riskBadge(a.severity)} ${a.status === 'open' ? '<span class="badge b-red">BELUM DITANGANI</span>' : a.status === 'acknowledged' ? '<span class="badge b-yellow">DIPROSES</span>' : '<span class="badge b-green">SELESAI</span>'}</div>
          <div class="a-desc">${U.esc(a.description || '')}</div>
          ${a.recommendation ? `<div class="a-desc text-cyan">Rekomendasi: ${U.esc(a.recommendation)}</div>` : ''}
          <div class="a-meta"><span>${U.fmtDate(a.created_at)}</span><span>Kategori: ${U.esc(a.category)}</span><span>Sumber: ${U.esc(a.source || 'Sistem')}</span></div>
        </div>
        <div class="actions" style="flex-direction:column">
          ${a.status === 'open' ? `<button class="btn btn-sm" data-ack="${a.id}">Proses</button>` : ''}
          ${a.status !== 'resolved' ? `<button class="btn btn-sm btn-green" data-res="${a.id}">Selesaikan</button>` : ''}
          <button class="icon-btn" title="Hapus" data-del="${a.id}">${icon('trash')}</button>
        </div>
      </div>`).join('') : `<div class="table-empty">${icon('bell')}<div>Tidak ada peringatan sesuai filter.</div></div>`;

    el('#alert-list').querySelectorAll('[data-ack]').forEach(b => b.addEventListener('click', () => setStatus(b.dataset.ack, 'acknowledged')));
    el('#alert-list').querySelectorAll('[data-res]').forEach(b => b.addEventListener('click', () => setStatus(b.dataset.res, 'resolved')));
    el('#alert-list').querySelectorAll('[data-del]').forEach(b => b.addEventListener('click', async () => {
      if (!(await SentUI.confirm('Hapus peringatan ini?'))) return;
      await SB.db.remove('security_alerts', b.dataset.del); load(); NotifCenter.refreshBadge();
    }));

    // statistik
    el('#alert-stats').innerHTML = `
      <div class="indicator-grid">
        <div class="indicator"><span class="status-dot d-red"></span> Kritis: <b>${alerts.filter(a => a.severity === 'critical').length}</b></div>
        <div class="indicator"><span class="status-dot d-orange"></span> Tinggi: <b>${alerts.filter(a => a.severity === 'high').length}</b></div>
        <div class="indicator"><span class="status-dot d-yellow"></span> Peringatan: <b>${alerts.filter(a => ['warning', 'medium'].includes(a.severity)).length}</b></div>
        <div class="indicator"><span class="status-dot d-cyan"></span> Info: <b>${alerts.filter(a => ['info', 'low'].includes(a.severity)).length}</b></div>
      </div>`;
  }

  async function setStatus(id, status) {
    try {
      await SB.db.update('security_alerts', id, { status, updated_at: U.now() });
      load(); NotifCenter.refreshBadge();
      window.dispatchEvent(new CustomEvent('sentinel:alerts-changed'));
      SentUI.toast('ok', 'Status diperbarui');
    } catch (e) { SentUI.toast('err', 'Gagal', e.message); }
  }

  function bindFilters() {
    document.querySelectorAll('[data-al-filter]').forEach(b => b.addEventListener('click', () => {
      const [k, v] = b.dataset.alFilter.split('=');
      document.querySelectorAll(`[data-al-filter^="${k}="]`).forEach(x => x.classList.remove('active'));
      b.classList.add('active'); filter[k] = v; render();
    }));
  }

  return {
    init() {
      bindFilters(); load();
      el('#btn-alert-clear').addEventListener('click', () => NotifCenter.markAllRead());
      window.addEventListener('sentinel:alerts-changed', load);
    }
  };
}();

/* ---------- Registrasi modul halaman (dipilih app.js via data-page) ---------- */
window.PageModules = window.PageModules || {};
window.PageModules['incident-report'] = window.PageModulesShared.IncidentReport;
window.PageModules['alert-center'] = window.PageModulesShared.AlertCenter;
