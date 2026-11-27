/* ============================================================
   SENTINEL — admin.js (Admin Dashboard)
   Hak akses: ADMIN & SUPER ADMIN (diperiksa dari role profil).
   Fitur: statistik seluruh data, manajemen pengguna & role,
   log AI, pengaturan sistem, backup data.
   ============================================================ */

'use strict';

window.PageModulesShared = window.PageModulesShared || {};
window.PageModulesShared.Admin = function () {
  const el = sel => document.querySelector(sel);
  const ROLE_LABEL2 = { super_admin: 'SUPER ADMIN', admin: 'ADMIN', security_analyst: 'SECURITY ANALYST', user: 'USER' };
  const TABLES = ['security_scans', 'message_analyses', 'link_analyses', 'application_audits', 'network_audits',
    'account_security', 'file_analyses', 'security_incidents', 'security_alerts', 'ai_analysis_logs'];
  let users = [];

  function isSuper() { return SB.auth.getRole() === 'super_admin'; }

  async function loadStats() {
    const box = el('#admin-stats');
    const rows = [];
    for (const t of TABLES) {
      try { const list = await SB.db.list(t, { limit: 1000 }); rows.push({ t, n: list.length, list }); }
      catch (_) { rows.push({ t, n: 0, list: [] }); }
    }
    box.innerHTML = rows.map(r => `<div class="stat-row"><span>${r.t}</span><span class="s-val">${r.n}</span></div>`).join('');
    // audit log ringkas
    const logs = (rows.find(r => r.t === 'ai_analysis_logs') || {}).list || [];
    el('#admin-logs').innerHTML = logs.slice(0, 12).map(l => `
      <div class="alert-row" style="--al-color:var(--cyan)">
        <div class="a-icon">${icon('terminal')}</div>
        <div style="min-width:0"><div class="a-title">${U.esc((l.question || '').slice(0, 60)) || l.log_type}</div>
        <div class="a-desc">${U.esc((l.answer_summary || '').slice(0, 110))}</div>
        <div class="a-meta"><span>${U.fmtDate(l.created_at)}</span><span>${U.esc(l.backend || '')}</span></div></div>
      </div>`).join('') || '<div class="table-empty">Belum ada log AI.</div>';
  }

  async function loadUsers() {
    const roleWrap = el('#admin-users-wrap');
    if (!['admin', 'super_admin'].includes(SB.auth.getRole())) {
      roleWrap.innerHTML = `<div class="banner bn-danger"><span data-icon="lock"></span><div><b>Akses ditolak.</b> Halaman ini hanya untuk ADMIN & SUPER ADMIN.</div></div>`;
      return;
    }
    try {
      users = await SB.profiles.list();
      el('#admin-users').innerHTML = users.map(u => `
        <tr><td class="td-strong">${U.esc(u.full_name || '-')}<div class="tiny text-muted">${U.esc(u.email || '')}</div></td>
        <td>${isSuper()
          ? `<select class="input" style="width:auto;padding:5px 8px" data-role-for="${u.id}" ${u.id === SB.auth.getProfile()?.id ? 'disabled' : ''}>
              ${Object.entries(ROLE_LABEL2).map(([k, v]) => `<option value="${k}" ${u.role === k ? 'selected' : ''}>${v}</option>`).join('')}</select>`
          : `<span class="badge b-gray">${ROLE_LABEL2[u.role] || u.role}</span>`}</td>
        <td class="td-muted">${U.fmtDate(u.created_at)}</td>
        <td class="td-muted">${u.last_sign_in_at ? U.fmtDate(u.last_sign_in_at) : '-'}</td></tr>`).join('');
      el('#admin-users').querySelectorAll('[data-role-for]').forEach(s => s.addEventListener('change', async () => {
        try { await SB.profiles.setRole(s.dataset.roleFor, s.value); SentUI.toast('ok', 'Role diperbarui'); }
        catch (e) { SentUI.toast('err', 'Gagal', e.message); }
      }));
    } catch (e) {
      el('#admin-users-wrap').innerHTML = `<div class="banner bn-warn"><span data-icon="warn"></span><div>Gagal memuat pengguna: ${U.esc(e.message)}</div></div>`;
    }
  }

  async function loadSettings() {
    try {
      const s = await SB.db.getSettings();
      el('#set-notif').checked = s.settings?.notifications !== false;
      el('#set-ai').checked = s.settings?.ai_deep_analysis !== false;
      el('#set-threshold').value = s.settings?.risk_threshold || 'medium';
    } catch (_) {}
  }

  async function saveSettings() {
    try {
      await SB.db.saveSettings({
        notifications: el('#set-notif').checked,
        ai_deep_analysis: el('#set-ai').checked,
        risk_threshold: el('#set-threshold').value
      });
      SentUI.toast('ok', 'Pengaturan disimpan');
    } catch (e) { SentUI.toast('err', 'Gagal', e.message); }
  }

  return {
    init() {
      loadStats(); loadUsers(); loadSettings();
      el('#btn-save-settings').addEventListener('click', saveSettings);
      el('#btn-admin-backup').addEventListener('click', () => Backup.exportJSON());
      const dr = el('#btn-demo-reset');
      if (SB.isDemo) {
        dr.classList.remove('hidden');
        dr.addEventListener('click', async () => {
          if (!(await SentUI.confirm('Hapus SEMUA data demo di browser ini (termasuk akun)?'))) return;
          SB.demoResetAll(); location.href = 'login.html';
        });
      }
    }
  };
}();

/* ---------- Registrasi modul halaman (dipilih app.js via data-page) ---------- */
window.PageModules = window.PageModules || {};
window.PageModules['admin'] = window.PageModulesShared.Admin;
