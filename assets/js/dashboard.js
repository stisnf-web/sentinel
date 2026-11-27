/* ============================================================
   SENTINEL — dashboard.js (Security Command Center)
   Menghitung Security Health Score, KPI, grafik, dan aktivitas
   langsung dari database (Supabase / mode demo).
   ============================================================ */

'use strict';

window.PageModule = (function () {
  let trendChart = null, catChart = null;

  const SCAN_LABEL = {
    message: 'Analisis Pesan', link: 'Pindai Tautan', file: 'Analisis File',
    anti_surveillance: 'Cek Anti-Penyadapan', application_audit: 'Audit Aplikasi',
    network: 'Monitor Jaringan', account: 'Keamanan Akun', incident: 'Laporan Insiden', ai: 'SENTINEL AI'
  };

  async function loadAll() {
    const [scans, messages, links, files, alerts, incidents, accounts, audits, networks] = await Promise.all([
      SB.db.list('security_scans', { limit: 500 }),
      SB.db.list('message_analyses', { limit: 300 }),
      SB.db.list('link_analyses', { limit: 300 }),
      SB.db.list('file_analyses', { limit: 300 }),
      SB.db.list('security_alerts', { limit: 300 }),
      SB.db.list('security_incidents', { limit: 200 }),
      SB.db.list('account_security', { limit: 100 }),
      SB.db.list('application_audits', { limit: 200 }),
      SB.db.list('network_audits', { limit: 100 })
    ]);
    return { scans, messages, links, files, alerts, incidents, accounts, audits, networks };
  }

  function computeHealth(d) {
    const openAlerts = d.alerts.filter(a => a.status === 'open');
    const crit = openAlerts.filter(a => a.severity === 'critical').length;
    const high = openAlerts.filter(a => a.severity === 'high').length;
    const med = openAlerts.filter(a => a.severity === 'medium' || a.severity === 'warning').length;
    const low = openAlerts.filter(a => a.severity === 'info' || a.severity === 'low').length;
    const suspMsg = d.messages.filter(m => ['medium', 'high', 'critical'].includes(m.verdict)).length;
    const badLinks = d.links.filter(l => ['high', 'critical'].includes(l.verdict)).length;
    const riskyFiles = d.files.filter(f => ['high', 'critical'].includes(f.verdict)).length;
    const activeIncidents = d.incidents.filter(i => i.status !== 'resolved').length;
    const no2fa = d.accounts.filter(a => !a.two_factor_enabled).length;

    let score = 100;
    score -= Math.min(crit * 10, 30);
    score -= Math.min(high * 6, 24);
    score -= Math.min(med * 3, 15);
    score -= Math.min(low, 5);
    score -= Math.min(suspMsg * 2, 10);
    score -= Math.min(badLinks * 2, 8);
    score -= Math.min(riskyFiles * 2, 6);
    score -= Math.min(activeIncidents * 5, 15);
    score -= Math.min(no2fa * 2, 10);
    score = U.clamp(Math.round(score), 0, 100);

    const breakdown = [
      { name: 'Pesan & komunikasi', val: U.clamp(100 - suspMsg * 8, 0, 100) },
      { name: 'Tautan & situs web', val: U.clamp(100 - badLinks * 8, 0, 100) },
      { name: 'File & dokumen', val: U.clamp(100 - riskyFiles * 8, 0, 100) },
      { name: 'Akun & autentikasi', val: d.accounts.length ? Math.round(100 * (d.accounts.length - no2fa) / d.accounts.length) : 80 },
      { name: 'Insiden terbuka', val: U.clamp(100 - activeIncidents * 12, 0, 100) }
    ];
    return { score, breakdown, stats: { crit, high, med, suspMsg, badLinks, riskyFiles, activeIncidents, no2fa } };
  }

  function setStatus(score) {
    const el = document.getElementById('cmd-status');
    const state = document.getElementById('cmd-state');
    const desc = document.getElementById('cmd-state-desc');
    const num = document.getElementById('gauge-num');
    const arc = document.getElementById('gauge-arc');
    const C = 502.65;
    num.textContent = score;
    arc.style.strokeDashoffset = String(C - C * score / 100);
    let color, label, d;
    if (score >= 80) { color = 'var(--green)'; label = 'GREEN — SECURE'; d = 'Kondisi keamanan digital Anda baik. Pertahankan kebiasaan aman dan periksa berkala.'; }
    else if (score >= 60) { color = 'var(--yellow)'; label = 'YELLOW — WARNING'; d = 'Ada hal yang perlu diperhatikan. Tinjau peringatan terbuka dan selesaikan rekomendasi.'; }
    else if (score >= 40) { color = 'var(--orange)'; label = 'ORANGE — SUSPICIOUS'; d = 'Beberapa indikasi risiko terdeteksi. Lakukan pemeriksaan menyeluruh segera.'; }
    else { color = 'var(--red)'; label = 'RED — CRITICAL THREAT'; d = 'Risiko tinggi terdeteksi. Ikuti panduan respons insiden dan amankan akun Anda.'; }
    el.style.setProperty('--status-color', color);
    arc.style.stroke = color;
    state.textContent = label;
    desc.textContent = d;
    document.getElementById('kpi-protection').textContent = score >= 80 ? 'AKTIF' : score >= 60 ? 'WASPADA' : 'PERIKSA';
    return color;
  }

  function renderKPIs(d, st) {
    document.getElementById('kpi-threats').textContent = st.crit + st.high;
    document.getElementById('kpi-messages').textContent = st.suspMsg;
    document.getElementById('kpi-links').textContent = st.badLinks;
    document.getElementById('kpi-files').textContent = d.files.length;
    document.getElementById('kpi-scans').textContent = d.scans.length;
    document.getElementById('kpi-incidents').textContent = st.activeIncidents;
    const accBadge = document.getElementById('acc-status-badge');
    const accBody = document.getElementById('account-status-body');
    const total = d.accounts.length;
    const with2fa = d.accounts.filter(a => a.two_factor_enabled).length;
    if (!total) {
      document.getElementById('kpi-accounts').textContent = '-';
      accBadge.innerHTML = SentUI.riskBadge('warning');
      accBody.innerHTML = `Belum ada akun yang tercatat. Tambahkan akun Anda di <a href="account-security.html">Keamanan Akun</a> untuk mulai memantau 2FA, password, dan riwayat login.`;
    } else {
      const pct = Math.round(with2fa / total * 100);
      document.getElementById('kpi-accounts').textContent = pct >= 80 ? 'AMAN' : pct >= 50 ? 'WASPADA' : 'RISIKO';
      accBadge.innerHTML = pct >= 80 ? SentUI.riskBadge('secure') : pct >= 50 ? SentUI.riskBadge('warning') : SentUI.riskBadge('suspicious');
      accBody.innerHTML = `
        <div class="stat-list">
          <div class="stat-row"><span>Akun tercatat</span><span class="s-val">${total}</span></div>
          <div class="stat-row"><span>Akun dengan 2FA</span><span class="s-val ${with2fa === total ? 'text-green' : 'text-yellow'}">${with2fa} / ${total}</span></div>
          <div class="stat-row"><span>Akun tanpa 2FA</span><span class="s-val ${st.no2fa ? 'text-red' : 'text-green'}">${st.no2fa}</span></div>
        </div>
        ${SentUI.meter(pct)}
        <div class="tiny text-muted mt-1">${pct}% akun dilindungi autentikasi dua faktor (2FA).</div>`;
    }
  }

  function renderCharts(d) {
    const css = getComputedStyle(document.documentElement);
    const c = n => css.getPropertyValue(n).trim();
    const days = [];
    for (let i = 6; i >= 0; i--) {
      const dt = new Date(); dt.setDate(dt.getDate() - i);
      days.push(dt.toISOString().slice(0, 10));
    }
    const scanCounts = days.map(day => d.scans.filter(s => (s.created_at || '').slice(0, 10) === day).length);
    const alertCounts = days.map(day => d.alerts.filter(a => (a.created_at || '').slice(0, 10) === day).length);
    const labels = days.map(day => new Date(day + 'T00:00').toLocaleDateString('id-ID', { weekday: 'short', day: 'numeric' }));

    const gridCol = 'rgba(130,145,170,.15)', tickCol = c('--muted');
    if (trendChart) trendChart.destroy();
    trendChart = new Chart(document.getElementById('chart-trend'), {
      type: 'line',
      data: {
        labels,
        datasets: [
          { label: 'Pemeriksaan', data: scanCounts, borderColor: c('--cyan'), backgroundColor: 'rgba(34,211,238,.12)', fill: true, tension: .35, borderWidth: 2, pointRadius: 3 },
          { label: 'Peringatan', data: alertCounts, borderColor: c('--red'), backgroundColor: 'rgba(239,68,68,.10)', fill: true, tension: .35, borderWidth: 2, pointRadius: 3 }
        ]
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        interaction: { mode: 'index', intersect: false },
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { color: gridCol }, ticks: { color: tickCol, font: { size: 11 } } },
          y: { beginAtZero: true, precision: 0, grid: { color: gridCol }, ticks: { color: tickCol, font: { size: 11 } } }
        }
      }
    });

    const cats = [
      { label: 'Aman (SAFE/LOW)', n: 0, col: c('--green') },
      { label: 'Peringatan (MEDIUM)', n: 0, col: c('--yellow') },
      { label: 'Mencurigakan (HIGH)', n: 0, col: c('--orange') },
      { label: 'Kritis (CRITICAL)', n: 0, col: c('--red') }
    ];
    [...d.messages, ...d.links, ...d.files].forEach(r => {
      if (['safe', 'low'].includes(r.verdict)) cats[0].n++;
      else if (r.verdict === 'medium') cats[1].n++;
      else if (r.verdict === 'high') cats[2].n++;
      else if (r.verdict === 'critical') cats[3].n++;
    });
    const total = cats.reduce((s, x) => s + x.n, 0);
    if (catChart) catChart.destroy();
    catChart = new Chart(document.getElementById('chart-cat'), {
      type: 'doughnut',
      data: { labels: cats.map(x => x.label), datasets: [{ data: cats.map(x => x.n), backgroundColor: cats.map(x => x.col), borderWidth: 0, hoverOffset: 6 }] },
      options: {
        responsive: true, maintainAspectRatio: false, cutout: '62%',
        plugins: {
          legend: { position: 'bottom', labels: { color: tickCol, font: { size: 10 }, boxWidth: 10, padding: 10 } },
          tooltip: { callbacks: { label: ctx => ` ${ctx.label}: ${ctx.parsed} (${total ? Math.round(ctx.parsed / total * 100) : 0}%)` } }
        }
      }
    });
  }

  function renderAlerts(alerts) {
    const box = document.getElementById('recent-alerts');
    if (!alerts.length) { box.innerHTML = `<div class="table-empty">${icon('bell')}<div>Belum ada peringatan. Semua pemeriksaan Anda tercatat di sini.</div></div>`; return; }
    const colorMap = { critical: 'var(--red)', high: 'var(--orange)', warning: 'var(--yellow)', medium: 'var(--yellow)', info: 'var(--cyan)' };
    box.innerHTML = alerts.slice(0, 6).map(a => `
      <div class="alert-row ${a.status === 'open' ? 'unread' : ''}" style="--al-color:${colorMap[a.severity] || 'var(--muted)'}">
        <div class="a-icon">${icon(a.severity === 'critical' || a.severity === 'high' ? 'warn' : 'info')}</div>
        <div style="min-width:0;flex:1">
          <div class="a-title">${U.esc(a.title)} ${SentUI.riskBadge(a.severity)}</div>
          <div class="a-desc">${U.esc(a.description || '')}</div>
          <div class="a-meta"><span>${U.timeAgo(a.created_at)}</span><span>${U.esc(a.category)}</span><span>Sumber: ${U.esc(a.source || 'Sistem')}</span></div>
        </div>
      </div>`).join('');
  }

  function renderScans(scans) {
    const tb = document.querySelector('#recent-scans tbody');
    if (!scans.length) { tb.innerHTML = `<tr><td colspan="5">${SentUI.emptyRow('Belum ada aktivitas pemeriksaan. Mulai dari Aksi Cepat di atas.')}</td></tr>`; return; }
    tb.innerHTML = scans.slice(0, 8).map(s => {
      const sev = ['safe', 'low'].includes(s.verdict) ? ['b-green', 'text-green'] : s.verdict === 'medium' ? ['b-yellow', 'text-yellow'] : s.verdict === 'high' ? ['b-orange', 'text-orange'] : ['b-red', 'text-red'];
      return `<tr>
        <td class="td-muted">${U.fmtDate(s.created_at)}</td>
        <td class="td-strong">${U.esc(SCAN_LABEL[s.scan_type] || s.scan_type)}</td>
        <td>${U.esc((s.target || '-').slice(0, 42))}${(s.target || '').length > 42 ? '…' : ''}</td>
        <td><span class="badge ${sev[0]}">${U.esc((s.verdict || 'info').toUpperCase())}</span></td>
        <td class="${sev[1]} mono">${s.risk_score ?? '-'}</td>
      </tr>`;
    }).join('');
  }

  async function refresh() {
    try {
      const d = await loadAll();
      const { score, breakdown, stats } = computeHealth(d);
      setStatus(score);
      renderKPIs(d, stats);
      renderCharts(d);
      renderAlerts(d.alerts);
      renderScans(d.scans);
      renderBreakdown(breakdown);
    } catch (e) {
      SentUI.toast('err', 'Gagal memuat data dashboard', e.message);
    }
  }

  function renderBreakdown(items) {
    let box = document.getElementById('score-breakdown');
    if (!box) {
      const card = document.getElementById('card-account-status');
      const div = document.createElement('div');
      div.innerHTML = `<hr class="divider"><div class="card-head"><h3>Rincian Skor</h3></div><div class="score-bars" id="score-breakdown"></div>`;
      card.appendChild(div);
      box = div.querySelector('#score-breakdown');
    }
    box.innerHTML = items.map(i => `
      <div class="sb-row"><span class="sb-name">${U.esc(i.name)}</span>${SentUI.meter(i.val)}<span class="mono small">${i.val}</span></div>`).join('');
  }

  return {
    init() {
      refresh();
      document.getElementById('btn-refresh').addEventListener('click', () => { refresh(); SentUI.toast('info', 'Data dimuat ulang'); });
      window.addEventListener('sentinel:alerts-changed', refresh);
      document.getElementById('btn-export-dash').addEventListener('click', async () => {
        try {
          const scans = await SB.db.list('security_scans', { limit: 500 });
          SentinelExport.toExcel(scans, [
            { label: 'Waktu', key: 'created_at' },
            { label: 'Jenis', get: s => SCAN_LABEL[s.scan_type] || s.scan_type },
            { label: 'Target', key: 'target' },
            { label: 'Hasil', key: 'verdict' },
            { label: 'Skor Risiko', key: 'risk_score' }
          ], 'sentinel-aktivitas-pemeriksaan');
        } catch (e) { SentUI.toast('err', 'Export gagal', e.message); }
      });
    }
  };
})();
