/* ============================================================
   SENTINEL — ai.js (SENTINEL AI)
   ------------------------------------------------------------
   Jembatan ke AI backend. Prioritas backend:
   1. Supabase Edge Functions (production, API key di Secrets)
   2. /api/sentinel-ai (proxy preview sandbox, key di server)
   3. Mode offline lokal (sintesis dari hasil heuristik)

   AI dipaksa membedakan FAKTA / INDIKASI / ASUMSI dan tidak
   boleh menyimpulkan "perangkat disadap" tanpa bukti teknis.
   ============================================================ */

'use strict';

const SentinelAI = (function () {
  let lastCalls = [];
  const LIMIT = 12, WINDOW_MS = 5 * 60 * 1000; // rate limit sisi klien

  function rateLimited() {
    const now = Date.now();
    lastCalls = lastCalls.filter(t => now - t < WINDOW_MS);
    if (lastCalls.length >= LIMIT) return true;
    lastCalls.push(now);
    return false;
  }

  function backend() {
    if (!SB.isDemo) return 'edge';
    return SENTINEL_CONFIG.PREVIEW_AI_ENDPOINT ? 'preview' : 'offline';
  }

  async function callEdge(action, payload) {
    const user = await SB.auth.getUser();
    const { data: { session } } = await SB.client.auth.getSession();
    if (!session) throw new Error('Sesi berakhir. Silakan login ulang.');
    const fnUrl = SENTINEL_CONFIG.SUPABASE_URL.replace(/\/$/, '') + '/functions/v1/' + action;
    const res = await fetch(fnUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer ' + session.access_token,
        'apikey': SENTINEL_CONFIG.SUPABASE_ANON_KEY
      },
      body: JSON.stringify(payload)
    });
    if (!res.ok) {
      const txt = await res.text().catch(() => '');
      throw new Error(`Edge Function ${action} gagal (${res.status}) ${txt.slice(0, 140)}`);
    }
    return res.json();
  }

  async function callPreview(action, payload) {
    const res = await fetch(SENTINEL_CONFIG.PREVIEW_AI_ENDPOINT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action, payload })
    });
    if (!res.ok) {
      const txt = await res.text().catch(() => '');
      throw new Error(`AI proxy gagal (${res.status}) ${txt.slice(0, 140)}`);
    }
    return res.json();
  }

  function normalize(res) {
    // Standarkan bentuk respons: {summary, facts, indications, assumptions, recommendations} atau {reply}
    if (res.reply !== undefined) return res;
    return {
      summary: res.summary || '',
      facts: res.facts || [],
      indications: res.indications || [],
      assumptions: res.assumptions || [],
      recommendations: res.recommendations || []
    };
  }

  function offlineFromFindings(kind, input, local) {
    const fs = local.findings || [];
    const top = fs.slice().sort((a, b) => b.weight - a.weight).slice(0, 3);
    return {
      backend: 'offline',
      summary: kind === 'message'
        ? `Analisis lokal menemukan ${fs.length} indikator dengan skor ${local.score}/100. ${top[0] ? 'Temuan utama: ' + top[0].title + '.' : ''} Koneksi AI tidak tersedia sehingga telaah lanjutan tidak dapat dilakukan; kesimpulan berbasis pola statistik, bukan kepastian.`
        : `Analisis struktural menemukan ${fs.length} temuan pada tautan dengan skor ${local.score}/100. ${top[0] ? 'Temuan utama: ' + top[0].title + '.' : ''} Tanpa koneksi AI, reputasi domain tidak dapat diperiksa.`,
      facts: [
        `Skor heuristik: ${local.score}/100 (kategori ${(local.verdict || 'low').toUpperCase()})`,
        fs.length ? `${fs.length} pola dikenali: ${fs.map(f => f.title).join(', ')}` : 'Tidak ada pola berbahaya yang dikenali mesin lokal'
      ],
      indications: top.map(f => f.title + ' — ' + (f.desc || '').slice(0, 120)),
      assumptions: ['Penilaian AI menyeluruh tidak tersedia; belum ada bukti penuh hingga reputasi/domain diperiksa'],
      recommendations: [
        kind === 'message' ? 'Jangan membalas atau mengirim OTP/data pribadi kepada pengirim.' : 'Jangan login atau memasukkan data di tautan ini.',
        'Verifikasi melalui kanal resmi (aplikasi bank/situs resmi yang Anda ketahui).',
        'Periksa kembali koneksi AI pada konfigurasi untuk telaah lebih dalam.'
      ]
    };
  }

  return {
    backend,
    badge() {
      const b = backend();
      const map = { edge: ['b-green', 'EDGE FUNCTION'], preview: ['b-cyan', 'AI PREVIEW'], offline: ['b-gray', 'MODE OFFLINE'] };
      const m = map[b];
      return `<span class="badge ${m[0]}">${m[1]}</span>`;
    },
    async _call(action, payload) {
      if (rateLimited()) throw new Error('Batas permintaan AI tercapai (maks ' + LIMIT + ' dalam 5 menit). Tunggu sebentar.');
      const b = backend();
      if (b === 'edge') return callEdge(action, payload);
      if (b === 'preview') return callPreview(action, payload);
      throw Object.assign(new Error('offline'), { offline: true });
    },

    async analyzeMessage(text, local) {
      try {
        return normalize(await this._call('analyze-message', { text: String(text).slice(0, SENTINEL_CONFIG.MESSAGE_MAX_CHARS), local_findings: local.findings, local_score: local.score, verdict: local.verdict }));
      } catch (e) { if (e.offline) return offlineFromFindings('message', text, local); throw e; }
    },
    async analyzeLink(url, local) {
      try {
        return normalize(await this._call('analyze-link', { url, local_findings: local.findings, local_score: local.score, verdict: local.verdict }));
      } catch (e) { if (e.offline) return offlineFromFindings('link', url, local); throw e; }
    },
    async analyzeFileMeta(meta, localFindings) {
      try {
        return normalize(await this._call('analyze-file', { meta, local_findings: localFindings }));
      } catch (e) { if (e.offline) return offlineFromFindings('file', meta.name, { score: localFindings.riskScore || 0, verdict: localFindings.verdict, findings: localFindings.findings || [] }); throw e; }
    },
    async analyzeApplication(app) {
      try {
        return normalize(await this._call('analyze-application', app));
      } catch (e) { if (e.offline) throw e; throw e; }
    },
    async analyzeIncident(incident) {
      try {
        return normalize(await this._call('analyze-incident', incident));
      } catch (e) { if (e.offline) throw e; throw e; }
    },

    async chat(history) {
      // history: [{role:'user'|'assistant', content}]
      try {
        const res = await this._call('security-assistant', { history: history.slice(-12) });
        return res.reply || res.summary || '...';
      } catch (e) {
        if (e.offline) {
          // Fallback offline: basis pengetahuan lokal ringkas
          const last = (history.filter(h => h.role === 'user').pop() || {}).content || '';
          return OfflineKB.answer(last);
        }
        throw e;
      }
    }
  };
})();

/* Basis pengetahuan lokal untuk fallback offline */
const OfflineKB = {
  topics: [
    { k: [/penyadapan|disadap|spyware|sadap/i], a: `Saya menjalankan mode offline (tanpa AI backend). Indikasi penyadapan **bisa diperiksa indikasinya** lewat modul Anti-Penyadapan: daftar aplikasi asing, izin Accessibility/Device Admin, penurunan baterai drastis, riwayat restart aneh, dan aktivitas data gelap. <b>FAKTA:</b> aplikasi browser tidak dapat membaca sistem operasi secara langsung. <b>INDIKASI:</b> hanya gabungan gejala yang bisa dinilai. Gunakan Play Protect / Safety Check iOS untuk pemeriksaan tingkat sistem, dan jangan tarik kesimpulan disadap tanpa bukti teknis.` },
    { k: [/otp|kode verifikasi/i], a: `Prinsip mutlak: <b>kode OTP tidak boleh diberikan kepada siapa pun</b>, termasuk yang mengaku pihak bank/polisi/operator. Penipuan OTP umumnya: (1) penipu mencoba login/top-up atas nama Anda, (2) Anda diminta "konfirmasi kode", (3) dana/hak akses hilang. Jika sudah terlanjur: segera blokir kartu/akun lewat halo bank, ganti password, laporkan ke polisi dengan bukti.` },
    { k: [/phishing|tautan|link|url/i], a: `Cek tautan di modul <b>Pemindai Tautan</b>. Perhatikan domain utama (sebelum slash pertama), TLD murah (.xyz/.top/.tk), penyingkat tautan, kata "login/verifikasi/hadiah", dan imitasi merek (typosquatting). HTTPS <b>bukan</b> bukti legitimasi.` },
    { k: [/wi-?fi|jaringan|hotspot/i], a: `Di Wi-Fi publik: hindari login banking, matikan auto-connect, aktifkan VPN tepercaya bila perlu, periksa SSID duplikat (evil twin), dan gunakan HTTPS di semua situs. Pemindaian jaringan tersedia di modul <b>Monitor Jaringan</b>.` },
    { k: [/password|sandi/i], a: `Gunakan password unik per layanan (min 12 karakter), aktifkan 2FA (lebih baik authenticator app daripada SMS), dan periksa kekuatan password di modul <b>Keamanan Akun</b> — pemeriksaan kebocoran memakai metode k-anonymity sehingga password Anda tidak dikirim utuh.` },
    { k: [/kebocoran data|breach|pwned/i], a: `Jika email Anda bocor: ganti password layanan terdampak (mulai email utama & banking), aktifkan 2FA di mana pun, periksa riwayat login, dan berhenti memakai password itu di layanan lain. Modul Keamanan Akun menyediakan panduan pemulihan lengkap.` },
    { k: [/insiden|lapor|polisi|aduankonten/i], a: `Untuk insiden: catat kronologi + bukti di modul <b>Laporan Insiden</b>, lalu laporkan: Polisi 110, aduankonten.id (Komdigi), hotline bank terkait (blokir rekemen tujuan), dan "Asisten Keamanan Digital" aplikasi bank Anda. Untuk pemerasan (sextortion): jangan bayar, simpan bukti, laporkan.` }
  ],
  answer(q) {
    const t = this.topics.find(x => x.k.some(r => r.test(q)));
    return t ? t.a :
      `Saya berjalan dalam mode offline (AI backend belum terhubung). Saya bisa menjawab topik: penyadapan, OTP/phishing, tautan berbahaya, keamanan Wi-Fi, password & 2FA, kebocoran data, dan prosedur pelaporan insiden. Untuk analisis cerdas penuh, hubungkan Supabase Edge Functions (lihat README). Modul analisis spesifik tetap tersedia di sidebar.`;
  }
};

/* ============================================================
   MODUL HALAMAN — AI ASSISTANT (chat SENTINEL AI)
   ============================================================ */
window.PageModulesShared = window.PageModulesShared || {};
window.PageModulesShared.AIAssistant = function () {
  const el = sel => document.querySelector(sel);
  let history = [];

  function mdLite(s) {
    return U.esc(s).replace(/\*\*(.+?)\*\*/g, '<b>$1</b>').replace(/\n/g, '<br>');
  }

  function bubble(role, content, time) {
    const isUser = role === 'user';
    return `<div class="msg ${isUser ? 'user' : 'ai'}">
      <div class="m-avatar">${icon(isUser ? 'user' : 'bot')}</div>
      <div style="min-width:0"><div class="m-bubble">${mdLite(content)}</div><div class="m-time">${time || U.fmtDate(new Date().toISOString())}</div></div>
    </div>`;
  }

  function render() {
    el('#chat-log').innerHTML = history.map(h => bubble(h.role, h.content, h.time)).join('');
    el('#chat-log').scrollTop = el('#chat-log').scrollHeight;
  }

  async function send(text) {
    text = U.sanitizeText(text, 4000);
    if (!text) return;
    history.push({ role: 'user', content: text, time: U.fmtDate(new Date().toISOString()) });
    render();
    el('#ai-input').value = '';
    // indikator mengetik
    const typing = document.createElement('div');
    typing.className = 'msg ai';
    typing.innerHTML = `<div class="m-avatar">${icon('bot')}</div><div><div class="m-bubble typing-dots"><span></span><span></span><span></span></div></div>`;
    el('#chat-log').appendChild(typing);
    el('#chat-log').scrollTop = el('#chat-log').scrollHeight;
    try {
      const reply = await SentinelAI.chat(history.map(h => ({ role: h.role, content: h.content })));
      history.push({ role: 'assistant', content: reply, time: U.fmtDate(new Date().toISOString()) });
      // log percakapan (ringkas) ke ai_analysis_logs
      try {
        await SB.db.insert('ai_analysis_logs', { log_type: 'assistant', question: text.slice(0, 500), answer_summary: String(reply).slice(0, 1000), backend: SentinelAI.backend() });
      } catch (_) {}
    } catch (e) {
      history.push({ role: 'assistant', content: 'Maaf, terjadi kesalahan: ' + e.message, time: U.fmtDate(new Date().toISOString()) });
    }
    render();
    el('#btn-ai-send').disabled = false;
  }

  async function buildContext() {
    // Sapaan awal dengan konteks keamanan terkini
    let ctx = '';
    try {
      const [alerts, scans] = await Promise.all([
        SB.db.list('security_alerts', { eq: { status: 'open' }, limit: 10 }),
        SB.db.list('security_scans', { limit: 5 })
      ]);
      if (alerts.length) ctx += `Ada ${alerts.length} peringatan keamanan belum ditangani (tertinggi: ${alerts[0].severity}). `;
      if (scans.length) ctx += `Pemeriksaan terakhir: ${scans[0].scan_type} (${scans[0].verdict}). `;
    } catch (_) {}
    history.push({
      role: 'assistant',
      content: `Selamat datang. Saya **SENTINEL AI** — asisten keamanan digital Anda. ${ctx ? 'Konteks terkini: ' + ctx + '. ' : ''}Saya membantu menganalisis indikasi penyadapan, pesan penipuan, tautan berbahaya, serta menyusun rekomendasi & panduan respons insiden.\n\nSaya selalu memisahkan **FAKTA** (temuan terverifikasi), **INDIKASI** (sinyal yang menunjukkan kemungkinan ancaman), dan **ASUMSI** (yang belum terbukti). Saya tidak akan menyimpulkan perangkat Anda disadap tanpa bukti teknis yang memadai.\n\nApa yang bisa saya bantu?`,
      time: U.fmtDate(new Date().toISOString())
    });
    render();
  }

  return {
    init() {
      el('#btn-ai-send').addEventListener('click', () => send(el('#ai-input').value));
      el('#ai-input').addEventListener('keydown', e => {
        if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(el('#ai-input').value); }
      });
      el('#btn-ai-reset').addEventListener('click', () => { history = []; buildContext(); });
      document.querySelectorAll('[data-quick]').forEach(c => c.addEventListener('click', () => send(c.dataset.quick)));
      const badgeEl = el('#ai-backend-badge');
      if (badgeEl) badgeEl.innerHTML = SentinelAI.badge();
      buildContext();
    }
  };
}();

/* ---------- Registrasi modul halaman (dipilih app.js via data-page) ---------- */
window.PageModules = window.PageModules || {};
window.PageModules['ai-assistant'] = window.PageModulesShared.AIAssistant;
