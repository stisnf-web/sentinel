/* ============================================================
   SENTINEL SECURITY INTELLIGENCE — supabase.js
   ------------------------------------------------------------
   Lapisan data & autentikasi aplikasi.

   Terdiri dari dua adapter dengan ANTARMUKA IDENTIK:
   1. SupabaseBackend — dipakai bila SENTINEL_CONFIG diisi
      (Supabase URL + anon key). Data tersimpan di PostgreSQL
      dan dilindungi Row Level Security (RLS).
   2. DemoBackend — dipakai bila konfigurasi kosong. Seluruh
      data disimpan di localStorage browser (mode uji coba).
      Semua modul tetap berfungsi untuk pengujian.

   KEAMANAN:
   - Hanya Supabase ANON KEY yang dipakai di frontend.
   - Service role key TIDAK ADA di file ini (hanya di Edge Functions).
   - Setiap query selalu menyaring user_id (defence in depth,
     di lapisan RLS pun dilindungi).
   ============================================================ */

'use strict';

/* ---------- Util umum ---------- */
const U = {
  uid: () => (crypto.randomUUID ? crypto.randomUUID() : 'id-' + Date.now() + '-' + Math.random().toString(16).slice(2)),
  now: () => new Date().toISOString(),
  esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  },
  fmtDate(iso) {
    if (!iso) return '-';
    const d = new Date(iso);
    return d.toLocaleString('id-ID', { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });
  },
  fmtDay(iso) {
    if (!iso) return '-';
    return new Date(iso).toLocaleDateString('id-ID', { day: '2-digit', month: 'short', year: 'numeric' });
  },
  timeAgo(iso) {
    if (!iso) return '-';
    const s = Math.floor((Date.now() - new Date(iso).getTime()) / 1000);
    if (s < 60) return 'baru saja';
    if (s < 3600) return Math.floor(s / 60) + ' menit lalu';
    if (s < 86400) return Math.floor(s / 3600) + ' jam lalu';
    return Math.floor(s / 86400) + ' hari lalu';
  },
  async sha256Hex(text) {
    if (crypto.subtle) {
      const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
      return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
    }
    // Fallback non-kripto untuk konteks non-secure (khusus demo)
    let h = 5381; for (let i = 0; i < text.length; i++) h = ((h << 5) + h + text.charCodeAt(i)) >>> 0;
    return 'fb-' + h.toString(16);
  },
  clamp(n, a, b) { return Math.max(a, Math.min(b, n)); },
  sanitizeText(s, maxLen) {
    if (typeof s !== 'string') return '';
    let out = s.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '').trim();
    if (maxLen) out = out.slice(0, maxLen);
    return out;
  }
};

const ROLE_LABEL = {
  super_admin: 'SUPER ADMIN', admin: 'ADMIN', security_analyst: 'SECURITY ANALYST', user: 'USER'
};

/* ============================================================
   ADAPTER 1 — SUPABASE PRODUCTION
   ============================================================ */
function createSupabaseBackend() {
  const client = window.supabase.createClient(
    SENTINEL_CONFIG.SUPABASE_URL, SENTINEL_CONFIG.SUPABASE_ANON_KEY,
    { auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: true } }
  );
  let currentUser = null, currentProfile = null;

  async function loadProfile(userId) {
    const { data, error } = await client.from('profiles').select('*').eq('id', userId).maybeSingle();
    if (error) throw error;
    currentProfile = data || null;
    return currentProfile;
  }

  return {
    mode: 'supabase',
    client,
    async init() {
      const { data: { session } } = await client.auth.getSession();
      if (session?.user) {
        currentUser = session.user;
        try { await loadProfile(session.user.id); } catch (e) { console.warn('Profile load:', e.message); }
      }
      client.auth.onAuthStateChange(async (evt, session) => {
        if (session?.user) {
          currentUser = session.user;
          if (evt === 'SIGNED_IN' || evt === 'USER_UPDATED') { try { await loadProfile(session.user.id); } catch (_) {} }
        } else { currentUser = null; currentProfile = null; }
        window.dispatchEvent(new CustomEvent('sentinel:auth', { detail: { event: evt, user: currentUser } }));
      });
    },
    auth: {
      async getUser() { return currentUser; },
      async getProfile() { return currentProfile; },
      getRole() { return currentProfile?.role || 'user'; },
      async signUp(email, password, fullName) {
        const { data, error } = await client.auth.signUp({
          email, password,
          options: { data: { full_name: fullName } }
        });
        if (error) throw error;
        return data;
      },
      async signIn(email, password) {
        const { data, error } = await client.auth.signInWithPassword({ email, password });
        if (error) throw error;
        currentUser = data.user;
        try { await loadProfile(data.user.id); } catch (_) {}
        return data;
      },
      async signOut() { await client.auth.signOut(); currentUser = null; currentProfile = null; },
      async resetPassword(email) {
        const { error } = await client.auth.resetPasswordForEmail(email, {
          redirectTo: window.location.origin + window.location.pathname.replace(/[^/]*$/, '') + 'login.html?mode=reset'
        });
        if (error) throw error;
      },
      async updatePassword(newPassword) {
        const { error } = await client.auth.updateUser({ password: newPassword });
        if (error) throw error;
      }
    },
    db: {
      async list(table, opt = {}) {
        const u = currentUser; if (!u) throw new Error('Tidak ada sesi aktif');
        let q = client.from(table).select('*').eq('user_id', u.id);
        for (const [k, v] of Object.entries(opt.eq || {})) q = q.eq(k, v);
        const order = opt.order || 'created_at';
        q = q.order(order, { ascending: !!opt.asc });
        if (opt.limit) q = q.limit(opt.limit);
        const { data, error } = await q;
        if (error) throw error;
        return data || [];
      },
      async insert(table, row) {
        const u = currentUser; if (!u) throw new Error('Tidak ada sesi aktif');
        const payload = Object.assign({}, row, { user_id: u.id });
        const { data, error } = await client.from(table).insert(payload).select().single();
        if (error) throw error;
        return data;
      },
      async update(table, id, patch) {
        const u = currentUser; if (!u) throw new Error('Tidak ada sesi aktif');
        const { data, error } = await client.from(table).update(patch).eq('id', id).eq('user_id', u.id).select().single();
        if (error) throw error;
        return data;
      },
      async remove(table, id) {
        const u = currentUser; if (!u) throw new Error('Tidak ada sesi aktif');
        const { error } = await client.from(table).delete().eq('id', id).eq('user_id', u.id);
        if (error) throw error;
        return true;
      },
      async getSettings() {
        const rows = await this.list('security_settings', { limit: 1 });
        if (rows.length) return rows[0];
        return this.insert('security_settings', { settings: { notifications: true, ai_deep_analysis: true, risk_threshold: 'medium' } });
      },
      async saveSettings(settings) {
        const rows = await this.list('security_settings', { limit: 1 });
        if (rows.length) return this.update('security_settings', rows[0].id, { settings, updated_at: U.now() });
        return this.insert('security_settings', { settings });
      }
    },
    profiles: {
      async me() { return currentProfile; },
      async list() {
        const role = currentProfile?.role;
        if (role !== 'admin' && role !== 'super_admin') throw new Error('Hanya admin');
        const { data, error } = await client.from('profiles').select('*').order('created_at', { ascending: false });
        if (error) throw error;
        return data || [];
      },
      async setRole(id, role) {
        const role2 = currentProfile?.role;
        if (role2 !== 'super_admin') throw new Error('Hanya SUPER ADMIN');
        const { data, error } = await client.from('profiles').update({ role }).eq('id', id).select().single();
        if (error) throw error;
        return data;
      }
    },
    /* Konfigurasi tingkat organisasi (identitas aplikasi) — tabel app_settings,
       satu baris id='global'. Baca: semua pengguna terautentikasi.
       Tulis: hanya ADMIN/SUPER ADMIN (dipaksa juga oleh RLS di server). */
    appSettings: {
      async get() {
        const { data, error } = await client.from('app_settings').select('*').eq('id', 'global').maybeSingle();
        if (error) {
          if (error.code === '42P01') return null;               // tabel belum dibuat
          if (error.code === 'PGRST116') return null;             // tidak ada baris
          throw error;
        }
        return data?.data || null;
      },
      async set(data) {
        const role = currentProfile?.role;
        if (!['admin', 'super_admin'].includes(role)) throw new Error('Hanya ADMIN/SUPER ADMIN');
        const { error } = await client.from('app_settings').upsert({
          id: 'global', data, updated_by: currentUser?.id || null, updated_at: U.now()
        });
        if (error) throw error;
        return true;
      }
    }
  };
}

/* ============================================================
   ADAPTER 2 — DEMO MODE (localStorage)
   ============================================================ */
function createDemoBackend() {
  const DB_KEY = 'sentinel_demo_db', USER_KEY = 'sentinel_demo_users', SES_KEY = 'sentinel_demo_session';
  const TABLES = ['security_scans', 'message_analyses', 'link_analyses', 'application_audits', 'network_audits',
    'account_security', 'file_analyses', 'security_incidents', 'security_alerts', 'ai_analysis_logs', 'security_settings'];

  const readAll = () => { try { return JSON.parse(localStorage.getItem(DB_KEY) || '{}'); } catch (_) { return {}; } };
  const writeAll = db => localStorage.setItem(DB_KEY, JSON.stringify(db));
  const readUsers = () => { try { return JSON.parse(localStorage.getItem(USER_KEY) || '[]'); } catch (_) { return []; } };
  const writeUsers = u => localStorage.setItem(USER_KEY, JSON.stringify(u));
  let currentUser = null, currentProfile = null;

  function seedUsers() {
    if (readUsers().length) return;
    // Akun demo bawaan (khusus mode demo, tidak dipakai di production)
    const mk = async () => {
      const users = [];
      const a = await U.sha256Hex('admin1234'), d = await U.sha256Hex('demo1234');
      users.push({ id: U.uid(), email: 'admin@sentinel.id', password_hash: a, full_name: 'Administrator Sentinel', role: 'super_admin', created_at: U.now() });
      users.push({ id: U.uid(), email: 'demo@sentinel.id', password_hash: d, full_name: 'Pengguna Demo', role: 'user', created_at: U.now() });
      writeUsers(users);
    };
    return mk();
  }

  function scoped(table, userId) {
    const db = readAll();
    return (db[table] || []).filter(r => r.user_id === userId);
  }
  function persist(table, rows, userId) {
    const db = readAll();
    db[table] = (db[table] || []).filter(r => r.user_id !== userId).concat(rows);
    writeAll(db);
  }

  const api = {
    mode: 'demo',
    async init() { await seedUsers(); const s = sessionStorage.getItem(SES_KEY) || localStorage.getItem(SES_KEY); if (s) { currentUser = JSON.parse(s); currentProfile = { id: currentUser.id, email: currentUser.email, full_name: currentUser.full_name, role: currentUser.role }; } },
    auth: {
      async getUser() { return currentUser; },
      async getProfile() { return currentProfile; },
      getRole() { return currentUser?.role || 'user'; },
      async signUp(email, password, fullName) {
        const users = readUsers();
        const mail = email.toLowerCase().trim();
        if (users.some(u => u.email === mail)) throw new Error('Email sudah terdaftar (demo)');
        if (password.length < 8) throw new Error('Password minimal 8 karakter');
        const user = { id: U.uid(), email: mail, password_hash: await U.sha256Hex(password), full_name: U.sanitizeText(fullName, 80), role: 'user', created_at: U.now() };
        users.push(user); writeUsers(users);
        return { user };
      },
      async signIn(email, password) {
        const users = readUsers();
        const mail = email.toLowerCase().trim();
        const user = users.find(u => u.email === mail);
        if (!user) throw new Error('Akun tidak ditemukan (demo)');
        const hash = await U.sha256Hex(password);
        if (hash !== user.password_hash) throw new Error('Password salah');
        currentUser = user;
        currentProfile = { id: user.id, email: user.email, full_name: user.full_name, role: user.role };
        localStorage.setItem(SES_KEY, JSON.stringify(user));
        window.dispatchEvent(new CustomEvent('sentinel:auth', { detail: { event: 'SIGNED_IN', user } }));
        return { user };
      },
      async signOut() {
        currentUser = null; currentProfile = null;
        localStorage.removeItem(SES_KEY); sessionStorage.removeItem(SES_KEY);
        window.dispatchEvent(new CustomEvent('sentinel:auth', { detail: { event: 'SIGNED_OUT' } }));
      },
      async resetPassword(email) {
        const users = readUsers();
        if (!users.some(u => u.email === email.toLowerCase().trim())) throw new Error('Email tidak terdaftar (demo)');
        // Mode demo: kode reset ditampilkan langsung (production memakai email Supabase)
        return { demoCode: 'SENT-' + Math.floor(100000 + Math.random() * 900000), email };
      },
      async resetPasswordConfirm(email, code, newPassword) {
        const users = readUsers();
        const user = users.find(u => u.email === email.toLowerCase().trim());
        if (!user) throw new Error('Email tidak terdaftar (demo)');
        if (!/^SENT-\d{6}$/.test(code || '')) throw new Error('Kode reset tidak valid');
        if (newPassword.length < 8) throw new Error('Password minimal 8 karakter');
        user.password_hash = await U.sha256Hex(newPassword);
        writeUsers(users);
        return true;
      },
      async updatePassword(newPassword) {
        if (!currentUser) throw new Error('Tidak ada sesi');
        if (newPassword.length < 8) throw new Error('Password minimal 8 karakter');
        const users = readUsers();
        const user = users.find(u => u.id === currentUser.id);
        if (user) { user.password_hash = await U.sha256Hex(newPassword); writeUsers(users); }
        return true;
      }
    },
    db: {
      async list(table, opt = {}) {
        if (!currentUser) throw new Error('Tidak ada sesi aktif');
        let rows = scoped(table, currentUser.id);
        for (const [k, v] of Object.entries(opt.eq || {})) rows = rows.filter(r => r[k] === v);
        const order = opt.order || 'created_at';
        rows.sort((a, b) => (opt.asc ? 1 : -1) * String(a[order] || '').localeCompare(String(b[order] || '')));
        if (opt.limit) rows = rows.slice(0, opt.limit);
        return rows;
      },
      async insert(table, row) {
        if (!currentUser) throw new Error('Tidak ada sesi aktif');
        const rec = Object.assign({ id: U.uid(), user_id: currentUser.id, created_at: U.now() }, row);
        const rows = scoped(table, currentUser.id); rows.push(rec); persist(table, rows, currentUser.id);
        return rec;
      },
      async update(table, id, patch) {
        if (!currentUser) throw new Error('Tidak ada sesi aktif');
        const rows = scoped(table, currentUser.id);
        const i = rows.findIndex(r => r.id === id);
        if (i < 0) throw new Error('Data tidak ditemukan');
        rows[i] = Object.assign({}, rows[i], patch, { updated_at: U.now() });
        persist(table, rows, currentUser.id);
        return rows[i];
      },
      async remove(table, id) {
        if (!currentUser) throw new Error('Tidak ada sesi aktif');
        const rows = scoped(table, currentUser.id).filter(r => r.id !== id);
        persist(table, rows, currentUser.id);
        return true;
      },
      async getSettings() {
        const rows = await this.list('security_settings', { limit: 1 });
        if (rows.length) return rows[0];
        return this.insert('security_settings', { settings: { notifications: true, ai_deep_analysis: true, risk_threshold: 'medium' } });
      },
      async saveSettings(settings) {
        const rows = await this.list('security_settings', { limit: 1 });
        if (rows.length) return this.update('security_settings', rows[0].id, { settings });
        return this.insert('security_settings', { settings });
      }
    },
    profiles: {
      async me() { return currentProfile; },
      async list() {
        if (!['admin', 'super_admin'].includes(currentUser?.role)) throw new Error('Hanya admin');
        return readUsers().map(u => ({ id: u.id, email: u.email, full_name: u.full_name, role: u.role, created_at: u.created_at, last_sign_in_at: null }));
      },
      async setRole(id, role) {
        if (currentUser?.role !== 'super_admin') throw new Error('Hanya SUPER ADMIN');
        const users = readUsers();
        const u = users.find(x => x.id === id);
        if (!u) throw new Error('Pengguna tidak ditemukan');
        u.role = role; writeUsers(users);
        if (currentUser.id === id) currentUser.role = role;
        return u;
      }
    },
    /* Mode demo: identitas organisasi disimpan lokal di browser ini. */
    appSettings: {
      async get() {
        try { return JSON.parse(localStorage.getItem('sentinel_app_settings') || 'null'); }
        catch (_) { return null; }
      },
      async set(data) {
        if (!['admin', 'super_admin'].includes(currentUser?.role)) throw new Error('Hanya ADMIN/SUPER ADMIN');
        localStorage.setItem('sentinel_app_settings', JSON.stringify(data));
        return true;
      }
    },
    demoResetAll() {
      localStorage.removeItem(DB_KEY); localStorage.removeItem(USER_KEY); localStorage.removeItem(SES_KEY);
      localStorage.removeItem('sentinel_app_settings');
    }
  };
  return api;
}

/* ---------- Inisialisasi global ---------- */
const SB = (SENTINEL_CONFIG.SUPABASE_URL && SENTINEL_CONFIG.SUPABASE_ANON_KEY)
  ? createSupabaseBackend()
  : createDemoBackend();
SB.isDemo = SB.mode === 'demo';

window.SentinelReady = (async () => {
  if (!SB.isDemo && !window.supabase) {
    alert('Library Supabase gagal dimuat. Periksa koneksi internet (CDN).');
    throw new Error('supabase-js tidak tersedia');
  }
  await SB.init();
})();
