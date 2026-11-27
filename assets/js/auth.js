/* ============================================================
   SENTINEL SECURITY INTELLIGENCE — auth.js
   ------------------------------------------------------------
   Autentikasi Supabase: login, register, verifikasi email,
   reset password, validasi input, proteksi XSS dasar.
   Dipakai oleh login.html dan register.html.
   ============================================================ */

'use strict';

const AuthUI = {
  show(id) { document.querySelectorAll('.auth-form').forEach(f => f.classList.add('hidden')); const el = document.getElementById(id); if (el) el.classList.remove('hidden'); },
  setErr(id, msg) { const el = document.getElementById(id); if (el) { el.textContent = msg; el.classList.toggle('hidden', !msg); } },
  busy(btn, on, label) {
    if (!btn) return;
    btn.disabled = on;
    if (on) { btn.dataset.orig = btn.innerHTML; btn.innerHTML = '<span class="spin" style="width:16px;height:16px;border-width:2px"></span> ' + (label || 'Memproses...'); }
    else btn.innerHTML = btn.dataset.orig || btn.innerHTML;
  },
  validEmail(v) { return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v); },
  passwordIssues(p) {
    const issues = [];
    if (p.length < 8) issues.push('minimal 8 karakter');
    if (!/[A-Z]/.test(p)) issues.push('perlu 1 huruf besar');
    if (!/[a-z]/.test(p)) issues.push('perlu 1 huruf kecil');
    if (!/[0-9]/.test(p)) issues.push('perlu 1 angka');
    return issues;
  }
};

/* ================= LOGIN ================= */
async function handleLogin(e) {
  e.preventDefault();
  const email = U.sanitizeText(document.getElementById('login-email').value, 120);
  const password = document.getElementById('login-password').value;
  const btn = document.getElementById('btn-login');
  AuthUI.setErr('login-err', '');
  if (!AuthUI.validEmail(email)) return AuthUI.setErr('login-err', 'Format email tidak valid.');
  if (!password) return AuthUI.setErr('login-err', 'Password wajib diisi.');
  AuthUI.busy(btn, true, 'Memverifikasi...');
  try {
    await SB.auth.signIn(email, password);
    SentUI.toast('ok', 'Login berhasil', 'Mengalihkan ke Command Center...');
    location.href = 'dashboard.html';
  } catch (err) {
    AuthUI.setErr('login-err', translateAuthError(err.message));
    AuthUI.busy(btn, false);
  }
}

/* ================= REGISTER ================= */
async function handleRegister(e) {
  e.preventDefault();
  const fullName = U.sanitizeText(document.getElementById('reg-name').value, 80);
  const email = U.sanitizeText(document.getElementById('reg-email').value, 120);
  const password = document.getElementById('reg-password').value;
  const confirm2 = document.getElementById('reg-confirm').value;
  const agree = document.getElementById('reg-agree').checked;
  const btn = document.getElementById('btn-register');
  AuthUI.setErr('reg-err', '');
  if (fullName.length < 3) return AuthUI.setErr('reg-err', 'Nama lengkap minimal 3 karakter.');
  if (!AuthUI.validEmail(email)) return AuthUI.setErr('reg-err', 'Format email tidak valid.');
  const issues = AuthUI.passwordIssues(password);
  if (issues.length) return AuthUI.setErr('reg-err', 'Password ' + issues.join(', ') + '.');
  if (password !== confirm2) return AuthUI.setErr('reg-err', 'Konfirmasi password tidak sama.');
  if (!agree) return AuthUI.setErr('reg-err', 'Anda harus menyetujui ketentuan penggunaan.');
  AuthUI.busy(btn, true, 'Mendaftarkan...');
  try {
    await SB.auth.signUp(email, password, fullName);
    if (SB.isDemo) {
      await SB.auth.signIn(email, password);
      location.href = 'dashboard.html';
    } else {
      document.getElementById('reg-success').classList.remove('hidden');
      document.getElementById('reg-form').reset();
      SentUI.toast('info', 'Registrasi berhasil', 'Periksa email Anda untuk verifikasi.');
    }
  } catch (err) {
    AuthUI.setErr('reg-err', translateAuthError(err.message));
  } finally { AuthUI.busy(btn, false); }
}

/* ================= RESET PASSWORD ================= */
async function handleResetRequest(e) {
  e.preventDefault();
  const email = U.sanitizeText(document.getElementById('reset-email').value, 120);
  const btn = document.getElementById('btn-reset');
  AuthUI.setErr('reset-err', '');
  if (!AuthUI.validEmail(email)) return AuthUI.setErr('reset-err', 'Format email tidak valid.');
  AuthUI.busy(btn, true, 'Mengirim...');
  try {
    const res = await SB.auth.resetPassword(email);
    if (SB.isDemo && res?.demoCode) {
      document.getElementById('reset-step1').classList.add('hidden');
      document.getElementById('reset-step2').classList.remove('hidden');
      document.getElementById('demo-reset-code').textContent = res.demoCode;
      document.getElementById('reset-code').value = res.demoCode;
      SentUI.toast('info', 'Kode reset dibuat', 'Mode demo: kode ditampilkan langsung.');
    } else {
      SentUI.toast('ok', 'Email terkirim', 'Periksa kotak masuk/spam Anda untuk tautan reset.');
      AuthUI.show('form-login');
    }
  } catch (err) {
    AuthUI.setErr('reset-err', translateAuthError(err.message));
  } finally { AuthUI.busy(btn, false); }
}

async function handleResetConfirm(e) {
  e.preventDefault();
  const email = U.sanitizeText(document.getElementById('reset-email').value, 120);
  const code = U.sanitizeText(document.getElementById('reset-code').value, 20);
  const p1 = document.getElementById('reset-new').value;
  const p2 = document.getElementById('reset-new2').value;
  const btn = document.getElementById('btn-reset-confirm');
  AuthUI.setErr('reset-err2', '');
  const issues = AuthUI.passwordIssues(p1);
  if (issues.length) return AuthUI.setErr('reset-err2', 'Password ' + issues.join(', ') + '.');
  if (p1 !== p2) return AuthUI.setErr('reset-err2', 'Konfirmasi password tidak sama.');
  AuthUI.busy(btn, true, 'Menyimpan...');
  try {
    await SB.auth.resetPasswordConfirm(email, code, p1);
    SentUI.toast('ok', 'Password diubah', 'Silakan login dengan password baru.');
    AuthUI.show('form-login');
    document.getElementById('login-email').value = email;
  } catch (err) {
    AuthUI.setErr('reset-err2', translateAuthError(err.message));
  } finally { AuthUI.busy(btn, false); }
}

/* Terjemahan pesan error autentikasi */
function translateAuthError(msg) {
  const m = String(msg || '');
  if (/Invalid login credentials/i.test(m)) return 'Email atau password salah.';
  if (/Email not confirmed/i.test(m)) return 'Email belum diverifikasi. Periksa kotak masuk Anda.';
  if (/User already registered/i.test(m)) return 'Email sudah terdaftar. Silakan login.';
  if (/Email address.*invalid/i.test(m)) return 'Format email tidak valid.';
  if (/Password should be at least/i.test(m)) return 'Password minimal 8 karakter.';
  if (/For security purposes.*rate/i.test(m)) return 'Terlalu banyak percobaan. Tunggu beberapa saat lalu coba lagi.';
  if (/same password/i.test(m)) return 'Password baru tidak boleh sama dengan yang lama.';
  return m || 'Terjadi kesalahan. Coba lagi.';
}

/* ================= INIT AUTH PAGE ================= */
(async function initAuthPage() {
  // Hanya aktif di halaman autentikasi (data-auth-only="true")
  if (document.body.dataset.authOnly !== 'true') return;
  Theme.apply();
  try { await window.SentinelReady; } catch (_) { return; }
  const user = await SB.auth.getUser().catch(() => null);
  const body = document.body;

  // Info mode demo pada halaman auth
  const chip = document.getElementById('auth-mode-chip');
  if (chip) chip.classList.toggle('hidden', !SB.isDemo);
  const demoNote = document.getElementById('demo-note');
  if (demoNote) demoNote.classList.toggle('hidden', !SB.isDemo);

  // Reset password via tautan email Supabase (#access_token | ?mode=reset)
  const params = new URLSearchParams(location.search);
  const isRecovery = params.get('mode') === 'reset' ||
    (location.hash.includes('access_token') && new URLSearchParams(location.hash.slice(1)).get('type') === 'recovery');
  if (isRecovery && !SB.isDemo) {
    AuthUI.show('form-newpass');
    document.getElementById('btn-newpass').addEventListener('click', async () => {
      const p1 = document.getElementById('newpass-1').value, p2 = document.getElementById('newpass-2').value;
      AuthUI.setErr('newpass-err', '');
      const issues = AuthUI.passwordIssues(p1);
      if (issues.length) return AuthUI.setErr('newpass-err', 'Password ' + issues.join(', ') + '.');
      if (p1 !== p2) return AuthUI.setErr('newpass-err', 'Konfirmasi password tidak sama.');
      const btn = document.getElementById('btn-newpass');
      AuthUI.busy(btn, true, 'Menyimpan...');
      try { await SB.auth.updatePassword(p1); location.href = 'dashboard.html'; }
      catch (err) { AuthUI.setErr('newpass-err', translateAuthError(err.message)); AuthUI.busy(btn, false); }
    });
    return;
  }

  // Jika sudah login → langsung dashboard
  if (user && !body.dataset.allowLoggedIn) { location.href = 'dashboard.html'; return; }

  // Binding form
  const loginForm = document.getElementById('login-form');
  if (loginForm) loginForm.addEventListener('submit', handleLogin);
  const regForm = document.getElementById('reg-form');
  if (regForm) regForm.addEventListener('submit', handleRegister);
  const resetForm = document.getElementById('reset-form');
  if (resetForm) resetForm.addEventListener('submit', handleResetRequest);
  const resetForm2 = document.getElementById('reset-form-2');
  if (resetForm2) resetForm2.addEventListener('submit', handleResetConfirm);

  // Toggle link antar form
  document.querySelectorAll('[data-auth-show]').forEach(a => {
    a.addEventListener('click', e => { e.preventDefault(); AuthUI.show(a.dataset.authShow); });
  });
  // Mata password
  document.querySelectorAll('[data-toggle-pw]').forEach(btn => {
    btn.addEventListener('click', () => {
      const inp = document.getElementById(btn.dataset.togglePw);
      if (inp) { inp.type = inp.type === 'password' ? 'text' : 'password'; btn.innerHTML = icon(inp.type === 'password' ? 'eye' : 'lock'); }
    });
  });
})();
