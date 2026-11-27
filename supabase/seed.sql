-- ============================================================================
-- SENTINEL SECURITY INTELLIGENCE — supabase/seed.sql
-- ----------------------------------------------------------------------------
-- Seed data AWAL yang aman. Tidak ada data pribadi pengguna di sini.
-- Jalankan SETELAH schema.sql.
--
-- PENTING: aplikasi dirancang tanpa data dummy — setiap modul mengisi
-- database dari hasil analisis nyata pengguna. Blok demo di bawah sengaja
-- dikomentari; aktifkan hanya jika Anda ingin data contoh untuk uji UI.
-- ============================================================================

-- 1) Promosi admin pertama:
--    Daftar dulu lewat UI (register), lalu jalankan (ganti email):
--    update public.profiles set role = 'super_admin'
--      where email = 'admin@contohanda.com';

-- 2) (OPSIONAL / DEMO) Contoh data uji coba untuk satu pengguna.
--    Uncomment bila benar-benar diperlukan untuk pengujian tampilan.

-- with demo as (
--   select id from public.profiles where email = 'admin@contohanda.com'
-- )
-- insert into public.security_scans (user_id, scan_type, target, verdict, risk_score, details)
-- select id, 'message', 'Contoh SMS penipuan', 'high', 62, '{"findings": 2}'::jsonb from demo;
--
-- with demo as (
--   select id from public.profiles where email = 'admin@contohanda.com'
-- )
-- insert into public.security_alerts (user_id, category, severity, title, description, source, recommendation, status)
-- select id, 'Phishing Alert', 'high',
--        'Pesan berisiko HIGH terdeteksi (contoh)',
--        'Contoh alert seed untuk pengujian tampilan.',
--        'seed.sql', 'Tinjau modul Analisis Pesan.', 'open'
-- from demo;

-- 3) Verifikasi hasil instalasi:
--    select table_name from information_schema.tables where table_schema = 'public';
--    select count(*) from public.profiles;
--    \d+ public.security_scans  (cek RLS di Supabase Table Editor → padlock aktif)
