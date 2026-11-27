/* ============================================================
   SENTINEL — Edge Function: analyze-application
   Telaah AI untuk audit aplikasi (izin berlebihan, aplikasi
   palsu/berisiko) berdasarkan input manual pengguna.
   Input : { app_name, developer?, platform?, install_source?,
             permissions?, notes? }
   Output: { summary, facts, indications, assumptions, recommendations }
   ============================================================ */
// @ts-ignore Deno
import {
  preflight, json, requireUser, rateLimit, readJson, assertText,
  callAI, logAI, SENTINEL_DISCIPLINE, httpError,
} from '../_shared/ai.ts';

// @ts-ignore Deno global
Deno.serve(async (req: Request) => {
  const pf = preflight(req);
  if (pf) return pf;
  try {
    const { user, service } = await requireUser(req);
    rateLimit(user.id, 20);

    const body = await readJson(req);
    const appName = assertText(body?.app_name, 80, 'app_name');
    const payload = {
      app_name: appName,
      developer: String(body?.developer || '').slice(0, 80),
      platform: String(body?.platform || 'android').slice(0, 10),
      install_source: String(body?.install_source || '').slice(0, 40),
      permissions: Array.isArray(body?.permissions) ? body.permissions.slice(0, 30).map(String) : [],
      notes: String(body?.notes || '').slice(0, 500),
    };

    const result = await callAI(
      SENTINEL_DISCIPLINE,
      `Telaah audit aplikasi berikut: kombinasi izin berlebihan, indikasi aplikasi palsu (nama pengembang vs merek), pola malware banking (overlay+SMS), dan risiko sumber instalasi. Browser TIDAK bisa membaca semua aplikasi terinstal — analisis hanya dari data ini.\n${JSON.stringify(payload)}`,
    );
    await logAI(service, user.id, 'application', appName, result?.summary || '');
    return json(result);
  } catch (e) {
    return json({ error: e.message || 'Kesalahan internal' }, (e as any)?.status || 500);
  }
});
