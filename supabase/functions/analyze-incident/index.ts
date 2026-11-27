/* ============================================================
   SENTINEL — Edge Function: analyze-incident
   1) Mode default: susun analisis + rekomendasi respons insiden.
   2) ?action=breach-check: cek kebocoran email via Have I Been
      Pwned (HIBP_API_KEY di Secrets, opsional).
   Input : { title?, chronology?, threat_type?, severity?, email? (mode breach) }
   Output: analisis insiden OR { breached, count, breaches }
   ============================================================ */
// @ts-ignore Deno
import {
  preflight, json, requireUser, rateLimit, readJson, assertText,
  callAI, logAI, SENTINEL_DISCIPLINE, httpError,
} from '../_shared/ai.ts';

async function hibpEmailCheck(email: string): Promise<{ breached: boolean; count: number; breaches: any[] }> {
  const key = Deno.env.get('HIBP_API_KEY');
  if (!key) throw httpError(503, 'HIBP_API_KEY belum dikonfigurasi di Supabase Secrets.');
  const res = await fetch(
    `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}?truncateResponse=false`,
    { headers: { 'hibp-api-key': key, 'user-agent': 'SentinelSecurityIntelligence' } },
  );
  if (res.status === 404) return { breached: false, count: 0, breaches: [] };
  if (!res.ok) throw httpError(502, `Layanan kebocoran error ${res.status}`);
  const data = await res.json();
  return { breached: true, count: Array.isArray(data) ? data.length : 0, breaches: (data || []).slice(0, 10) };
}

// @ts-ignore Deno global
Deno.serve(async (req: Request) => {
  const pf = preflight(req);
  if (pf) return pf;
  try {
    const { user, service } = await requireUser(req);
    rateLimit(user.id, 15);

    const url = new URL(req.url);
    const body = await readJson(req);

    if (url.searchParams.get('action') === 'breach-check') {
      const email = assertText(body?.email, 120, 'email');
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) throw httpError(400, 'Email tidak valid.');
      const result = await hibpEmailCheck(email);
      await logAI(service, user.id, 'breach-check', email, result.breached ? `${result.count} kebocoran` : 'tidak ditemukan');
      return json(result);
    }

    const chronology = assertText(body?.chronology, 4000, 'chronology');
    const payload = {
      title: String(body?.title || '').slice(0, 120),
      threat_type: String(body?.threat_type || '').slice(0, 60),
      severity: String(body?.severity || '').slice(0, 20),
      chronology,
    };
    const result = await callAI(
      SENTINEL_DISCIPLINE,
      `Susun analisis insiden dan rekomendasi respons: identifikasi apa yang terjadi (FAKTA), sinyal tambahan (INDIKASI), kekosongan informasi (ASUMSI), dan langkah mitigasi berurutan — termasuk kapan perlu laporan ke pihak berwenang/bank.\n${JSON.stringify(payload)}`,
    );
    await logAI(service, user.id, 'incident', payload.title, result?.summary || '');
    return json(result);
  } catch (e) {
    return json({ error: e.message || 'Kesalahan internal' }, (e as any)?.status || 500);
  }
});
