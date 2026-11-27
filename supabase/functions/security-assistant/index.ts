/* ============================================================
   SENTINEL — Edge Function: security-assistant
   Chat SENTINEL AI: asisten keamanan digital dengan disiplin
   FAKTA / INDIKASI / ASUMSI.
   Input : { history: [{ role: 'user'|'assistant', content }] }
   Output: { reply }
   ============================================================ */
// @ts-ignore Deno
import {
  preflight, json, requireUser, rateLimit, readJson,
  callAI, logAI, SENTINEL_DISCIPLINE, httpError,
} from '../_shared/ai.ts';

// @ts-ignore Deno global
Deno.serve(async (req: Request) => {
  const pf = preflight(req);
  if (pf) return pf;
  try {
    const { user, service } = await requireUser(req);
    rateLimit(user.id, 30);

    const body = await readJson(req);
    const history = Array.isArray(body?.history) ? body.history.slice(-12) : [];
    if (!history.length) throw httpError(400, 'Riwayat percakapan kosong.');
    // Sanitasi: hanya role & content string, batas panjang
    const clean = history
      .filter((h: any) => h && (h.role === 'user' || h.role === 'assistant') && typeof h.content === 'string')
      .map((h: any) => ({ role: h.role, content: String(h.content).slice(0, 4000) }));

    const transcript = clean.map((h: any) => `${h.role === 'user' ? 'PENGGUNA' : 'SENTINEL'}: ${h.content}`).join('\n\n');
    const raw = await callAI(
      SENTINEL_DISCIPLINE + '\nBalas sebagai pesan chat singkat (format markdown ringan). Keluarkan TEKS, bukan JSON.',
      transcript,
      false,
    );
    await logAI(service, user.id, 'assistant', clean.at(-1)?.content || '', String(raw).slice(0, 300));
    return json({ reply: raw });
  } catch (e) {
    return json({ error: e.message || 'Kesalahan internal' }, (e as any)?.status || 500);
  }
});
