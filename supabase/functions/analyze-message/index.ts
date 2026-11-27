/* ============================================================
   SENTINEL — Edge Function: analyze-message
   Analisis mendalam pesan mencurigakan menggunakan AI.
   Input : { text, local_findings?, local_score?, verdict? }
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
    const text = assertText(body?.text, 20000, 'text');
    const local = body?.local_findings ?? [];
    const score = Number(body?.local_score ?? 0) || 0;

    const result = await callAI(
      SENTINEL_DISCIPLINE,
      `Analisis pesan berikut untuk indikasi phishing, social engineering, manipulasi psikologis, permintaan OTP/PIN, penipuan investasi, penyamaran identitas, ancaman/pemerasan, dan hadiah palsu.\n\nMesin heuristik lokal melaporkan skor ${score}/100 dengan temuan: ${JSON.stringify(local).slice(0, 2000)}.\n\nPESAN PENGGUNA:\n"""${text}"""`,
    );
    await logAI(service, user.id, 'message', text.slice(0, 300), result?.summary || '');
    return json(result);
  } catch (e) {
    const status = (e as any)?.status || 500;
    return json({ error: e.message || 'Kesalahan internal' }, status);
  }
});
