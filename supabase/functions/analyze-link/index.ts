/* ============================================================
   SENTINEL — Edge Function: analyze-link
   Analisis tautan: AI heuristik + Google Safe Browsing
   (SAFE_BROWSING_API_KEY di Secrets, opsional).
   Input : { url, local_findings?, local_score?, verdict? }
   Output: { summary, facts, indications, assumptions, recommendations,
             safe_browsing: {checked, threat?} }
   ============================================================ */
// @ts-ignore Deno
import {
  preflight, json, requireUser, rateLimit, readJson, assertText,
  callAI, logAI, SENTINEL_DISCIPLINE,
} from '../_shared/ai.ts';

async function safeBrowsingLookup(url: string): Promise<{ checked: boolean; threat?: string[] }> {
  const key = Deno.env.get('SAFE_BROWSING_API_KEY');
  if (!key) return { checked: false };
  try {
    const res = await fetch(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${key}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client: { clientId: 'sentinel-security', clientVersion: '1.0.0' },
        threatInfo: {
          threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
          platformTypes: ['ANY_PLATFORM'],
          threatEntryTypes: ['URL'],
          threatEntries: [{ url }],
        },
      }),
    });
    if (!res.ok) return { checked: false };
    const data = await res.json();
    const matches = data?.matches || [];
    return { checked: true, threat: matches.map((m: any) => m.threatType) };
  } catch (_) {
    return { checked: false };
  }
}

// @ts-ignore Deno global
Deno.serve(async (req: Request) => {
  const pf = preflight(req);
  if (pf) return pf;
  try {
    const { user, service } = await requireUser(req);
    rateLimit(user.id, 20);

    const body = await readJson(req);
    const url = assertText(body?.url, 2000, 'url');
    if (!/^https?:\/\/|^www\./i.test(url)) throw new Error('URL tidak valid.');

    const sb = await safeBrowsingLookup(url);
    const local = body?.local_findings ?? [];
    const score = Number(body?.local_score ?? 0) || 0;

    const result = await callAI(
      SENTINEL_DISCIPLINE,
      `Analisis tautan berikut untuk indikasi phishing dan situs palsu. HTTPS bukan bukti keamanan.\nHeuristik lokal: skor ${score}/100, temuan: ${JSON.stringify(local).slice(0, 2000)}.\nGoogle Safe Browsing: ${JSON.stringify(sb)}.\n\nURL: ${url}`,
    );
    result.safe_browsing = sb;
    await logAI(service, user.id, 'link', url.slice(0, 300), result?.summary || '');
    return json(result);
  } catch (e) {
    return json({ error: e.message || 'Kesalahan internal' }, (e as any)?.status || 500);
  }
});
