/* ============================================================
   SENTINEL — Edge Function: analyze-file
   Reputasi file via VirusTotal (VT_API_KEY di Secrets):
   - Mode default: lookup SHA-256 (HANYA hash dikirim).
   - consent_upload=true: unggah sampel ke VirusTotal
     (hanya bila pengguna menyetujuieksplisit di UI).
   Ditambah telaah AI dari metadata/temuan lokal.
   Input : { sha256, meta?, consent_upload?, file_b64? (base64, ≤10MB), local_findings? }
   Output: { found, malicious, suspicious, total, permalink, analysis }
   ============================================================ */
// @ts-ignore Deno
import {
  preflight, json, requireUser, rateLimit, readJson,
  callAI, logAI, SENTINEL_DISCIPLINE, httpError,
} from '../_shared/ai.ts';

const VT_API = 'https://www.virustotal.com/api/v3';
const MAX_UPLOAD_B64 = 10 * 1024 * 1024 * 4 / 3 + 1000; // base64 ~10MB file

async function vtHashLookup(sha256: string, key: string) {
  const res = await fetch(`${VT_API}/files/${sha256}`, { headers: { 'x-apikey': key } });
  if (res.status === 404) return { found: false };
  if (!res.ok) throw httpError(502, `VirusTotal error ${res.status}`);
  const data = await res.json();
  const s = data?.data?.attributes?.last_analysis_stats || {};
  return {
    found: true,
    malicious: s.malicious || 0,
    suspicious: s.suspicious || 0,
    total: Object.values(s).reduce((a: number, b: any) => a + Number(b || 0), 0),
    permalink: `https://www.virustotal.com/gui/file/${sha256}`,
  };
}

async function vtUpload(b64: string, filename: string, key: string) {
  const size = Math.floor(b64.length * 3 / 4);
  if (size > 10 * 1024 * 1024) throw httpError(413, 'Ukuran sampel melebihi 10 MB.');
  const bin = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  const fd = new FormData();
  fd.append('file', new Blob([bin]), filename.slice(0, 120));
  const res = await fetch(`${VT_API}/files`, { method: 'POST', headers: { 'x-apikey': key }, body: fd });
  if (!res.ok) throw httpError(502, `Unggah VirusTotal gagal (${res.status}).`);
  const data = await res.json();
  const id = data?.data?.id;
  return {
    found: false,
    consent_used: true,
    upload_id: id,
    note: 'Sampel diterima VirusTotal. Laporan lengkap tersedia beberapa menit setelah analisis engine selesai.',
    permalink: id ? `https://www.virustotal.com/gui/analysis/${id}` : 'https://www.virustotal.com',
  };
}

// @ts-ignore Deno global
Deno.serve(async (req: Request) => {
  const pf = preflight(req);
  if (pf) return pf;
  try {
    const { user, service } = await requireUser(req);
    rateLimit(user.id, 15);

    const body = await readJson(req);
    const sha = String(body?.sha256 || '').toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(sha)) throw httpError(400, 'SHA-256 tidak valid.');
    const key = Deno.env.get('VT_API_KEY');
    if (!key) throw httpError(503, 'VT_API_KEY belum dikonfigurasi di Supabase Secrets.');

    let result: any = await vtHashLookup(sha, key);
    if (!result.found && body?.consent_upload && body?.file_b64 && typeof body.file_b64 === 'string') {
      if (body.file_b64.length > MAX_UPLOAD_B64) throw httpError(413, 'Sampel terlalu besar.');
      result = await vtUpload(body.file_b64, body?.meta?.name || 'sample.bin', key);
    }
    if (!result.found && !result.consent_used) {
      result.note = 'Hash belum dikenal VirusTotal. Unggah sampel hanya bila Anda menyetujuinya di aplikasi.';
    }

    // Telaah AI opsional dari temuan lokal
    try {
      const findings = body?.local_findings ?? [];
      if (findings.length) {
        const ai = await callAI(
          SENTINEL_DISCIPLINE,
          `Telaah hasil analisis file statis berikut. ${JSON.stringify({ meta: body?.meta, findings }).slice(0, 3000)}`,
        );
        result.analysis = ai;
      }
    } catch (_) { /* AI opsional */ }

    await logAI(service, user.id, 'file', (body?.meta?.name || '') + ' ' + sha.slice(0, 16), JSON.stringify(result).slice(0, 300));
    return json(result);
  } catch (e) {
    return json({ error: e.message || 'Kesalahan internal' }, (e as any)?.status || 500);
  }
});
