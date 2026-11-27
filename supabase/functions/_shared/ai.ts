/* ============================================================
   SENTINEL — supabase/functions/_shared/ai.ts
   Helper bersama Edge Functions:
   - CORS & response helpers
   - Verifikasi JWT pengguna (Supabase Auth)
   - Rate limiting sederhana per pengguna (per-isolate)
   - Klien AI OpenAI-compatible dengan retry + model fallback
   - Logging ke ai_analysis_logs via service role
   ============================================================ */
// @ts-ignore Deno remote imports
import { createClient, SupabaseClient } from 'https://esm.sh/@supabase/supabase-js@2';

export const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
};

export function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...CORS_HEADERS, 'Content-Type': 'application/json' },
  });
}

export function preflight(req: Request): Response | null {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: CORS_HEADERS });
  return null;
}

/** Verifikasi user dari header Authorization Bearer <JWT>. */
export async function requireUser(req: Request): Promise<{ user: any; client: SupabaseClient; service: SupabaseClient }> {
  const authHeader = req.headers.get('Authorization') || '';
  const token = authHeader.replace(/^Bearer\s+/i, '');
  if (!token) throw httpError(401, 'Token autentikasi tidak ditemukan.');

  const anon = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_ANON_KEY')!, {
    global: { headers: { Authorization: authHeader } },
  });
  const { data, error } = await anon.auth.getUser(token);
  if (error || !data?.user) throw httpError(401, 'Token tidak valid atau kedaluwarsa.');

  const service = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  return { user: data.user, client: anon, service };
}

export function httpError(status: number, message: string): Error & { status: number } {
  const e = new Error(message) as Error & { status: number };
  e.status = status;
  return e;
}

/* ---------- Rate limiting sederhana (per-isolate) ---------- */
const buckets = new Map<string, { count: number; reset: number }>();
export function rateLimit(userId: string, max = 20, windowMs = 60_000): void {
  const now = Date.now();
  const b = buckets.get(userId);
  if (!b || now > b.reset) {
    buckets.set(userId, { count: 1, reset: now + windowMs });
    return;
  }
  b.count++;
  if (b.count > max) throw httpError(429, 'Terlalu banyak permintaan. Coba lagi dalam satu menit.');
}

/* ---------- Validasi input ---------- */
export function assertText(input: unknown, maxLen: number, field = 'input'): string {
  if (typeof input !== 'string' || !input.trim()) throw httpError(400, `Kolom ${field} wajib diisi.`);
  const cleaned = input.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '').trim();
  if (cleaned.length > maxLen) throw httpError(400, `${field} melebihi ${maxLen} karakter.`);
  return cleaned;
}

export async function readJson<T = any>(req: Request): Promise<T> {
  try { return await req.json() as T; }
  catch (_) { throw httpError(400, 'Body JSON tidak valid.'); }
}

/* ---------- Klien AI (OpenAI-compatible) ---------- */
const AI_URL = Deno.env.get('AI_API_URL') || 'https://api.openai.com/v1/chat/completions';
const AI_KEY = Deno.env.get('AI_API_KEY') || '';
const AI_MODEL = Deno.env.get('AI_MODEL') || 'gpt-4o-mini';
const AI_MODEL_FALLBACK = Deno.env.get('AI_MODEL_FALLBACK') || '';

export function aiConfigured(): boolean {
  return Boolean(AI_KEY);
}

async function callModelOnce(model: string, system: string, userContent: string, jsonMode: boolean, timeoutMs = 45_000): Promise<string> {
  const controller = new AbortController();
  const t = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(AI_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${AI_KEY}` },
      signal: controller.signal,
      body: JSON.stringify({
        model,
        temperature: 0.3,
        max_tokens: 900,
        ...(jsonMode ? { response_format: { type: 'json_object' } } : {}),
        messages: [
          { role: 'system', content: system },
          { role: 'user', content: userContent },
        ],
      }),
    });
    if (!res.ok) {
      const txt = await res.text().catch(() => '');
      throw httpError(502, `AI API error ${res.status}: ${txt.slice(0, 200)}`);
    }
    const data = await res.json();
    const content = data?.choices?.[0]?.message?.content;
    if (!content) throw httpError(502, 'Respons AI kosong.');
    return content;
  } finally { clearTimeout(t); }
}

/** Panggil AI dengan retry 1x per model + fallback model utama. */
export async function callAI(system: string, userContent: string, jsonMode = true): Promise<any> {
  if (!aiConfigured()) throw httpError(503, 'AI_API_KEY belum dikonfigurasi di Supabase Secrets.');
  const attempts: string[] = [AI_MODEL, ...(AI_MODEL_FALLBACK ? [AI_MODEL_FALLBACK] : [])];
  let lastErr: unknown;
  for (const model of attempts) {
    for (let tryNo = 0; tryNo < 2; tryNo++) {
      try {
        const raw = await callModelOnce(model, system, userContent, jsonMode);
        if (jsonMode) {
          try { return JSON.parse(raw); }
          catch (_) {
            const m = raw.match(/\{[\s\S]*\}/);
            if (m) { try { return JSON.parse(m[0]); } catch (_) {} }
            throw httpError(502, 'Format JSON dari AI tidak dapat diurai.');
          }
        }
        return raw;
      } catch (e) {
        lastErr = e;
        const status = (e as any)?.status;
        // Retry hanya untuk gangguan sementara (429/5xx/timeout), bukan 4xx logika
        if (!(status === 429 || (status >= 500 && status <= 599) || status === undefined)) break;
        await new Promise(r => setTimeout(r, 600 * (tryNo + 1)));
      }
    }
  }
  throw lastErr instanceof Error ? lastErr : httpError(502, 'AI tidak merespons.');
}

/* ---------- Logging ke ai_analysis_logs ---------- */
export async function logAI(service: SupabaseClient, userId: string, logType: string, question: string, summary: string): Promise<void> {
  try {
    await service.from('ai_analysis_logs').insert({
      user_id: userId, log_type: logType,
      question: String(question).slice(0, 500),
      answer_summary: String(summary).slice(0, 1000),
      backend: 'edge-function',
    });
  } catch (_) { /* logging tidak boleh mematahkan respons */ }
}

/* ---------- Prompt sistem utama SENTINEL AI ---------- */
export const SENTINEL_DISCIPLINE = `Anda adalah SENTINEL AI, analis keamanan digital yang KETAT dan JUJUR.
ATURAN MUTLAK:
1. Selalu pisahkan: FAKTA (terverifikasi), INDIKASI (sinyal kemungkinan ancaman), ASUMSI (belum terbukti).
2. JANGAN PERNAH menyimpulkan "perangkat disadap" tanpa bukti teknis memadai; gunakan kata "indikasi" untuk gejala.
3. Jangan pernah meminta password, OTP, PIN, atau recovery code pengguna.
4. Aplikasi berbasis browser tidak bisa mendeteksi semua spyware — sampaikan batasan ini saat relevan.
5. Jawab dalam Bahasa Indonesia, ringkas, dengan rekomendasi tindakan konkret.
6. Untuk analisis, keluarkan JSON dengan skema:
   {"summary": string, "facts": string[], "indications": string[], "assumptions": string[], "recommendations": string[]}`;
