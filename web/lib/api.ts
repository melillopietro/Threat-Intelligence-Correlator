import type Keycloak from 'keycloak-js';

let base = '';
let kc: Keycloak | null = null;
let tenant = '';
export const apiBase = () => base;
export function setApiTenant(t: string) { tenant = t === 'all' ? '' : t; }
export function configureApi(apiUrl: string, k: Keycloak) { base = apiUrl; kc = k; }

async function authHeaders(t?: string): Promise<Record<string, string>> {
  await kc!.updateToken(30).catch(() => kc!.login());
  const x = t ?? tenant;
  return { Authorization: `Bearer ${kc!.token}`, ...(x && x !== 'all' ? { 'X-Tenant': x } : {}) };
}

export async function api<T = any>(path: string, opts: { method?: string; body?: any; form?: FormData; tenant?: string } = {}): Promise<T> {
  const headers: Record<string, string> = await authHeaders(opts.tenant);
  let body: any;
  if (opts.form) body = opts.form;
  else if (opts.body !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(opts.body); }
  const r = await fetch(base + path, { method: opts.method || 'GET', headers, body });
  if (!r.ok) {
    let msg = r.statusText;
    try { const j = await r.json(); msg = typeof j.detail === 'string' ? j.detail : JSON.stringify(j.detail ?? j); } catch {}
    throw new Error(`${r.status}: ${msg}`);
  }
  if (r.status === 204) return undefined as T;
  return r.json();
}

export async function download(path: string, filename: string) {
  const r = await fetch(base + path, { headers: await authHeaders() });
  const url = URL.createObjectURL(await r.blob());
  const a = document.createElement('a'); a.href = url; a.download = filename; a.click(); URL.revokeObjectURL(url);
}

/** Apre lo stream SSE (fetch, cosi' si puo' inviare il Bearer). Usato dal LiveProvider: una sola connessione per tutta l'app. */
export async function openStream(signal: AbortSignal): Promise<Response> {
  return fetch(base + '/api/stream', { headers: await authHeaders(), signal });
}
