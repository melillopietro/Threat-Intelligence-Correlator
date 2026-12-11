'use client';
import { useCallback, useEffect, useRef, useState } from 'react';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';

/** Filtri di una pagina tenuti nell'URL (condivisibili, sopravvivono al refresh). `defaults` = valori impliciti quando il parametro manca. */
export function useUrlFilters(defaults: Record<string, string> = {}) {
  const sp = useSearchParams(); const router = useRouter(); const path = usePathname();
  const pending = useRef<string | null>(null);                 // ultima query scritta ma non ancora riflessa in sp: evita che due cambi ravvicinati si sovrascrivano
  useEffect(() => { pending.current = null; }, [sp]);
  const get = (k: string) => sp.get(k) ?? defaults[k] ?? '';
  const raw = (k: string) => sp.get(k) ?? '';
  const set = useCallback((patch: Record<string, string | null>) => {
    const p = new URLSearchParams(pending.current ?? sp.toString());
    for (const [k, v] of Object.entries(patch)) { if (v === null || v === '' || v === defaults[k]) p.delete(k); else p.set(k, v); }
    const s = p.toString(); pending.current = s;
    router.replace(s ? `${path}?${s}` : path, { scroll: false });
  }, [sp, router, path]);          // eslint-disable-line react-hooks/exhaustive-deps
  const reset = useCallback(() => router.replace(path, { scroll: false }), [router, path]);
  return { get, raw, set, reset, key: sp.toString() };
}

/** Campo di testo: lo stato locale segue l'URL, e scrive nell'URL con un breve ritardo mentre si digita. */
export function useDraft(urlVal: string, commit: (v: string) => void, delay = 350) {
  const [v, setV] = useState(urlVal);
  useEffect(() => { setV(urlVal); }, [urlVal]);
  useEffect(() => { if (v === urlVal) return; const t = setTimeout(() => commit(v), delay); return () => clearTimeout(t); }, [v]);   // eslint-disable-line react-hooks/exhaustive-deps
  return [v, setV] as const;
}
