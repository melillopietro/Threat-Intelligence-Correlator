'use client';
import { createContext, useCallback, useContext, useEffect, useRef } from 'react';
import { openStream } from './api';
import { useTenant } from './tenant';

type Sub = () => void;
const Ctx = createContext<(cb: Sub) => () => void>(() => () => {});

/** Un'unica connessione SSE per tutta l'app (vive nel layout): le pagine si iscrivono con useLive() e non la riaprono a ogni navigazione. */
export function LiveProvider({ children }: { children: React.ReactNode }) {
  const subs = useRef(new Set<Sub>());
  const { tenant } = useTenant();            // lo stream e' filtrato per cliente: si riapre quando cambia
  useEffect(() => {
    const ctl = new AbortController();
    let timer: any, debounce: any;
    const notify = () => { clearTimeout(debounce); debounce = setTimeout(() => subs.current.forEach((f) => f()), 300); };
    const run = async () => {
      try {
        const r = await openStream(ctl.signal);
        const reader = r.body!.getReader(); const dec = new TextDecoder(); let buf = '';
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          buf += dec.decode(value, { stream: true });
          const parts = buf.split('\n\n'); buf = parts.pop() || '';
          if (parts.some((p) => p.includes('event: update') || p.includes('event: tick'))) notify();
        }
      } catch { /* abort o rete: si riconnette sotto */ }
      if (!ctl.signal.aborted) timer = setTimeout(run, 5000);
    };
    run();
    return () => { ctl.abort(); clearTimeout(timer); clearTimeout(debounce); };
  }, [tenant]);
  const subscribe = useCallback((cb: Sub) => { subs.current.add(cb); return () => { subs.current.delete(cb); }; }, []);
  return <Ctx.Provider value={subscribe}>{children}</Ctx.Provider>;
}

/** Chiama cb quando arriva un evento live (aggiornamento dati o tick di 60s). */
export function useLive(cb: () => void) {
  const subscribe = useContext(Ctx);
  const ref = useRef(cb); ref.current = cb;
  useEffect(() => subscribe(() => ref.current()), [subscribe]);
}
