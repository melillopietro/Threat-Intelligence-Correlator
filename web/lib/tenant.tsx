'use client';
import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { api, setApiTenant } from './api';
import { useAuth } from './auth';

export type Tenant = { slug: string; name: string; nis2_sector?: string; country_code?: string; dora_applicable?: boolean; active?: boolean };
type Ctx = { tenants: Tenant[]; tenant: string; setTenant: (t: string) => void; reload: () => Promise<void>; isAll: boolean; name: string };
const C = createContext<Ctx>({ tenants: [], tenant: 'all', setTenant() {}, reload: async () => {}, isAll: true, name: '' });
export const useTenant = () => useContext(C);

/** Cliente selezionato: gli utenti MSSP possono vedere 'Tutti i clienti' o uno solo, gli utenti cliente solo i propri. */
export function TenantProvider({ children }: { children: React.ReactNode }) {
  const { mssp, tenants: mine } = useAuth();
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [tenant, setT] = useState<string | null>(null);
  const reload = useCallback(async () => { try { setTenants(await api('/api/tenants')); } catch {} }, []);
  useEffect(() => { reload(); }, [reload]);
  useEffect(() => {
    if (!tenants.length) return;
    const saved = typeof window !== 'undefined' ? localStorage.getItem('tenant') : null;
    const valid = (x: string | null) => !!x && ((x === 'all' && (mssp || tenants.length > 1)) || tenants.some((t) => t.slug === x));
    const pick = valid(saved) ? saved! : mssp ? 'all' : (mine.find((m) => tenants.some((t) => t.slug === m)) || tenants[0].slug);
    setApiTenant(pick); setT(pick);
  }, [tenants, mssp, mine]);
  const setTenant = (x: string) => { localStorage.setItem('tenant', x); setApiTenant(x); setT(x); };
  if (tenant === null) return <div className="shell-main" style={{ marginLeft: 0 }}>Caricamento clienti…</div>;
  const name = tenant === 'all' ? 'Tutti i clienti' : tenants.find((t) => t.slug === tenant)?.name || tenant;
  return <C.Provider value={{ tenants, tenant, setTenant, reload, isAll: tenant === 'all', name }}>{children}</C.Provider>;
}
