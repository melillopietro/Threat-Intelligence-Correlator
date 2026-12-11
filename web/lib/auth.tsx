'use client';
import Keycloak from 'keycloak-js';
import { createContext, useContext, useEffect, useRef, useState } from 'react';
import { configureApi } from './api';

const RANK: Record<string, number> = { viewer: 1, client_viewer: 1, analyst: 2, mssp_analyst: 2, admin: 3, mssp_admin: 3 };
const MSSP = ['admin', 'analyst', 'mssp_admin', 'mssp_analyst'];
type Auth = { mssp: boolean; tenants: string[]; ready: boolean; username: string; roles: string[]; keycloakUrl: string; realm: string; logout: () => void; can: (min: string) => boolean; error?: string };
const Ctx = createContext<Auth>({ mssp: false, tenants: [], ready: false, username: '', roles: [], keycloakUrl: '', realm: '', logout() {}, can: () => false });
export const useAuth = () => useContext(Ctx);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [st, setSt] = useState<Auth>({ mssp: false, tenants: [], ready: false, username: '', roles: [], keycloakUrl: '', realm: '', logout() {}, can: () => false });
  const started = useRef(false);
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    (async () => {
      try {
        const cfg = await (await fetch('/api/config')).json();
        const kc = new Keycloak({ url: cfg.keycloakUrl, realm: cfg.realm, clientId: cfg.clientId });
        await kc.init({ onLoad: 'login-required', pkceMethod: 'S256', checkLoginIframe: false });
        configureApi(cfg.apiUrl, kc);
        const t: any = kc.tokenParsed || {};
        const roles: string[] = t.roles || t.realm_access?.roles || [];
        const top = Math.max(0, ...roles.map((r) => RANK[r] || 0));
        setSt({ mssp: roles.some((r) => MSSP.includes(r)), tenants: (t.tenants || []).map((x: string) => String(x).replace(/^\//, '').toLowerCase()), ready: true, username: t.preferred_username || '', roles, keycloakUrl: cfg.keycloakUrl, realm: cfg.realm,
                logout: () => kc.logout({ redirectUri: window.location.origin }), can: (min) => top >= RANK[min] });
      } catch (e: any) {
        setSt((s) => ({ ...s, error: String(e?.message || e) }));
      }
    })();
  }, []);
  if (st.error) return <div className="shell-main" style={{ marginLeft: 0 }}>Errore di autenticazione: {st.error}</div>;
  if (!st.ready) return <div className="shell-main" style={{ marginLeft: 0 }}>Reindirizzamento al login…</div>;
  return <Ctx.Provider value={st}>{children}</Ctx.Provider>;
}
