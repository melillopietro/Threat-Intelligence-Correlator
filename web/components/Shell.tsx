'use client';
import { Header, HeaderGlobalAction, HeaderGlobalBar, HeaderName } from '@carbon/react';
import { Application, Dashboard, Logout, Menu, Report, ServerDns, Information, Settings, Security, WarningAlt, ChevronLeft } from '@carbon/icons-react';
import { usePathname } from 'next/navigation';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import { AuthProvider, useAuth } from '@/lib/auth';
import { LiveProvider } from '@/lib/live';
import { TenantProvider, useTenant } from '@/lib/tenant';
import { CveProvider } from './CveDetail';

const NAV = [
  { href: '/', label: 'Dashboard', icon: Dashboard, min: 'viewer' },
  { href: '/alerts', label: 'Alert', icon: WarningAlt, min: 'viewer' },
  { href: '/cves', label: 'CVE Intelligence', icon: Security, min: 'viewer' },
  { href: '/assets', label: 'Asset', icon: ServerDns, min: 'viewer' },
  { href: '/software', label: 'Software', icon: Application, min: 'viewer' },
  { href: '/fonti', label: 'Fonti e licenze', icon: Information, min: 'viewer' },
  { href: '/reports', label: 'Report', icon: Report, min: 'analyst' },
  { href: '/admin', label: 'Amministrazione', icon: Settings, min: 'admin' },
];

function Frame({ children }: { children: React.ReactNode }) {
  const path = usePathname();
  const { username, roles, logout, can, mssp } = useAuth();
  const { tenants, tenant, setTenant } = useTenant();
  const [collapsed, setCollapsed] = useState(false);
  useEffect(() => {
    const saved = localStorage.getItem('nav-collapsed');
    setCollapsed(window.innerWidth < 1056 ? true : saved === '1');      // su schermi stretti parte sempre chiusa
  }, []);
  useEffect(() => { if (window.innerWidth < 1056) setCollapsed(true); }, [path]);   // drawer: si chiude dopo la navigazione
  const toggle = () => setCollapsed((c) => { if (window.innerWidth >= 1056) localStorage.setItem('nav-collapsed', c ? '0' : '1'); return !c; });
  const top = ['mssp_admin', 'admin', 'mssp_analyst', 'analyst', 'client_viewer', 'viewer'].find((r) => roles.includes(r)) || 'viewer';
  return (
    <>
      <Header aria-label="Threat Intel Correlator">
        <HeaderGlobalAction aria-label={collapsed ? 'Apri menu' : 'Chiudi menu'} onClick={toggle} isActive={!collapsed} tooltipAlignment="start">
          <Menu size={20} />
        </HeaderGlobalAction>
        <HeaderName prefix="THREAT INTEL" href="/">Correlator</HeaderName>
        <HeaderGlobalBar>
          {(mssp || tenants.length > 1) ? (
            <select className="tenant-select" aria-label="Cliente" value={tenant} onChange={(e) => setTenant(e.target.value)}>
              {(mssp || tenants.length > 1) && <option value="all">Tutti i clienti</option>}
              {tenants.map((t) => <option key={t.slug} value={t.slug}>{t.name}</option>)}
            </select>
          ) : <span className="chip" style={{ marginRight: 12 }}>{tenants[0]?.name}</span>}
          <span className="who">{username}</span>
          <span className="pill" style={{ ['--c' as any]: '#78a9ff', marginRight: 8 }}>{top.toUpperCase()}</span>
          <HeaderGlobalAction aria-label="Esci" onClick={logout} tooltipAlignment="end"><Logout size={20} /></HeaderGlobalAction>
        </HeaderGlobalBar>
      </Header>
      {!collapsed && <div className="nav-backdrop" onClick={toggle} />}
      <aside className={`sidenav ${collapsed ? 'collapsed' : ''}`} aria-label="Navigazione">
        <nav>
          {NAV.filter((n) => can(n.min)).map((n) => {
            const active = n.href === '/' ? path === '/' : path.startsWith(n.href);
            const Icon = n.icon;
            return (
              <Link key={n.href} href={n.href} className={`navlink ${active ? 'active' : ''}`} title={collapsed ? n.label : undefined}>
                <Icon size={20} /><span className="lbl">{n.label}</span>
              </Link>
            );
          })}
        </nav>
        <button className="collapse-btn" onClick={toggle} title={collapsed ? 'Espandi' : 'Comprimi'}>
          <ChevronLeft size={20} style={{ transform: collapsed ? 'rotate(180deg)' : 'none', transition: 'transform .2s' }} /><span className="lbl">Comprimi menu</span>
        </button>
      </aside>
      <main key={tenant} className={`shell-main ${collapsed ? 'wide' : ''}`}>{children}
        <footer className="attrib">Dati: NVD (NIST), CISA, CVE Program, FIRST EPSS, OSV/GitHub Advisory DB, ENISA EUVD, CERT-EU, CERT-AgID, NCSC UK, RansomLook, MITRE ATT&amp;CK® e blog CTI citati. <Link href="/fonti">Fonti, licenze e attribuzioni</Link></footer></main>
    </>
  );
}

export default function Shell({ children }: { children: React.ReactNode }) {
  return <AuthProvider><TenantProvider><LiveProvider><CveProvider><Frame>{children}</Frame></CveProvider></LiveProvider></TenantProvider></AuthProvider>;
}
