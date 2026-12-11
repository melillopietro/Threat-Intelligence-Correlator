'use client';
import { useCallback, useEffect, useState } from 'react';
import { Button, InlineNotification, Tag } from '@carbon/react';
import { useRouter } from 'next/navigation';
import { useAuth } from '@/lib/auth';
import { useTenant } from '@/lib/tenant';
import { api } from '@/lib/api';
import { useLive } from '@/lib/live';
import { AreaChart, BarList, CvssBadge, Donut, Labels, SEV_COLOR, ScoreBadge, SevTag, SimpleTable, fmt, sevLabel } from '@/components/ui';
import { CveLink } from '@/components/CveDetail';

const LEVEL: Record<string, { label: string; color: string }> = {
  CRITICAL: { label: 'RISCHIO CRITICO', color: SEV_COLOR.CRITICAL }, HIGH: { label: 'RISCHIO ELEVATO', color: SEV_COLOR.HIGH },
  MEDIUM: { label: 'RISCHIO MODERATO', color: SEV_COLOR.MEDIUM }, LOW: { label: 'RISCHIO BASSO', color: SEV_COLOR.LOW },
};
const ago = (iso?: string) => { if (!iso) return 'in attesa'; const m = Math.round((Date.now() - new Date(iso).getTime()) / 60000); return m < 1 ? 'ora' : m < 60 ? `${m} min fa` : `${Math.round(m / 60)} h fa`; };

export default function Dashboard() {
  const { mssp, can } = useAuth();
  const { isAll, setTenant, name } = useTenant();
  const router = useRouter();
  const [ov, setOv] = useState<any[]>([]); const [note, setNote] = useState<any>(null);
  const [sig, setSig] = useState<any[]>([]); const [qual, setQual] = useState<string>('');
  const [d, setD] = useState<any>(null); const [vendors, setVendors] = useState<any[]>([]);
  const [at, setAt] = useState<Date | null>(null);
  const load = useCallback(async () => {
    try { setSig(await api('/api/signals?limit=6')); if (can('analyst')) setQual((await api('/api/collectors/quality')).overall); if (mssp && isAll) setOv(await api('/api/tenants/overview')); setD(await api('/api/dashboard')); setVendors(await api('/api/alerts/facets/vendors')); setAt(new Date()); } catch {}
  }, [mssp, isAll, can]);
  useEffect(() => { load(); }, [load]);
  useLive(load);

  const a = d?.alerts, c = d?.cves, sev = a?.by_severity || {};
  const worst = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].find((s) => sev[s] > 0);
  const lvl = worst ? LEVEL[worst] : { label: 'NESSUN ALERT APERTO', color: '#42be65' };
  const inv = c?.inventory_sync;
  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Security Posture{!isAll || !mssp ? ` — ${name}` : ''}</h1>
          <div className="page-sub" style={{ margin: 0 }}><span className="live"><i />LIVE</span> · aggiornato {at ? at.toLocaleTimeString('it-IT') : '…'}</div></div>
        <div className="chips">
          <span className="chip"><i />NVD {ago(c?.sync?.last_nvd)}</span><span className="chip"><i />CISA KEV {ago(c?.sync?.last_kev)}</span>
          <span className="chip"><i style={{ background: c?.sync?.last_epss ? '#42be65' : '#6f6f6f' }} />EPSS {ago(c?.sync?.last_epss)}</span>
          {a && a.sla_breached > 0 && <a href="/alerts?sla=breached" className="chip" style={{ textDecoration: 'none' }}><i style={{ background: '#fa4d56' }} />SLA scaduti: {a.sla_breached}</a>}
          {qual && <a href="/admin" className="chip" style={{ textDecoration: 'none' }}><i style={{ background: qual === 'ok' ? '#42be65' : qual === 'warn' ? '#f1c21b' : '#fa4d56' }} />qualità dati: {qual === 'ok' ? 'ok' : qual === 'warn' ? 'attenzione' : 'critica'}</a>}
          {inv?.current && <span className="chip"><i style={{ background: '#f1c21b' }} />sync inventario {inv.done}/{inv.total}</span>}
        </div>
      </div>

      {mssp && isAll && (
        <div className="panel" style={{ marginBottom: '1rem' }}>
          <h4>Panoramica clienti</h4>
          {note && <InlineNotification kind={note.kind} title={note.title} subtitle={note.subtitle} onCloseButtonClick={() => setNote(null)} />}
          <SimpleTable rows={ov} empty="Nessun cliente" cols={[
            { key: 'name', label: 'Cliente', render: (r: any) => <><b>{r.name}</b> <span style={{ color: '#8d8d8d', fontSize: 12 }}>{r.slug}{r.nis2_sector ? ` · ${r.nis2_sector}` : ''}{r.dora_applicable ? ' · DORA' : ''}</span></> },
            { key: 'open_alerts', label: 'Alert aperti' },
            { key: 'critical', label: 'Critici', render: (r: any) => <span style={{ color: r.critical ? '#fa4d56' : undefined, fontWeight: r.critical ? 600 : 400 }}>{r.critical}</span> },
            { key: 'high', label: 'Alti' },
            { key: 'kev_open', label: 'KEV aperte', render: (r: any) => <span style={{ color: r.kev_open ? '#ee5396' : undefined, fontWeight: r.kev_open ? 600 : 400 }}>{r.kev_open}</span> },
            { key: 'kev_exposed', label: 'di cui su Internet', render: (r: any) => <span style={{ color: r.kev_exposed ? '#ee5396' : undefined, fontWeight: r.kev_exposed ? 600 : 400 }}>{r.kev_exposed}</span> },
            { key: 'max_score', label: 'Score max', render: (r: any) => (r.max_score != null ? <ScoreBadge n={r.max_score} /> : '—') },
            { key: 'a', label: '', render: (r: any) => (
              <div style={{ display: 'flex', gap: 4 }}>
                <Button size="sm" kind="ghost" onClick={() => setTenant(r.slug)}>Apri</Button>
                {can('analyst') && <Button size="sm" kind="ghost" onClick={async () => {
                  try { await api('/api/reports/executive', { method: 'POST', body: {}, tenant: r.slug }); setTenant(r.slug); router.push('/reports'); }
                  catch (e: any) { setNote({ kind: 'error', title: 'Report non generato', subtitle: e.message }); }
                }}>Report esecutivo NIS2/DORA</Button>}
              </div>) },
          ]} />
        </div>)}
      <div className="risk-banner" style={{ ['--c' as any]: lvl.color }}>
        <div><div className="lvl">{lvl.label}</div>
          <div className="sub">{a?.open_total ?? 0} alert aperti{a?.acknowledged ? ` (+ ${a.acknowledged} in carico)` : ''} · {a?.sla_breached ?? 0} fuori SLA · {a?.sla_at_risk ?? 0} a rischio · {a?.kev_open ?? 0} su CISA KEV · {a?.exposed_assets_at_risk ?? 0} asset esposti a Internet coinvolti</div></div>
      </div>

      <div className="kpi-grid">
        <div className="kpi crit"><div className="v">{sev.CRITICAL || 0}</div><div className="l">Critici</div></div>
        <div className="kpi high"><div className="v">{sev.HIGH || 0}</div><div className="l">Alti</div></div>
        <div className="kpi kev"><div className="v">{a?.kev_open ?? 0}</div><div className="l">Match su CISA KEV</div></div>
        <div className="kpi info"><div className="v">{a?.exposed_assets_at_risk ?? 0}</div><div className="l">Asset esposti a rischio</div></div>
        <div className="kpi info"><div className="v">{c?.last_24h ?? 0}</div><div className="l">Nuove CVE (24h)</div></div>
        <div className="kpi ok"><div className="v">{(c?.total ?? 0).toLocaleString('it-IT')}</div><div className="l">CVE monitorate</div></div>
      </div>

      <div className="grid2">
        <div className="panel">
          <h4>Alert prioritari</h4>
          <SimpleTable rows={a?.top_alerts || []} empty="Nessun alert aperto: importa asset e software dalle sezioni Asset / Software."
            cols={[
              { key: 'score', label: 'Score', render: (r: any) => <ScoreBadge n={r.score} /> },
              { key: 'cve_id', label: 'CVE', render: (r: any) => <CveLink id={r.cve_id} /> },
              { key: 'hostname', label: 'Asset', render: (r: any) => <>{r.hostname} {r.internet_exposed && <span className="pill" style={{ ['--c' as any]: '#fa4d56' }}>NET</span>}</> },
              { key: 'product', label: 'Software', render: (r: any) => `${r.product} ${r.version}` },
              { key: 'labels', label: 'Tag', render: (r: any) => <Labels labels={r.labels} kev={r.flags?.kev} /> },
            ]} />
        </div>
        <div className="panel">
          <h4>Distribuzione severità</h4>
          <Donut data={['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((s) => ({ label: sevLabel(s), value: sev[s] || 0, color: SEV_COLOR[s] }))} />
        </div>
      </div>

      <div className="grid2 three">
        <div className="panel"><h4>Nuovi alert (14 giorni)</h4><AreaChart points={a?.trend || []} /></div>
        <div className="panel"><h4>Alert per vendor</h4>
          <BarList color="#78a9ff" rows={vendors.slice(0, 8).map((v) => ({ label: v.vendor, value: v.alerts }))} />
          {!vendors.length && <span style={{ color: '#6f6f6f', fontSize: 13 }}>—</span>}</div>
        <div className="panel"><h4>Asset più a rischio</h4>
          <SimpleTable rows={a?.top_assets || []} empty="—" cols={[
            { key: 'hostname', label: 'Host', render: (r: any) => <>{r.hostname} {r.exposed && <span className="pill" style={{ ['--c' as any]: '#fa4d56' }}>NET</span>}</> },
            { key: 'n', label: 'Alert' }, { key: 'max_score', label: 'Max', render: (r: any) => <ScoreBadge n={r.max_score} /> },
          ]} /></div>
      </div>

      {sig.length > 0 && (
        <div className="panel" style={{ marginBottom: '1rem' }}>
          <h4>Early warning S1 — EPSS in salita, non ancora in CISA KEV <span className="pill" style={{ ['--c' as any]: '#f1c21b' }}>{sig.length}</span></h4>
          <SimpleTable rows={sig} cols={[
            { key: 'cve_id', label: 'CVE', render: (r: any) => <CveLink id={r.cve_id} /> },
            { key: 'cvss_score', label: 'CVSS', render: (r: any) => <CvssBadge n={r.cvss_score} /> },
            { key: 'epss', label: 'EPSS prima → ora', render: (r: any) => <span className="mono">{(r.detail.epss_before * 100).toFixed(1)}% → <b>{(r.detail.epss_now * 100).toFixed(1)}%</b></span> },
            { key: 'delta', label: 'Variazione', render: (r: any) => <span style={{ color: '#f1c21b' }}>+{(r.detail.delta * 100).toFixed(1)} pt</span> },
            { key: 'since', label: 'Dal', render: (r: any) => r.detail.since },
            { key: 'summary', label: 'Descrizione', render: (r: any) => <span className="wrap" style={{ fontSize: 12, color: '#c6c6c6' }}>{r.summary?.slice(0, 110)}…</span> },
          ]} />
        </div>)}

      <div className="panel">
        <h4>Feed CVE in tempo reale</h4>
        <SimpleTable rows={c?.latest || []} empty="In attesa del primo ciclo di ingestion…"
          cols={[
            { key: 'cve_id', label: 'CVE', render: (r: any) => <CveLink id={r.cve_id} /> },
            { key: 'cvss_score', label: 'CVSS', render: (r: any) => <CvssBadge n={r.cvss_score} /> },
            { key: 'epss', label: 'EPSS', render: (r: any) => (r.epss != null ? `${(r.epss * 100).toFixed(1)}%` : '—') },
            { key: 'labels', label: 'Tag', render: (r: any) => <Labels labels={r.labels} kev={r.in_kev} /> },
            { key: 'summary', label: 'Descrizione', render: (r: any) => <span className="wrap" style={{ fontSize: 12, color: '#c6c6c6' }}>{r.summary?.slice(0, 130)}…</span> },
            { key: 'last_modified', label: 'Aggiornata', render: (r: any) => fmt(r.last_modified) },
          ]} />
      </div>
    </>
  );
}
