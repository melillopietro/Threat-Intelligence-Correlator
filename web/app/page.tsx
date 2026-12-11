'use client';
import { useCallback, useEffect, useState } from 'react';
import { Button, InlineNotification, Tag } from '@carbon/react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useAuth } from '@/lib/auth';
import { useTenant } from '@/lib/tenant';
import { api } from '@/lib/api';
import { useLive } from '@/lib/live';
import { AreaChart, BarList, CvssBadge, Donut, Labels, PillButton, SEV_COLOR, ScoreBadge, SevTag, SimpleTable, fmt, sevLabel } from '@/components/ui';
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
  const A = (qs: string) => `/alerts?${qs}`;                                   // deep-link verso la lista filtrata
  const goA = (qs: string) => router.push(A(qs));
  const pickTag = (l: string) => goA(l === 'KEV' ? 'status=open&kev=true' : `status=open&label=${encodeURIComponent(l)}`);
  const feedHref = can('analyst') ? '/admin' : '/fonti';
  const goTenant = (slug: string, qs: string) => { setTenant(slug); router.push(A(qs)); };
  return (
    <>
      <div className="page-head">
        <div><h1 className="page-title">Security Posture{!isAll || !mssp ? ` — ${name}` : ''}</h1>
          <div className="page-sub" style={{ margin: 0 }}><span className="live"><i />LIVE</span> · aggiornato {at ? at.toLocaleTimeString('it-IT') : '…'}</div></div>
        <div className="chips">
          <Link href={feedHref} className="chip" style={{ textDecoration: 'none' }} title="Stato delle fonti dati"><i />NVD {ago(c?.sync?.last_nvd)}</Link><Link href={feedHref} className="chip" style={{ textDecoration: 'none' }} title="Stato delle fonti dati"><i />CISA KEV {ago(c?.sync?.last_kev)}</Link>
          <Link href={feedHref} className="chip" style={{ textDecoration: 'none' }} title="Stato delle fonti dati"><i style={{ background: c?.sync?.last_epss ? '#42be65' : '#6f6f6f' }} />EPSS {ago(c?.sync?.last_epss)}</Link>
          {a && a.sla_breached > 0 && <Link href={A('status=active&sla=breached')} className="chip" style={{ textDecoration: 'none' }}><i style={{ background: '#fa4d56' }} />SLA scaduti: {a.sla_breached}</Link>}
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
            { key: 'open_alerts', label: 'Alert aperti', render: (r: any) => <button className="num-link" title={`Alert aperti di ${r.name}`} onClick={() => goTenant(r.slug, 'status=open')}>{r.open_alerts}</button> },
            { key: 'critical', label: 'Critici', render: (r: any) => <button className="num-link" title="Alert critici" style={{ color: r.critical ? '#fa4d56' : undefined, fontWeight: r.critical ? 600 : 400 }} onClick={() => goTenant(r.slug, 'status=open&severity=CRITICAL')}>{r.critical}</button> },
            { key: 'high', label: 'Alti', render: (r: any) => <button className="num-link" title="Alert alti" onClick={() => goTenant(r.slug, 'status=open&severity=HIGH')}>{r.high}</button> },
            { key: 'kev_open', label: 'KEV aperte', render: (r: any) => <button className="num-link" title="Alert su CISA KEV" style={{ color: r.kev_open ? '#ee5396' : undefined, fontWeight: r.kev_open ? 600 : 400 }} onClick={() => goTenant(r.slug, 'status=open&kev=true')}>{r.kev_open}</button> },
            { key: 'kev_exposed', label: 'di cui su Internet', render: (r: any) => <button className="num-link" title="Alert KEV su asset esposti a Internet" style={{ color: r.kev_exposed ? '#ee5396' : undefined, fontWeight: r.kev_exposed ? 600 : 400 }} onClick={() => goTenant(r.slug, 'status=open&kev=true&internet_exposed=true')}>{r.kev_exposed}</button> },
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
          <div className="sub">
            <Link className="seg" href={A('status=open')}>{a?.open_total ?? 0} alert aperti</Link>{a?.acknowledged ? <> (+ <Link className="seg" href={A('status=acknowledged')}>{a.acknowledged} in carico</Link>)</> : ''} · <Link className="seg" href={A('status=active&sla=breached')}>{a?.sla_breached ?? 0} fuori SLA</Link> · <Link className="seg" href={A('status=active&sla=at_risk')}>{a?.sla_at_risk ?? 0} a rischio</Link> · <Link className="seg" href={A('status=open&kev=true')}>{a?.kev_open ?? 0} su CISA KEV</Link> · <Link className="seg" href={A('status=open&internet_exposed=true')}>{a?.exposed_assets_at_risk ?? 0} asset esposti a Internet coinvolti</Link></div></div>
      </div>

      <div className="kpi-grid">
        <Link href={A('status=open&severity=CRITICAL')} className="kpi crit kpi-link" title="Apri gli alert critici aperti"><span className="go">↗</span><div className="v">{sev.CRITICAL || 0}</div><div className="l">Critici</div></Link>
        <Link href={A('status=open&severity=HIGH')} className="kpi high kpi-link" title="Apri gli alert alti aperti"><span className="go">↗</span><div className="v">{sev.HIGH || 0}</div><div className="l">Alti</div></Link>
        <Link href={A('status=open&kev=true')} className="kpi kev kpi-link" title="Apri gli alert aperti su CISA KEV"><span className="go">↗</span><div className="v">{a?.kev_open ?? 0}</div><div className="l">Match su CISA KEV</div></Link>
        <Link href={A('status=open&internet_exposed=true')} className="kpi info kpi-link" title="Apri gli alert aperti sugli asset esposti a Internet"><span className="go">↗</span><div className="v">{a?.exposed_assets_at_risk ?? 0}</div><div className="l">Asset esposti a rischio</div>{a?.exposed_alerts != null && <div className="sub-cap">{a.exposed_alerts} alert aperti su questi asset</div>}</Link>
        <Link href="/cves?since_hours=24" className="kpi info kpi-link" title="Apri le CVE pubblicate nelle ultime 24 ore"><span className="go">↗</span><div className="v">{c?.last_24h ?? 0}</div><div className="l">Nuove CVE (24h)</div></Link>
        <Link href="/cves" className="kpi ok kpi-link" title="Apri tutte le CVE monitorate"><span className="go">↗</span><div className="v">{(c?.total ?? 0).toLocaleString('it-IT')}</div><div className="l">CVE monitorate</div></Link>
      </div>

      <div className="grid2">
        <div className="panel">
          <h4>Alert prioritari</h4>
          <SimpleTable rows={a?.top_alerts || []} empty="Nessun alert aperto: importa asset e software dalle sezioni Asset / Software." onRow={(r: any) => goA(`status=open&q=${encodeURIComponent(r.cve_id)}&open=${r.id}`)}
            cols={[
              { key: 'score', label: 'Score', render: (r: any) => <ScoreBadge n={r.score} /> },
              { key: 'cve_id', label: 'CVE', render: (r: any) => <CveLink id={r.cve_id} /> },
              { key: 'hostname', label: 'Asset', render: (r: any) => <><a href="#" className="hostlink" title="Alert di questo host" onClick={(e) => { e.preventDefault(); e.stopPropagation(); goA(`status=open&q=${encodeURIComponent(r.hostname)}`); }}>{r.hostname}</a> {r.internet_exposed && <PillButton color="#fa4d56" title="Alert su asset esposti a Internet" onClick={() => goA('status=open&internet_exposed=true')}>NET</PillButton>}</> },
              { key: 'product', label: 'Software', render: (r: any) => `${r.product} ${r.version}` },
              { key: 'labels', label: 'Tag', render: (r: any) => <Labels labels={r.labels} kev={r.flags?.kev} onPick={pickTag} /> },
            ]} />
        </div>
        <div className="panel">
          <h4>Distribuzione severità</h4>
          <Donut onPick={(k) => goA(`status=open&severity=${k}`)} data={['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((s) => ({ key: s, label: sevLabel(s), value: sev[s] || 0, color: SEV_COLOR[s] }))} />
        </div>
      </div>

      <div className="grid2 three">
        <div className="panel"><h4>Nuovi alert (14 giorni)</h4><AreaChart points={a?.trend || []} /></div>
        <div className="panel"><h4>Alert per vendor</h4>
          <BarList color="#78a9ff" onPick={(v) => goA(`status=open&vendor=${encodeURIComponent(v)}`)} rows={vendors.slice(0, 8).map((v) => ({ label: v.vendor, value: v.alerts }))} />
          {!vendors.length && <span style={{ color: '#6f6f6f', fontSize: 13 }}>—</span>}</div>
        <div className="panel"><h4>Asset più a rischio</h4>
          <SimpleTable rows={a?.top_assets || []} empty="—" onRow={(r: any) => goA(`status=open&q=${encodeURIComponent(r.hostname)}`)} cols={[
            { key: 'hostname', label: 'Host', render: (r: any) => <>{r.hostname} {r.exposed && <PillButton color="#fa4d56" title="Alert su asset esposti a Internet" onClick={() => goA('status=open&internet_exposed=true')}>NET</PillButton>}</> },
            { key: 'n', label: 'Alert' }, { key: 'max_score', label: 'Max', render: (r: any) => <ScoreBadge n={r.max_score} /> },
          ]} /></div>
      </div>

      {sig.length > 0 && (
        <div className="panel" style={{ marginBottom: '1rem' }}>
          <h4>Early warning S1 — EPSS in salita, non ancora in CISA KEV <Link href="/cves?s1=true" className="pill" style={{ ['--c' as any]: '#f1c21b', textDecoration: 'none' }} title="Apri le CVE con early warning S1">{c?.signals_open ?? sig.length}</Link></h4>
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
