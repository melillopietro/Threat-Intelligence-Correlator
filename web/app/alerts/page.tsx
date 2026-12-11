'use client';
import { useCallback, useEffect, useState } from 'react';
import { Button, InlineNotification, Modal, Select, SelectItem, Search, TextArea, Tag } from '@carbon/react';
import { api } from '@/lib/api';
import { useLive } from '@/lib/live';
import { useAuth } from '@/lib/auth';
import { useTenant } from '@/lib/tenant';
import { ExportBar, Labels, Pager, ScoreBadge, SevTag, SimpleTable, SEV_LEVELS, Sort, SLA_OPTIONS, SlaPill, StatusPill, VendorSelect, alertStatusOptions, fmt, nextSort, sevLabel } from '@/components/ui';
import { CveLink, useCve } from '@/components/CveDetail';

const LIMIT = 25;
export default function Alerts() {
  const { can } = useAuth();
  const { isAll, tenants } = useTenant();
  const openCve = useCve();
  const [q, setQ] = useState(() => (typeof window !== 'undefined' ? new URLSearchParams(window.location.search).get('cve') || new URLSearchParams(window.location.search).get('q') || '' : '')); const [status, setStatus] = useState('open'); const [sev, setSev] = useState('');
  const [sort, setSort] = useState<Sort>({ key: 'score', dir: 'desc' });
  const [slaF, setSlaF] = useState(() => (typeof window !== 'undefined' ? new URLSearchParams(window.location.search).get('sla') || '' : ''));
  const [vendor, setVendor] = useState(''); const [rep, setRep] = useState<any>(null);
  const [off, setOff] = useState(0); const [data, setData] = useState<any>({ items: [], total: 0 });
  const [sel, setSel] = useState<any>(null); const [note, setNote] = useState(''); const [err, setErr] = useState('');

  const filters = useCallback(() => {
    const p = new URLSearchParams({ sort: sort.key, dir: sort.dir });
    if (q) p.set('q', q); if (status) p.set('status', status); if (sev) p.set('severity', sev); if (vendor) p.set('vendor', vendor); if (slaF) p.set('sla', slaF);
    return p;
  }, [q, status, sev, vendor, slaF, sort]);
  const load = useCallback(async () => {
    const p = filters(); p.set('limit', String(LIMIT)); p.set('offset', String(off));
    try { setData(await api('/api/alerts?' + p)); } catch (e: any) { setErr(e.message); }
  }, [filters, off]);
  useEffect(() => { load(); }, [load]);
  useLive(load);

  const open = async (r: any) => { setRep(null); setSel(await api('/api/alerts/' + r.id)); setNote(''); };
  const showReport = async () => setRep(await api('/api/notifications/report/' + sel.id));
  const act = async (s: string) => {
    try { await api('/api/alerts/' + sel.id, { method: 'PATCH', body: { status: s, note: note || undefined } }); setSel(null); load(); }
    catch (e: any) { setErr(e.message); }
  };
  const bd = sel?.breakdown || {};
  return (
    <>
      <h1 className="page-title">Alert</h1>
      <div className="page-sub">Match tra CVE e software installato, con score contestuale all'asset.</div>
      {err && <InlineNotification kind="error" title="Errore" subtitle={err} onCloseButtonClick={() => setErr('')} />}
      <div className="toolbar">
        <Search size="md" labelText="Cerca" placeholder="CVE, host, prodotto" value={q} onChange={(e: any) => { setQ(e.target.value); setOff(0); }} />
        <VendorSelect path="/api/alerts/facets/vendors" value={vendor} onChange={(v) => { setVendor(v); setOff(0); }} />
        <Select id="st" labelText="Stato" value={status} onChange={(e: any) => { setStatus(e.target.value); setOff(0); }}>
          <SelectItem value="" text="Tutti" />{alertStatusOptions().map((o) => <SelectItem key={o.value} value={o.value} text={o.label} />)}
        </Select>
        <Select id="sla" labelText="SLA" value={slaF} onChange={(e: any) => { setSlaF(e.target.value); setOff(0); }}>
          <SelectItem value="" text="Tutti" />{SLA_OPTIONS.map(([v, t]) => <SelectItem key={v} value={v} text={t} />)}
        </Select>
        <Select id="sv" labelText="Severità" value={sev} onChange={(e: any) => { setSev(e.target.value); setOff(0); }}>
          <SelectItem value="" text="Tutte" />{[...SEV_LEVELS].reverse().map((s) => <SelectItem key={s} value={s} text={sevLabel(s)} />)}
        </Select>
      </div>
      <div className="toolbar" style={{ justifyContent: 'space-between', marginBottom: 8 }}><span style={{ color: '#a8a8a8', fontSize: 13 }}>{data.total} alert</span><ExportBar path="/api/alerts/export" params={filters()} name="alert" /></div>
      <SimpleTable rows={data.items} onRow={open} sort={sort} onSort={(k) => { setSort(nextSort(sort, k, ['cve_id', 'hostname', 'product', 'status'].includes(k) ? 'asc' : 'desc')); setOff(0); }}
        cols={[
          ...(isAll ? [{ key: 'tenant_id', label: 'Cliente', render: (r: any) => <span className="wrap" style={{ fontSize: 12 }}>{tenants.find((t) => t.slug === r.tenant_id)?.name || r.tenant_id}</span> }] : []),
          { key: 'score', sortKey: 'score', label: 'Score', render: (r: any) => <ScoreBadge n={r.score} /> },
          { key: 'severity', sortKey: 'severity', label: 'Sev.', render: (r: any) => <SevTag s={r.severity} /> },
          { key: 'cve_id', sortKey: 'cve_id', label: 'CVE', render: (r: any) => <CveLink id={r.cve_id} /> },
          { key: 'hostname', sortKey: 'hostname', label: 'Asset', render: (r: any) => <>{r.hostname} {r.internet_exposed && <span className="pill" style={{ ['--c' as any]: '#fa4d56' }}>INTERNET</span>}</> },
          { key: 'product', sortKey: 'product', label: 'Software', render: (r: any) => `${r.product} ${r.version}` },
          { key: 'labels', label: 'Tag', render: (r: any) => <Labels labels={r.labels} kev={r.flags?.kev} /> },
          { key: 'sla_status', sortKey: 'sla', label: 'SLA', render: (r: any) => <SlaPill s={r.sla_status} title={`presa in carico entro ${fmt(r.ack_due)} · gestione entro ${fmt(r.resolve_due)}`} /> },
          { key: 'status', sortKey: 'status', label: 'Stato', render: (r: any) => <StatusPill s={r.status} /> },
          { key: 'last_seen', sortKey: 'last_seen', label: 'Visto', render: (r: any) => fmt(r.last_seen) },
        ]} />
      <Pager total={data.total} offset={off} limit={LIMIT} set={setOff} />

      <Modal open={!!sel} passiveModal size="lg" modalHeading={sel ? `${sel.cve_id} — ${sel.context.asset.hostname}` : ''} onRequestClose={() => setSel(null)}>
        {sel && (<>
          <dl className="kv">
            <dt>CVE</dt><dd><Button size="sm" kind="tertiary" onClick={() => { const id = sel.cve_id; setSel(null); openCve(id); }}>Apri dettaglio {sel.cve_id}</Button></dd>
            <dt>Score</dt><dd><ScoreBadge n={sel.score} /> / 100 <SevTag s={sel.severity} /> <Labels labels={sel.labels} kev={sel.flags?.kev} /></dd>
            <dt>Formula</dt><dd className="mono">CVSS {bd.cvss} + EPSS {bd.epss} + KEV {bd.kev} + RCE {bd.rce} + POC {bd.poc} + 0-day {bd.zero_day} = {bd.raw} × contesto {bd.context_multiplier}{bd.kev_exposed_floor ? ' (floor KEV+Internet)' : ''}</dd>
            <dt>Asset</dt><dd>{sel.context.asset.hostname} ({sel.context.asset.ip_address}) · {sel.context.asset.network_zone} · {sel.context.asset.business_criticality} · owner {sel.context.asset.owner_team}</dd>
            <dt>Software</dt><dd>{sel.context.software.vendor} {sel.context.software.product} {sel.context.software.version}</dd>
            <dt>Match</dt><dd>{sel.confidence === 'cpe_exact' ? 'CPE esatto (livello 1)' : sel.confidence === 'osv_package_name' ? 'pacchetto OSV/GHSA per nome (confidenza inferiore: verifica che sia lo stesso pacchetto)' : 'vendor + product + versione (livello 2)'}</dd>
            <dt>Fix</dt><dd>{sel.fixed_version ? `aggiornare a >= ${sel.fixed_version}` : 'vedi advisory del vendor'}</dd>
            <dt>SLA</dt><dd><SlaPill s={sel.sla_status} /> presa in carico entro <b>{fmt(sel.ack_due)}</b>{sel.acknowledged_at ? ` (presa il ${fmt(sel.acknowledged_at)})` : ''} · gestione entro <b>{fmt(sel.resolve_due)}</b></dd>
            <dt>Stato</dt><dd><StatusPill s={sel.status} />{sel.updated_by ? ` (da ${sel.updated_by})` : ''}{sel.note ? ` — ${sel.note}` : ''}</dd>
          </dl>
          <Button size="sm" kind="ghost" onClick={showReport}>Report tecnico completo</Button>
          {rep && <pre className="desc mono" style={{ background: '#262626', padding: 12, marginTop: 8, maxHeight: 360, overflow: 'auto' }}>{rep.body}</pre>}
          {can('analyst') && (<>
            <TextArea id="note" labelText="Nota" rows={2} value={note} onChange={(e: any) => setNote(e.target.value)} />
            <div style={{ display: 'flex', gap: 8, marginTop: 12 }}>
              {sel.status !== 'acknowledged' && <Button size="sm" onClick={() => act('acknowledged')}>Prendi in carico</Button>}
              {sel.status !== 'false_positive' && <Button size="sm" kind="tertiary" onClick={() => act('false_positive')}>Falso positivo</Button>}
              {sel.status !== 'resolved' && <Button size="sm" kind="tertiary" onClick={() => act('resolved')}>Risolto</Button>}
              {sel.status !== 'open' && <Button size="sm" kind="ghost" onClick={() => act('open')}>Riapri</Button>}
            </div></>)}
        </>)}
      </Modal>
    </>
  );
}
