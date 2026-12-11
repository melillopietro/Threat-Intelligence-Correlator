'use client';
import { Suspense, useCallback, useEffect, useState } from 'react';
import { Button, InlineNotification, Modal, Select, SelectItem, Search, TextArea, Tag } from '@carbon/react';
import { api } from '@/lib/api';
import { useLive } from '@/lib/live';
import { useDraft, useUrlFilters } from '@/lib/filters';
import { useAuth } from '@/lib/auth';
import { useTenant } from '@/lib/tenant';
import { ExportBar, FilterChips, Labels, Pager, PillButton, ScoreBadge, SevTag, SimpleTable, SEV_LEVELS, Sort, SLA_OPTIONS, SlaPill, StatusPill, VendorSelect, alertStatusOptions, fmt, nextSort, sevLabel } from '@/components/ui';
import { CveLink, useCve } from '@/components/CveDetail';

const LIMIT = 25;
const STATUS_LABEL: Record<string, string> = { all: 'tutti', active: 'aperti + in carico', open: 'aperto', acknowledged: 'in carico', resolved: 'risolto', false_positive: 'falso positivo' };
export default function Alerts() { return <Suspense fallback={null}><AlertsInner /></Suspense>; }

function AlertsInner() {
  const { can } = useAuth();
  const { isAll, tenants } = useTenant();
  const openCve = useCve();
  const f = useUrlFilters({ status: 'open', sort: 'score', dir: 'desc' });
  const status = f.get('status'), sev = f.get('severity'), vendor = f.get('vendor'), slaF = f.get('sla'), kev = f.get('kev'), net = f.get('internet_exposed'), label = f.get('label');
  const qUrl = f.raw('q') || f.raw('cve');
  const sort: Sort = { key: f.get('sort'), dir: f.get('dir') as 'asc' | 'desc' };
  const [off, setOff] = useState(0);
  const upd = (patch: Record<string, string | null>) => { setOff(0); f.set(patch); };
  const [qIn, setQIn] = useDraft(qUrl, (v) => upd({ q: v, cve: null }));
  const [rep, setRep] = useState<any>(null); const [data, setData] = useState<any>({ items: [], total: 0 });
  const [glpiOn, setGlpiOn] = useState(false); const [tk, setTk] = useState('');
  const [sel, setSel] = useState<any>(null); const [note, setNote] = useState(''); const [err, setErr] = useState('');
  const openId = f.raw('open');

  const filters = useCallback(() => {
    const p = new URLSearchParams({ sort: sort.key, dir: sort.dir });
    if (qUrl) p.set('q', qUrl); if (status && status !== 'all') p.set('status', status); if (sev) p.set('severity', sev); if (vendor) p.set('vendor', vendor); if (slaF) p.set('sla', slaF);
    if (kev) p.set('kev', kev); if (net) p.set('internet_exposed', net); if (label) p.set('label', label);
    return p;
  }, [qUrl, status, sev, vendor, slaF, kev, net, label, sort.key, sort.dir]);
  const load = useCallback(async () => {
    const p = filters(); p.set('limit', String(LIMIT)); p.set('offset', String(off));
    try { setData(await api('/api/alerts?' + p)); } catch (e: any) { setErr(e.message); }
  }, [filters, off]);
  useEffect(() => { load(); }, [load]);
  useLive(load);
  // deep-link al dettaglio (?open=<id alert>), usato dalla dashboard
  useEffect(() => { if (openId) { setRep(null); setNote(''); api('/api/alerts/' + openId).then(setSel).catch((e) => setErr(e.message)); } }, [openId]);
  const close = () => { setSel(null); if (openId) f.set({ open: null }); };
  // GLPI attivo per il cliente dell'alert aperto? (mostra il pulsante «Apri ticket»)
  useEffect(() => { setGlpiOn(false); setTk(''); if (sel?.tenant_id) api('/api/integrations/glpi/status', { tenant: sel.tenant_id }).then((r) => setGlpiOn(!!r.enabled)).catch(() => {}); }, [sel?.id]);   // eslint-disable-line react-hooks/exhaustive-deps
  const openTicket = async () => { setTk('…'); try { await api(`/api/alerts/${sel.id}/glpi-ticket`, { method: 'POST', tenant: sel.tenant_id }); setSel(await api('/api/alerts/' + sel.id)); setTk(''); load(); } catch (e: any) { setTk(e.message); } };

  const chips = [
    status !== 'open' && { key: 'status', label: `Stato: ${STATUS_LABEL[status] || status}` },
    sev && { key: 'severity', label: `Severità: ${sevLabel(sev)}` }, vendor && { key: 'vendor', label: `Vendor: ${vendor}` },
    slaF && { key: 'sla', label: `SLA: ${(SLA_OPTIONS.find(([v]) => v === slaF) || [slaF, slaF])[1].toLowerCase()}` },
    kev === 'true' && { key: 'kev', label: 'Solo CISA KEV' }, net === 'true' && { key: 'internet_exposed', label: 'Solo asset su Internet' },
    label && { key: 'label', label: `Label: ${label}` }, qUrl && { key: 'q', label: `Ricerca: ${qUrl}` },
  ].filter(Boolean) as { key: string; label: string }[];
  const removeChip = (k: string) => upd(k === 'q' ? { q: null, cve: null } : { [k]: null });
  const pickLabel = (l: string) => upd(l === 'KEV' ? { kev: 'true' } : { label: l });

  const open = async (r: any) => { setRep(null); setSel(await api('/api/alerts/' + r.id)); setNote(''); };
  const showReport = async () => setRep(await api('/api/notifications/report/' + sel.id));
  const act = async (s: string) => {
    try { await api('/api/alerts/' + sel.id, { method: 'PATCH', body: { status: s, note: note || undefined } }); close(); load(); }
    catch (e: any) { setErr(e.message); }
  };
  const bd = sel?.breakdown || {};
  return (
    <>
      <h1 className="page-title">Alert</h1>
      <div className="page-sub">Match tra CVE e software installato, con score contestuale all'asset.</div>
      {err && <InlineNotification kind="error" title="Errore" subtitle={err} onCloseButtonClick={() => setErr('')} />}
      <div className="toolbar">
        <Search size="md" labelText="Cerca" placeholder="CVE, host, prodotto" value={qIn} onChange={(e: any) => setQIn(e.target.value)} />
        <VendorSelect path="/api/alerts/facets/vendors" value={vendor} onChange={(v) => upd({ vendor: v })} />
        <Select id="st" labelText="Stato" value={status} onChange={(e: any) => upd({ status: e.target.value })}>
          <SelectItem value="all" text="Tutti" /><SelectItem value="active" text="Aperti + in carico" />{alertStatusOptions().map((o) => <SelectItem key={o.value} value={o.value} text={o.label} />)}
        </Select>
        <Select id="sla" labelText="SLA" value={slaF} onChange={(e: any) => upd({ sla: e.target.value })}>
          <SelectItem value="" text="Tutti" />{SLA_OPTIONS.map(([v, t]) => <SelectItem key={v} value={v} text={t} />)}
        </Select>
        <Select id="sv" labelText="Severità" value={sev} onChange={(e: any) => upd({ severity: e.target.value })}>
          <SelectItem value="" text="Tutte" />{[...SEV_LEVELS].reverse().map((s) => <SelectItem key={s} value={s} text={sevLabel(s)} />)}
        </Select>
        <Select id="kv" labelText="CISA KEV" value={kev} onChange={(e: any) => upd({ kev: e.target.value })}>
          <SelectItem value="" text="Tutti" /><SelectItem value="true" text="Solo KEV" />
        </Select>
        <Select id="ex" labelText="Esposizione" value={net} onChange={(e: any) => upd({ internet_exposed: e.target.value })}>
          <SelectItem value="" text="Tutti" /><SelectItem value="true" text="Solo Internet" />
        </Select>
        <Select id="lb" labelText="Label" value={label} onChange={(e: any) => upd({ label: e.target.value })}>
          <SelectItem value="" text="Tutte" />{['RCE', 'ZERO-DAY', 'POC'].map((l) => <SelectItem key={l} value={l} text={l} />)}
        </Select>
      </div>
      <FilterChips chips={chips} onRemove={removeChip} onReset={() => { setOff(0); f.reset(); }} />
      <div className="toolbar" style={{ justifyContent: 'space-between', marginBottom: 8 }}><span style={{ color: '#a8a8a8', fontSize: 13 }}>{data.total} alert</span><ExportBar path="/api/alerts/export" params={filters()} name="alert" /></div>
      <SimpleTable rows={data.items} onRow={open} sort={sort} onSort={(k) => { const n = nextSort(sort, k, ['cve_id', 'hostname', 'product', 'status'].includes(k) ? 'asc' : 'desc'); upd({ sort: n.key, dir: n.dir }); }}
        cols={[
          ...(isAll ? [{ key: 'tenant_id', label: 'Cliente', render: (r: any) => <span className="wrap" style={{ fontSize: 12 }}>{tenants.find((t) => t.slug === r.tenant_id)?.name || r.tenant_id}</span> }] : []),
          { key: 'score', sortKey: 'score', label: 'Score', render: (r: any) => <ScoreBadge n={r.score} /> },
          { key: 'severity', sortKey: 'severity', label: 'Sev.', render: (r: any) => <SevTag s={r.severity} /> },
          { key: 'cve_id', sortKey: 'cve_id', label: 'CVE', render: (r: any) => <CveLink id={r.cve_id} /> },
          { key: 'hostname', sortKey: 'hostname', label: 'Asset', render: (r: any) => <><a href="#" className="hostlink" title="Filtra per questo host" onClick={(e) => { e.preventDefault(); e.stopPropagation(); upd({ q: r.hostname, cve: null }); }}>{r.hostname}</a> {r.internet_exposed && <PillButton color="#fa4d56" title="Mostra solo asset su Internet" onClick={() => upd({ internet_exposed: 'true' })}>INTERNET</PillButton>}</> },
          { key: 'product', sortKey: 'product', label: 'Software', render: (r: any) => <>{r.product} {r.version}{r.vendor && <div><a href="#" className="hostlink" style={{ fontSize: 11, color: '#8d8d8d' }} title="Filtra per vendor" onClick={(e) => { e.preventDefault(); e.stopPropagation(); upd({ vendor: String(r.vendor).toLowerCase() }); }}>{r.vendor}</a></div>}</> },
          { key: 'labels', label: 'Tag', render: (r: any) => <Labels labels={r.labels} kev={r.flags?.kev} onPick={pickLabel} /> },
          { key: 'sla_status', sortKey: 'sla', label: 'SLA', render: (r: any) => <SlaPill s={r.sla_status} title={`presa in carico entro ${fmt(r.ack_due)} · gestione entro ${fmt(r.resolve_due)}`} /> },
          { key: 'status', sortKey: 'status', label: 'Stato', render: (r: any) => <><StatusPill s={r.status} />{r.external_ticket_id && <a href={r.external_ticket_url} target="_blank" rel="noreferrer noopener" className="pill outline" style={{ ['--c' as any]: '#78a9ff', textDecoration: 'none', marginLeft: 4 }} title={`Ticket GLPI ${r.external_ticket_status || ''}`} onClick={(e) => e.stopPropagation()}>GLPI #{r.external_ticket_id}</a>}</> },
          { key: 'last_seen', sortKey: 'last_seen', label: 'Visto', render: (r: any) => fmt(r.last_seen) },
        ]} />
      <Pager total={data.total} offset={off} limit={LIMIT} set={setOff} />

      <Modal open={!!sel} passiveModal size="lg" modalHeading={sel ? `${sel.cve_id} — ${sel.context.asset.hostname}` : ''} onRequestClose={close}>
        {sel && (<>
          <dl className="kv">
            <dt>CVE</dt><dd><Button size="sm" kind="tertiary" onClick={() => { const id = sel.cve_id; close(); openCve(id); }}>Apri dettaglio {sel.cve_id}</Button></dd>
            <dt>Score</dt><dd><ScoreBadge n={sel.score} /> / 100 <SevTag s={sel.severity} /> <Labels labels={sel.labels} kev={sel.flags?.kev} /></dd>
            <dt>Formula</dt><dd className="mono">CVSS {bd.cvss} + EPSS {bd.epss} + KEV {bd.kev} + RCE {bd.rce} + POC {bd.poc} + 0-day {bd.zero_day} = {bd.raw} × contesto {bd.context_multiplier}{bd.kev_exposed_floor ? ' (floor KEV+Internet)' : ''}</dd>
            <dt>Asset</dt><dd>{sel.context.asset.hostname} ({sel.context.asset.ip_address}) · {sel.context.asset.network_zone} · {sel.context.asset.business_criticality} · owner {sel.context.asset.owner_team}</dd>
            <dt>Software</dt><dd>{sel.context.software.vendor} {sel.context.software.product} {sel.context.software.version}</dd>
            <dt>Match</dt><dd>{sel.confidence === 'cpe_exact' ? 'CPE esatto (livello 1)' : sel.confidence === 'osv_package_name' ? 'pacchetto OSV/GHSA per nome (confidenza inferiore: verifica che sia lo stesso pacchetto)' : 'vendor + product + versione (livello 2)'}</dd>
            <dt>Fix</dt><dd>{sel.fixed_version ? `aggiornare a >= ${sel.fixed_version}` : 'vedi advisory del vendor'}</dd>
            <dt>SLA</dt><dd><SlaPill s={sel.sla_status} /> presa in carico entro <b>{fmt(sel.ack_due)}</b>{sel.acknowledged_at ? ` (presa il ${fmt(sel.acknowledged_at)})` : ''} · gestione entro <b>{fmt(sel.resolve_due)}</b></dd>
            {(sel.external_ticket_id || glpiOn) && <><dt>Ticket</dt><dd>{sel.external_ticket_id
              ? <><a href={sel.external_ticket_url} target="_blank" rel="noreferrer noopener" className="pill outline" style={{ ['--c' as any]: '#78a9ff', textDecoration: 'none' }}>GLPI #{sel.external_ticket_id}</a> <span style={{ fontSize: 12, color: '#a8a8a8' }}>stato: {sel.external_ticket_status || '—'}</span></>
              : can('analyst') ? <><Button size="sm" kind="tertiary" onClick={openTicket} disabled={tk === '…'}>{tk === '…' ? 'Creazione…' : 'Apri ticket GLPI'}</Button>{tk && tk !== '…' && <span style={{ color: '#fa4d56', fontSize: 12, marginLeft: 8 }}>{tk}</span>}</> : <span style={{ color: '#8d8d8d' }}>nessun ticket</span>}</dd></>}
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
