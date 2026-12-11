'use client';
import { Suspense, useCallback, useEffect, useState } from 'react';
import { InlineNotification, Search, Select, SelectItem, TextInput } from '@carbon/react';
import { api } from '@/lib/api';
import { useLive } from '@/lib/live';
import { useDraft, useUrlFilters } from '@/lib/filters';
import { CvssBadge, ExportBar, FilterChips, Labels, Pager, PillButton, SimpleTable, Sort, VendorSelect, fmt, nextSort } from '@/components/ui';
import { CveLink, useCve } from '@/components/CveDetail';

const LIMIT = 25;
const PERIODS: [string, string][] = [['', 'Tutte'], ['24', 'Ultime 24h'], ['168', 'Ultimi 7 giorni']];
export default function Cves() { return <Suspense fallback={null}><CvesInner /></Suspense>; }

function CvesInner() {
  const f = useUrlFilters({ sort: 'last_modified', dir: 'desc' });
  const label = f.get('label'), kev = f.get('kev'), vendor = f.get('vendor'), since = f.get('since_hours'), s1 = f.get('s1');
  const qUrl = f.raw('q'), minCvss = f.raw('min_cvss'), minEpss = f.raw('min_epss'), cwe = f.raw('cwe');
  const sort: Sort = { key: f.get('sort'), dir: f.get('dir') as 'asc' | 'desc' };
  const [off, setOff] = useState(0);
  const upd = (patch: Record<string, string | null>) => { setOff(0); f.set(patch); };
  const [qIn, setQIn] = useDraft(qUrl, (v) => upd({ q: v }));
  const [cvssIn, setCvssIn] = useDraft(minCvss, (v) => upd({ min_cvss: v }));
  const [epssIn, setEpssIn] = useDraft(minEpss, (v) => upd({ min_epss: v }));
  const [cweIn, setCweIn] = useDraft(cwe, (v) => upd({ cwe: v.trim() }));
  const [data, setData] = useState<any>({ items: [], total: 0 });
  const openCve = useCve(); const [err, setErr] = useState('');
  const filters = useCallback(() => {
    const p = new URLSearchParams({ sort: sort.key, dir: sort.dir });
    if (qUrl) p.set('q', qUrl); if (label) p.set('label', label); if (kev) p.set('kev', kev); if (vendor) p.set('vendor', vendor);
    if (minCvss !== '' && !isNaN(Number(minCvss))) p.set('min_cvss', minCvss);
    if (minEpss !== '' && !isNaN(Number(minEpss))) p.set('min_epss', minEpss);
    if (cwe.trim()) p.set('cwe', cwe.trim());
    if (since && Number(since) > 0) p.set('since_hours', since);
    if (s1) p.set('s1', s1);
    return p;
  }, [qUrl, label, kev, vendor, minCvss, minEpss, cwe, since, s1, sort.key, sort.dir]);
  const load = useCallback(async () => {
    const p = filters(); p.set('limit', String(LIMIT)); p.set('offset', String(off));
    try { setData(await api('/api/cves?' + p)); } catch (e: any) { setErr(e.message); }
  }, [filters, off]);
  useEffect(() => { load(); }, [load]);
  useLive(load);
  const periods = PERIODS.some(([v]) => v === since) ? PERIODS : [...PERIODS, [since, `Ultime ${since} h`] as [string, string]];
  const chips = [
    qUrl && { key: 'q', label: `Ricerca: ${qUrl}` }, vendor && { key: 'vendor', label: `Vendor: ${vendor}` }, label && { key: 'label', label: `Label: ${label}` },
    kev === 'true' && { key: 'kev', label: 'Solo CISA KEV' }, s1 === 'true' && { key: 's1', label: 'Solo early warning S1' },
    since && { key: 'since_hours', label: `Periodo: ${(periods.find(([v]) => v === since) || [since, since])[1].toLowerCase()}` },
    minCvss && { key: 'min_cvss', label: `CVSS ≥ ${minCvss}` }, minEpss && { key: 'min_epss', label: `EPSS ≥ ${minEpss}%` }, cwe && { key: 'cwe', label: `CWE: ${cwe}` },
  ].filter(Boolean) as { key: string; label: string }[];
  const pickLabel = (l: string) => upd(l === 'KEV' ? { kev: 'true' } : { label: l });
  return (
    <>
      <h1 className="page-title">CVE Intelligence</h1>
      <div className="page-sub">CVSS v4 con fallback v3.x · EPSS · CISA KEV · PoC pubblici</div>
      {err && <InlineNotification kind="error" title="Errore" subtitle={err} onCloseButtonClick={() => setErr('')} />}
      <div className="toolbar">
        <Search size="md" labelText="Cerca" placeholder="CVE-2026-… o testo" value={qIn} onChange={(e: any) => setQIn(e.target.value)} />
        <VendorSelect path="/api/cves/facets/vendors" value={vendor} onChange={(v) => upd({ vendor: v })} />
        <Select id="lb" labelText="Label" value={label} onChange={(e: any) => upd({ label: e.target.value })}>
          <SelectItem value="" text="Tutte" />{['RCE', 'ZERO-DAY', 'POC'].map((x) => <SelectItem key={x} value={x} text={x} />)}
        </Select>
        <Select id="kv" labelText="CISA KEV" value={kev} onChange={(e: any) => upd({ kev: e.target.value })}>
          <SelectItem value="" text="Tutte" /><SelectItem value="true" text="Solo KEV" />
        </Select>
        <Select id="pe" labelText="Periodo (pubblicazione)" value={since} onChange={(e: any) => upd({ since_hours: e.target.value })}>
          {periods.map(([v, t]) => <SelectItem key={v} value={v} text={t} />)}
        </Select>
        <Select id="s1" labelText="Early warning" value={s1} onChange={(e: any) => upd({ s1: e.target.value })}>
          <SelectItem value="" text="Tutte" /><SelectItem value="true" text="Solo S1" />
        </Select>
        <TextInput id="f-cvss" labelText="CVSS minimo" placeholder="es. 7" value={cvssIn} onChange={(e: any) => setCvssIn(e.target.value)} style={{ width: 130 }} />
        <TextInput id="f-epss" labelText="EPSS minimo (%)" placeholder="es. 10" value={epssIn} onChange={(e: any) => setEpssIn(e.target.value)} style={{ width: 130 }} />
        <TextInput id="f-cwe" labelText="CWE" placeholder="es. 78" value={cweIn} onChange={(e: any) => setCweIn(e.target.value)} style={{ width: 130 }} />
      </div>
      <FilterChips chips={chips} onRemove={(k) => upd({ [k]: null })} onReset={() => { setOff(0); f.reset(); }} />
      <div className="toolbar" style={{ justifyContent: 'space-between', marginBottom: 8 }}><span style={{ color: '#a8a8a8', fontSize: 13 }}>{data.total.toLocaleString('it-IT')} CVE</span><ExportBar path="/api/cves/export" params={filters()} name="cve" /></div>
      <SimpleTable rows={data.items} onRow={(r: any) => openCve(r.cve_id)} sort={sort} onSort={(k) => { const n = nextSort(sort, k, k === 'cve_id' ? 'asc' : 'desc'); upd({ sort: n.key, dir: n.dir }); }}
        cols={[
          { key: 'cve_id', sortKey: 'cve_id', label: 'CVE', render: (r: any) => <CveLink id={r.cve_id} /> },
          { key: 'vendors', label: 'Vendor', render: (r: any) => <span style={{ fontSize: 12 }}>{(r.vendors || []).length ? (r.vendors as string[]).map((v, i) => <span key={v}>{i > 0 && ', '}<a href="#" className="hostlink" title="Filtra per vendor" onClick={(e) => { e.preventDefault(); e.stopPropagation(); upd({ vendor: v }); }}>{v}</a></span>) : '—'}{r.vendor_count > 3 ? ` +${r.vendor_count - 3}` : ''}</span> },
          { key: 'cvss_score', sortKey: 'cvss_score', label: 'CVSS', render: (r: any) => <><CvssBadge n={r.cvss_score} /> <span style={{ fontSize: 11, color: '#8d8d8d' }}>{r.cvss_score == null ? '' : r.cvss4_score != null ? 'v4' : 'v3'}</span></> },
          { key: 'epss', sortKey: 'epss', label: 'EPSS', render: (r: any) => (r.epss != null ? `${(r.epss * 100).toFixed(1)}%` : '—') },
          { key: 'labels', label: 'Tag', render: (r: any) => <span className="wrap labels"><Labels labels={r.labels} kev={r.in_kev} onPick={pickLabel} />{r.s1 && <PillButton color="#f1c21b" title="Early warning: EPSS in salita — mostra solo S1" onClick={() => upd({ s1: 'true' })}>S1</PillButton>}{r.source === 'osv' && <span className="pill outline" style={{ ['--c' as any]: '#78a9ff' }}>GHSA</span>}</span> },
          { key: 'summary', label: 'Descrizione', render: (r: any) => <span className="wrap" style={{ fontSize: 12 }}>{r.summary?.slice(0, 130)}…</span> },
          { key: 'last_modified', sortKey: 'last_modified', label: 'Aggiornata', render: (r: any) => fmt(r.last_modified) },
        ]} />
      <Pager total={data.total} offset={off} limit={LIMIT} set={setOff} />
    </>
  );
}
