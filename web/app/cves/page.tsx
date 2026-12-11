'use client';
import { useCallback, useEffect, useState } from 'react';
import { InlineNotification, Search, Select, SelectItem, TextInput } from '@carbon/react';
import { api } from '@/lib/api';
import { useLive } from '@/lib/live';
import { CvssBadge, ExportBar, Labels, Pager, SimpleTable, Sort, VendorSelect, fmt, nextSort } from '@/components/ui';
import { CveLink, useCve } from '@/components/CveDetail';

const LIMIT = 25;
export default function Cves() {
  const [q, setQ] = useState(''); const [label, setLabel] = useState(''); const [kev, setKev] = useState(''); const [vendor, setVendor] = useState('');
  const [minCvss, setMinCvss] = useState(''); const [minEpss, setMinEpss] = useState(''); const [cwe, setCwe] = useState('');
  const [sort, setSort] = useState<Sort>({ key: 'last_modified', dir: 'desc' });
  const [off, setOff] = useState(0); const [data, setData] = useState<any>({ items: [], total: 0 });
  const openCve = useCve(); const [err, setErr] = useState('');
  const filters = useCallback(() => {
    const p = new URLSearchParams({ sort: sort.key, dir: sort.dir });
    if (q) p.set('q', q); if (label) p.set('label', label); if (kev) p.set('kev', kev); if (vendor) p.set('vendor', vendor);
    if (minCvss !== '' && !isNaN(Number(minCvss))) p.set('min_cvss', minCvss);
    if (minEpss !== '' && !isNaN(Number(minEpss))) p.set('min_epss', minEpss);
    if (cwe.trim()) p.set('cwe', cwe.trim());
    return p;
  }, [q, label, kev, vendor, minCvss, minEpss, cwe, sort]);
  const load = useCallback(async () => {
    const p = filters(); p.set('limit', String(LIMIT)); p.set('offset', String(off));
    try { setData(await api('/api/cves?' + p)); } catch (e: any) { setErr(e.message); }
  }, [filters, off]);
  useEffect(() => { load(); }, [load]);
  useLive(load);
  return (
    <>
      <h1 className="page-title">CVE Intelligence</h1>
      <div className="page-sub">CVSS v4 con fallback v3.x · EPSS · CISA KEV · PoC pubblici</div>
      {err && <InlineNotification kind="error" title="Errore" subtitle={err} onCloseButtonClick={() => setErr('')} />}
      <div className="toolbar">
        <Search size="md" labelText="Cerca" placeholder="CVE-2026-… o testo" value={q} onChange={(e: any) => { setQ(e.target.value); setOff(0); }} />
        <VendorSelect path="/api/cves/facets/vendors" value={vendor} onChange={(v) => { setVendor(v); setOff(0); }} />
        <Select id="lb" labelText="Label" value={label} onChange={(e: any) => { setLabel(e.target.value); setOff(0); }}>
          <SelectItem value="" text="Tutte" />{['RCE', 'ZERO-DAY', 'POC'].map((s) => <SelectItem key={s} value={s} text={s} />)}
        </Select>
        <Select id="kv" labelText="CISA KEV" value={kev} onChange={(e: any) => { setKev(e.target.value); setOff(0); }}>
          <SelectItem value="" text="Tutte" /><SelectItem value="true" text="Solo KEV" />
        </Select>
        <TextInput id="f-cvss" labelText="CVSS minimo" placeholder="es. 7" value={minCvss} onChange={(e: any) => { setMinCvss(e.target.value); setOff(0); }} style={{ width: 130 }} />
        <TextInput id="f-epss" labelText="EPSS minimo (%)" placeholder="es. 10" value={minEpss} onChange={(e: any) => { setMinEpss(e.target.value); setOff(0); }} style={{ width: 130 }} />
        <TextInput id="f-cwe" labelText="CWE" placeholder="es. 78" value={cwe} onChange={(e: any) => { setCwe(e.target.value); setOff(0); }} style={{ width: 130 }} />
      </div>
      <div className="toolbar" style={{ justifyContent: 'space-between', marginBottom: 8 }}><span style={{ color: '#a8a8a8', fontSize: 13 }}>{data.total.toLocaleString('it-IT')} CVE</span><ExportBar path="/api/cves/export" params={filters()} name="cve" /></div>
      <SimpleTable rows={data.items} onRow={(r: any) => openCve(r.cve_id)} sort={sort} onSort={(k) => { setSort(nextSort(sort, k, k === 'cve_id' ? 'asc' : 'desc')); setOff(0); }}
        cols={[
          { key: 'cve_id', sortKey: 'cve_id', label: 'CVE', render: (r: any) => <CveLink id={r.cve_id} /> },
          { key: 'vendors', label: 'Vendor', render: (r: any) => <span style={{ fontSize: 12 }}>{(r.vendors || []).join(', ') || '—'}{r.vendor_count > 3 ? ` +${r.vendor_count - 3}` : ''}</span> },
          { key: 'cvss_score', sortKey: 'cvss_score', label: 'CVSS', render: (r: any) => <><CvssBadge n={r.cvss_score} /> <span style={{ fontSize: 11, color: '#8d8d8d' }}>{r.cvss_score == null ? '' : r.cvss4_score != null ? 'v4' : 'v3'}</span></> },
          { key: 'epss', sortKey: 'epss', label: 'EPSS', render: (r: any) => (r.epss != null ? `${(r.epss * 100).toFixed(1)}%` : '—') },
          { key: 'labels', label: 'Tag', render: (r: any) => <span className="wrap labels"><Labels labels={r.labels} kev={r.in_kev} />{r.s1 && <span className="pill" style={{ ['--c' as any]: '#f1c21b' }} title="Early warning: EPSS in salita">S1</span>}{r.source === 'osv' && <span className="pill outline" style={{ ['--c' as any]: '#78a9ff' }}>GHSA</span>}</span> },
          { key: 'summary', label: 'Descrizione', render: (r: any) => <span className="wrap" style={{ fontSize: 12 }}>{r.summary?.slice(0, 130)}…</span> },
          { key: 'last_modified', sortKey: 'last_modified', label: 'Aggiornata', render: (r: any) => fmt(r.last_modified) },
        ]} />
      <Pager total={data.total} offset={off} limit={LIMIT} set={setOff} />
    </>
  );
}
