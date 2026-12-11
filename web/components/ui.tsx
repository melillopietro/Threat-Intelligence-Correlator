'use client';
import { useEffect, useState } from 'react';
import { Button, ComboBox, Table, TableBody, TableCell, TableHead, TableHeader, TableRow, Tag } from '@carbon/react';
import { api, download } from '@/lib/api';

export const SEV_COLOR: Record<string, string> = { CRITICAL: '#fa4d56', HIGH: '#ff832b', MEDIUM: '#f1c21b', LOW: '#4589ff' };
/** Severità in italiano: il valore interno (CRITICAL...) resta quello delle API, cambia solo l'etichetta mostrata. */
export const SEV_IT: Record<string, string> = { CRITICAL: 'Critica', HIGH: 'Alta', MEDIUM: 'Media', LOW: 'Bassa' };
export const SEV_LEVELS = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
export const sevLabel = (s: string) => SEV_IT[s] || s;
export const SevTag = ({ s }: { s?: string }) => (s ? <span className="pill" style={{ ['--c' as any]: SEV_COLOR[s] || '#8d8d8d' }}>{sevLabel(s).toUpperCase()}</span> : null);
export const scoreColor = (n: number) => (n >= 80 ? SEV_COLOR.CRITICAL : n >= 60 ? SEV_COLOR.HIGH : n >= 40 ? SEV_COLOR.MEDIUM : SEV_COLOR.LOW);
export const ScoreBadge = ({ n }: { n: number }) => <span className="score" style={{ ['--c' as any]: scoreColor(n) }}>{Math.round(n)}</span>;
export const CvssBadge = ({ n }: { n?: number | null }) => (n == null ? <span style={{ color: '#6f6f6f' }}>—</span> : <span className="score sm" style={{ ['--c' as any]: scoreColor(n * 10) }}>{n.toFixed(1)}</span>);

const LBL: Record<string, string> = { RCE: '#fa4d56', 'ZERO-DAY': '#ee5396', POC: '#a56eff', KEV: '#f4f4f4' };
export const Labels = ({ labels = [], kev }: { labels?: string[]; kev?: boolean }) => (
  <span className="wrap labels">{[...(kev ? ['KEV'] : []), ...labels].map((l) => <span key={l} className="pill outline" style={{ ['--c' as any]: LBL[l] || '#8d8d8d' }}>{l}</span>)}</span>
);

export type Col<T> = { key: string; label: string; sortKey?: string; sticky?: boolean; render?: (r: T) => React.ReactNode };
export type Sort = { key: string; dir: 'asc' | 'desc' };
export function SimpleTable<T extends Record<string, any>>({ cols, rows, onRow, empty = 'Nessun dato', sort, onSort }: {
  cols: Col<T>[]; rows: T[]; onRow?: (r: T) => void; empty?: string; sort?: Sort; onSort?: (key: string) => void;
}) {
  return (
    <div className="table-scroll"><Table size="md" useZebraStyles={false}>
      <TableHead><TableRow>{cols.map((c) => {
        const sortable = !!(c.sortKey && onSort), active = sortable && sort?.key === c.sortKey;
        return <TableHeader key={c.key} className={c.sticky ? 'sticky-col' : undefined} isSortable={sortable} isSortHeader={active}
          sortDirection={active ? (sort!.dir === 'asc' ? 'ASC' : 'DESC') : 'NONE'} onClick={sortable ? () => onSort!(c.sortKey!) : undefined}>{c.label}</TableHeader>;
      })}</TableRow></TableHead>
      <TableBody>
        {rows.length === 0 && <TableRow><TableCell colSpan={cols.length}>{empty}</TableCell></TableRow>}
        {rows.map((r, i) => (
          <TableRow key={i} className={onRow ? 'row-click' : ''} onClick={() => onRow?.(r)}>
            {cols.map((c) => <TableCell key={c.key} className={c.sticky ? 'sticky-col' : undefined}>{c.render ? c.render(r) : String(r[c.key] ?? '')}</TableCell>)}
          </TableRow>
        ))}
      </TableBody>
    </Table></div>
  );
}

/** Click sull'intestazione: stessa colonna inverte la direzione, colonna nuova parte da `first` (desc per i numeri). */
export const nextSort = (cur: Sort, key: string, first: 'asc' | 'desc' = 'desc'): Sort =>
  cur.key === key ? { key, dir: cur.dir === 'asc' ? 'desc' : 'asc' } : { key, dir: first };

/** Esporta con i filtri attivi (e l'ordinamento) in CSV o JSON. */
export function ExportBar({ path, params, name }: { path: string; params: URLSearchParams; name: string }) {
  const go = (format: 'csv' | 'json') => { const p = new URLSearchParams(params); p.delete('limit'); p.delete('offset'); p.set('format', format); download(`${path}?${p}`, `${name}.${format}`); };
  return (<div className="export-bar"><Button size="md" kind="ghost" onClick={() => go('csv')}>Esporta CSV</Button><Button size="md" kind="ghost" onClick={() => go('json')}>Esporta JSON</Button></div>);
}

export const BoolPill = ({ v, yes, no, yesColor = '#42be65', noColor = '#8d8d8d' }: { v: any; yes: string; no: string; yesColor?: string; noColor?: string }) => (
  <span className="pill outline" style={{ ['--c' as any]: v === true || v === 'true' ? yesColor : noColor }}>{v === true || v === 'true' ? yes : no}</span>);

export const fmt = (d?: string) => (d ? new Date(d).toLocaleString('it-IT', { dateStyle: 'short', timeStyle: 'short' }) : '—');
export const Pager = ({ total, offset, limit, set }: { total: number; offset: number; limit: number; set: (o: number) => void }) => (
  <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginTop: 12, color: '#a8a8a8', fontSize: 13 }}>
    <button className="cds--btn cds--btn--ghost cds--btn--sm" disabled={offset === 0} onClick={() => set(Math.max(0, offset - limit))}>← Prec</button>
    {Math.min(offset + 1, total)}–{Math.min(offset + limit, total)} di {total}
    <button className="cds--btn cds--btn--ghost cds--btn--sm" disabled={offset + limit >= total} onClick={() => set(offset + limit)}>Succ →</button>
  </div>
);


/** Filtro vendor con ricerca: carica le facet dal servizio indicato (es. /api/cves/facets/vendors). */
export function VendorSelect({ path, value, onChange, id = 'vendor' }: { path: string; value: string; onChange: (v: string) => void; id?: string }) {
  const [items, setItems] = useState<{ id: string; label: string }[]>([]);
  useEffect(() => {
    api(path).then((rows: any[]) => setItems([...rows.map((r) => ({ id: r.vendor, label: `${r.vendor} (${Object.values(r)[1]})` }))])).catch(() => {});
  }, [path]);
  return (
    <ComboBox id={id} titleText="Vendor" placeholder="Tutti i vendor (digita per cercare)" items={items} itemToString={(i: any) => i?.label || ''}
      selectedItem={value ? items.find((i) => i.id === value) || null : null}
      shouldFilterItem={({ item, inputValue }: any) => !inputValue || item.label.toLowerCase().includes(inputValue.toLowerCase())}
      onChange={({ selectedItem }: any) => onChange(selectedItem?.id || '')} />
  );
}


/** Ciambella SVG: segmenti [{label, value, color}], totale al centro. */
export function Donut({ data, size = 170, label = 'alert' }: { data: { label: string; value: number; color: string }[]; size?: number; label?: string }) {
  const total = data.reduce((a, d) => a + d.value, 0), r = 52, C = 2 * Math.PI * r;
  let acc = 0;
  return (
    <div className="donut">
      <svg viewBox="0 0 140 140" width={size} height={size} role="img" aria-label="Distribuzione per severità">
        <circle cx="70" cy="70" r={r} fill="none" stroke="#262626" strokeWidth="16" />
        {total > 0 && data.filter((d) => d.value > 0).map((d) => {
          const len = (d.value / total) * C, el = <circle key={d.label} cx="70" cy="70" r={r} fill="none" stroke={d.color} strokeWidth="16"
            strokeDasharray={`${Math.max(len - 1.5, 0)} ${C}`} strokeDashoffset={-acc} transform="rotate(-90 70 70)"><title>{`${d.label}: ${d.value}`}</title></circle>;
          acc += len; return el;
        })}
        <text x="70" y="68" textAnchor="middle" fill="#f4f4f4" fontSize="26" fontWeight="300">{total}</text>
        <text x="70" y="86" textAnchor="middle" fill="#8d8d8d" fontSize="9" letterSpacing="1">{label.toUpperCase()}</text>
      </svg>
      <ul className="legend">{data.map((d) => <li key={d.label}><i style={{ background: d.color }} />{d.label}<b>{d.value}</b></li>)}</ul>
    </div>
  );
}

/** Area chart minimale con asse e valore massimo. */
export function AreaChart({ points, color = '#4589ff' }: { points: { day: string; n: number }[]; color?: string }) {
  const W = 400, H = 110, max = Math.max(1, ...points.map((p) => p.n)), step = points.length > 1 ? W / (points.length - 1) : W;
  const xy = points.map((p, i) => [i * step, H - 8 - (p.n / max) * (H - 24)]);
  const line = xy.map(([x, y]) => `${x},${y}`).join(' ');
  return (
    <div>
      <svg viewBox={`0 0 ${W} ${H}`} width="100%" height="120" preserveAspectRatio="none" role="img" aria-label="Nuovi alert per giorno">
        <defs><linearGradient id="ag" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor={color} stopOpacity=".45" /><stop offset="1" stopColor={color} stopOpacity="0" /></linearGradient></defs>
        {[0.25, 0.5, 0.75].map((f) => <line key={f} x1="0" x2={W} y1={H - 8 - f * (H - 24)} y2={H - 8 - f * (H - 24)} stroke="#262626" strokeWidth="1" />)}
        {points.length > 0 && <><polygon points={`0,${H} ${line} ${W},${H}`} fill="url(#ag)" /><polyline points={line} fill="none" stroke={color} strokeWidth="2" vectorEffect="non-scaling-stroke" /></>}
        {xy.map(([x, y], i) => <circle key={i} cx={x} cy={y} r="2.5" fill={color}><title>{`${points[i].day}: ${points[i].n}`}</title></circle>)}
      </svg>
      <div className="axis"><span>{points[0]?.day}</span><span>max {max}</span><span>{points[points.length - 1]?.day}</span></div>
    </div>
  );
}

/** Barre orizzontali con etichetta e valore. */
export function BarList({ rows, color = '#4589ff' }: { rows: { label: string; value: number }[]; color?: string }) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  return <div>{rows.map((r) => (
    <div className="bar-row" key={r.label}><span className="name" title={r.label}>{r.label}</span>
      <span className="track"><div className="fill" style={{ width: `${(r.value / max) * 100}%`, background: color }} /></span><b>{r.value}</b></div>))}</div>;
}

/** Etichette di stato uniche: badge e filtri leggono da qui, così non possono divergere. */
export const ALERT_STATUS: Record<string, [string, string]> = { open: ['aperto', '#fa4d56'], acknowledged: ['in carico', '#4589ff'], resolved: ['risolto', '#42be65'], false_positive: ['falso positivo', '#8d8d8d'] };
export const alertStatusOptions = () => Object.entries(ALERT_STATUS).map(([value, [label]]) => ({ value, label: label.charAt(0).toUpperCase() + label.slice(1) }));
const NOTIF_STATUS: Record<string, [string, string]> = { sent: ['inviata', '#42be65'], queued: ['in coda', '#4589ff'], pending: ['in attesa', '#4589ff'], failed: ['fallita', '#fa4d56'], dead: ['abbandonata', '#fa4d56'], skipped: ['saltata', '#8d8d8d'] };
const RUN_STATUS: Record<string, [string, string]> = { sent: ['inviato', '#42be65'], generated: ['generato', '#4589ff'], failed: ['invio fallito', '#fa4d56'] };
const pill = (map: Record<string, [string, string]>, s: string, title?: string) => (
  <span className="pill outline status" title={title} style={{ ['--c' as any]: (map[s] || ['', '#8d8d8d'])[1] }}>{(map[s] || [s])[0]}</span>);
export const StatusPill = ({ s }: { s: string }) => pill(ALERT_STATUS, s);
export const NotifPill = ({ s, title }: { s: string; title?: string }) => pill(NOTIF_STATUS, s, title);
export const RunPill = ({ s, title }: { s: string; title?: string }) => pill(RUN_STATUS, s, title);

const SLA: Record<string, [string, string]> = { ok: ['nei tempi', '#42be65'], at_risk: ['a rischio', '#f1c21b'], breached: ['scaduto', '#fa4d56'], met: ['rispettato', '#42be65'], missed: ['non rispettato', '#ff832b'], na: ['n/d', '#8d8d8d'] };
export const SlaPill = ({ s, title }: { s?: string; title?: string }) => <span className="pill outline status" title={title} style={{ ['--c' as any]: (SLA[s || 'na'] || SLA.na)[1] }}>{(SLA[s || 'na'] || [s])[0]}</span>;
export const SLA_OPTIONS = [['ok', 'Nei tempi'], ['at_risk', 'A rischio'], ['breached', 'Scaduto'], ['met', 'Rispettato'], ['missed', 'Non rispettato']];
