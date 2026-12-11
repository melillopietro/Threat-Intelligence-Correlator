'use client';
import { useCallback, useEffect, useState } from 'react';
import { Button, InlineNotification, Modal } from '@carbon/react';
import { api } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { SimpleTable, fmt } from './ui';

const GATE: Record<string, [string, string]> = { ok: ['OK', '#42be65'], warn: ['ATTENZIONE', '#f1c21b'], fail: ['CRITICO', '#fa4d56'] };
const ago = (iso?: string) => { if (!iso) return '—'; const diff = new Date(iso).getTime() - Date.now(); const a = Math.round(Math.abs(diff) / 60000); const t = a < 1 ? 'pochi secondi' : a < 60 ? `${a} min` : a < 2880 ? `${Math.round(a / 60)} h` : `${Math.round(a / 1440)} g`; return diff > 0 ? `tra ${t}` : `${t} fa`; };
const PRESETS = [30, 60, 120, 300, 900, 1800, 3600, 21600, 86400, 604800];
const every = (s: number) => (s < 120 ? `${s} s` : s < 7200 ? `${Math.round(s / 60)} min` : `${Math.round(s / 3600)} h`);

export function statusOf(c: any): [string, string] {
  if (!c.enabled) return ['disabilitato', '#8d8d8d'];
  if (c.running) return ['in esecuzione', '#4589ff'];
  if (!c.last) return ['mai eseguito', '#8d8d8d'];
  return c.last.status === 'ok' ? ['ok', '#42be65'] : ['errore', '#fa4d56'];
}

/** Stato live dei collector, quality gate, storico errori ed 'Esegui sync ora' (solo admin). */
export default function Collectors() {
  const { can } = useAuth();
  const [list, setList] = useState<any[]>([]); const [q, setQ] = useState<any>(null);
  const [hist, setHist] = useState<any>(null); const [msg, setMsg] = useState<any>(null);
  const load = useCallback(async () => {
    try { setList(await api('/api/collectors')); setQ(await api('/api/collectors/quality')); } catch (e: any) { setMsg({ kind: 'error', title: 'Stato collector non disponibile', subtitle: e.message }); }
  }, []);
  useEffect(() => { load(); const t = setInterval(load, 8000); return () => clearInterval(t); }, [load]);

  const run = async (c: any) => { try { await api(`/api/collectors/${c.id}/run`, { method: 'POST' }); setMsg({ kind: 'success', title: 'Sincronizzazione richiesta', subtitle: c.label }); load(); } catch (e: any) { setMsg({ kind: 'error', title: 'Non avviata', subtitle: e.message }); } };
  const setEvery = async (c: any, secs: number) => { try { await api(`/api/collectors/${c.id}`, { method: 'PATCH', body: { interval_seconds: secs } }); setMsg({ kind: 'success', title: 'Intervallo aggiornato', subtitle: `${c.label}: ogni ${every(secs)}` }); load(); } catch (e: any) { setMsg({ kind: 'error', title: 'Intervallo non salvato', subtitle: e.message }); } };
  const [all, setAll] = useState(60);
  const setAllEvery = async () => { try { await Promise.all(list.map((c) => api(`/api/collectors/${c.id}`, { method: 'PATCH', body: { interval_seconds: all } }))); setMsg({ kind: 'success', title: 'Intervallo aggiornato per tutte le fonti', subtitle: `ogni ${every(all)}` }); load(); } catch (e: any) { setMsg({ kind: 'error', title: 'Non applicato', subtitle: e.message }); } };
  const EverySel = ({ v, onChange, id }: { v: number; onChange: (n: number) => void; id: string }) => (
    <select id={id} aria-label="Intervallo" className="tenant-select" style={{ height: '1.75rem', marginRight: 0, fontSize: 12, width: 88, paddingLeft: '.5rem' }} value={v} onChange={(e) => onChange(Number(e.target.value))}>
      {(PRESETS.includes(v) ? PRESETS : [...PRESETS, v].sort((a, b) => a - b)).map((n) => <option key={n} value={n}>{every(n)}</option>)}
    </select>);
  const toggle = async (c: any) => { try { await api(`/api/collectors/${c.id}`, { method: 'PATCH', body: { enabled: !c.enabled } }); load(); } catch (e: any) { setMsg({ kind: 'error', title: 'Errore', subtitle: e.message }); } };
  const history = async (c: any) => setHist({ c, runs: await api(`/api/collectors/${c.id}/runs?limit=40`) });

  return (
    <div className="panel" style={{ marginBottom: '1rem' }}>
      <h4>Fonti dati e collector {q && <span className="pill" style={{ ['--c' as any]: GATE[q.overall][1], marginLeft: 8 }}>QUALITÀ DATI: {GATE[q.overall][0]}</span>}</h4>
      {msg && <InlineNotification kind={msg.kind} title={msg.title} subtitle={msg.subtitle} onCloseButtonClick={() => setMsg(null)} />}
      {q && q.gates.filter((g: any) => g.status !== 'ok').length > 0 && (
        <div style={{ marginBottom: 12 }}>
          {q.gates.filter((g: any) => g.status !== 'ok').map((g: any) => (
            <div key={g.id} style={{ borderLeft: `3px solid ${GATE[g.status][1]}`, background: '#262626', padding: '6px 12px', margin: '4px 0', fontSize: 13 }}>
              <b style={{ color: GATE[g.status][1] }}>{GATE[g.status][0]}</b> · {g.label}: {g.message}</div>))}
        </div>)}
      {q && q.gates.every((g: any) => g.status === 'ok') && <div style={{ fontSize: 13, color: '#42be65', marginBottom: 10 }}>Tutti i controlli di qualità sono superati ({q.gates.length}).</div>}
      {can('admin') && <div style={{ display: 'flex', alignItems: 'center', gap: 8, margin: '0 0 12px', fontSize: 13 }}>
        <span>Imposta l&apos;intervallo di tutte le fonti a</span><EverySel id="int-all" v={all} onChange={setAll} />
        <Button size="sm" kind="tertiary" onClick={setAllEvery}>Applica a tutte</Button>
        <span style={{ color: '#8d8d8d' }}>(minimo 30 s)</span></div>}
      <SimpleTable rows={list} empty="Nessun collector" cols={[
        { key: 'label', label: 'Fonte', render: (c: any) => <div style={{ maxWidth: 250, whiteSpace: 'normal' }} title={c.license}><b>{c.label}</b>{c.license_info && <div><a href="/fonti" className="pill outline" style={{ ['--c' as any]: c.license_info.status === 'verified' ? '#42be65' : c.license_info.status === 'restricted' ? '#fa4d56' : '#f1c21b', fontSize: 10, marginTop: 2 }}>licenza {c.license_info.status_label}</a></div>}</div> },
        { key: 'status', label: 'Stato', render: (c: any) => { const [t, col] = statusOf(c); return <span className="pill outline" style={{ ['--c' as any]: col }}>{t.toUpperCase()}</span>; } },
        { key: 'last', label: 'Ultima esecuzione', render: (c: any) => c.last ? <span style={{ fontSize: 12, display: 'inline-block', maxWidth: 150, whiteSpace: 'normal' }}>{ago(c.last.finished_at)} · {c.last.items} el. · {c.last.trigger === 'manual' ? 'manuale' : 'auto'}</span> : '—' },
        { key: 'next', label: 'Prossima', render: (c: any) => <span style={{ fontSize: 12 }}>{c.enabled ? ago(c.next_run_at) : '—'} </span> },
        { key: 'every', label: 'Intervallo', render: (c: any) => can('admin') ? <EverySel id={`int-${c.id}`} v={c.interval_seconds} onChange={(n) => setEvery(c, n)} /> : <span style={{ fontSize: 12 }}>ogni {every(c.interval_seconds)}</span> },
        { key: 'errors', label: 'Errori 24h', render: (c: any) => <span style={{ color: c.enabled && c.errors_24h ? '#fa4d56' : '#8d8d8d' }}>{c.enabled ? c.errors_24h : '—'}</span> },
        { key: 'err', label: 'Ultimo errore', render: (c: any) => <span className="wrap" style={{ fontSize: 12, color: '#fa4d56', maxWidth: 190, whiteSpace: 'normal', wordBreak: 'break-word', display: '-webkit-box', WebkitLineClamp: 3, WebkitBoxOrient: 'vertical', overflow: 'hidden' }} title={c.last?.error_message || ''}>{c.enabled && c.last?.status === 'error' ? c.last.error_message : ''}</span> },
        { key: 'a', label: '', sticky: true, render: (c: any) => (
          <div className="act-tight" style={{ display: 'flex', gap: 0 }}>
            {can('admin') && <Button size="sm" kind="ghost" disabled={!c.enabled || c.running} onClick={() => run(c)}>Sync ora</Button>}
            <Button size="sm" kind="ghost" onClick={() => history(c)}>Storico</Button>
            {can('admin') && <Button size="sm" kind="ghost" onClick={() => toggle(c)}>{c.enabled ? 'Disabilita' : 'Abilita'}</Button>}
          </div>) },
      ]} />
      <Modal open={!!hist} passiveModal size="lg" modalHeading={hist ? `Storico: ${hist.c.label}` : ''} onRequestClose={() => setHist(null)}>
        {hist && <SimpleTable rows={hist.runs} empty="Nessuna esecuzione registrata" cols={[
          { key: 'started_at', label: 'Avvio', render: (r: any) => fmt(r.started_at) },
          { key: 'status', label: 'Esito', render: (r: any) => <span className="pill outline" style={{ ['--c' as any]: r.status === 'ok' ? '#42be65' : r.status === 'error' ? '#fa4d56' : '#4589ff' }}>{r.status === 'ok' ? 'OK' : r.status === 'error' ? 'ERRORE' : 'IN CORSO'}</span> },
          { key: 'trigger', label: 'Origine', render: (r: any) => (r.trigger === 'manual' ? 'manuale' : 'automatica') },
          { key: 'items', label: 'Elementi' },
          { key: 'dur', label: 'Durata', render: (r: any) => (r.finished_at ? `${Math.round((new Date(r.finished_at).getTime() - new Date(r.started_at).getTime()) / 1000)} s` : '—') },
          { key: 'error_message', label: 'Errore', render: (r: any) => <span className="wrap" style={{ fontSize: 12, color: '#fa4d56' }}>{r.error_message || ''}</span> },
        ]} />}
      </Modal>
    </div>
  );
}
