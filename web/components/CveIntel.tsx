'use client';
import { useEffect, useState } from 'react';
import { Button, InlineNotification, Tag } from '@carbon/react';
import { api, download } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import MindMap from './MindMap';
import { SimpleTable, fmt } from './ui';

/** Contenuto delle sezioni «Contesto e campagne» e «Analisi AI, mappa e STIX» del dettaglio CVE. */
export function ContextBody({ ctx }: { ctx: any }) {
  if (!ctx) return <p style={{ fontSize: 13 }}>Caricamento…</p>;
  const empty = !ctx.articles.length;
  return (
    <>
      <p style={{ fontSize: 12, color: '#a8a8a8', marginBottom: 8 }}>Collegamenti ricavati dalle <b>co-citazioni</b> negli articoli di threat intelligence: non costituiscono attribuzione dell'attacco.</p>
      {empty && <p style={{ fontSize: 13, color: '#a8a8a8' }}>Nessun articolo CTI monitorato cita questa CVE.</p>}
      {ctx.groups.length > 0 && (<><h6>Gruppi ransomware citati</h6>
        <SimpleTable rows={ctx.groups} cols={[{ key: 'name', label: 'Gruppo', render: (g: any) => <b>{g.name}</b> }, { key: 'mentions', label: 'Articoli' },
          { key: 'posts_seen', label: 'Attività recente (RansomLook)', render: (g: any) => (g.posts_seen ? `${g.posts_seen} post negli ultimi 100 · ultimo ${fmt(g.last_post)}` : 'nessuna nel campione') }]} /></>)}
      {ctx.actors.length > 0 && (<><h6 style={{ marginTop: 12 }}>Attori citati (MITRE ATT&CK)</h6>
        <div>{ctx.actors.map((a: any) => <a key={a.name} className="pill outline" style={{ ['--c' as any]: '#ee5396', textDecoration: 'none' }} href={a.url || '#'} target="_blank" rel="noreferrer noopener" title={(a.aliases || []).join(', ')}>{a.name}{a.id ? ` · ${a.id}` : ''}</a>)}</div></>)}
      {ctx.techniques.length > 0 && (<><h6 style={{ marginTop: 12 }}>Tecniche ATT&CK citate</h6>
        <SimpleTable rows={ctx.techniques} cols={[{ key: 'id', label: 'ID', render: (t: any) => <a className="mono" href={t.url || '#'} target="_blank" rel="noreferrer noopener">{t.id}</a> }, { key: 'name', label: 'Tecnica' },
          { key: 'tactics', label: 'Tattica', render: (t: any) => (t.tactics || []).join(', ') }, { key: 'mentions', label: 'Articoli' }]} />
        <p style={{ fontSize: 11, color: '#6f6f6f', marginTop: 4 }}>MITRE ATT&CK® è un marchio di The MITRE Corporation.</p></>)}
      {ctx.articles.length > 0 && (<><h6 style={{ marginTop: 12 }}>Articoli che citano la CVE</h6>
        <div className="refs">{ctx.articles.map((a: any) => <a key={a.url} href={a.url} target="_blank" rel="noreferrer noopener"><span className="pill outline" style={{ ['--c' as any]: '#78a9ff' }}>{a.source.toUpperCase()}</span> {a.title} {a.published ? `(${fmt(a.published)})` : ''}</a>)}</div></>)}
    </>
  );
}

export function AiBody({ cveId, onChange }: { cveId: string; onChange?: () => void }) {
  const { can } = useAuth();
  const [ai, setAi] = useState<any>(null); const [map, setMap] = useState<any>(null); const [lang, setLang] = useState<'it' | 'en'>('it');
  const [busy, setBusy] = useState(false); const [err, setErr] = useState('');
  const load = () => { api(`/api/cves/${cveId}/ai`).then(setAi).catch((e) => setErr(e.message)); api(`/api/cves/${cveId}/mindmap`).then(setMap).catch(() => {}); };
  useEffect(load, [cveId]);
  const run = async (force = false) => {
    setBusy(true); setErr('');
    try { const r = await api(`/api/cves/${cveId}/ai${force ? '?force=true' : ''}`, { method: 'POST' }); setAi({ ...r, configured: true }); api(`/api/cves/${cveId}/mindmap`).then(setMap); onChange?.(); }
    catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  const res = ai?.result;
  return (
    <>
      {err && <InlineNotification kind="error" title="Arricchimento AI" subtitle={err} onCloseButtonClick={() => setErr('')} />}
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 12 }}>
        {can('analyst') && ai?.configured && <Button size="sm" disabled={busy} onClick={() => run(!!res)}>{busy ? 'Elaborazione…' : res ? 'Rigenera con AI' : 'Arricchisci con AI'}</Button>}
        <Button size="sm" kind="tertiary" onClick={() => download(`/api/cves/${cveId}/stix`, `${cveId}.stix.json`)}>Scarica bundle STIX 2.1</Button>
        {ai && !ai.configured && <span style={{ fontSize: 12, color: '#a8a8a8' }}>Provider AI non configurato (LLM_PROVIDER in .env): mappa e STIX restano disponibili.</span>}
        {res && <span style={{ fontSize: 11, color: '#8d8d8d' }}>{ai.provider} · {ai.model} · {fmt(ai.generated_at)}{ai.auto ? ' · automatico' : ''}</span>}
      </div>
      {res ? (
        <div style={{ marginBottom: 16 }}>
          <div style={{ borderLeft: '3px solid #f1c21b', background: '#262626', padding: '6px 12px', fontSize: 12, marginBottom: 10 }}>Contenuto <b>generato da AI</b> su soli dati pubblici sulla CVE (nessun dato dei clienti): non proviene da feed certificati, verificalo prima dell'uso.</div>
          <div style={{ display: 'flex', gap: 4, marginBottom: 6 }}><Button size="sm" kind={lang === 'it' ? 'primary' : 'ghost'} onClick={() => setLang('it')}>Italiano</Button><Button size="sm" kind={lang === 'en' ? 'primary' : 'ghost'} onClick={() => setLang('en')}>English</Button></div>
          <h6>Executive summary per il CdA</h6><div className="txt">{res.executive_summary[lang]}</div>
          <h6>5W</h6>
          <dl className="kv">{[['who', 'Chi'], ['what', 'Cosa'], ['when', 'Quando'], ['where', 'Dove'], ['why', 'Perché']].map(([k, l]) => <><dt key={k}>{l}</dt><dd>{res.five_w[k]}</dd></>)}</dl>
          {res.recommended_actions?.length > 0 && (<><h6>Azioni suggerite</h6><ul>{res.recommended_actions.map((x: string) => <li key={x} style={{ fontSize: 14 }}>{x}</li>)}</ul></>)}
          {res.limitations?.length > 0 && <p style={{ fontSize: 12, color: '#8d8d8d' }}>Limiti: {res.limitations.join(' · ')}</p>}
        </div>) : ai?.configured && <p style={{ fontSize: 13, color: '#a8a8a8', marginBottom: 12 }}>Nessuna analisi AI per questa CVE. L'arricchimento è selettivo (su richiesta, oppure automatico per CVE critiche o in KEV che impattano un cliente).</p>}
      <h6>Mappa concettuale</h6>
      {map && <MindMap nodes={map.nodes} edges={map.edges} source={map.source} />}
    </>
  );
}
