'use client';
import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { Accordion, AccordionItem, InlineNotification, Modal, Tag } from '@carbon/react';
import { api } from '@/lib/api';
import { AiBody, ContextBody } from './CveIntel';
import { CvssBadge, Labels, ScoreBadge, SevTag, SimpleTable, StatusPill, fmt } from './ui';

const Ctx = createContext<(id: string) => void>(() => {});
export const useCve = () => useContext(Ctx);

/** ID CVE cliccabile: apre il pannello di dettaglio da qualunque pagina. */
export function CveLink({ id }: { id: string }) {
  const open = useCve();
  return (
    <a href="#" className="mono" style={{ whiteSpace: 'nowrap' }} onClick={(e) => { e.preventDefault(); e.stopPropagation(); open(id); }}>{id}</a>
  );
}

const pct = (x?: number) => (x != null ? `${(x * 100).toFixed(2)}%` : '—');
const cvssSev = (s?: number) => (s == null ? undefined : s >= 9 ? 'CRITICAL' : s >= 7 ? 'HIGH' : s >= 4 ? 'MEDIUM' : 'LOW');
/** Qualificatori CPE distintivi (update, edizione, target sw/hw...): evitano che versioni uguali sembrino righe duplicate. */
const quals = (criteria: string) => {
  const p = criteria.split(/(?<!\\):/);
  const names = ['update', 'edizione', 'lingua', 'sw edition', 'target sw', 'target hw', 'altro'];
  return p.slice(6, 13).map((v, i) => (v === '*' ? '' : v === '-' ? '' : `${names[i]}: ${v}`)).filter(Boolean).join(' · ') || '—';
};
const range = (m: any) => {
  const lo = m.versionStartIncluding ? `>= ${m.versionStartIncluding}` : m.versionStartExcluding ? `> ${m.versionStartExcluding}` : '';
  const hi = m.versionEndExcluding ? `< ${m.versionEndExcluding}` : m.versionEndIncluding ? `<= ${m.versionEndIncluding}` : '';
  if (lo || hi) return [lo, hi].filter(Boolean).join(' e ');
  const v = m.criteria.split(':')[5];
  return v === '*' ? 'tutte le versioni' : v;
};

const Code = ({ text }: { text: string }) => (
  <div className="code">{text}<button className="cds--btn cds--btn--ghost cds--btn--sm copy" onClick={() => navigator.clipboard?.writeText(text.replace(/\s+#\s.*$/gm, ''))} title="Copia (senza commenti)">Copia</button></div>);

export function CveProvider({ children }: { children: React.ReactNode }) {
  const [id, setId] = useState<string | null>(null);
  const [cve, setCve] = useState<any>(null);
  const [alerts, setAlerts] = useState<any[]>([]);
  const [ctx, setCtx] = useState<any>(null);
  const [err, setErr] = useState('');
  const open = useCallback((x: string) => setId(x), []);

  useEffect(() => {
    if (!id) return;
    setCve(null); setAlerts([]); setCtx(null); setErr('');
    api('/api/cves/' + id + '/context').then(setCtx).catch(() => setCtx({ articles: [], groups: [], actors: [], techniques: [] }));
    api('/api/cves/' + id).then(setCve).catch((e) => setErr(e.message));
    api('/api/alerts?status=&limit=100&q=' + id).then((r) => setAlerts(r.items.filter((a: any) => a.cve_id === id))).catch(() => {});
  }, [id]);

  const refsByTag: Record<string, any[]> = {};
  const seenRef = new Set<string>();
  (cve?.refs || []).forEach((r: any) => { const k = String(r.url || '').trim().toLowerCase().replace(/^http:/, 'https:').replace(/\/+$/, ''); if (seenRef.has(k)) return; seenRef.add(k); const t = (r.tags && r.tags[0]) || 'Altri'; (refsByTag[t] ||= []).push(r); });
  const mostSevere = alerts.length ? alerts.reduce((a, b) => (a.score >= b.score ? a : b)) : null;

  return (
    <Ctx.Provider value={open}>
      {children}
      <Modal open={!!id} passiveModal size="lg" modalHeading={id || ''} onRequestClose={() => setId(null)}>
        {err && <InlineNotification kind="error" title="CVE non disponibile" subtitle={err} hideCloseButton />}
        {!cve && !err && <p>Caricamento…</p>}
        {cve && (<>
          <Accordion size="lg" isFlush>
            <AccordionItem title="Panoramica" open>
              <div style={{ marginBottom: 8 }}><Labels labels={cve.labels} kev={cve.in_kev} /> {cve.vuln_status && <Tag type="outline" size="sm">{cve.vuln_status}</Tag>}</div>
              <pre className="desc">{cve.description}</pre>
              <dl className="kv">
                <dt>Pubblicata</dt><dd>{fmt(cve.published)}</dd>
                <dt>Ultima modifica</dt><dd>{fmt(cve.last_modified)}</dd>
                <dt>Debolezze (CWE)</dt><dd>{(cve.cwes || []).map((c: string) => <a key={c} className="mono" style={{ marginRight: 8 }} target="_blank" rel="noreferrer noopener" href={`https://cwe.mitre.org/data/definitions/${c.replace('CWE-', '')}.html`}>{c}</a>) || '—'}{!(cve.cwes || []).length && '—'}</dd>
                <dt>Fonti</dt><dd><a target="_blank" rel="noreferrer noopener" href={`https://nvd.nist.gov/vuln/detail/${cve.cve_id}`}>NVD</a> · <a target="_blank" rel="noreferrer noopener" href={`https://www.cve.org/CVERecord?id=${cve.cve_id}`}>CVE.org</a></dd>
              </dl>
            </AccordionItem>


            <AccordionItem title={`Remediation (patch)${cve.remediation?.fixed_versions?.length ? ` — ${cve.remediation.fixed_versions.length} ${cve.remediation.fixed_versions.length === 1 ? 'prodotto' : 'prodotti'} con fix` : ''}`} open>
              {cve.remediation?.solutions?.map((t: string, i: number) => <div key={i} className="txt"><Tag type="blue" size="sm">Vendor</Tag> {t}</div>)}
              <h6 style={{ margin: '8px 0' }}>Versioni corrette (da range NVD)</h6>
              <SimpleTable rows={cve.remediation?.fixed_versions || []} empty="NVD non indica una versione corretta: consulta soluzione del vendor o riferimenti." cols={[
                { key: 'product', label: 'Prodotto' },
                { key: 'fixed_in', label: 'Aggiornare a una versione >=', render: (r: any) => <span className="mono">{r.fixed_in.join('  /  ')}</span> },
              ]} />
              {cve.remediation?.unaffected_versions?.length > 0 && (<>
                <h6 style={{ margin: '12px 0 8px' }}>Versioni non affette (dichiarate dal vendor)</h6>
                <SimpleTable rows={cve.remediation.unaffected_versions} cols={[
                  { key: 'product', label: 'Prodotto' }, { key: 'version', label: 'Da versione', render: (r: any) => <span className="mono">{r.version}</span> },
                  { key: 'less_than', label: 'Fino a (escluso)', render: (r: any) => r.less_than || '—' }]} /></>)}
              {(cve.remediation?.patch_links?.length > 0 || cve.remediation?.advisory_links?.length > 0) && (
                <div className="refs" style={{ marginTop: 12 }}><h6>Patch e advisory del vendor</h6>
                  {[...(cve.remediation.patch_links || []), ...(cve.remediation.advisory_links || [])].map((u: string) => <a key={u} href={u} target="_blank" rel="noreferrer noopener">{u}</a>)}</div>)}
            </AccordionItem>

            <AccordionItem title="Workaround dichiarato dal vendor" open>
              {cve.remediation?.workarounds?.map((t: string, i: number) => <div key={i} className="txt"><Tag type="blue" size="sm">Vendor</Tag> {t}</div>)}
              {!(cve.remediation?.workarounds || []).length && <span style={{ fontSize: 13, color: '#a8a8a8' }}>Il vendor non dichiara workaround per questa CVE: usa le mitigazioni tecniche qui sotto.</span>}
              {(cve.guidance?.priority_notes || []).map((x: string) => (
                <div key={x} style={{ borderLeft: '3px solid #ff832b', background: '#262626', padding: '8px 12px', margin: '8px 0', fontSize: 13 }}>{x}</div>))}
            </AccordionItem>


            <AccordionItem title="Verifica se un asset è affetto (comandi)" open>
              <p style={{ fontSize: 13, color: '#a8a8a8', marginBottom: 8 }}>{cve.technical_scope === 'asset' ? 'Comandi specifici per gli asset del tuo inventario impattati da questa CVE. ' : 'Nessun tuo asset risulta impattato: comandi generici per i prodotti citati dalla CVE. '}Esegui i comandi sull'asset (con i permessi dell'amministratore) e confronta la versione con quelle corrette. Sostituisci i segnaposto <span className="mono">&lt;…&gt;</span>.</p>
              {(cve.technical?.verify || []).map((v: any) => (
                <div key={v.title}><h6>{v.title}</h6><Code text={v.commands.join('\n')} /></div>))}
              {!(cve.technical?.verify || []).length && <span style={{ fontSize: 13 }}>Nessun prodotto identificato dalla CVE.</span>}
            </AccordionItem>

            <AccordionItem title="Mitigazioni e workaround tecnici">
              {(cve.technical?.mitigations || []).map((m: any) => (
                <div key={m.title}><h6 style={{ marginTop: 8 }}>{m.title}</h6><ul>{m.steps.map((x: string) => <li key={x} style={{ fontSize: 14 }}>{x}</li>)}</ul></div>))}
            </AccordionItem>

            <AccordionItem title="Rilevamento di tentativi di sfruttamento">
              {(cve.technical?.detection || []).map((m: any) => (
                <div key={m.title}><h6 style={{ marginTop: 8 }}>{m.title}</h6>{m.queries.map((x: string) => <Code key={x} text={x} />)}</div>))}
              {!(cve.technical?.detection || []).length && <span style={{ fontSize: 13 }}>Nessuna query specifica per le debolezze di questa CVE: usa i controlli generali del report tecnico dell'alert.</span>}
              <h6 style={{ marginTop: 12 }}>Verifica dopo il patch</h6><ul>{(cve.technical?.post_patch || []).map((x: string) => <li key={x} style={{ fontSize: 14 }}>{x}</li>)}</ul>
            </AccordionItem>

            <AccordionItem title={`Punteggi e rischio${mostSevere ? ` — massimo sul tuo inventario: ${Math.round(mostSevere.score)}/100` : ''}`}>
              <dl className="kv">
                <dt>CVSS v4.0</dt><dd><CvssBadge n={cve.cvss4_score} /> <SevTag s={cvssSev(cve.cvss4_score)} /> <span className="mono">{cve.cvss4_vector}</span></dd>
                <dt>CVSS v3.x</dt><dd><CvssBadge n={cve.cvss3_score} /> <SevTag s={cvssSev(cve.cvss3_score)} /> <span className="mono">{cve.cvss3_vector}</span></dd>
                <dt>EPSS</dt><dd>{pct(cve.epss)} probabilità di sfruttamento a 30 giorni · percentile {cve.epss_percentile != null ? (cve.epss_percentile * 100).toFixed(1) : '—'}</dd>
              </dl>
              {mostSevere && <p style={{ fontSize: 13, color: '#c6c6c6' }}>Lo score aziendale considera CVSS, EPSS, KEV, tag e contesto dell'asset (vedi i singoli alert qui sotto).</p>}
            </AccordionItem>

            <AccordionItem title={`Sfruttamento${cve.in_kev ? ' — CISA KEV' : ''}${cve.poc_urls?.length ? ` — ${cve.poc_urls.length} PoC` : ''}`}>
              {cve.kev ? (
                <dl className="kv">
                  <dt>CISA KEV</dt><dd>aggiunta il {cve.kev.date_added} · scadenza remediation {cve.kev.due_date}</dd>
                  <dt>Prodotto</dt><dd>{cve.kev.vendor_project} {cve.kev.product}</dd>
                  <dt>Ransomware</dt><dd>{cve.kev.ransomware_use}</dd>
                  <dt>Azione richiesta</dt><dd>{cve.kev.required_action}</dd>
                  {cve.kev.notes && <><dt>Note</dt><dd style={{ wordBreak: 'break-all' }}>{cve.kev.notes}</dd></>}
                </dl>
              ) : <p style={{ fontSize: 13 }}>Non risulta nel catalogo CISA KEV.</p>}
              {cve.advisory?.ssvc && Object.keys(cve.advisory.ssvc).length > 0 && (
                <dl className="kv"><dt>CISA SSVC</dt><dd>{Object.entries(cve.advisory.ssvc).map(([k, v]: any) => <Tag key={k} type="outline" size="sm">{k.replace('_', ' ')}: {v}</Tag>)}</dd></dl>)}
              {cve.advisory?.exploits?.map((t: string, i: number) => <div key={i} className="txt"><Tag type="blue" size="sm">Vendor</Tag> {t}</div>)}
              {cve.advisory?.timeline?.length > 0 && (<dl className="kv">{cve.advisory.timeline.map((x: any) => <><dt key={x.time}>{fmt(x.time)}</dt><dd>{x.value}</dd></>)}</dl>)}
              <h6>Proof of concept pubblici</h6>
              <div className="refs">{(cve.poc_urls || []).length ? cve.poc_urls.map((u: string) => <a key={u} href={u} target="_blank" rel="noreferrer noopener">{u}</a>) : <span style={{ fontSize: 13 }}>Nessun PoC noto.</span>}</div>
            </AccordionItem>

            <AccordionItem title={`Asset impattati nel tuo inventario (${alerts.length})`} open={alerts.length > 0}>
              <SimpleTable rows={alerts} empty="Nessun asset dell'inventario risulta impattato." cols={[
                { key: 'score', label: 'Score', render: (r: any) => <ScoreBadge n={r.score} /> },
                { key: 'severity', label: 'Sev.', render: (r: any) => <SevTag s={r.severity} /> },
                { key: 'hostname', label: 'Asset', render: (r: any) => <>{r.hostname} {r.internet_exposed && <span className="pill" style={{ ['--c' as any]: '#fa4d56' }}>INTERNET</span>}</> },
                { key: 'product', label: 'Software', render: (r: any) => `${r.product} ${r.version}` },
                { key: 'fixed_version', label: 'Fix', render: (r: any) => (r.fixed_version ? `>= ${r.fixed_version}` : 'vedi advisory') },
                { key: 'status', label: 'Stato', render: (r: any) => <StatusPill s={r.status} /> },
              ]} />
            </AccordionItem>

            <AccordionItem title={`Prodotti e versioni affetti (${(cve.affected || []).length})`}>
              <SimpleTable rows={cve.affected || []} empty="Nessuna configurazione indicata da NVD." cols={[
                { key: 'criteria', label: 'Prodotto (CPE)', render: (r: any) => <span className="mono">{r.criteria.split(':').slice(3, 5).join(' / ')}</span> },
                { key: 'range', label: 'Versioni', render: (r: any) => range(r) },
                { key: 'q', label: 'Qualificatori', render: (r: any) => <span style={{ fontSize: 12 }}>{quals(r.criteria)}</span> },
              ]} />
            </AccordionItem>

            <AccordionItem title={`Fonti europee e advisory istituzionali${cve.euvd ? ' — EUVD' : ''}${(cve.advisories_ext || []).length ? ` — ${cve.advisories_ext.length} advisory` : ''}${cve.osv?.ghsa?.length ? ' — GHSA' : ''}`}>
              {cve.signal && (
                <div style={{ borderLeft: '3px solid #f1c21b', background: '#262626', padding: '8px 12px', marginBottom: 12, fontSize: 13 }}>
                  <b style={{ color: '#f1c21b' }}>Early warning S1</b> — EPSS salito da {(cve.signal.detail.epss_before * 100).toFixed(1)}% a {(cve.signal.detail.epss_now * 100).toFixed(1)}% dal {cve.signal.detail.since}
                  {cve.signal.outcome === 'kev' ? ' · confermato: la CVE è poi entrata in CISA KEV' : ' · non ancora in CISA KEV: priorità da anticipare'}.</div>)}
              <h6>ENISA EUVD</h6>
              {cve.euvd ? (
                <dl className="kv">
                  <dt>ID EUVD</dt><dd><a href={`https://euvd.enisa.europa.eu/vulnerability/${cve.euvd.euvd_id}`} target="_blank" rel="noreferrer noopener">{cve.euvd.euvd_id}</a> {cve.euvd.exploited && <span className="pill" style={{ ['--c' as any]: '#fa4d56' }}>SFRUTTATA (ENISA)</span>}</dd>
                  <dt>Assegnatario</dt><dd>{cve.euvd.assigner || '—'}</dd>
                  <dt>Vendor</dt><dd>{(cve.euvd.vendors || []).join(', ') || '—'}</dd>
                  <dt>Prodotti</dt><dd style={{ fontSize: 13 }}>{(cve.euvd.products || []).slice(0, 8).join(' · ') || '—'}</dd>
                  {cve.euvd.ghsa_ids?.length > 0 && <><dt>GHSA collegate</dt><dd className="mono">{cve.euvd.ghsa_ids.join(', ')}</dd></>}
                </dl>) : <p style={{ fontSize: 13, color: '#a8a8a8', marginBottom: 8 }}>Nessun record EUVD per questa CVE.</p>}
              <h6 style={{ marginTop: 12 }}>OSV / GitHub Advisory</h6>
              {cve.osv ? (
                <dl className="kv">
                  <dt>Alias</dt><dd className="mono">{(cve.osv.aliases || []).join(', ') || '—'}</dd>
                  {cve.osv.severity && <><dt>Severità GHSA</dt><dd>{cve.osv.severity}</dd></>}
                  <dt>Pacchetti</dt><dd style={{ fontSize: 13 }}>{(cve.osv.packages || []).map((p: any) => `${p.ecosystem}/${p.name}${p.fixed?.length ? ` (fix: ${p.fixed.join(', ')})` : ''}`).join(' · ') || '—'}</dd>
                </dl>) : <p style={{ fontSize: 13, color: '#a8a8a8', marginBottom: 8 }}>Nessun record OSV.</p>}
              {cve.source === 'osv' && <p style={{ fontSize: 12, color: '#f1c21b' }}>Vulnerabilità solo-GHSA (non presente in NVD): il punteggio è stimato dalla severità GHSA e il match con l'inventario avviene per nome del pacchetto.</p>}
              <h6 style={{ marginTop: 12 }}>Advisory istituzionali che citano la CVE</h6>
              {(cve.advisories_ext || []).length ? <div className="refs">{cve.advisories_ext.map((a: any) => (
                <a key={a.url} href={a.url} target="_blank" rel="noreferrer noopener"><span className="pill outline" style={{ ['--c' as any]: '#78a9ff' }}>{a.source.replace('_', ' ').toUpperCase()}</span> {a.title} {a.published ? `(${fmt(a.published)})` : ''}</a>))}</div>
                : <p style={{ fontSize: 13, color: '#a8a8a8' }}>Nessun advisory CISA ICS, CERT-EU, CERT-AgID o NCSC UK cita questa CVE.</p>}
            </AccordionItem>

            <AccordionItem title={`Contesto e campagne${ctx?.articles?.length ? ` — ${ctx.articles.length} articoli` : ''}${ctx?.groups?.length ? ` — ${ctx.groups.length} gruppi ransomware` : ''}`}>
              <ContextBody ctx={ctx} />
            </AccordionItem>

            <AccordionItem title={`Analisi AI, mappa concettuale e STIX`}>
              {cve && <AiBody cveId={cve.cve_id} />}
            </AccordionItem>

            <AccordionItem title={`Riferimenti e bollettini (${Object.values(refsByTag).reduce((n, a) => n + a.length, 0)})`}>
              {Object.entries(refsByTag).map(([tag, rs]) => (
                <div key={tag} style={{ marginBottom: 12 }}>
                  <Tag type={tag === 'Patch' ? 'green' : tag === 'Exploit' ? 'red' : tag === 'Vendor Advisory' ? 'blue' : 'gray'} size="sm">{tag}</Tag>
                  <div className="refs">{rs.map((r: any) => <a key={r.url} href={r.url} target="_blank" rel="noreferrer noopener">{r.url}</a>)}</div>
                </div>
              ))}
              {!(cve.refs || []).length && <span style={{ fontSize: 13 }}>Nessun riferimento.</span>}
            </AccordionItem>
          </Accordion>
          <p className="attrib" style={{ marginTop: 12 }}>Fonti dei dati: NVD (NIST), CISA KEV, FIRST EPSS{cve.euvd ? ', ENISA EUVD' : ''}{cve.osv?.ghsa?.length ? ', OSV/GitHub Advisory Database (CC BY 4.0)' : ''}{(cve.advisories_ext || []).length ? ', advisory istituzionali' : ''}. <a href="/fonti">Licenze e attribuzioni</a></p>
        </>)}
      </Modal>
    </Ctx.Provider>
  );
}
