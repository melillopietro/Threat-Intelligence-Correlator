'use client';
import { useCallback, useEffect, useState } from 'react';
import { Button, InlineNotification, NumberInput, PasswordInput, Select, SelectItem, Tag, TextInput, Toggle } from '@carbon/react';
import { api } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { useTenant } from '@/lib/tenant';
import { fmt } from './ui';

const SRC: Record<string, [string, 'green' | 'blue' | 'gray']> = { db: ['DA DB (UI)', 'green'], env: ['DA .ENV', 'blue'], none: ['NON CONFIGURATA', 'gray'] };
const Check = ({ ok }: { ok: boolean }) => <span className="pill outline" style={{ ['--c' as any]: ok ? '#42be65' : '#fa4d56' }}>{ok ? 'OK' : 'ERRORE'}</span>;

/** Chiave API NVD (globale): salvata cifrata, effetto immediato, verifica reale di NVD / CISA KEV / FIRST EPSS. */
function NvdCard() {
  const { mssp } = useAuth();
  const [st, setSt] = useState<any>(null); const [key, setKey] = useState(''); const [res, setRes] = useState<any>(null);
  const [msg, setMsg] = useState<any>(null); const [busy, setBusy] = useState('');
  const load = useCallback(async () => setSt(await api('/api/settings/nvd')), []);
  useEffect(() => { load().catch((e) => setMsg({ kind: 'error', title: 'Stato NVD non disponibile', subtitle: e.message })); }, [load]);
  if (!st) return null;
  const run = async (what: string, fn: () => Promise<void>) => { setBusy(what); try { await fn(); } catch (e: any) { setMsg({ kind: 'error', title: 'Operazione non riuscita', subtitle: e.message }); } finally { setBusy(''); } };
  const save = (value: string) => run('save', async () => { setSt(await api('/api/settings/nvd', { method: 'PUT', body: { api_key: value } })); setKey(''); setRes(null); setMsg({ kind: 'success', title: value ? 'Chiave NVD salvata' : 'Chiave NVD rimossa', subtitle: 'Il rate limiter usa subito la nuova chiave: nessun riavvio necessario.' }); });
  const verify = () => run('verify', async () => { const r = await api('/api/settings/nvd/verify', { method: 'POST', body: { api_key: key || null } }); setRes(r); await load(); });
  const [srcLabel, srcType] = SRC[st.source] || SRC.none;
  const rows = res ? [['NVD API 2.0', res.nvd, res.nvd.total_results != null ? `${res.nvd.total_results.toLocaleString('it-IT')} CVE su NVD · ${res.nvd.key_tested}` : res.nvd.key_tested], ['CISA KEV', res.kev, res.kev.etag ? `ETag ${res.kev.etag}` : ''], ['FIRST EPSS', res.epss, res.epss.sample ? `CVE-2024-3400 → ${res.epss.sample.epss}` : '']] as const : [];
  return (
    <div className="panel" style={{ marginBottom: '1rem' }}>
      <h4>API NVD e fonti core <Tag size="sm" type={srcType}>{srcLabel}</Tag> <Tag size="sm" type="outline">globale</Tag></h4>
      {msg && <InlineNotification kind={msg.kind} title={msg.title} subtitle={msg.subtitle} onCloseButtonClick={() => setMsg(null)} />}
      <p style={{ fontSize: 12, color: '#a8a8a8', margin: '0 0 10px' }}>Chiave attuale: <b className="mono">{st.key_hint || 'nessuna'}</b> · limite attivo: <b>{st.rate_limit_mode}</b>.
        {st.last_verified_at && <> Ultima verifica {fmt(st.last_verified_at)}: <b style={{ color: st.last_verify_ok ? '#42be65' : '#fa4d56' }}>{st.last_verify_ok ? 'OK' : 'non riuscita'}</b> — {st.last_verify_message}</>}</p>
      <div style={{ display: 'flex', gap: 12, alignItems: 'flex-end', flexWrap: 'wrap' }}>
        <div style={{ minWidth: 360 }}><PasswordInput id="nvd-key" labelText="API key NVD" placeholder={st.configured ? 'lascia vuoto per non modificare' : 'incolla la chiave NVD'} value={key} onChange={(e: any) => setKey(e.target.value)} autoComplete="off" /></div>
        {mssp && <Button size="md" onClick={() => save(key)} disabled={!key || busy !== ''}>Salva chiave NVD</Button>}
        {mssp && st.source === 'db' && <Button size="md" kind="tertiary" onClick={() => save('')} disabled={busy !== ''}>Rimuovi chiave salvata</Button>}
        <Button size="md" kind="secondary" onClick={verify} disabled={busy !== ''}>{busy === 'verify' ? 'Verifica in corso…' : 'Verifica API NVD / KEV / EPSS'}</Button>
      </div>
      {!mssp && <p style={{ fontSize: 12, color: '#8d8d8d', marginTop: 8 }}>La chiave è globale: solo gli amministratori MSSP possono modificarla. La verifica è disponibile a tutti gli admin.</p>}
      <p style={{ fontSize: 12, color: '#8d8d8d', marginTop: 8 }}>Se scrivi una chiave e premi «Verifica» senza salvare, viene provata in anteprima. Priorità: chiave salvata qui → <span className="mono">.env</span>.</p>
      {res && (
        <table style={{ borderCollapse: 'collapse', width: '100%', maxWidth: 980, marginTop: 8 }}>
          <thead><tr style={{ textAlign: 'left', fontSize: 11, color: '#a8a8a8', textTransform: 'uppercase' }}><th style={{ padding: 6 }}>API</th><th>Esito</th><th>HTTP</th><th>Latenza</th><th>Dettaglio</th></tr></thead>
          <tbody>{rows.map(([n, r, extra]: any) => (
            <tr key={n} style={{ borderTop: '1px solid #262626', fontSize: 13 }}><td style={{ padding: 8 }}><b>{n}</b></td><td><Check ok={r.ok} /></td><td>{r.http_status ?? '—'}</td><td>{r.latency_ms != null ? `${r.latency_ms} ms` : '—'}</td>
              <td style={{ fontSize: 12 }}>{r.message}{extra ? <span style={{ color: '#8d8d8d' }}> · {extra}</span> : ''}</td></tr>))}</tbody>
        </table>)}
    </div>
  );
}

const DEFAULTS = { enabled: false, base_url: '', verify_ssl: true, sync_inventory: true, sync_types: ['Computer', 'NetworkEquipment'], sync_interval_seconds: 3600, auto_ticket_enabled: false, auto_ticket_min_score: 80,
  auto_ticket_kev_only: false, ticket_entity_id: null as number | null, ticket_group_id: null as number | null, ticket_urgency: 4, sync_ticket_status: true };

/** Integrazione GLPI del cliente selezionato: CMDB in ingresso e ticket. I token non tornano mai in chiaro (solo ••••ultimi4). */
function GlpiCard() {
  const { isAll, name } = useTenant(); const { can } = useAuth();
  const [d, setD] = useState<any>(null); const [f, setF] = useState<any>(DEFAULTS);
  const [app, setApp] = useState(''); const [usr, setUsr] = useState(''); const [chk, setChk] = useState<any>(null);
  const [msg, setMsg] = useState<any>(null); const [busy, setBusy] = useState('');
  const load = useCallback(async () => { const r = await api('/api/settings/glpi'); setD(r); setF({ ...DEFAULTS, ...Object.fromEntries(Object.keys(DEFAULTS).map((k) => [k, r[k] ?? (DEFAULTS as any)[k]])) }); }, []);
  useEffect(() => { if (!isAll) load().catch((e) => setMsg({ kind: 'error', title: 'Configurazione GLPI non disponibile', subtitle: e.message })); }, [load, isAll]);
  const running = d?.state?.running;
  useEffect(() => { if (!running) return; const t = setInterval(() => load().catch(() => {}), 4000); return () => clearInterval(t); }, [running, load]);
  if (isAll) return (
    <div className="panel" style={{ marginBottom: '1rem' }}><h4>Integrazione GLPI (CMDB e ticket)</h4>
      <InlineNotification kind="info" lowContrast hideCloseButton title="Seleziona un cliente" subtitle="GLPI si configura per singolo cliente: scegli il cliente dal selettore in alto (non «Tutti i clienti»)." /></div>);
  if (!d) return null;
  const set = (k: string, v: any) => setF((x: any) => ({ ...x, [k]: v }));
  const run = async (what: string, fn: () => Promise<void>) => { setBusy(what); try { await fn(); } catch (e: any) { setMsg({ kind: 'error', title: 'Operazione non riuscita', subtitle: e.message }); } finally { setBusy(''); } };
  const num = (v: any) => (v === '' || v == null || isNaN(Number(v)) ? null : Number(v));
  const save = () => run('save', async () => {
    const body: any = { ...f, ticket_entity_id: num(f.ticket_entity_id), ticket_group_id: num(f.ticket_group_id) };
    if (app !== '') body.app_token = app; if (usr !== '') body.user_token = usr;
    const r = await api('/api/settings/glpi', { method: 'PUT', body }); setD(r); setApp(''); setUsr(''); setMsg({ kind: 'success', title: 'Configurazione GLPI salvata', subtitle: `Cliente: ${name}. I token sono cifrati nel database.` });
  });
  const verify = () => run('verify', async () => { setChk(await api('/api/settings/glpi/verify', { method: 'POST', body: { base_url: f.base_url || null, app_token: app || null, user_token: usr || null, verify_ssl: f.verify_ssl } })); });
  const sync = () => run('sync', async () => { await api('/api/integrations/glpi/sync', { method: 'POST' }); setMsg({ kind: 'success', title: 'Sincronizzazione avviata', subtitle: 'L’esito compare qui sotto quando termina.' }); await load(); });
  const stt = d.state || {}; const c = stt.counts;
  const types: string[] = f.sync_types || [];
  const toggleType = (t: string) => set('sync_types', types.includes(t) ? types.filter((x) => x !== t) : [...types, t]);
  return (
    <div className="panel" style={{ marginBottom: '1rem' }}>
      <h4>Integrazione GLPI (CMDB e ticket) <Tag size="sm" type="outline">cliente: {name}</Tag> {d.configured ? <Tag size="sm" type={d.enabled ? 'green' : 'gray'}>{d.enabled ? 'ATTIVA' : 'DISATTIVATA'}</Tag> : <Tag size="sm" type="gray">NON CONFIGURATA</Tag>}</h4>
      {msg && <InlineNotification kind={msg.kind} title={msg.title} subtitle={msg.subtitle} onCloseButtonClick={() => setMsg(null)} />}
      <div className="form-grid">
        <Toggle id="glpi-en" labelText="Abilita GLPI" labelA="No" labelB="Sì" toggled={f.enabled} onToggle={(v: boolean) => set('enabled', v)} />
        <Toggle id="glpi-ssl" labelText="Verifica certificato SSL" labelA="No" labelB="Sì" toggled={f.verify_ssl} onToggle={(v: boolean) => set('verify_ssl', v)} />
        <TextInput id="glpi-url" labelText="URL GLPI" placeholder="https://glpi.esempio.it (o …/apirest.php)" value={f.base_url} onChange={(e: any) => set('base_url', e.target.value)} />
        <div />
        <PasswordInput id="glpi-app" labelText="App-Token" placeholder={d.app_token_set ? `${d.app_token_hint} — lascia vuoto per non modificare` : 'token del client API'} value={app} onChange={(e: any) => setApp(e.target.value)} autoComplete="off" />
        <PasswordInput id="glpi-usr" labelText="User-Token" placeholder={d.user_token_set ? `${d.user_token_hint} — lascia vuoto per non modificare` : 'token API dell’utente'} value={usr} onChange={(e: any) => setUsr(e.target.value)} autoComplete="off" />
      </div>
      <h5 style={{ margin: '16px 0 6px', fontSize: 13 }}>Inventario (CMDB → piattaforma)</h5>
      <div className="form-grid">
        <Toggle id="glpi-inv" labelText="Sincronizza inventario" labelA="No" labelB="Sì" toggled={f.sync_inventory} onToggle={(v: boolean) => set('sync_inventory', v)} />
        <Select id="glpi-int" labelText="Intervallo sincronizzazione" value={String(f.sync_interval_seconds)} onChange={(e: any) => set('sync_interval_seconds', Number(e.target.value))}>
          {[[300, '5 minuti'], [900, '15 minuti'], [3600, '1 ora'], [21600, '6 ore'], [86400, '24 ore'], [604800, '7 giorni']].map(([v, t]) => <SelectItem key={v} value={String(v)} text={String(t)} />)}
        </Select>
        <div style={{ gridColumn: '1 / -1', display: 'flex', gap: 16, fontSize: 13 }}>
          {['Computer', 'NetworkEquipment'].map((t) => <label key={t}><input type="checkbox" checked={types.includes(t)} onChange={() => toggleType(t)} /> {t}</label>)}
        </div>
      </div>
      <h5 style={{ margin: '16px 0 6px', fontSize: 13 }}>Ticket (alert → GLPI)</h5>
      <div className="form-grid">
        <Toggle id="glpi-auto" labelText="Apertura automatica ticket (solo alert nuovi)" labelA="No" labelB="Sì" toggled={f.auto_ticket_enabled} onToggle={(v: boolean) => set('auto_ticket_enabled', v)} />
        <NumberInput id="glpi-score" label="Soglia score minima" min={0} max={100} step={5} value={f.auto_ticket_min_score} onChange={(_: any, s: any) => set('auto_ticket_min_score', Number(s.value))} />
        <Toggle id="glpi-kev" labelText="Solo alert su CISA KEV" labelA="No" labelB="Sì" toggled={f.auto_ticket_kev_only} onToggle={(v: boolean) => set('auto_ticket_kev_only', v)} />
        <Select id="glpi-urg" labelText="Urgenza ticket" value={String(f.ticket_urgency)} onChange={(e: any) => set('ticket_urgency', Number(e.target.value))}>
          {[[1, '1 · molto bassa'], [2, '2 · bassa'], [3, '3 · media'], [4, '4 · alta'], [5, '5 · molto alta']].map(([v, t]) => <SelectItem key={v} value={String(v)} text={String(t)} />)}
        </Select>
        <TextInput id="glpi-ent" labelText="Entity ID (facoltativo)" value={f.ticket_entity_id ?? ''} onChange={(e: any) => set('ticket_entity_id', e.target.value.replace(/\D/g, ''))} />
        <TextInput id="glpi-grp" labelText="Group ID assegnatario (facoltativo)" value={f.ticket_group_id ?? ''} onChange={(e: any) => set('ticket_group_id', e.target.value.replace(/\D/g, ''))} />
        <Toggle id="glpi-st" labelText="Aggiorna lo stato degli alert quando il ticket è risolto/chiuso" labelA="No" labelB="Sì" toggled={f.sync_ticket_status} onToggle={(v: boolean) => set('sync_ticket_status', v)} />
      </div>
      <div style={{ display: 'flex', gap: 8, marginTop: 16, flexWrap: 'wrap' }}>
        <Button size="md" onClick={save} disabled={busy !== ''}>Salva configurazione</Button>
        <Button size="md" kind="secondary" onClick={verify} disabled={busy !== ''}>{busy === 'verify' ? 'Verifica in corso…' : 'Testa e verifica API GLPI'}</Button>
        {can('analyst') && <Button size="md" kind="tertiary" onClick={sync} disabled={busy !== '' || !d.configured || !!running}>{running ? 'Sincronizzazione in corso…' : 'Sincronizza inventario ora'}</Button>}
      </div>
      {(stt.last_attempt_at || running) && (
        <p style={{ fontSize: 12, color: '#a8a8a8', marginTop: 12 }}>Ultima sincronizzazione: {stt.last_sync_at ? fmt(stt.last_sync_at) : '—'} ·{' '}
          <b style={{ color: running ? '#4589ff' : stt.last_sync_ok === false ? '#fa4d56' : '#42be65' }}>{running ? 'in corso' : stt.last_sync_ok === false ? 'non riuscita' : 'riuscita'}</b> — {stt.last_sync_message}
          {c && <> · asset +{c.assets_inserted} ~{c.assets_updated} (saltati {c.assets_skipped}) · software {c.software_upserted} attivi, {c.software_deactivated} disattivati{c.errors ? ` · ${c.errors} errori` : ''}</>}</p>)}
      {chk && (
        <div style={{ marginTop: 8 }}>
          <b style={{ fontSize: 13 }}>Esito verifica: <span style={{ color: chk.ok ? '#42be65' : '#fa4d56' }}>{chk.ok ? 'tutte le API necessarie rispondono' : 'ci sono problemi'}</span>{chk.assets_found != null && ` · ${chk.assets_found} asset trovati in GLPI`}</b>
          <table style={{ borderCollapse: 'collapse', width: '100%', maxWidth: 980, marginTop: 6 }}><tbody>{chk.steps.map((s: any) => (
            <tr key={s.step} style={{ borderTop: '1px solid #262626', fontSize: 13 }}><td style={{ padding: 6, width: 170 }}><span className="mono">{s.step}</span></td><td style={{ width: 90 }}><Check ok={s.ok} /></td><td style={{ width: 60 }}>{s.http_status ?? ''}</td><td style={{ fontSize: 12 }}>{s.message}</td></tr>))}</tbody></table>
        </div>)}
    </div>
  );
}

export default function ExternalApis() {
  return (<>
    <h3 style={{ margin: '24px 0 8px', fontWeight: 400 }}>API esterne e integrazioni</h3>
    <NvdCard />
    <GlpiCard />
  </>);
}
