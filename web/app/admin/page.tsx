'use client';
import { useEffect, useState } from 'react';
import { Button, InlineNotification, Modal, PasswordInput, Select, SelectItem, Tag, TextInput } from '@carbon/react';
import { api } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { useTenant } from '@/lib/tenant';
import ApiKeys from '@/components/ApiKeys';
import Collectors from '@/components/Collectors';
import ExternalApis from '@/components/ExternalApis';
import SlaSettings from '@/components/SlaSettings';
import { NotifPill, SevTag, SimpleTable, fmt } from '@/components/ui';

const list = (s: string) => s.split(',').map((x) => x.trim()).filter(Boolean);

export default function Admin() {
  const { can, keycloakUrl, realm, mssp } = useAuth();
  const { tenants, reload, isAll, name: tenantName } = useTenant();
  const [tf, setTf] = useState<any>(null); const [tEdit, setTEdit] = useState(false);
  const [msg, setMsg] = useState<any>(null);
  const [smtp, setSmtp] = useState<any>({ host: '', port: '587', security: 'starttls', username: '', password: '', from_addr: '' });
  const [smtpInfo, setSmtpInfo] = useState<any>(null);
  const [testTo, setTestTo] = useState('');
  const [nf, setNf] = useState<any>(null);
  const [log, setLog] = useState<any[]>([]);
  const ok = (title: string, subtitle = '') => setMsg({ kind: 'success', title, subtitle });
  const ko = (e: any, title = 'Errore') => setMsg({ kind: 'error', title, subtitle: e.message });

  const load = async () => {
    try {
      const c = await api('/api/settings/smtp'); setSmtpInfo(c);
      setSmtp({ host: c.host, port: String(c.port), security: c.security, username: c.username, password: '', from_addr: c.from_addr });
      const n = await api('/api/settings/notify');
      setNf({ ...n, extra_recipients: n.extra_recipients.join(', ') });
      setLog((await api('/api/notifications?limit=30')).items);
    } catch (e: any) { ko(e); }
  };
  useEffect(() => { if (can('admin')) load(); }, []);
  if (!can('admin')) return <p>Accesso negato.</p>;

  const saveSmtp = async () => {
    try {
      const body: any = { host: smtp.host, port: Number(smtp.port), security: smtp.security, username: smtp.username, from_addr: smtp.from_addr };
      if (smtp.password !== '') body.password = smtp.password;           // vuoto = mantieni quella salvata
      setSmtpInfo(await api('/api/settings/smtp', { method: 'PUT', body })); setSmtp({ ...smtp, password: '' });
      ok('Configurazione SMTP salvata', 'La password è cifrata nel database.');
    } catch (e: any) { ko(e, 'Salvataggio SMTP non riuscito'); }
  };
  const clearPassword = async () => {
    try { setSmtpInfo(await api('/api/settings/smtp', { method: 'PUT', body: { host: smtp.host, port: Number(smtp.port), security: smtp.security, username: smtp.username, from_addr: smtp.from_addr, password: '' } })); ok('Password SMTP rimossa'); }
    catch (e: any) { ko(e); }
  };
  const test = async () => {
    try { const r = await api('/api/settings/smtp/test', { method: 'POST', body: { to: testTo } }); ok('Mail di test inviata', r.sent_to.join(', ')); load(); }
    catch (e: any) { ko(e, 'Invio di test fallito'); }
  };
  const saveNotify = async () => {
    try {
      const body = { min_score: Number(nf.min_score), extra_recipients: list(nf.extra_recipients), digest_window: Number(nf.digest_window),
                     digest_urgent_window: Number(nf.digest_urgent_window), digest_detail_top: Number(nf.digest_detail_top) };
      const n = await api('/api/settings/notify', { method: 'PUT', body }); setNf({ ...n, extra_recipients: n.extra_recipients.join(', ') });
      ok('Impostazioni notifiche salvate');
    } catch (e: any) { ko(e, 'Salvataggio non riuscito'); }
  };
  const SECTORS = ['Energia', 'Trasporti', 'Settore bancario', 'Infrastrutture dei mercati finanziari', 'Sanità', 'Acqua potabile', 'Acque reflue', 'Infrastrutture digitali',
    'Gestione dei servizi TIC (B2B)', 'Pubblica amministrazione', 'Spazio', 'Servizi postali e di corriere', 'Gestione dei rifiuti', 'Prodotti chimici', 'Alimentare', 'Manifatturiero', 'Fornitori di servizi digitali', 'Ricerca', 'Altro'];
  const saveTenant = async () => {
    try {
      const body = { slug: tf.slug, name: tf.name, nis2_sector: tf.nis2_sector || null, country_code: tf.country_code || null, dora_applicable: tf.dora === 'true', active: tf.active !== 'false' };
      await api(tEdit ? `/api/tenants/${tf.slug}` : '/api/tenants', { method: tEdit ? 'PUT' : 'POST', body, tenant: 'all' });
      setTf(null); await reload(); ok('Cliente salvato', tEdit ? '' : `Ora crea il gruppo Keycloak con lo stesso nome: scripts/keycloak-tenants.sh group ${body.slug}`);
    } catch (e: any) { ko(e, 'Salvataggio cliente non riuscito'); }
  };
  const set = (k: string) => (e: any) => setSmtp({ ...smtp, [k]: e.target.value });
  const setN = (k: string) => (e: any) => setNf({ ...nf, [k]: e.target.value });

  return (
    <>
      <h1 className="page-title">Amministrazione</h1>
      <div className="page-sub">SMTP, soglie di notifica e utenti. Utenti e ruoli (admin / analyst / viewer) si gestiscono in Keycloak.</div>
      {msg && <InlineNotification kind={msg.kind} title={msg.title} subtitle={msg.subtitle} onCloseButtonClick={() => setMsg(null)} />}

      {mssp && can('admin') && (
        <div className="panel" style={{ marginBottom: '1rem' }}>
          <h4>Clienti (tenant) <Button size="sm" kind="tertiary" style={{ marginLeft: 'auto' }} onClick={() => { setTEdit(false); setTf({ slug: '', name: '', nis2_sector: '', country_code: 'IT', dora: 'false', active: 'true' }); }}>Nuovo cliente</Button></h4>
          <SimpleTable rows={tenants} cols={[
            { key: 'name', label: 'Nome' }, { key: 'slug', label: 'Slug (gruppo Keycloak)', render: (r: any) => <span className="mono">{r.slug}</span> },
            { key: 'nis2_sector', label: 'Settore NIS2', render: (r: any) => r.nis2_sector || '—' }, { key: 'country_code', label: 'Paese', render: (r: any) => r.country_code || '—' },
            { key: 'dora_applicable', label: 'DORA', render: (r: any) => (r.dora_applicable ? 'Sì' : 'No') },
            { key: 'active', label: 'Stato', render: (r: any) => (r.active ? 'Attivo' : 'Disattivato') },
            { key: 'a', label: '', render: (r: any) => <Button size="sm" kind="ghost" onClick={() => { setTEdit(true); setTf({ ...r, dora: String(!!r.dora_applicable), active: String(r.active) }); }}>Modifica</Button> },
          ]} />
          <p style={{ fontSize: 12, color: '#8d8d8d', marginTop: 8 }}>Gli utenti di un cliente si assegnano in Keycloak: gruppo = slug del cliente, ruolo <span className="mono">client_viewer</span> (sola lettura). Ruoli MSSP: <span className="mono">mssp_admin</span>, <span className="mono">mssp_analyst</span>.</p>
        </div>)}
      <Modal open={!!tf} size="md" modalHeading={tEdit ? 'Modifica cliente' : 'Nuovo cliente'} primaryButtonText="Salva" secondaryButtonText="Annulla" onRequestClose={() => setTf(null)} onRequestSubmit={saveTenant}>
        {tf && (<>
          <TextInput id="t-slug" labelText="Slug (minuscolo, immutabile)" placeholder="es. acme" value={tf.slug} readOnly={tEdit} onChange={(e: any) => setTf({ ...tf, slug: e.target.value.toLowerCase() })} />
          <TextInput id="t-name" labelText="Nome" value={tf.name} onChange={(e: any) => setTf({ ...tf, name: e.target.value })} />
          <Select id="t-sec" labelText="Settore NIS2" value={tf.nis2_sector || ''} onChange={(e: any) => setTf({ ...tf, nis2_sector: e.target.value })}><SelectItem value="" text="—" />{SECTORS.map((x) => <SelectItem key={x} value={x} text={x} />)}</Select>
          <TextInput id="t-cc" labelText="Paese (2 lettere)" value={tf.country_code || ''} onChange={(e: any) => setTf({ ...tf, country_code: e.target.value.toUpperCase().slice(0, 2) })} />
          <Select id="t-dora" labelText="DORA applicabile" value={tf.dora} onChange={(e: any) => setTf({ ...tf, dora: e.target.value })}><SelectItem value="false" text="No" /><SelectItem value="true" text="Sì" /></Select>
          <Select id="t-act" labelText="Stato" value={tf.active} onChange={(e: any) => setTf({ ...tf, active: e.target.value })}><SelectItem value="true" text="Attivo" /><SelectItem value="false" text="Disattivato" /></Select>
        </>)}
      </Modal>

      <SlaSettings />
      {can('analyst') && <ApiKeys />}
      {can('analyst') && <Collectors />}
      <ExternalApis />

      <div className="grid2 three" style={{ gridTemplateColumns: '1fr 1fr' }}>
        <div className="panel">
          <h4>Server SMTP <Tag size="sm" type="outline">globale</Tag> {smtpInfo && <Tag size="sm" type={smtpInfo.source === 'ui' ? 'green' : 'gray'}>{smtpInfo.source === 'ui' ? 'configurato da UI' : 'valori da .env'}</Tag>}</h4>
          <TextInput id="smtp-host" labelText="Host" placeholder="smtp.azienda.it" value={smtp.host} onChange={set('host')} />
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr', gap: 12, marginTop: 12 }}>
            <TextInput id="smtp-port" labelText="Porta" value={smtp.port} onChange={set('port')} />
            <Select id="smtp-sec" labelText="Sicurezza" value={smtp.security} onChange={set('security')}>
              <SelectItem value="starttls" text="STARTTLS (587)" /><SelectItem value="ssl" text="SSL/TLS implicito (465)" /><SelectItem value="none" text="Nessuna (solo test/rete fidata)" />
            </Select>
          </div>
          <TextInput id="smtp-user" labelText="Utente" value={smtp.username} onChange={set('username')} autoComplete="off" />
          <PasswordInput id="smtp-pass" labelText="Password" value={smtp.password} onChange={set('password')} autoComplete="new-password"
            placeholder={smtpInfo?.password_set ? '•••••••• (impostata: lascia vuoto per mantenerla)' : 'non impostata'} />
          <TextInput id="smtp-from" labelText="Mittente (From)" placeholder="threat-intel@azienda.it" value={smtp.from_addr} onChange={set('from_addr')} />
          <div style={{ display: 'flex', gap: 8, marginTop: 16 }}>
            <Button onClick={saveSmtp}>Salva SMTP</Button>
            {smtpInfo?.password_set && <Button kind="ghost" onClick={clearPassword}>Rimuovi password</Button>}
          </div>
          <h4 style={{ marginTop: 24 }}>Prova invio</h4>
          <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end' }}>
            <TextInput id="smtp-test" labelText="Destinatario" placeholder="tu@azienda.it" value={testTo} onChange={(e: any) => setTestTo(e.target.value)} />
            <Button kind="secondary" onClick={test} disabled={!testTo}>Invia test</Button>
          </div>
          <p style={{ fontSize: 12, color: '#8d8d8d', marginTop: 12 }}>Il test usa i valori salvati (salva prima di provare). Il salvataggio sostituisce i valori di default letti da <span className="mono">.env</span>.</p>
        </div>

        <div className="panel">
          <h4>Notifiche email <Tag size="sm" type="outline">{isAll ? 'globali' : `cliente: ${tenantName}`}</Tag> {nf && <Tag size="sm" type={nf.tenant_override || nf.source === 'ui' ? 'green' : 'gray'}>{nf.tenant_override ? 'sovrascrittura cliente' : nf.source === 'ui' ? 'configurato da UI' : 'valori da .env'}</Tag>}</h4>
          {!isAll && <p style={{ fontSize: 12, color: '#8d8d8d', margin: '4px 0 8px' }}>Le modifiche valgono solo per questo cliente (sovrascrivono le impostazioni globali). Per modificare quelle globali scegli «Tutti i clienti».</p>}
          {nf && (<>
            <TextInput id="n-min" labelText="Soglia minima di score (0-100)" helperText="Sotto soglia nessuna mail (tranne KEV su asset esposti a Internet)" value={nf.min_score} onChange={setN('min_score')} />
            <TextInput id="n-extra" labelText="Destinatari aggiuntivi (separati da virgola)" placeholder="secops@azienda.it, soc@azienda.it" value={nf.extra_recipients} onChange={setN('extra_recipients')} />
            <TextInput id="n-win" labelText="Finestra digest (secondi)" helperText="Gli alert dello stesso asset vengono raggruppati in una sola mail" value={nf.digest_window} onChange={setN('digest_window')} />
            <TextInput id="n-urg" labelText="Finestra digest urgenti (secondi)" helperText="KEV + asset esposto a Internet" value={nf.digest_urgent_window} onChange={setN('digest_urgent_window')} />
            <TextInput id="n-top" labelText="Alert con dettaglio completo nel digest" value={nf.digest_detail_top} onChange={setN('digest_detail_top')} />
            <Button style={{ marginTop: 16 }} onClick={saveNotify}>Salva notifiche</Button>
          </>)}
          <h4 style={{ marginTop: 28 }}>Utenti e ruoli</h4>
          <Button href={`${keycloakUrl}/admin/master/console/#/${realm}/users`} target="_blank" kind="tertiary">Gestione utenti (Keycloak)</Button>
        </div>
      </div>

      <div className="panel"><h4>Log notifiche email</h4>
        <SimpleTable rows={log} empty="Nessuna notifica ancora inviata" cols={[
          { key: 'created_at', label: 'Creata', render: (r: any) => fmt(r.created_at) },
          { key: 'status', label: 'Stato', render: (r: any) => <NotifPill s={r.status} title={r.last_error || ''} /> },
          { key: 'severity', label: 'Severità max', render: (r: any) => <SevTag s={r.severity} /> },
          { key: 'alerts', label: 'Alert nella mail' },
          { key: 'subject', label: 'Oggetto', render: (r: any) => <span className="wrap">{r.subject || '—'}</span> },
          { key: 'recipients', label: 'Destinatari', render: (r: any) => <span className="wrap" style={{ fontSize: 12 }}>{(r.recipients || []).join(', ') || '—'}</span> },
          { key: 'attempts', label: 'Tentativi' }, { key: 'last_error', label: 'Errore', render: (r: any) => <span className="wrap" style={{ fontSize: 12 }}>{r.last_error || ''}</span> },
        ]} />
      </div>
    </>
  );
}
