'use client';
import { useCallback, useEffect, useState } from 'react';
import { Button, InlineNotification, Modal, Select, SelectItem, TextInput } from '@carbon/react';
import { api, apiBase } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { useTenant } from '@/lib/tenant';
import { SimpleTable, fmt } from './ui';

/** Chiavi API (solo hash SHA-256 nel database) per il server MCP, e stato dell'arricchimento AI. */
export default function ApiKeys() {
  const { can, mssp } = useAuth();
  const { tenants } = useTenant();
  const [keys, setKeys] = useState<any[]>([]); const [ai, setAi] = useState<any>(null); const [msg, setMsg] = useState<any>(null);
  const [form, setForm] = useState<any>(null); const [secret, setSecret] = useState<any>(null);
  const load = useCallback(async () => {
    try { setKeys(await api('/api/keys')); setAi(await api('/api/ai/status')); } catch (e: any) { setMsg({ kind: 'error', title: 'Errore', subtitle: e.message }); }
  }, []);
  useEffect(() => { load(); }, [load]);
  const create = async () => {
    try { const r = await api('/api/keys', { method: 'POST', body: { name: form.name, tenant: form.tenant, role: form.role, expires_days: form.days ? Number(form.days) : null } }); setForm(null); setSecret(r); load(); }
    catch (e: any) { setMsg({ kind: 'error', title: 'Chiave non creata', subtitle: e.message }); }
  };
  const revoke = async (k: any) => { if (confirm(`Revocare la chiave «${k.name}» (${k.key_prefix}…)? Gli agenti che la usano perderanno l'accesso.`)) { await api(`/api/keys/${k.id}`, { method: 'DELETE' }); load(); } };
  const url = `${apiBase()}/mcp`;
  const status = (k: any) => (k.revoked_at ? ['revocata', '#8d8d8d'] : k.expires_at && new Date(k.expires_at) < new Date() ? ['scaduta', '#fa4d56'] : ['attiva', '#42be65']);
  return (
    <div className="grid2 three" style={{ gridTemplateColumns: '2fr 1fr', marginBottom: '1rem' }}>
      <div className="panel">
        <h4>Chiavi API e server MCP <Button size="sm" kind="tertiary" style={{ marginLeft: 'auto' }} onClick={() => setForm({ name: '', tenant: mssp ? 'all' : tenants[0]?.slug || '', role: 'viewer', days: '90' })}>Nuova chiave</Button></h4>
        {msg && <InlineNotification kind={msg.kind} title={msg.title} subtitle={msg.subtitle} onCloseButtonClick={() => setMsg(null)} />}
        <p style={{ fontSize: 12, color: '#a8a8a8', marginBottom: 8 }}>Endpoint MCP (Streamable HTTP): <span className="mono">{url}</span> · intestazione <span className="mono">Authorization: Bearer tic_…</span>. Strumenti in sola lettura:
          list_alerts, get_cve_details, get_client_posture, search_cves_by_vendor, get_patch_priorities, export_stix_bundle. Una chiave legata a un cliente vede solo i dati di quel cliente.</p>
        <SimpleTable rows={keys} empty="Nessuna chiave: creane una per collegare Claude, Copilot o altri agenti." cols={[
          { key: 'name', label: 'Nome' }, { key: 'key_prefix', label: 'Prefisso', render: (k: any) => <span className="mono">{k.key_prefix}…</span> },
          { key: 'tenant', label: 'Cliente', render: (k: any) => k.tenant || 'tutti i clienti' }, { key: 'role', label: 'Ruolo' },
          { key: 'st', label: 'Stato', render: (k: any) => { const [t, c] = status(k); return <span className="pill outline" style={{ ['--c' as any]: c }}>{t.toUpperCase()}</span>; } },
          { key: 'expires_at', label: 'Scade', render: (k: any) => (k.expires_at ? fmt(k.expires_at) : 'mai') },
          { key: 'last_used_at', label: 'Ultimo uso', render: (k: any) => (k.last_used_at ? `${fmt(k.last_used_at)} (${k.uses})` : 'mai') },
          { key: 'a', label: '', sticky: true, render: (k: any) => (!k.revoked_at && can('analyst') ? <Button size="sm" kind="danger--ghost" onClick={() => revoke(k)}>Revoca</Button> : null) },
        ]} />
      </div>
      <div className="panel">
        <h4>Arricchimento AI</h4>
        {ai && (<>
          <dl className="kv" style={{ gridTemplateColumns: '120px 1fr' }}>
            <dt>Provider</dt><dd>{ai.configured ? <>{ai.provider} · <span className="mono">{ai.model}</span></> : <span style={{ color: '#f1c21b' }}>non configurato</span>}</dd>
            <dt>Automatico</dt><dd>{ai.auto_enabled ? 'attivo (CVE critiche/KEV su clienti)' : 'spento'}</dd>
            <dt>Oggi</dt><dd>{ai.used_today} / {ai.max_per_day}</dd>
          </dl>
          <p style={{ fontSize: 12, color: '#a8a8a8' }}>{ai.data_policy}</p>
          {!ai.configured && <p style={{ fontSize: 12, color: '#8d8d8d' }}>Imposta <span className="mono">LLM_PROVIDER</span> (anthropic, openai, gemini, ollama) e <span className="mono">LLM_API_KEY</span> in <span className="mono">.env</span> e riavvia l'ingestion.</p>}
        </>)}
      </div>
      <Modal open={!!form} size="sm" modalHeading="Nuova chiave API" primaryButtonText="Crea" secondaryButtonText="Annulla" onRequestClose={() => setForm(null)} onRequestSubmit={create}>
        {form && (<>
          <TextInput id="k-name" labelText="Nome (es. Claude Desktop - SOC)" value={form.name} onChange={(e: any) => setForm({ ...form, name: e.target.value })} />
          <Select id="k-ten" labelText="Cliente" value={form.tenant} onChange={(e: any) => setForm({ ...form, tenant: e.target.value })}>
            {mssp && <SelectItem value="all" text="Tutti i clienti (solo mssp_admin)" />}{tenants.map((t) => <SelectItem key={t.slug} value={t.slug} text={t.name} />)}</Select>
          <Select id="k-role" labelText="Ruolo" value={form.role} onChange={(e: any) => setForm({ ...form, role: e.target.value })}><SelectItem value="viewer" text="viewer" /><SelectItem value="analyst" text="analyst" /></Select>
          <TextInput id="k-days" labelText="Scadenza (giorni, vuoto = mai)" value={form.days} onChange={(e: any) => setForm({ ...form, days: e.target.value })} />
        </>)}
      </Modal>
      <Modal open={!!secret} passiveModal size="sm" modalHeading="Copia la chiave ora" onRequestClose={() => setSecret(null)}>
        {secret && (<>
          <InlineNotification kind="warning" title="Non sarà più visibile" subtitle="Nel database resta solo l'hash SHA-256." hideCloseButton />
          <div className="code" style={{ wordBreak: 'break-all' }}>{secret.key}<button className="cds--btn cds--btn--ghost cds--btn--sm copy" onClick={() => navigator.clipboard?.writeText(secret.key)}>Copia</button></div>
          <p style={{ fontSize: 12, color: '#a8a8a8' }}>Esempio di configurazione client (formato generico <span className="mono">mcpServers</span>):</p>
          <div className="code">{JSON.stringify({ mcpServers: { 'threat-intel': { type: 'http', url, headers: { Authorization: `Bearer ${secret.key}` } } } }, null, 2)}</div>
        </>)}
      </Modal>
    </div>
  );
}
