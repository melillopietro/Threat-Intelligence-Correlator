'use client';
import { useCallback, useEffect, useState } from 'react';
import { Button, InlineNotification, Tag, TextInput } from '@carbon/react';
import { api } from '@/lib/api';
import { useTenant } from '@/lib/tenant';
import { SEV_COLOR, SEV_IT } from './ui';

const SEVS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const human = (h: number) => (h >= 168 && h % 24 === 0 ? `${h / 24} giorni` : h >= 48 && h % 24 === 0 ? `${h / 24} giorni (${h} h)` : `${h} h`);

/** Obiettivi SLA per categoria di severità: presa in carico e gestione, in ore dalla prima rilevazione. Globali o per il cliente selezionato. */
export default function SlaSettings() {
  const { isAll, name } = useTenant();
  const [d, setD] = useState<any>(null); const [vals, setVals] = useState<any>(null); const [msg, setMsg] = useState<any>(null);
  const load = useCallback(async () => { const r = await api('/api/settings/sla'); setD(r); setVals(Object.fromEntries(SEVS.map((s) => [s, { a: String(r.effective[s].ack_hours), r: String(r.effective[s].resolve_hours) }]))); }, []);
  useEffect(() => { load().catch((e) => setMsg({ kind: 'error', title: 'SLA non disponibili', subtitle: e.message })); }, [load]);
  if (!d || !vals) return null;
  const set = (s: string, k: 'a' | 'r', v: string) => setVals({ ...vals, [s]: { ...vals[s], [k]: v.replace(/\D/g, '') } });
  const save = async () => {
    try {
      const body = Object.fromEntries(SEVS.map((s) => [s, { ack_hours: Number(vals[s].a), resolve_hours: Number(vals[s].r) }]));
      await api('/api/settings/sla', { method: 'PUT', body }); await load(); setMsg({ kind: 'success', title: 'SLA salvati', subtitle: 'Le scadenze degli alert esistenti vengono ricalcolate dalla prima rilevazione.' });
    } catch (e: any) { setMsg({ kind: 'error', title: 'Salvataggio non riuscito', subtitle: e.message }); }
  };
  const reset = async () => { try { await api('/api/settings/sla', { method: 'DELETE' }); await load(); setMsg({ kind: 'success', title: isAll ? 'Valori predefiniti ripristinati' : 'Sovrascrittura del cliente rimossa' }); } catch (e: any) { setMsg({ kind: 'error', title: 'Errore', subtitle: e.message }); } };
  const bad = SEVS.some((s) => !Number(vals[s].a) || !Number(vals[s].r) || Number(vals[s].r) < Number(vals[s].a));
  return (
    <div className="panel" style={{ marginBottom: '1rem' }}>
      <h4>SLA per categoria di severità <Tag size="sm" type="outline">{isAll ? 'globali' : `cliente: ${name}`}</Tag> {d.customized && <Tag size="sm" type="green">personalizzati</Tag>}</h4>
      {msg && <InlineNotification kind={msg.kind} title={msg.title} subtitle={msg.subtitle} onCloseButtonClick={() => setMsg(null)} />}
      <p style={{ fontSize: 12, color: '#a8a8a8', marginBottom: 10 }}>Tempi massimi, in ore dalla <b>prima rilevazione</b>, per <b>prendere in carico</b> e per <b>gestire (risolvere)</b> un alert. Esempio: Critica presa in carico entro 24 h, gestita entro 72 h.
        {!isAll && ' Le modifiche valgono solo per questo cliente; per quelle globali scegli «Tutti i clienti».'}</p>
      <table style={{ borderCollapse: 'collapse', width: '100%', maxWidth: 860 }}>
        <thead><tr style={{ textAlign: 'left', fontSize: 11, color: '#a8a8a8', textTransform: 'uppercase', letterSpacing: .5 }}><th style={{ padding: 6 }}>Severità</th><th>Presa in carico entro (ore)</th><th>Gestione entro (ore)</th><th>Predefinito</th></tr></thead>
        <tbody>{SEVS.map((s) => (
          <tr key={s} style={{ borderTop: '1px solid #262626' }}>
            <td style={{ padding: 8 }}><span className="pill" style={{ ['--c' as any]: SEV_COLOR[s] }}>{SEV_IT[s].toUpperCase()}</span></td>
            <td style={{ paddingRight: 16 }}><TextInput id={`sla-a-${s}`} labelText="" hideLabel size="sm" value={vals[s].a} onChange={(e: any) => set(s, 'a', e.target.value)} helperText={vals[s].a ? human(Number(vals[s].a)) : ''} /></td>
            <td style={{ paddingRight: 16 }}><TextInput id={`sla-r-${s}`} labelText="" hideLabel size="sm" value={vals[s].r} onChange={(e: any) => set(s, 'r', e.target.value)} helperText={vals[s].r ? human(Number(vals[s].r)) : ''} invalid={!!vals[s].r && Number(vals[s].r) < Number(vals[s].a)} invalidText="Non può precedere la presa in carico" /></td>
            <td style={{ fontSize: 12, color: '#8d8d8d' }}>{d.defaults[s].ack_hours} h / {d.defaults[s].resolve_hours} h</td>
          </tr>))}</tbody>
      </table>
      <div style={{ display: 'flex', gap: 8, marginTop: 12 }}><Button onClick={save} disabled={bad}>Salva SLA</Button><Button kind="ghost" onClick={reset} disabled={!d.customized}>{isAll ? 'Ripristina predefiniti' : 'Rimuovi sovrascrittura'}</Button></div>
    </div>
  );
}
