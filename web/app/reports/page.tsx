'use client';
import { useCallback, useEffect, useState } from 'react';
import { Button, InlineNotification, Modal, Select, SelectItem, Tab, TabList, TabPanel, TabPanels, Tabs, Tag, TextInput } from '@carbon/react';
import { api, download } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { useTenant } from '@/lib/tenant';
import { RunPill, SEV_LEVELS, SimpleTable, VendorSelect, fmt, sevLabel } from '@/components/ui';

const DAYS = ['Lunedi', 'Martedi', 'Mercoledi', 'Giovedi', 'Venerdi', 'Sabato', 'Domenica'];
const list = (s: string) => s.split(',').map((x) => x.trim()).filter(Boolean);
const EMPTY = { category: 'stato_alert', name: '', frequency: 'weekly', weekday: 0, day_of_month: 1, hour: 8, minute: 0, recipients: '', min_severity: 'LOW', vendor: '', only_kev: 'false', enabled: 'true' };

export default function Reports() {
  const { can } = useAuth();
  const { isAll, name: tenantName } = useTenant();
  const [cats, setCats] = useState<any[]>([]);
  useEffect(() => { api('/api/reports/categories').then(setCats).catch(() => {}); }, []);
  const catLabel = (id: string) => cats.find((c) => c.id === id)?.label || id;
  const isMonthly = (id: string) => !!cats.find((c) => c.id === id)?.monthly;
  const [runs, setRuns] = useState<any[]>([]); const [scheds, setScheds] = useState<any[]>([]);
  const [msg, setMsg] = useState<any>(null);
  const [view, setView] = useState<any>(null);
  const [form, setForm] = useState<any>(null); const [editId, setEditId] = useState<number | null>(null);
  const [gen, setGen] = useState<any>(null);

  const load = useCallback(async () => {
    try { setRuns(await api('/api/reports/runs')); setScheds(await api('/api/reports/schedules')); } catch (e: any) { setMsg({ kind: 'error', title: 'Errore', subtitle: e.message }); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const open = async (r: any) => setView(await api('/api/reports/runs/' + r.id));
  const doGenerate = async () => {
    try {
      const r = await api('/api/reports/generate', { method: 'POST', body: { name: gen.name || catLabel(gen.category), category: gen.category, month: gen.month || undefined, min_severity: gen.min_severity, vendors: gen.vendor ? [gen.vendor] : [], only_kev: gen.only_kev === 'true', send_to: list(gen.send_to) } });
      setGen(null); await load(); setView(await api('/api/reports/runs/' + r.run_id));
    } catch (e: any) { setMsg({ kind: 'error', title: 'Generazione non riuscita', subtitle: e.message }); }
  };
  const payload = () => ({ name: form.name, category: form.category, frequency: form.frequency, weekday: Number(form.weekday), day_of_month: Number(form.day_of_month), hour: Number(form.hour), minute: Number(form.minute),
    recipients: list(form.recipients), min_severity: form.min_severity, vendors: list(form.vendor), only_kev: form.only_kev === 'true', enabled: form.enabled === 'true' });
  const saveSched = async () => {
    try { await api(editId ? `/api/reports/schedules/${editId}` : '/api/reports/schedules', { method: editId ? 'PUT' : 'POST', body: payload() }); setForm(null); load(); }
    catch (e: any) { setMsg({ kind: 'error', title: 'Salvataggio non riuscito', subtitle: e.message }); }
  };
  const edit = (s: any) => { setEditId(s.id); setForm({ ...s, recipients: s.recipients.join(', '), vendor: s.vendors.join(', '), only_kev: String(s.only_kev), enabled: String(s.enabled) }); };
  const del = async (s: any) => { if (confirm(`Eliminare la pianificazione "${s.name}"?`)) { await api('/api/reports/schedules/' + s.id, { method: 'DELETE' }); load(); } };
  const runNow = async (s: any) => {
    try { const r = await api(`/api/reports/schedules/${s.id}/run`, { method: 'POST' }); await load(); setView(await api('/api/reports/runs/' + r.run_id)); }
    catch (e: any) { setMsg({ kind: 'error', title: 'Esecuzione non riuscita', subtitle: e.message }); }
  };
  const when = (s: any) => s.frequency === 'daily' ? 'ogni giorno' : s.frequency === 'weekly' ? `ogni ${DAYS[s.weekday].toLowerCase()}` : `il giorno ${s.day_of_month} di ogni mese`;
  const f = (k: string) => (e: any) => setForm({ ...form, [k]: e.target.value });
  const g = (k: string) => (e: any) => setGen({ ...gen, [k]: e.target.value });

  return (
    <>
      <h1 className="page-title">Report</h1>
      <div className="page-sub">Report automatici via email (testo + CSV allegato) e generazione on-demand. Lo storico resta consultabile qui.</div>
      {msg && <InlineNotification kind={msg.kind} title={msg.title} subtitle={msg.subtitle} onCloseButtonClick={() => setMsg(null)} />}
      {isAll && <div className="note-banner">Stai guardando <b>tutti i clienti</b>: lo storico mostra i report di ogni cliente. Per generare un report o creare una pianificazione seleziona un cliente dal menu in alto.</div>}
      <Tabs>
        <TabList aria-label="Report"><Tab>Report generati</Tab><Tab>Pianificazioni</Tab></TabList>
        <TabPanels>
          <TabPanel>
            <div className="toolbar"><Button disabled={isAll} onClick={() => setGen({ category: 'cve_gestite', month: '', name: '', min_severity: 'LOW', vendor: '', only_kev: 'false', send_to: '' })}>Genera report ora</Button></div>
            <SimpleTable rows={runs} onRow={open} empty="Nessun report ancora generato" cols={[
              { key: 'id', label: '#' }, { key: 'created_at', label: 'Data', render: (r: any) => fmt(r.created_at) }, { key: 'category', label: 'Categoria', render: (r: any) => <span className="wrap">{catLabel(r.category)}</span> },
              { key: 'trigger', label: 'Origine', render: (r: any) => (r.trigger === 'schedule' ? 'automatico' : `manuale (${r.created_by})`) },
              { key: 'counts', label: 'Alert', render: (r: any) => <>{r.counts.total} {r.counts.CRITICAL > 0 && <span className="pill" style={{ ['--c' as any]: '#fa4d56' }}>{r.counts.CRITICAL} CRITICHE</span>}</> },
              { key: 'status', label: 'Stato', render: (r: any) => <RunPill s={r.status} title={r.error || ''} /> },
              { key: 'x', label: '', render: (r: any) => <Button size="sm" kind="ghost" onClick={(e: any) => { e.stopPropagation(); download(`/api/reports/runs/${r.id}/csv`, `report_${r.id}.csv`); }}>CSV</Button> },
            ]} />
          </TabPanel>
          <TabPanel>
            {can('admin') && <div className="toolbar"><Button disabled={isAll} onClick={() => { setEditId(null); setForm({ ...EMPTY }); }}>Nuova pianificazione</Button></div>}
            <SimpleTable rows={scheds} empty="Nessuna pianificazione: creane una per ricevere i report in automatico." cols={[
              { key: 'category', label: 'Categoria', render: (s: any) => <span className="wrap">{catLabel(s.category)}</span> },
              { key: 'when', label: 'Quando', render: (s: any) => `${when(s)} alle ${String(s.hour).padStart(2, '0')}:${String(s.minute).padStart(2, '0')}` },
              { key: 'f', label: 'Filtri', render: (s: any) => <span style={{ fontSize: 12 }}>&gt;= {s.min_severity}{s.only_kev ? ' · solo KEV' : ''}{s.vendors.length ? ' · ' + s.vendors.join(', ') : ''}</span> },
              { key: 'recipients', label: 'Destinatari', render: (s: any) => <span style={{ fontSize: 12 }}>{s.recipients.join(', ') || '—'}</span> },
              { key: 'next_run', label: 'Prossimo invio', render: (s: any) => (s.enabled ? fmt(s.next_run) : <Tag size="sm">disattivata</Tag>) },
              { key: 'a', label: '', render: (s: any) => (
                <div style={{ display: 'flex', gap: 4 }}>
                  <Button size="sm" kind="ghost" onClick={() => runNow(s)}>Esegui ora</Button>
                  {can('admin') && <><Button size="sm" kind="ghost" onClick={() => edit(s)}>Modifica</Button><Button size="sm" kind="danger--ghost" onClick={() => del(s)}>Elimina</Button></>}
                </div>) },
            ]} />
          </TabPanel>
        </TabPanels>
      </Tabs>

      <Modal open={!!view} passiveModal size="lg" modalHeading={view?.subject || ''} onRequestClose={() => setView(null)}>
        {view && (<>
          {view.status === 'failed' && <InlineNotification kind="error" title="Invio email fallito" subtitle={view.error} hideCloseButton />}
          {view.recipients?.length > 0 && <p style={{ fontSize: 12, color: '#a8a8a8' }}>Destinatari: {view.recipients.join(', ')}</p>}
          <pre className="desc mono" style={{ background: '#262626', padding: 12, maxHeight: 480, overflow: 'auto' }}>{view.body}</pre>
          <Button size="sm" kind="tertiary" onClick={() => download(`/api/reports/runs/${view.id}/csv`, `report_${view.id}.csv`)}>Scarica CSV completo</Button>
        </>)}
      </Modal>

      <Modal open={!!gen} size="md" modalHeading="Genera report" primaryButtonText="Genera" secondaryButtonText="Annulla" onRequestClose={() => setGen(null)} onRequestSubmit={doGenerate}>
        {gen && (<>
          <div className="note-banner">Cliente: <b>{tenantName}</b></div>
          <Select id="g-cat" labelText="Categoria di report" value={gen.category} onChange={g('category')}>
            {cats.map((c) => <SelectItem key={c.id} value={c.id} text={c.label} />)}</Select>
          {isMonthly(gen.category) && <TextInput id="g-month" labelText="Mese (AAAA-MM, vuoto = mese in corso)" placeholder="es. 2026-11" value={gen.month} onChange={g('month')} />}
          <TextInput id="g-name" labelText="Nome" placeholder={catLabel(gen.category)} value={gen.name} onChange={g('name')} />
          {gen.category === 'stato_alert' && <>
          <Select id="g-sev" labelText="Severità minima" value={gen.min_severity} onChange={g('min_severity')}>
            {SEV_LEVELS.map((x) => <SelectItem key={x} value={x} text={sevLabel(x)} />)}</Select>
          <div><VendorSelect id="g-vendor" path="/api/alerts/facets/vendors" value={gen.vendor} onChange={(v) => setGen({ ...gen, vendor: v })} /></div>
          <Select id="g-kev" labelText="Solo CISA KEV" value={gen.only_kev} onChange={g('only_kev')}><SelectItem value="false" text="No" /><SelectItem value="true" text="Sì" /></Select></>}
          <TextInput id="g-to" labelText="Invia anche via email a (opzionale, separati da virgola)" value={gen.send_to} onChange={g('send_to')} />
        </>)}
      </Modal>

      <Modal open={!!form} size="md" modalHeading={editId ? 'Modifica pianificazione' : 'Nuova pianificazione'} primaryButtonText="Salva" secondaryButtonText="Annulla" onRequestClose={() => setForm(null)} onRequestSubmit={saveSched}>
        {form && (<>
          <div className="note-banner">Cliente: <b>{tenantName}</b></div>
          <Select id="s-cat" labelText="Categoria di report" value={form.category} onChange={f('category')}>
            {cats.map((c) => <SelectItem key={c.id} value={c.id} text={c.label} />)}</Select>
          {isMonthly(form.category) && <p style={{ fontSize: 12, color: '#a8a8a8', marginBottom: 8 }}>Le pianificazioni di questa categoria riportano il mese appena concluso.</p>}
          <TextInput id="s-name" labelText="Nome" value={form.name} onChange={f('name')} />
          <Select id="s-freq" labelText="Frequenza" value={form.frequency} onChange={f('frequency')}>
            <SelectItem value="daily" text="Giornaliera" /><SelectItem value="weekly" text="Settimanale" /><SelectItem value="monthly" text="Mensile" /></Select>
          {form.frequency === 'weekly' && <Select id="s-wd" labelText="Giorno della settimana" value={String(form.weekday)} onChange={f('weekday')}>{DAYS.map((d, i) => <SelectItem key={d} value={String(i)} text={d} />)}</Select>}
          {form.frequency === 'monthly' && <TextInput id="s-dom" labelText="Giorno del mese (1-28)" value={form.day_of_month} onChange={f('day_of_month')} />}
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12, marginTop: 12 }}>
            <TextInput id="s-h" labelText="Ora (0-23)" value={form.hour} onChange={f('hour')} /><TextInput id="s-m" labelText="Minuti" value={form.minute} onChange={f('minute')} /></div>
          <TextInput id="s-rec" labelText="Destinatari (separati da virgola)" value={form.recipients} onChange={f('recipients')} />
          <Select id="s-sev" labelText="Severità minima" value={form.min_severity} onChange={f('min_severity')}>{SEV_LEVELS.map((x) => <SelectItem key={x} value={x} text={sevLabel(x)} />)}</Select>
          <TextInput id="s-ven" labelText="Vendor (opzionale, separati da virgola)" helperText="Come appaiono nel filtro vendor degli alert, es. paloaltonetworks, openssl" value={form.vendor} onChange={f('vendor')} />
          <Select id="s-kev" labelText="Solo CISA KEV" value={form.only_kev} onChange={f('only_kev')}><SelectItem value="false" text="No" /><SelectItem value="true" text="Si" /></Select>
          <Select id="s-en" labelText="Stato" value={form.enabled} onChange={f('enabled')}><SelectItem value="true" text="Attiva" /><SelectItem value="false" text="Disattivata" /></Select>
        </>)}
      </Modal>
    </>
  );
}
