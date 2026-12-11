'use client';
import { useCallback, useEffect, useState } from 'react';
import { Button, FileUploaderButton, InlineNotification, Modal, Search, Select, SelectItem, TextInput } from '@carbon/react';
import { api, download } from '@/lib/api';
import { useAuth } from '@/lib/auth';
import { useTenant } from '@/lib/tenant';
import { BoolPill, Pager, SimpleTable, VendorSelect } from './ui';

export type Field = { key: string; label: string; type?: 'text' | 'select' | 'bool'; options?: string[]; optLabels?: Record<string, string>; required?: boolean; table?: boolean; boolLabels?: [string, string]; boolColors?: [string, string] };
const LIMIT = 25;

export default function Inventory({ title, subtitle, path, idKey, fields, vendorFacets }: { vendorFacets?: string; title: string; subtitle: string; path: string; idKey: string; fields: Field[] }) {
  const { can: canRole } = useAuth();
  const { isAll, tenants } = useTenant();
  const can = (r: string) => canRole(r) && !isAll;        // su 'Tutti i clienti' l'inventario e' in sola lettura
  const [q, setQ] = useState(''); const [vendor, setVendor] = useState(''); const [off, setOff] = useState(0); const [data, setData] = useState<any>({ items: [], total: 0 });
  const [edit, setEdit] = useState<any>(null); const [isNew, setIsNew] = useState(false);
  const [msg, setMsg] = useState<any>(null);
  const load = useCallback(async () => {
    const p = new URLSearchParams({ limit: String(LIMIT), offset: String(off) }); if (q) p.set('q', q); if (vendor) p.set('vendor', vendor);
    try { setData(await api(`${path}?${p}`)); } catch (e: any) { setMsg({ kind: 'error', title: 'Errore', subtitle: e.message }); }
  }, [q, vendor, off, path]);
  useEffect(() => { load(); }, [load]);

  const save = async () => {
    try {
      const body: any = { ...edit };
      fields.filter((f) => f.type === 'bool').forEach((f) => (body[f.key] = body[f.key] === true || body[f.key] === 'true'));
      Object.keys(body).forEach((k) => body[k] === '' && delete body[k]);
      await api(isNew ? path : `${path}/${edit[idKey]}`, { method: isNew ? 'POST' : 'PUT', body });
      setEdit(null); load();
    } catch (e: any) { setMsg({ kind: 'error', title: 'Salvataggio non riuscito', subtitle: e.message }); }
  };
  const del = async (r: any) => {
    if (!confirm(`Eliminare ${r[idKey]}?`)) return;
    try { await api(`${path}/${r[idKey]}`, { method: 'DELETE' }); load(); } catch (e: any) { setMsg({ kind: 'error', title: 'Errore', subtitle: e.message }); }
  };
  const upload = async (e: any) => {
    const file = e.target.files?.[0]; if (!file) return;
    const form = new FormData(); form.append('file', file);
    try {
      const r = await api(`${path}/import`, { method: 'POST', form });
      setMsg({ kind: r.errors.length ? 'warning' : 'success', title: `Import: ${r.inserted} nuovi, ${r.updated} aggiornati, ${r.errors.length} errori`,
               subtitle: r.errors.slice(0, 5).map((x: any) => `riga ${x.line}: ${x.error}`).join(' | ') });
      load();
    } catch (er: any) { setMsg({ kind: 'error', title: 'Import fallito', subtitle: er.message }); }
  };

  const cols: any[] = fields.filter((f) => f.table !== false).map((f) => ({ key: f.key, label: f.label, render: (r: any) => f.type === 'bool'
    ? <BoolPill v={r[f.key]} yes={(f.boolLabels || ['Sì', 'No'])[0]} no={(f.boolLabels || ['Sì', 'No'])[1]} yesColor={(f.boolColors || [])[0]} noColor={(f.boolColors || [])[1]} />
    : String(f.optLabels?.[r[f.key]] ?? r[f.key] ?? '') }));
  if (isAll) cols.unshift({ key: 'tenant_id', label: 'Cliente', render: (r: any) => tenants.find((t) => t.slug === r.tenant_id)?.name || r.tenant_id });
  if (can('analyst')) cols.push({ key: '_a', label: '', sticky: true, render: (r: any) => (
    <div style={{ display: 'flex', gap: 4 }}>
      <Button size="sm" kind="ghost" onClick={() => { setIsNew(false); setEdit({ ...r }); }}>Modifica</Button>
      {can('admin') && <Button size="sm" kind="danger--ghost" onClick={() => del(r)}>Elimina</Button>}
    </div>) });

  return (
    <>
      <h1 className="page-title">{title}</h1>
      <div className="page-sub">{subtitle}</div>
      {isAll && canRole('analyst') && <div className="note-banner">Vista di tutti i clienti in sola lettura: per aggiungere, importare o modificare seleziona un cliente dal menu in alto.</div>}
      {msg && <InlineNotification kind={msg.kind} title={msg.title} subtitle={msg.subtitle} onCloseButtonClick={() => setMsg(null)} />}
      <div className="toolbar">
        <Search size="md" labelText="Cerca" placeholder="Cerca…" value={q} onChange={(e: any) => { setQ(e.target.value); setOff(0); }} />
        {vendorFacets && <VendorSelect path={vendorFacets} value={vendor} onChange={(v) => { setVendor(v); setOff(0); }} />}
        {can('analyst') && <Button size="md" onClick={() => { setIsNew(true); setEdit({}); }}>Nuovo</Button>}
        {can('analyst') && <FileUploaderButton labelText="Importa CSV" buttonKind="tertiary" size="md" accept={['.csv']} disableLabelChanges onChange={upload} />}
        <Button size="md" kind="ghost" onClick={() => download(`${path}/template.csv`, `${path.split('/').pop()}_template.csv`)}>Template CSV</Button>
      </div>
      <SimpleTable rows={data.items} cols={cols} />
      <Pager total={data.total} offset={off} limit={LIMIT} set={setOff} />

      <Modal open={!!edit} size="lg" modalHeading={isNew ? `Nuovo — ${title}` : `Modifica ${edit?.[idKey] ?? ''}`} primaryButtonText="Salva" secondaryButtonText="Annulla"
             onRequestClose={() => setEdit(null)} onRequestSubmit={save}>
        {edit && <div className="form-grid">{fields.map((f) => f.type === 'select' || f.type === 'bool' ? (
          <Select key={f.key} id={f.key} labelText={f.label} value={String(edit[f.key] ?? '')} onChange={(e: any) => setEdit({ ...edit, [f.key]: e.target.value })}>
            <SelectItem value="" text="—" />
            {(f.type === 'bool' ? [['true', f.boolLabels?.[0] || 'Sì'], ['false', f.boolLabels?.[1] || 'No']] : f.options!.map((o) => [o, f.optLabels?.[o] || o])).map(([v, t]) => <SelectItem key={v} value={v} text={t} />)}
          </Select>
        ) : (
          <TextInput key={f.key} id={f.key} labelText={f.label + (f.required ? ' *' : '')} value={edit[f.key] ?? ''} readOnly={!isNew && f.key === idKey}
                     onChange={(e: any) => setEdit({ ...edit, [f.key]: e.target.value })} />
        ))}</div>}
      </Modal>
    </>
  );
}
