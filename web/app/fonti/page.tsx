'use client';
import { useEffect, useState } from 'react';
import { InlineNotification } from '@carbon/react';
import { api } from '@/lib/api';
import { SimpleTable } from '@/components/ui';

const STATUS: Record<string, [string, string]> = { verified: ['Verificata', '#42be65'], unverified: ['Non verificata', '#f1c21b'], restricted: ['Restrittiva', '#fa4d56'] };

export default function Fonti() {
  const [rows, setRows] = useState<any[]>([]); const [err, setErr] = useState('');
  useEffect(() => { api('/api/sources').then(setRows).catch((e) => setErr(e.message)); }, []);
  return (
    <>
      <h1>Fonti e licenze</h1>
      <p className="sub">Origine dei dati mostrati nella piattaforma, attribuzioni richieste e stato della verifica dei termini d&apos;uso.</p>
      {err && <InlineNotification kind="error" title="Errore" subtitle={err} hideCloseButton />}
      <InlineNotification kind="info" lowContrast hideCloseButton title="Non è un parere legale"
        subtitle="Lo stato 'verificata' indica che i termini sono stati letti dal sito ufficiale; 'non verificata' e 'restrittiva' richiedono una conferma prima dell'uso commerciale (vedi docs/LICENSES.md)." />
      <SimpleTable rows={rows} empty="Nessuna fonte" cols={[
        { key: 'label', label: 'Fonte', render: (r: any) => <span className="wrap" style={{ minWidth: 220, display: 'inline-block' }}><b>{r.label}</b>{!r.enabled && <span style={{ color: '#8d8d8d' }}> (disattivata)</span>}</span> },
        { key: 'status', label: 'Licenza', render: (r: any) => { const [t, c] = STATUS[r.status] || ['—', '#8d8d8d']; return <span className="pill outline" style={{ ['--c' as any]: c }}>{t.toUpperCase()}</span>; } },
        { key: 'attribution', label: 'Attribuzione', render: (r: any) => <span className="wrap" style={{ fontSize: 12, display: 'inline-block', maxWidth: 300, whiteSpace: 'normal' }}>{r.attribution}</span> },
        { key: 'note', label: 'Note sui termini', render: (r: any) => <span className="wrap" style={{ fontSize: 12, display: 'inline-block', maxWidth: 420, whiteSpace: 'normal', color: '#c6c6c6' }}>{r.note}</span> },
        { key: 'terms', label: 'Termini', render: (r: any) => <a href={r.terms} target="_blank" rel="noreferrer noopener">pagina ufficiale</a> },
      ]} />
      <p style={{ fontSize: 12, color: '#8d8d8d', marginTop: 12 }}>Termini letti il {rows[0]?.checked || '—'}.</p>
    </>
  );
}
