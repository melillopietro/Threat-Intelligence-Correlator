'use client';
import { useMemo, useState } from 'react';

type N = { id: string; label: string; type: string; detail?: string };
type E = { from: string; to: string; label?: string };
const COLORS: Record<string, string> = { cve: '#fa4d56', branch: '#8d8d8d', product: '#78a9ff', weakness: '#d4bbff', exploitation: '#ff832b', actor: '#ee5396', group: '#ff7eb6', ttp: '#be95ff', source: '#42be65', fix: '#08bdba', note: '#c6c6c6' };
const LABEL: Record<string, string> = { cve: 'CVE', branch: 'Categoria', product: 'Prodotto', weakness: 'Debolezza', exploitation: 'Sfruttamento', actor: 'Attore', group: 'Gruppo ransomware', ttp: 'Tecnica ATT&CK', source: 'Fonte', fix: 'Remediation', note: 'Nota' };

/** Mappa concettuale interattiva (SVG radiale, nessuna libreria): clic su una categoria per aprire/chiudere i rami, passa il mouse sui nodi per il dettaglio. */
export default function MindMap({ nodes, edges, source }: { nodes: N[]; edges: E[]; source?: string }) {
  const [closed, setClosed] = useState<Record<string, boolean>>({});
  const [hover, setHover] = useState<N | null>(null);
  const W = 760, H = 460, cx = W / 2, cy = H / 2;

  const layout = useMemo(() => {
    const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
    const root = nodes.find((n) => n.type === 'cve') || nodes[0];
    const kids: Record<string, string[]> = {};
    edges.forEach((e) => { (kids[e.from] ||= []).push(e.to); });
    const depth: Record<string, number> = { [root.id]: 0 }; const parent: Record<string, string> = {};
    const q = [root.id];
    while (q.length) { const x = q.shift()!; (kids[x] || []).forEach((k) => { if (!(k in depth) && byId[k]) { depth[k] = depth[x] + 1; parent[k] = x; q.push(k); } }); }
    const lvl1 = (kids[root.id] || []).filter((k) => byId[k]);
    const pos: Record<string, { x: number; y: number; a: number }> = { [root.id]: { x: cx, y: cy, a: 0 } };
    lvl1.forEach((id, i) => { const a = (2 * Math.PI * i) / Math.max(lvl1.length, 1) - Math.PI / 2; pos[id] = { x: cx + 130 * Math.cos(a), y: cy + 130 * Math.sin(a) * 0.82, a }; });
    const place = (pid: string, d: number) => {
      const ch = (kids[pid] || []).filter((k) => byId[k] && parent[k] === pid); if (!ch.length) return;
      const base = pos[pid].a, spread = Math.min(Math.PI / 1.7, 0.5 * ch.length);
      ch.forEach((id, i) => { const a = base + (ch.length === 1 ? 0 : -spread / 2 + (spread * i) / (ch.length - 1)); pos[id] = { x: cx + (130 + 105 * d) * Math.cos(a), y: cy + (130 + 105 * d) * Math.sin(a) * 0.82, a }; place(id, d + 1); });
    };
    lvl1.forEach((id) => place(id, 1));
    const hidden = (id: string): boolean => { let p = parent[id]; while (p && p !== root.id) { if (closed[p]) return true; p = parent[p]; } return !!(parent[id] && parent[id] !== root.id && closed[parent[id]]); };
    return { byId, pos, root, parent, hidden };
  }, [nodes, edges, closed]);

  if (!nodes.length) return null;
  const { byId, pos, root, hidden } = layout;
  const vis = nodes.filter((n) => pos[n.id] && !hidden(n.id));
  const visIds = new Set(vis.map((n) => n.id));
  return (
    <div>
      <svg viewBox={`0 0 ${W} ${H}`} width="100%" style={{ background: '#0b0d10', border: '1px solid #393939', borderRadius: 4 }} role="img" aria-label="Mappa concettuale della CVE">
        {edges.filter((e) => visIds.has(e.from) && visIds.has(e.to)).map((e, i) => (
          <line key={i} x1={pos[e.from].x} y1={pos[e.from].y} x2={pos[e.to].x} y2={pos[e.to].y} stroke="#525252" strokeWidth="1.2" />))}
        {vis.map((n) => {
          const p = pos[n.id]; const r = n.id === root.id ? 30 : n.type === 'branch' ? 20 : 15; const isBranch = n.type === 'branch';
          return (
            <g key={n.id} transform={`translate(${p.x},${p.y})`} style={{ cursor: isBranch ? 'pointer' : 'default' }} onMouseEnter={() => setHover(n)} onMouseLeave={() => setHover(null)}
               onClick={() => isBranch && setClosed((c) => ({ ...c, [n.id]: !c[n.id] }))}>
              <circle r={r} fill={COLORS[n.type] || '#c6c6c6'} fillOpacity={isBranch ? 0.25 : 0.9} stroke={COLORS[n.type] || '#c6c6c6'} strokeWidth={isBranch ? 2 : 0}>
                <title>{`${n.label}${n.detail ? ' — ' + n.detail : ''}`}</title></circle>
              {isBranch && <text y={4} textAnchor="middle" fontSize="12" fill="#f4f4f4">{closed[n.id] ? '+' : '−'}</text>}
              <text y={r + 13} textAnchor="middle" fontSize={n.id === root.id ? 13 : 11} fill="#e0e0e0" fontWeight={n.id === root.id ? 600 : 400}>{n.label.length > 26 ? n.label.slice(0, 25) + '…' : n.label}</text>
            </g>);
        })}
      </svg>
      <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', fontSize: 11, color: '#a8a8a8', marginTop: 6 }}>
        {Object.entries(LABEL).filter(([t]) => nodes.some((n) => n.type === t)).map(([t, l]) => <span key={t}><i style={{ display: 'inline-block', width: 9, height: 9, borderRadius: '50%', background: COLORS[t], marginRight: 4 }} />{l}</span>)}
        <span style={{ marginLeft: 'auto' }}>{source === 'ai' ? 'Mappa generata dall\'AI (validata)' : 'Mappa costruita dai dati della piattaforma'}</span>
      </div>
      {hover && <div style={{ fontSize: 12, marginTop: 4, color: '#c6c6c6' }}><b>{hover.label}</b> · {LABEL[hover.type] || hover.type}{hover.detail ? ` — ${hover.detail}` : ''}</div>}
    </div>
  );
}
