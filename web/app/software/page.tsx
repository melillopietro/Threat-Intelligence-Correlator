'use client';
import Inventory from '@/components/Inventory';

export default function Software() {
  return <Inventory title="Software" subtitle="Catalogo software/versioni per asset. cpe_23 opzionale: se vuoto viene generato (match di livello 2)" path="/api/software" vendorFacets="/api/software/facets/vendors" idKey="software_id" fields={[
    { key: 'software_id', label: 'ID software', required: true },
    { key: 'asset_id', label: 'ID asset', required: true },
    { key: 'vendor', label: 'Vendor', required: true },
    { key: 'product', label: 'Prodotto', required: true },
    { key: 'version', label: 'Versione', required: true },
    { key: 'cpe_23', label: 'CPE 2.3', table: false },
    { key: 'cpe_source', label: 'Origine CPE' },
    { key: 'component_type', label: 'Tipo', type: 'select', options: ['application', 'library', 'firmware', 'os', 'database', 'container', 'other'] },
    { key: 'install_path', label: 'Path', table: false },
    { key: 'is_active', label: 'Stato', type: 'bool', boolLabels: ['Attivo', 'Inattivo'] },
  ]} />;
}
