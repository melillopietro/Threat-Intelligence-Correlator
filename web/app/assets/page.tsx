'use client';
import Inventory from '@/components/Inventory';

export default function Assets() {
  return <Inventory title="Asset" subtitle="Inventario e contesto di esposizione (zona di rete, criticità, Internet)" path="/api/assets" idKey="asset_id" fields={[
    { key: 'asset_id', label: 'ID asset', required: true },
    { key: 'hostname', label: 'Hostname', required: true },
    { key: 'ip_address', label: 'IP' },
    { key: 'asset_type', label: 'Tipo', required: true, optLabels: { server: 'Server', firewall: 'Firewall', database: 'Database', workstation: 'Workstation', network: 'Rete', application: 'Applicazione' } },
    { key: 'environment', label: 'Ambiente', type: 'select', options: ['production', 'staging', 'development', 'dr'], optLabels: { production: 'Produzione', staging: 'Staging', development: 'Sviluppo', dr: 'Disaster recovery' } },
    { key: 'network_zone', label: 'Zona', type: 'select', options: ['DMZ', 'INTERNAL', 'CLOUD_PUBLIC', 'CLOUD_PRIVATE', 'OT_ICS', 'MANAGEMENT'] },
    { key: 'internet_exposed', label: 'Esposizione', type: 'bool', boolLabels: ['Internet', 'Interno'], boolColors: ['#fa4d56', '#8d8d8d'] },
    { key: 'business_criticality', label: 'Criticità', type: 'select', options: ['critical', 'high', 'medium', 'low'], optLabels: { critical: 'Critica', high: 'Alta', medium: 'Media', low: 'Bassa' } },
    { key: 'data_classification', label: 'Classificazione dati', type: 'select', options: ['public', 'internal', 'confidential', 'restricted'], optLabels: { public: 'Pubblico', internal: 'Interno', confidential: 'Riservato', restricted: 'Ristretto' }, table: false },
    { key: 'owner_team', label: 'Team' },
    { key: 'asset_owner', label: 'Asset owner' },
    { key: 'owner_email', label: 'Email owner', table: false },
    { key: 'os_name', label: 'OS', table: false }, { key: 'os_version', label: 'Versione OS', table: false }, { key: 'notes', label: 'Note', table: false },
  ]} />;
}
