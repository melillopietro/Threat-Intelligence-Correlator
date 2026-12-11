import './globals.scss';
import type { Metadata } from 'next';
import Shell from '@/components/Shell';

export const metadata: Metadata = { title: 'Threat Intel Correlator' };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="it" className="cds--g100" data-carbon-theme="g100">
      <body><Shell>{children}</Shell></body>
    </html>
  );
}
