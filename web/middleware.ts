import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';

/** Header di sicurezza applicati a runtime (gli URL di Keycloak e API arrivano dall'ambiente, non dal build). */
export function middleware(_req: NextRequest) {
  const kc = process.env.KEYCLOAK_PUBLIC_URL || '';
  const api = process.env.API_PUBLIC_URL || '';
  const csp = [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self' data:",
    `connect-src 'self' ${api} ${kc}`.trim(),
    `frame-src ${kc || "'none'"}`,
    "frame-ancestors 'none'",
    "base-uri 'self'",
    `form-action 'self' ${kc}`.trim(),
    "object-src 'none'",
  ].join('; ');
  const res = NextResponse.next();
  res.headers.set('Content-Security-Policy', csp);
  res.headers.set('X-Frame-Options', 'DENY');
  res.headers.set('X-Content-Type-Options', 'nosniff');
  res.headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  return res;
}

export const config = { matcher: ['/((?!_next/static|_next/image|icon.svg).*)'] };
