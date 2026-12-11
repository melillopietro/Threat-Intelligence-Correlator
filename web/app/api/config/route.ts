// Configurazione runtime (da env del container, nessun segreto): letta dal browser prima del login.
export const dynamic = 'force-dynamic';
export function GET() {
  return Response.json({
    keycloakUrl: process.env.KEYCLOAK_PUBLIC_URL,
    realm: process.env.KEYCLOAK_REALM,
    clientId: process.env.KEYCLOAK_CLIENT_ID,
    apiUrl: process.env.API_PUBLIC_URL,
  });
}
