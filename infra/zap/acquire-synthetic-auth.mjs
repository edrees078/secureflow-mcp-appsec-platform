/**
 * Acquires ephemeral synthetic BFF session cookie (`sf_sid`) and MCP Bearer access
 * token (`mcp:tools:read`) inside the isolated `secureflow-zap-test_zap-internal` network.
 * Writes credentials ONLY to `AUTH_OUT_PATH` and never prints tokens or passwords.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';

function requireEnv(name) {
  const val = process.env[name]?.trim();
  if (!val) {
    throw new Error(`Missing required env var ${name}`);
  }
  return val;
}

function updateCookieJar(jar, res) {
  const setCookies = typeof res.headers.getSetCookie === 'function'
    ? res.headers.getSetCookie()
    : [res.headers.get('set-cookie')].filter(Boolean);
  for (const rawPair of setCookies) {
    const kv = rawPair.split(';')[0] ?? '';
    const eqIdx = kv.indexOf('=');
    if (eqIdx <= 0) continue;
    const name = kv.slice(0, eqIdx).trim();
    const value = kv.slice(eqIdx + 1).trim();
    const lowerRaw = rawPair.toLowerCase();
    if (!value || lowerRaw.includes('max-age=0') || lowerRaw.includes('expires=thu, 01 jan 1970')) {
      jar.delete(name);
    } else {
      jar.set(name, value);
    }
  }
}

function serializeCookieJar(jar) {
  return Array.from(jar.entries()).map(([k, v]) => `${k}=${v}`).join('; ');
}

async function submitKeycloakLoginForm(authUrl, username, password) {
  const kcJar = new Map();
  const pageRes = await fetch(authUrl, { redirect: 'manual' });
  updateCookieJar(kcJar, pageRes);
  const html = await pageRes.text();
  const match = html.match(/action="([^"]+)"/);
  if (!match) {
    throw new Error(`Keycloak login form not found (HTTP ${pageRes.status})`);
  }
  const actionUrl = match[1].replace(/&amp;/g, '&');
  const formRes = await fetch(actionUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Cookie: serializeCookieJar(kcJar),
    },
    body: new URLSearchParams({ username, password }).toString(),
    redirect: 'manual',
  });
  const location = formRes.headers.get('location');
  if (!location) {
    throw new Error(`Keycloak login did not redirect (HTTP ${formRes.status})`);
  }
  return new URL(location);
}

async function acquireBffSession(apiBaseUrl, username, password) {
  const apiJar = new Map();
  const loginRes = await fetch(`${apiBaseUrl}/api/v1/auth/login`, { redirect: 'manual' });
  updateCookieJar(apiJar, loginRes);
  const kcAuthUrl = loginRes.headers.get('location');
  if (!kcAuthUrl) {
    throw new Error(`BFF /login did not redirect to Keycloak (HTTP ${loginRes.status})`);
  }

  const callbackLoc = await submitKeycloakLoginForm(kcAuthUrl, username, password);
  const cbRes = await fetch(callbackLoc.toString(), {
    headers: { Cookie: serializeCookieJar(apiJar) },
    redirect: 'manual',
  });
  updateCookieJar(apiJar, cbRes);

  const sid = apiJar.get('sf_session') ?? apiJar.get('__Host-sf_session');
  if (!sid) {
    throw new Error(`BFF callback did not issue session cookie (HTTP ${cbRes.status})`);
  }
  const cookieHeader = Array.from(apiJar.entries())
    .filter(([k]) => k === 'sf_session' || k === '__Host-sf_session')
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');
  return { cookieHeader };
}

async function acquireMcpToken(issuerUrl, mcpResourceUrl, username, password) {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const state = crypto.randomBytes(16).toString('base64url');
  const redirectUri = `${new URL(mcpResourceUrl).origin}/oauth/callback`;

  const authUrl = new URL(`${issuerUrl}/protocol/openid-connect/auth`);
  authUrl.searchParams.set('client_id', 'secureflow-mcp-client');
  authUrl.searchParams.set('redirect_uri', redirectUri);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('scope', 'openid email profile mcp:tools:read');
  authUrl.searchParams.set('state', state);
  authUrl.searchParams.set('code_challenge', challenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');
  authUrl.searchParams.set('resource', mcpResourceUrl);

  const callbackLoc = await submitKeycloakLoginForm(authUrl.toString(), username, password);
  const code = callbackLoc.searchParams.get('code');
  const returnedState = callbackLoc.searchParams.get('state');
  if (!code || returnedState !== state) {
    throw new Error('MCP OAuth callback missing code or state mismatch');
  }

  const tokenRes = await fetch(`${issuerUrl}/protocol/openid-connect/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: 'secureflow-mcp-client',
      code,
      redirect_uri: redirectUri,
      code_verifier: verifier,
      resource: mcpResourceUrl,
    }).toString(),
  });
  if (!tokenRes.ok) {
    throw new Error(`MCP token exchange failed with HTTP ${tokenRes.status}`);
  }
  const tokenJson = await tokenRes.json();
  const accessToken = tokenJson.access_token;
  if (typeof accessToken !== 'string' || accessToken.split('.').length !== 3) {
    throw new Error('MCP token exchange returned malformed JWT');
  }
  const payload = JSON.parse(Buffer.from(accessToken.split('.')[1], 'base64url').toString('utf8'));
  return {
    accessToken,
    sub: payload.sub,
    aud: payload.aud,
    scope: payload.scope,
  };
}

async function main() {
  const apiBaseUrl = requireEnv('API_BASE_URL');
  const issuerUrl = requireEnv('KEYCLOAK_ISSUER_URL');
  const mcpResourceUrl = requireEnv('MCP_RESOURCE_URL');
  const username = requireEnv('ANALYST_USERNAME');
  const password = requireEnv('ANALYST_PASSWORD');
  const outPath = requireEnv('AUTH_OUT_PATH');

  const bff = await acquireBffSession(apiBaseUrl, username, password);
  const mcp = await acquireMcpToken(issuerUrl, mcpResourceUrl, username, password);

  fs.writeFileSync(
    outPath,
    JSON.stringify({
      cookieHeader: bff.cookieHeader,
      mcpAccessToken: mcp.accessToken,
      sub: mcp.sub,
      aud: mcp.aud,
      scope: mcp.scope,
    }),
    { mode: 0o600 },
  );
  console.log(JSON.stringify({ status: 'ok', sub: mcp.sub, aud: mcp.aud, scope: mcp.scope }));
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
