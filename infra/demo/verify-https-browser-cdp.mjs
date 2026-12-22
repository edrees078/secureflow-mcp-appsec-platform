/**
 * SecureFlow — Real Headless Chromium HTTPS Demo Verifier (Checkpoint 8B.2)
 *
 * Drives real headless Chromium over Chrome DevTools Protocol (CDP) against
 * `https://app.secureflow.localhost:8443` and `https://auth.secureflow.localhost:8443`
 * using an isolated, ephemeral per-run NSS database (`sql:$HOME/.pki/nssdb`)
 * initialized via `certutil`:
 *   - NEVER modifies system-wide or user persistent certificate trust stores.
 *   - NEVER passes `--ignore-certificate-errors`, `--ignore-certificate-errors-spki-list`,
 *     or CDP `Security.setIgnoreCertificateErrors`.
 *   - Explicitly proves active TLS SAN validation by verifying Chromium blocks
 *     `https://untrusted.secureflow.localhost:8443` with a certificate error before
 *     exercising OIDC login, authenticated dashboard/API access, `__Host-sf_session`
 *     cookie attributes, strict CSP + HSTS headers, and CSRF-protected OIDC logout.
 */

import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

function requireEnv(name) {
  const val = process.env[name]?.trim();
  if (!val) {
    throw new Error(`Missing required environment variable ${name}`);
  }
  return val;
}

function assertBrowser(condition, message) {
  if (!condition) {
    throw new Error(`HTTPS BROWSER VERIFICATION FAILED: ${message}`);
  }
}

function resolveLinuxChromeBinary() {
  const candidates = [
    process.env['CHROME_BIN'],
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
    '/usr/bin/chromium-browser',
    '/usr/bin/chromium',
  ].filter(Boolean);

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error('Could not locate Linux Chrome/Chromium binary');
}

class DemoCdpClient {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 1;
    this.pending = new Map();
    this.responses = [];
    this.loadingFailed = [];
    this.consoleErrors = [];
    this.exceptions = [];

    ws.addEventListener('message', (event) => {
      const msg = JSON.parse(String(event.data));
      if (msg.id !== undefined) {
        const entry = this.pending.get(msg.id);
        if (entry) {
          this.pending.delete(msg.id);
          if (msg.error) {
            entry.reject(new Error(msg.error.message));
          } else {
            entry.resolve(msg.result);
          }
        }
        return;
      }

      if (msg.method === 'Network.responseReceived' && msg.params?.response) {
        const resp = msg.params.response;
        const lowerHeaders = {};
        for (const [k, v] of Object.entries(resp.headers ?? {})) {
          lowerHeaders[k.toLowerCase()] = String(v);
        }
        this.responses.push({
          url: resp.url,
          status: resp.status,
          securityState: resp.securityState,
          headers: lowerHeaders,
        });
      } else if (msg.method === 'Network.loadingFailed' && msg.params) {
        this.loadingFailed.push({
          errorText: String(msg.params.errorText ?? ''),
          blockedReason: String(msg.params.blockedReason ?? ''),
        });
      } else if (msg.method === 'Runtime.consoleAPICalled' && msg.params?.type === 'error') {
        const args = msg.params.args ?? [];
        this.consoleErrors.push(args.map((a) => String(a.value ?? a.description ?? '')).join(' '));
      } else if (msg.method === 'Runtime.exceptionThrown' && msg.params) {
        this.exceptions.push(String(msg.params.exceptionDetails?.text ?? 'Uncaught exception'));
      }
    });
  }

  static async connect(wsUrl) {
    const ws = new WebSocket(wsUrl);
    await new Promise((resolve, reject) => {
      ws.addEventListener('open', () => resolve(), { once: true });
      ws.addEventListener('error', () => reject(new Error('CDP WebSocket connection failed')), {
        once: true,
      });
    });
    const client = new DemoCdpClient(ws);
    await client.send('Page.enable');
    await client.send('Runtime.enable');
    await client.send('Network.enable');
    return client;
  }

  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evaluate(expression) {
    const res = await this.send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(
        res.exceptionDetails.exception?.description ??
          res.exceptionDetails.text ??
          'Runtime.evaluate failed',
      );
    }
    return res.result?.value;
  }

  close() {
    this.ws.close();
  }
}

async function waitFor(fn, description, timeoutMs = 25_000) {
  const deadline = Date.now() + timeoutMs;
  let lastErr;
  while (Date.now() < deadline) {
    try {
      const val = await fn();
      if (val) {
        return val;
      }
    } catch (err) {
      lastErr = err;
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(
    `Timed out waiting for ${description}${lastErr instanceof Error ? `: ${lastErr.message}` : ''}`,
  );
}

async function main() {
  const appOrigin = requireEnv('DEMO_APP_ORIGIN');
  const authOrigin = requireEnv('DEMO_AUTH_ORIGIN');
  const untrustedOrigin = requireEnv('DEMO_UNTRUSTED_ORIGIN');
  const caCertPath = requireEnv('DEMO_CA_CERT_PATH');
  const analystUsername = requireEnv('ANALYST_USERNAME');
  const analystPassword = requireEnv('ANALYST_PASSWORD');
  const summaryOutPath = requireEnv('BROWSER_SUMMARY_OUT_PATH');
  const targetHostIp = process.env['DEMO_PROXY_TARGET_IP']?.trim() || '127.0.0.1';

  const chromeBin = resolveLinuxChromeBinary();
  const isolatedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sf-https-chrome-'));
  fs.chmodSync(isolatedRoot, 0o700);
  const ephemeralHome = path.join(isolatedRoot, 'home');
  const nssDbDir = path.join(ephemeralHome, '.pki/nssdb');
  const profileDir = path.join(isolatedRoot, 'profile');
  fs.mkdirSync(nssDbDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });

  let chromeProc = null;
  let cdp = null;

  try {
    // Initialize ephemeral NSS trust DB inside isolated temp HOME (zero host/user store impact)
    execFileSync('certutil', ['-d', `sql:${nssDbDir}`, '-N', '--empty-password'], {
      stdio: 'pipe',
    });
    execFileSync(
      'certutil',
      ['-d', `sql:${nssDbDir}`, '-A', '-t', 'C,,', '-n', 'SecureFlow Ephemeral Demo CA', '-i', caCertPath],
      { stdio: 'pipe' },
    );

    const debugPort = 9242;
    const chromeArgs = [
      '--headless=new',
      '--no-sandbox',
      '--disable-dev-shm-usage',
      '--disable-gpu',
      '--no-first-run',
      '--no-default-browser-check',
      `--user-data-dir=${profileDir}`,
      `--host-resolver-rules=MAP *.secureflow.localhost ${targetHostIp}`,
      `--remote-debugging-port=${debugPort}`,
      'about:blank',
    ];

    chromeProc = spawn(chromeBin, chromeArgs, {
      env: {
        ...process.env,
        HOME: ephemeralHome,
      },
      stdio: 'ignore',
    });

    const pageTarget = await waitFor(async () => {
      const res = await fetch(`http://127.0.0.1:${debugPort}/json/list`);
      if (!res.ok) return null;
      const targets = await res.json();
      return targets.find((t) => t.type === 'page' && t.webSocketDebuggerUrl) ?? null;
    }, 'Chromium CDP page target');

    cdp = await DemoCdpClient.connect(pageTarget.webSocketDebuggerUrl);
    await cdp.send('Page.addScriptToEvaluateOnNewDocument', {
      source: `
        window.__sfCspViolations = [];
        window.addEventListener('securitypolicyviolation', (ev) => {
          window.__sfCspViolations.push({
            effectiveDirective: ev.effectiveDirective,
            blockedURI: ev.blockedURI,
          });
        });
      `,
    });

    // 1. Prove Chromium actively enforces TLS SAN validation (no ignored certificate errors!)
    cdp.loadingFailed.length = 0;
    await cdp.send('Page.navigate', { url: `${untrustedOrigin}/` });
    await waitFor(async () => {
      const href = await cdp.evaluate('window.location.href');
      const hasCertFailure = cdp.loadingFailed.some((f) => /ERR_CERT/i.test(f.errorText));
      return hasCertFailure || String(href).startsWith('chrome-error://');
    }, 'Chromium TLS SAN mismatch rejection on untrusted subdomain');

    const certErrObserved = cdp.loadingFailed.find((f) => /ERR_CERT/i.test(f.errorText));
    assertBrowser(
      Boolean(certErrObserved),
      `Expected Chromium ERR_CERT_* rejection on ${untrustedOrigin}, saw ${JSON.stringify(cdp.loadingFailed)}`,
    );

    // 2. Navigate to protected HTTPS workspace -> anonymous redirect to /login
    cdp.consoleErrors.length = 0;
    cdp.exceptions.length = 0;
    await cdp.send('Page.navigate', { url: `${appOrigin}/workspace` });
    await waitFor(
      async () =>
        cdp.evaluate(
          `window.location.href.startsWith(${JSON.stringify(`${appOrigin}/login`)}) && document.body?.innerText?.includes('Sign in to SecureFlow')`,
        ),
      'HTTPS /login render',
    );

    const htmlResp = cdp.responses.find(
      (r) => r.url === `${appOrigin}/workspace` || r.url.startsWith(`${appOrigin}/login`),
    );
    assertBrowser(Boolean(htmlResp), 'Missing HTML response in CDP log');
    assertBrowser(
      htmlResp.headers['strict-transport-security'] === 'max-age=31536000; includeSubDomains',
      `Unexpected HSTS on frontend HTML: ${htmlResp.headers['strict-transport-security']}`,
    );
    const csp = htmlResp.headers['content-security-policy'] ?? '';
    assertBrowser(
      csp.includes("default-src 'none'") &&
        csp.includes("script-src 'self'") &&
        csp.includes('upgrade-insecure-requests') &&
        !csp.includes('unsafe-inline') &&
        !csp.includes('unsafe-eval'),
      `Unexpected frontend HTTPS CSP: ${csp}`,
    );

    // 3. Complete OIDC Authorization Code + PKCE login through https://auth.secureflow.localhost:8443
    await cdp.evaluate(`document.querySelector('button.sf-button-primary')?.click()`);
    await waitFor(
      async () =>
        cdp.evaluate(
          `window.location.href.startsWith(${JSON.stringify(`${authOrigin}/realms/secureflow/`)}) && Boolean(document.querySelector('input[name="username"]'))`,
        ),
      'HTTPS Keycloak login form',
    );

    await cdp.evaluate(`(() => {
      document.querySelector('input[name="username"]').value = ${JSON.stringify(analystUsername)};
      document.querySelector('input[name="password"]').value = ${JSON.stringify(analystPassword)};
      document.querySelector('form')?.submit();
    })()`);

    await waitFor(
      async () =>
        cdp.evaluate(
          `window.location.href === ${JSON.stringify(`${appOrigin}/workspace`)} && document.body?.innerText?.includes('SecureFlow Authenticated Shell')`,
        ),
      'Authenticated HTTPS workspace render',
    );

    // 4. Verify authenticated dashboard API request over HTTPS + HttpOnly `__Host-sf_session` cookie
    await cdp.evaluate(
      `Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Verify Protected API'))?.click()`,
    );
    await waitFor(
      async () =>
        cdp.evaluate(
          `document.body?.innerText?.includes('Protected API request succeeded with active BFF session cookie (HTTP 200)')`,
        ),
      'Authenticated dashboard protected API check',
    );

    const jsVisibleCookies = await cdp.evaluate('document.cookie');
    assertBrowser(
      jsVisibleCookies === '',
      `Expected empty document.cookie (HttpOnly enforcement), got '${String(jsVisibleCookies)}'`,
    );

    const appCookieBag = await cdp.send('Network.getCookies', { urls: [appOrigin] });
    const sessionCookie = (appCookieBag.cookies ?? []).find((c) => c.name === '__Host-sf_session');
    assertBrowser(Boolean(sessionCookie), 'Missing __Host-sf_session cookie in Chromium');
    assertBrowser(
      sessionCookie.secure === true &&
        sessionCookie.httpOnly === true &&
        sessionCookie.sameSite === 'Lax' &&
        sessionCookie.path === '/',
      `Invalid __Host-sf_session cookie flags: ${JSON.stringify(sessionCookie)}`,
    );
    assertBrowser(
      !(appCookieBag.cookies ?? []).some((c) => c.name === 'KEYCLOAK_IDENTITY'),
      'Keycloak cookie must remain isolated on auth.secureflow.localhost',
    );

    const authCookieBag = await cdp.send('Network.getCookies', { urls: [authOrigin] });
    assertBrowser(
      !(authCookieBag.cookies ?? []).some((c) => c.name === '__Host-sf_session'),
      '__Host-sf_session must never be sent to auth.secureflow.localhost',
    );

    // 5. Navigate to /findings inside authenticated SPA to verify authorized dashboard rendering
    await cdp.evaluate(`(() => {
      const link = Array.from(document.querySelectorAll('a')).find((a) => a.getAttribute('href') === '/findings');
      if (link) link.click();
    })()`);
    await waitFor(
      async () =>
        cdp.evaluate(
          `window.location.pathname === '/findings' && document.body?.innerText?.includes('Synthetic Demo Finding') && !document.body?.innerText?.includes('Synthetic Restricted Cross-Project Finding')`,
        ),
      'Authenticated /findings dashboard view (authorized finding visible, cross-project hidden)',
    );

    const cspViolations = await cdp.evaluate('window.__sfCspViolations ?? []');
    assertBrowser(
      Array.isArray(cspViolations) && cspViolations.length === 0,
      `Unexpected CSP violations during HTTPS browser flow: ${JSON.stringify(cspViolations)}`,
    );

    // 6. Execute CSRF-protected OIDC logout and confirm session revocation
    await cdp.evaluate(
      `Array.from(document.querySelectorAll('button')).find((b) => b.textContent?.includes('Sign out'))?.click()`,
    );

    const logoutStage = await waitFor(async () => {
      return cdp.evaluate(`(() => {
        if (window.location.href.startsWith(${JSON.stringify(`${appOrigin}/login`)}) && document.body?.innerText?.includes('Sign in to SecureFlow')) return 'landed';
        if (window.location.href.startsWith(${JSON.stringify(`${authOrigin}/realms/secureflow/`)}) && document.querySelector('#kc-logout, input[type="submit"], button[type="submit"]')) return 'confirm';
        return null;
      })()`);
    }, 'HTTPS OIDC logout redirect');

    if (logoutStage === 'confirm') {
      await cdp.evaluate(
        `document.querySelector('#kc-logout, input[type="submit"], button[type="submit"]')?.click()`,
      );
      await waitFor(
        async () =>
          cdp.evaluate(
            `window.location.href.startsWith(${JSON.stringify(`${appOrigin}/login`)}) && document.body?.innerText?.includes('Sign in to SecureFlow')`,
          ),
        'Post-logout return to HTTPS /login',
      );
    }

    const postLogoutCookies = await cdp.send('Network.getCookies', {
      urls: [appOrigin, authOrigin],
    });
    assertBrowser(
      !(postLogoutCookies.cookies ?? []).some(
        (c) => c.name === '__Host-sf_session' || c.name === 'KEYCLOAK_IDENTITY',
      ),
      'Expected __Host-sf_session and KEYCLOAK_IDENTITY cookies cleared after logout',
    );

    const postLogoutMeStatus = await cdp.evaluate(`(async () => {
      const r = await fetch('/api/v1/auth/me', { credentials: 'same-origin' });
      return r.status;
    })()`);
    assertBrowser(
      postLogoutMeStatus === 401,
      `Expected /api/v1/auth/me 401 after logout, got ${String(postLogoutMeStatus)}`,
    );

    const unexpectedErrors = cdp.consoleErrors.filter(
      (msg) => !msg.includes('status of 401'),
    );
    assertBrowser(
      unexpectedErrors.length === 0 && cdp.exceptions.length === 0,
      `Unexpected browser console/runtime errors: console=${JSON.stringify(unexpectedErrors)}, exceptions=${JSON.stringify(cdp.exceptions)}`,
    );

    const summary = {
      passed: true,
      tlsSanRejectionError: certErrObserved.errorText,
      sessionCookieName: sessionCookie.name,
      sessionCookieSecure: sessionCookie.secure,
      sessionCookieHttpOnly: sessionCookie.httpOnly,
      sessionCookieSameSite: sessionCookie.sameSite,
      cspViolationCount: 0,
      postLogoutMeStatus,
    };
    fs.writeFileSync(summaryOutPath, JSON.stringify(summary, null, 2), { mode: 0o600 });
    console.log(JSON.stringify(summary));
  } finally {
    if (cdp) {
      cdp.close();
    }
    if (chromeProc && !chromeProc.killed) {
      chromeProc.kill('SIGKILL');
    }
    fs.rmSync(isolatedRoot, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
