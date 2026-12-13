/**
 * SecureFlow Checkpoint 7B.3b — Real Chromium Browser Hardened Production-Bundle Verification
 *
 * Exercises the compiled production React SPA (`apps/web/dist`) served by the hardened
 * delivery server (`apps/web/server/serve-dist.mjs`, strict CSP enabled) proxied to the
 * live Express BFF (`127.0.0.1:3000`), Keycloak 26.8.2 (`OIDC_ISSUER_URL`), and PostgreSQL 17
 * (`secureflow_test`), verifying:
 *   1. HTTP security headers (`Content-Security-Policy`, `X-Frame-Options: DENY`,
 *      `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`) across HTML,
 *      JS, CSS, and genuine 404 responses.
 *   2. Zero browser console errors, zero uncaught page exceptions, and zero CSP violations
 *      across anonymous redirect, OIDC login, workspace render, API GET, CSRF-protected
 *      PATCH mutation, full page reload session restoration, and logout.
 *   3. Effective CSP enforcement in Chromium by confirming injected inline `<script>` and
 *      `eval()` are actively blocked via `securitypolicyviolation`.
 *   4. Exact PostgreSQL `secureflow_test` baseline preservation after deterministic cleanup.
 */

import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { TestDatabaseClient } from '../../packages/domain/src/testing/index.js';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '../..');

const requireApi = createRequire(path.join(REPO_ROOT, 'apps/api/package.json'));
const dotenv = requireApi('dotenv') as { config: (options: { path: string }) => void };
dotenv.config({ path: path.join(REPO_ROOT, '.env') });

if ((process.env['NODE_ENV'] ?? 'development') !== 'production' && !process.env['OIDC_ALLOW_INSECURE_HTTP']) {
  process.env['OIDC_ALLOW_INSECURE_HTTP'] = 'true';
}

const { createDomainServices } = await import('../../packages/domain/src/index.js');
const { createTestDatabaseClient, validateTestDatabaseUrl } = await import(
  '../../packages/domain/src/testing/index.js'
);
const { createApp } = await import('../../apps/api/src/app.js');
const { loadAuthConfig } = await import('../../apps/api/src/config/auth.js');
const { createFrontendDistServer } = await import('../../apps/web/server/serve-dist.mjs');

interface RecordedResponse {
  readonly url: string;
  readonly status: number;
  readonly mimeType: string;
  readonly headers: Record<string, string>;
}

interface RecordedRequest {
  readonly url: string;
  readonly method: string;
  readonly headers: Record<string, string>;
}

class HardenedCdpClient {
  private readonly ws: WebSocket;
  private nextId = 1;
  private readonly pending = new Map<
    number,
    { resolve: (val: unknown) => void; reject: (err: Error) => void }
  >();
  public readonly requests: RecordedRequest[] = [];
  public readonly responses: RecordedResponse[] = [];
  public readonly consoleErrors: string[] = [];
  public readonly exceptions: string[] = [];
  public loadEventCount = 0;

  private constructor(ws: WebSocket) {
    this.ws = ws;
    ws.addEventListener('message', (event) => {
      const msg = JSON.parse(String(event.data)) as {
        id?: number;
        result?: unknown;
        error?: { message: string };
        method?: string;
        params?: Record<string, unknown>;
      };
      if (msg.id !== undefined) {
        const entry = this.pending.get(msg.id);
        if (entry) {
          this.pending.delete(msg.id);
          if (msg.error) entry.reject(new Error(msg.error.message));
          else entry.resolve(msg.result);
        }
        return;
      }
      if (msg.method === 'Page.loadEventFired') {
        this.loadEventCount += 1;
      } else if (msg.method === 'Network.requestWillBeSent' && msg.params) {
        const req = msg.params['request'] as {
          url: string;
          method: string;
          headers: Record<string, string>;
        };
        this.requests.push({ url: req.url, method: req.method, headers: req.headers });
      } else if (msg.method === 'Network.responseReceived' && msg.params) {
        const resp = msg.params['response'] as {
          url: string;
          status: number;
          mimeType?: string;
          headers?: Record<string, string>;
        };
        const lowerHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(resp.headers ?? {})) {
          lowerHeaders[k.toLowerCase()] = String(v);
        }
        this.responses.push({
          url: resp.url,
          status: resp.status,
          mimeType: resp.mimeType ?? '',
          headers: lowerHeaders,
        });
      } else if (msg.method === 'Runtime.consoleAPICalled' && msg.params) {
        if (msg.params['type'] === 'error') {
          const args = (msg.params['args'] as Array<{ value?: unknown; description?: string }>) ?? [];
          const text = args.map((a) => String(a.value ?? a.description ?? '')).join(' ');
          this.consoleErrors.push(text);
        }
      } else if (msg.method === 'Runtime.exceptionThrown' && msg.params) {
        const details = msg.params['exceptionDetails'] as { text?: string } | undefined;
        this.exceptions.push(details?.text ?? 'Uncaught exception');
      } else if (msg.method === 'Log.entryAdded' && msg.params) {
        const entry = msg.params['entry'] as { level?: string; text?: string } | undefined;
        if (entry?.level === 'error' && entry.text) {
          this.consoleErrors.push(entry.text);
        }
      }
    });
  }

  public static async connect(wsUrl: string): Promise<HardenedCdpClient> {
    const ws = new WebSocket(wsUrl);
    await new Promise<void>((resolve, reject) => {
      ws.addEventListener('open', () => resolve(), { once: true });
      ws.addEventListener('error', () => reject(new Error('CDP WebSocket connection failed')), {
        once: true,
      });
    });
    const client = new HardenedCdpClient(ws);
    await client.send('Page.enable');
    await client.send('Runtime.enable');
    await client.send('Network.enable');
    await client.send('Log.enable');
    return client;
  }

  public send<T = Record<string, unknown>>(
    method: string,
    params?: Record<string, unknown>,
  ): Promise<T> {
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
      });
      this.ws.send(JSON.stringify({ id, method, params: params ?? {} }));
    });
  }

  public async evaluate<T>(expression: string): Promise<T> {
    const res = await this.send<{
      result: { value?: T; description?: string };
      exceptionDetails?: { text?: string; exception?: { description?: string } };
    }>('Runtime.evaluate', {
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
    return res.result.value as T;
  }

  public close(): void {
    this.ws.close();
  }
}

function resolveChromeBinary(): string {
  const candidates = [
    process.env['CHROME_BIN'],
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter((c): c is string => Boolean(c));

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  const probe = spawnSync('which', ['google-chrome'], { encoding: 'utf8' });
  if (probe.status === 0 && probe.stdout.trim()) {
    return probe.stdout.trim();
  }
  throw new Error('Could not locate Chrome/Edge binary. Set CHROME_BIN to run browser verification.');
}

async function waitFor<T>(
  fn: () => Promise<T | null | false | undefined>,
  description: string,
  timeoutMs = 20_000,
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let lastError: unknown;
  while (Date.now() < deadline) {
    try {
      const value = await fn();
      if (value) return value;
    } catch (err) {
      lastError = err;
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(
    `Timed out waiting for ${description}${lastError instanceof Error ? `: ${lastError.message}` : ''}`,
  );
}

function assertHeaderPolicy(resp: RecordedResponse, label: string): void {
  const csp = resp.headers['content-security-policy'] ?? '';
  if (
    !csp.includes("default-src 'none'") ||
    !csp.includes("script-src 'self'") ||
    !csp.includes("style-src 'self'") ||
    !csp.includes("frame-ancestors 'none'") ||
    !csp.includes("object-src 'none'") ||
    csp.includes('unsafe-inline') ||
    csp.includes('unsafe-eval')
  ) {
    throw new Error(`Invalid CSP on ${label} (${resp.url}): ${csp}`);
  }
  if (resp.headers['x-frame-options'] !== 'DENY') {
    throw new Error(`Expected X-Frame-Options: DENY on ${label}, got ${resp.headers['x-frame-options']}`);
  }
  if (resp.headers['x-content-type-options'] !== 'nosniff') {
    throw new Error(
      `Expected X-Content-Type-Options: nosniff on ${label}, got ${resp.headers['x-content-type-options']}`,
    );
  }
  if (resp.headers['referrer-policy'] !== 'same-origin') {
    throw new Error(
      `Expected Referrer-Policy: same-origin on ${label}, got ${resp.headers['referrer-policy']}`,
    );
  }
}

async function readTableCounts(db: TestDatabaseClient): Promise<Record<string, number>> {
  const tables = [
    'users',
    'projects',
    'project_members',
    'findings',
    'remediation_tasks',
    'finding_events',
    'audit_events',
    'user_sessions',
    'oidc_transactions',
  ] as const;
  const result: Record<string, number> = {};
  for (const t of tables) {
    const res = await db.query<{ count: string }>(`SELECT COUNT(*) FROM public.${t};`);
    result[t] = Number.parseInt(res.rows[0]?.count ?? '0', 10);
  }
  return result;
}

async function main(): Promise<void> {
  const testDbUrl = process.env['TEST_DATABASE_URL']?.trim();
  const devUsername = process.env['KEYCLOAK_DEV_USERNAME']?.trim() || 'dev@secureflow.example';
  const devPassword = process.env['KEYCLOAK_DEV_DEVELOPER_PASSWORD']?.trim();
  if (!testDbUrl || !devPassword) {
    throw new Error('TEST_DATABASE_URL and KEYCLOAK_DEV_DEVELOPER_PASSWORD must be configured.');
  }
  validateTestDatabaseUrl(testDbUrl);

  const webDistDir = path.join(REPO_ROOT, 'apps/web/dist');
  if (!fs.existsSync(path.join(webDistDir, 'index.html'))) {
    throw new Error(`Compiled production frontend bundle missing at ${webDistDir}. Run pnpm --filter @secureflow/web build first.`);
  }

  const webOrigin = 'http://127.0.0.1:5173';
  const apiOrigin = 'http://127.0.0.1:3000';
  const chromeBinary = resolveChromeBinary();

  const db = await createTestDatabaseClient(testDbUrl);
  const existingCollision = await db.query<{ id: string }>(
    'SELECT id FROM public.users WHERE lower(email) = lower($1);',
    [devUsername],
  );
  if (existingCollision.rows.length > 0) {
    await db.close();
    throw new Error(`Refusing run because user '${devUsername}' already exists in public.users.`);
  }

  const initialCounts = await readTableCounts(db);
  const initialUserIds = (await db.query<{ id: string }>('SELECT id FROM public.users;')).rows.map((r) => r.id);
  const initialSessionIds = (await db.query<{ id: string }>('SELECT id FROM public.user_sessions;')).rows.map((r) => r.id);
  const initialTxnIds = (await db.query<{ id: string }>('SELECT id FROM public.oidc_transactions;')).rows.map((r) => r.id);
  const initialAuditIds = (await db.query<{ id: string }>('SELECT id FROM public.audit_events;')).rows.map((r) => r.id);

  const authConfig = loadAuthConfig({
    ...process.env,
    NODE_ENV: 'development',
    AUTH_ENABLED: 'true',
    CORS_ORIGIN: webOrigin,
    OIDC_REDIRECT_URI: `${apiOrigin}/api/v1/auth/callback`,
    OIDC_ALLOWED_REDIRECT_URIS: `${apiOrigin}/api/v1/auth/callback,${webOrigin}/api/v1/auth/callback`,
    OIDC_POST_LOGOUT_REDIRECT_URI: `${webOrigin}/login`,
    OIDC_ALLOWED_POST_LOGOUT_REDIRECT_URIS: `${webOrigin}/login`,
    OIDC_ALLOW_INSECURE_HTTP: 'true',
  });
  const oidcIssuerOrigin = new URL(authConfig.oidc.issuerUrl).origin;

  const domainServices = createDomainServices({ connectionString: testDbUrl });
  const app = createApp(domainServices, { authConfig });
  const apiServer = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const srv = app.listen(3000, '127.0.0.1', () => resolve(srv));
  });

  const webServer = createFrontendDistServer({
    distDir: webDistDir,
    apiProxyTarget: apiOrigin,
    https: false,
  });
  await new Promise<void>((resolve) => {
    webServer.listen(5173, '127.0.0.1', () => resolve());
  });

  const tempProfileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sf-hardened-chrome-'));
  let chromeProc: ChildProcess | null = null;
  let cdp: HardenedCdpClient | null = null;
  let disposableProjectId: string | null = null;

  try {
    const debugPort = 9231;
    chromeProc = spawn(
      chromeBinary,
      [
        '--headless=new',
        '--disable-gpu',
        '--no-first-run',
        '--no-default-browser-check',
        `--user-data-dir=${tempProfileDir}`,
        `--remote-debugging-port=${debugPort}`,
        'about:blank',
      ],
      { stdio: 'ignore' },
    );

    const target = await waitFor(async () => {
      try {
        const res = await fetch(`http://127.0.0.1:${debugPort}/json/list`);
        if (!res.ok) return null;
        const list = (await res.json()) as Array<{ type: string; webSocketDebuggerUrl?: string }>;
        return list.find((t) => t.type === 'page' && t.webSocketDebuggerUrl) ?? null;
      } catch {
        return null;
      }
    }, 'Chrome CDP page target');

    if (!target.webSocketDebuggerUrl) {
      throw new Error('Chrome CDP target missing webSocketDebuggerUrl');
    }

    cdp = await HardenedCdpClient.connect(target.webSocketDebuggerUrl);
    await cdp.send('Page.addScriptToEvaluateOnNewDocument', {
      source: `
        window.__sfCspViolations = [];
        window.addEventListener('securitypolicyviolation', (ev) => {
          window.__sfCspViolations.push({
            effectiveDirective: ev.effectiveDirective,
            violatedDirective: ev.violatedDirective,
            blockedURI: ev.blockedURI,
            sourceFile: ev.sourceFile,
            lineNumber: ev.lineNumber,
            columnNumber: ev.columnNumber,
            sample: ev.sample,
          });
        });
      `,
    });

    await cdp.send('Page.navigate', { url: `${webOrigin}/workspace` });

    // 1. Anonymous redirect to /login under strict CSP
    await waitFor(
      async () =>
        cdp !== null &&
        cdp.evaluate<boolean>(
          `window.location.href.startsWith(${JSON.stringify(`${webOrigin}/login`)}) && document.body?.innerText?.includes('Sign in to SecureFlow')`,
        ),
      'Hardened frontend anonymous /login render',
    );
    console.log('PASS 1: Hardened production bundle loaded /login under strict CSP');

    // 2. Verify frontend document, JS, CSS, and 404 headers from real network traffic
    const htmlResp = cdp.responses.find((r) => r.url === `${webOrigin}/workspace` || r.url === `${webOrigin}/login`);
    const jsResp = cdp.responses.find((r) => r.url.startsWith(`${webOrigin}/assets/`) && r.url.endsWith('.js'));
    const cssResp = cdp.responses.find((r) => r.url.startsWith(`${webOrigin}/assets/`) && r.url.endsWith('.css'));
    if (!htmlResp || !jsResp || !cssResp) {
      throw new Error('Expected HTML, JS, and CSS responses in CDP network log');
    }
    assertHeaderPolicy(htmlResp, 'HTML document');
    assertHeaderPolicy(jsResp, 'JS bundle');
    assertHeaderPolicy(cssResp, 'CSS bundle');

    const missingCheck = await cdp.evaluate<{ status: number; csp: string | null }>(`(async () => {
      const r = await fetch('/assets/missing-resource-check.js');
      return { status: r.status, csp: r.headers.get('content-security-policy') };
    })()`);
    if (missingCheck.status !== 404 || !missingCheck.csp?.includes("script-src 'self'")) {
      throw new Error(`Expected genuine 404 with CSP for missing asset, got ${JSON.stringify(missingCheck)}`);
    }
    console.log('PASS 2: HTML, JS, CSS, and genuine 404 carry strict CSP + X-Frame-Options + nosniff + Referrer-Policy');

    // 3. OIDC top-level navigation to Keycloak & login
    await cdp.evaluate(`document.querySelector('button.sf-button-primary')?.click()`);
    await waitFor(
      async () =>
        cdp !== null &&
        cdp.evaluate<boolean>(
          `window.location.href.startsWith(${JSON.stringify(authConfig.oidc.issuerUrl)}) && !!document.querySelector('input[name="username"]')`,
        ),
      'Keycloak login page',
    );
    await cdp.evaluate(`(() => {
      document.querySelector('input[name="username"]').value = ${JSON.stringify(devUsername)};
      document.querySelector('input[name="password"]').value = ${JSON.stringify(devPassword)};
      document.querySelector('form')?.submit();
    })()`);

    await waitFor(
      async () =>
        cdp !== null &&
        cdp.evaluate<boolean>(
          `window.location.href === ${JSON.stringify(`${webOrigin}/workspace`)} && document.body?.innerText?.includes('SecureFlow Authenticated Shell')`,
        ),
      'Authenticated workspace render',
      20_000,
    );
    console.log('PASS 3: OIDC login completed under strict CSP and rendered authenticated workspace');

    // 4. Protected GET API call
    await cdp.evaluate(
      `Array.from(document.querySelectorAll('button')).find(b => b.textContent?.includes('Verify Protected API'))?.click()`,
    );
    await waitFor(
      async () =>
        cdp !== null &&
        cdp.evaluate<boolean>(
          `document.body?.innerText?.includes('Protected API request succeeded with active BFF session cookie (HTTP 200)')`,
        ),
      'Protected API GET HTTP 200',
    );
    console.log('PASS 4: Authenticated API GET succeeded under strict connect-src self');

    // 5. CSRF-protected mutation
    const actorId = await cdp.evaluate<string>(
      `document.querySelector('[data-testid="actor-id"]')?.textContent ?? ''`,
    );
    disposableProjectId = randomUUID();
    db.registerSyntheticProject(disposableProjectId);
    const findingId = randomUUID();
    const taskId = randomUUID();
    await db.query(
      `INSERT INTO public.projects (id, name, slug, description, created_by_id, updated_at) VALUES ($1, 'Hardened Browser Smoke Project', $2, 'temp', $3, NOW());`,
      [disposableProjectId, `hardened-smoke-${disposableProjectId.slice(0, 8)}`, actorId],
    );
    await db.query(
      `INSERT INTO public.project_members (project_id, user_id, role, added_by_id, updated_at) VALUES ($1, $2, 'DEVELOPER', $2, NOW());`,
      [disposableProjectId, actorId],
    );
    await db.query(
      `INSERT INTO public.findings (id, project_id, title, description, severity, category, status, created_by_id, assigned_to_id, updated_at) VALUES ($1, $2, 'CSP Check', 'temp', 'LOW', 'OTHER', 'IN_PROGRESS', $3, $3, NOW());`,
      [findingId, disposableProjectId, actorId],
    );
    await db.query(
      `INSERT INTO public.remediation_tasks (id, finding_id, assigned_to_id, assigned_by_id, description, status, updated_at) VALUES ($1, $2, $3, $3, 'temp', 'IN_PROGRESS', NOW());`,
      [taskId, findingId, actorId],
    );

    const mutation = await cdp.evaluate<{ noCsrf: number; withCsrf: number }>(`(async () => {
      const noCsrfRes = await fetch('/api/v1/tasks/${taskId}/notes', {
        method: 'PATCH',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ notes: 'denied' }),
      });
      const meRes = await fetch('/api/v1/auth/me', { credentials: 'same-origin' });
      const csrf = (await meRes.json())?.data?.csrfToken;
      const okRes = await fetch('/api/v1/tasks/${taskId}/notes', {
        method: 'PATCH',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
        body: JSON.stringify({ notes: 'verified under strict CSP' }),
      });
      return { noCsrf: noCsrfRes.status, withCsrf: okRes.status };
    })()`);
    if (mutation.noCsrf !== 403 || mutation.withCsrf !== 200) {
      throw new Error(`Unexpected CSRF mutation statuses: ${JSON.stringify(mutation)}`);
    }
    console.log('PASS 5: CSRF-protected PATCH verified (403 without token, 200 with X-CSRF-Token)');

    // 6. Session restoration on full page reload
    await cdp.evaluate('window.__sfPreReloadDocument = true');
    const loadsBeforeReload = cdp.loadEventCount;
    const authMe200BeforeReload = cdp.responses.filter(
      (r) => r.url.endsWith('/api/v1/auth/me') && r.status === 200,
    ).length;
    await cdp.send('Page.reload', { ignoreCache: false });
    await waitFor(
      async () =>
        cdp !== null &&
        cdp.loadEventCount > loadsBeforeReload &&
        cdp.responses.filter((r) => r.url.endsWith('/api/v1/auth/me') && r.status === 200).length >
          authMe200BeforeReload &&
        cdp.evaluate<boolean>(
          `window.__sfPreReloadDocument === undefined && window.location.href === ${JSON.stringify(`${webOrigin}/workspace`)} && document.body?.innerText?.includes('SecureFlow Authenticated Shell') && document.querySelector('[data-testid="csrf-status"]')?.textContent === 'Loaded in memory' && Boolean(Array.from(document.querySelectorAll('button')).find(b => b.textContent?.includes('Sign out') && !b.disabled))`,
        ),
      'Session reload restoration',
    );
    console.log('PASS 6: Session restored across reload under strict CSP');

    // 7. Verify zero accidental app CSP violations or console/runtime errors BEFORE deliberate block test
    const preProbeAppViolations = await cdp.evaluate<unknown[]>(`window.__sfCspViolations`);
    if (preProbeAppViolations.length > 0) {
      throw new Error(`Application triggered unexpected CSP violations: ${JSON.stringify(preProbeAppViolations)}`);
    }

    // 8. Verify CSP actively blocks inline <script> and eval() in Chromium
    const evalCheck = await cdp.send<{
      exceptionDetails?: { text?: string; exception?: { description?: string } };
    }>('Runtime.evaluate', {
      expression: "eval('1 + 1')",
      allowUnsafeEvalBlockedByCSP: false,
    });
    const evalBlocked = Boolean(
      evalCheck.exceptionDetails?.exception?.description?.includes('Content Security Policy') ||
        evalCheck.exceptionDetails?.text?.includes('EvalError') ||
        evalCheck.exceptionDetails,
    );

    const cspBlockResult = await cdp.evaluate<{
      inlineBlocked: boolean;
      violationCount: number;
    }>(`(async () => {
      const s = document.createElement('script');
      s.textContent = 'window.__sfInlineScriptExecuted = true;';
      document.head.appendChild(s);
      await new Promise((r) => setTimeout(r, 50));
      return {
        inlineBlocked: window.__sfInlineScriptExecuted === undefined,
        violationCount: (window.__sfCspViolations || []).length,
      };
    })()`);
    if (!cspBlockResult.inlineBlocked || !evalBlocked || cspBlockResult.violationCount < 1) {
      throw new Error(
        `Expected Chromium CSP to block inline script & eval, got: inlineBlocked=${cspBlockResult.inlineBlocked}, evalBlocked=${evalBlocked}, violations=${cspBlockResult.violationCount}`,
      );
    }
    console.log(
      `PASS 7: Chromium actively enforced CSP (inline script blocked, eval blocked, violations recorded=${cspBlockResult.violationCount})`,
    );

    // Filter out only Chrome's built-in network log lines for the deliberate anonymous /auth/me 401,
    // deliberate missing-asset 404 probe, deliberate missing-CSRF 403 probe, and deliberate CSP probe.
    const unexpectedConsoleErrors = cdp.consoleErrors.filter(
      (msg) =>
        !msg.includes('Content Security Policy') &&
        !msg.includes('status of 401 (Unauthorized)') &&
        !msg.includes('status of 404') &&
        !msg.includes('status of 403'),
    );
    if (unexpectedConsoleErrors.length > 0 || cdp.exceptions.length > 0) {
      throw new Error(
        `Unexpected browser errors: console=${JSON.stringify(unexpectedConsoleErrors)}, exceptions=${JSON.stringify(cdp.exceptions)}`,
      );
    }

    // 9. Logout flow
    await cdp.evaluate(
      `Array.from(document.querySelectorAll('button')).find(b => b.textContent?.includes('Sign out'))?.click()`,
    );
    const logoutStage = await waitFor<'confirm' | 'landed'>(
      async () =>
        cdp === null
          ? null
          : cdp.evaluate<'confirm' | 'landed' | null>(`(() => {
              if (window.location.href.startsWith(${JSON.stringify(`${webOrigin}/login`)}) && document.body?.innerText?.includes('Sign in to SecureFlow')) return 'landed';
              if (window.location.href.startsWith(${JSON.stringify(authConfig.oidc.issuerUrl)}) && document.querySelector('#kc-logout, input[type="submit"], button[type="submit"]')) return 'confirm';
              return null;
            })()`),
      'Logout completion or confirmation',
    );
    if (logoutStage === 'confirm') {
      await cdp.evaluate(`document.querySelector('#kc-logout, input[type="submit"], button[type="submit"]')?.click()`);
      await waitFor(
        async () =>
          cdp !== null &&
          cdp.evaluate<boolean>(
            `window.location.href.startsWith(${JSON.stringify(`${webOrigin}/login`)}) && document.body?.innerText?.includes('Sign in to SecureFlow')`,
          ),
        'Post-logout redirect to /login',
      );
    }

    const postCookies = await cdp.send<{ cookies: Array<{ name: string }> }>('Network.getCookies', {
      urls: [webOrigin, apiOrigin, oidcIssuerOrigin],
    });
    if (postCookies.cookies.some((c) => c.name === 'sf_session' || c.name === 'KEYCLOAK_IDENTITY')) {
      throw new Error('Expected session and Keycloak cookies cleared after logout');
    }
    console.log('PASS 8: Logout flow completed and cleared session cookies');
  } finally {
    if (cdp) cdp.close();
    if (chromeProc && !chromeProc.killed) chromeProc.kill();
    await new Promise<void>((resolve) => webServer.close(() => resolve()));
    await new Promise<void>((resolve) => apiServer.close(() => resolve()));
    await domainServices.close();

    if (disposableProjectId) {
      await db.cleanupProjectHierarchy(disposableProjectId);
    }
    await db.query('DELETE FROM public.audit_events WHERE id <> ALL($1::uuid[]);', [initialAuditIds]);
    await db.query('DELETE FROM public.user_sessions WHERE id <> ALL($1::uuid[]);', [initialSessionIds]);
    await db.query('DELETE FROM public.oidc_transactions WHERE id <> ALL($1::uuid[]);', [initialTxnIds]);
    await db.query('DELETE FROM public.users WHERE id <> ALL($1::uuid[]);', [initialUserIds]);

    const finalCounts = await readTableCounts(db);
    await db.close();
    fs.rmSync(tempProfileDir, { recursive: true, force: true });

    if (JSON.stringify(finalCounts) !== JSON.stringify(initialCounts)) {
      throw new Error(`PostgreSQL counts changed: ${JSON.stringify(finalCounts)} vs ${JSON.stringify(initialCounts)}`);
    }
    console.log('PASS 9: Exact PostgreSQL secureflow_test baseline counts preserved');
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
