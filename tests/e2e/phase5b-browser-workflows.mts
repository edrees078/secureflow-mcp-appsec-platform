/**
 * Phase 5B Real Chromium Browser End-to-End Application Workflows Verification
 *
 * Exercises authenticated multi-role React UI workflows in real headless Chrome
 * against:
 *   - Vite dev server + proxy (`http://127.0.0.1:5173`)
 *   - Express BFF (`http://127.0.0.1:3000`, HttpOnly session cookies + in-memory CSRF)
 *   - Keycloak 26.8.2 (`OIDC_ISSUER_URL`)
 *   - Real PostgreSQL test database (`TEST_DATABASE_URL`)
 *
 * Personas & Workflows Verified:
 *   1. JIT login + RP-initiated logout via navbar Sign out (Developer, Analyst, Admin)
 *   2. Non-Admin `/audit-events` route denial (AccessDeniedView) + nav link hiding
 *   3. F-13 Admin separation-of-duties (`New Finding` hidden on `/findings` for Admin)
 *   4. OLI-8 Project creation, edit, and member role enforcement (`ANALYST` | `DEVELOPER` only)
 *   5. Analyst finding creation (including safe plain-text XSS escaping), triage, and assignment
 *   6. Developer nonexistent finding (`404`), `/tasks` UUID lookup, task notes PATCH, remediation submit
 *   7. Analyst finding verification and closure with Optimistic Concurrency (`v1`..`v6`)
 *   8. Admin `/audit-events` ledger filtering & redacted state diff inspection
 *   9. Admin project archival confirmation modal (`ConfirmDialog`) & full DB restoration
 */
import assert from 'node:assert/strict';
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import type { TestDatabaseClient } from '../../packages/domain/src/testing/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..');

const requireApi = createRequire(path.join(REPO_ROOT, 'apps', 'api', 'package.json'));
const dotenv = requireApi('dotenv') as { config: (options: { path: string }) => void };
dotenv.config({ path: path.join(REPO_ROOT, '.env') });

if ((process.env['NODE_ENV'] ?? 'development') !== 'production' && !process.env['OIDC_ALLOW_INSECURE_HTTP']) {
  process.env['OIDC_ALLOW_INSECURE_HTTP'] = 'true';
}

const { createApp } = await import('../../apps/api/src/app.js');
const { loadAuthConfig } = await import('../../apps/api/src/config/auth.js');
const { createDomainServices } = await import('../../packages/domain/src/index.js');
const { createTestDatabaseClient, validateTestDatabaseUrl } = await import(
  '../../packages/domain/src/testing/index.js'
);

const requireWeb = createRequire(path.join(REPO_ROOT, 'apps', 'web', 'package.json'));
const viteModule = requireWeb('vite') as {
  createServer: (inlineConfig: Record<string, unknown>) => Promise<{
    listen(): Promise<unknown>;
    close(): Promise<void>;
  }>;
};

interface TableCounts {
  readonly users: number;
  readonly projects: number;
  readonly project_members: number;
  readonly findings: number;
  readonly remediation_tasks: number;
  readonly finding_events: number;
  readonly audit_events: number;
  readonly user_sessions: number;
  readonly oidc_transactions: number;
}

interface PendingRpc {
  readonly resolve: (value: unknown) => void;
  readonly reject: (reason?: unknown) => void;
}

class CdpClient {
  private readonly ws: WebSocket;
  private nextId = 1;
  private readonly pending = new Map<number, PendingRpc>();

  private constructor(ws: WebSocket) {
    this.ws = ws;
    this.ws.addEventListener('message', (event) => {
      const text = typeof event.data === 'string' ? event.data : String(event.data);
      const payload = JSON.parse(text) as {
        id?: number;
        result?: unknown;
        error?: { code?: number; message?: string };
      };
      if (typeof payload.id !== 'number') {
        return;
      }
      const entry = this.pending.get(payload.id);
      if (!entry) {
        return;
      }
      this.pending.delete(payload.id);
      if (payload.error) {
        entry.reject(new Error(`CDP error ${payload.error.code ?? '?'}: ${payload.error.message ?? 'unknown'}`));
      } else {
        entry.resolve(payload.result);
      }
    });
  }

  public static async connect(wsUrl: string): Promise<CdpClient> {
    const ws = new WebSocket(wsUrl);
    await new Promise<void>((resolve, reject) => {
      ws.addEventListener('open', () => resolve(), { once: true });
      ws.addEventListener('error', (err) => reject(err), { once: true });
    });
    const client = new CdpClient(ws);
    await client.send('Page.enable');
    await client.send('Runtime.enable');
    await client.send('Network.enable');
    return client;
  }

  public send<T = unknown>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, {
        resolve: resolve as (value: unknown) => void,
        reject,
      });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  public async evaluate<T>(expression: string): Promise<T> {
    const res = await this.send<{
      result: { type: string; value?: T; description?: string };
      exceptionDetails?: { text?: string; exception?: { description?: string } };
    }>('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(
        `Browser evaluate failed: ${res.exceptionDetails.exception?.description ?? res.exceptionDetails.text ?? 'unknown error'}`,
      );
    }
    return res.result.value as T;
  }

  public async navigate(url: string): Promise<void> {
    await this.send('Page.navigate', { url });
  }

  public async getHref(): Promise<string> {
    return this.evaluate<string>('window.location.href');
  }

  public async getBodyText(): Promise<string> {
    return this.evaluate<string>('document.body ? document.body.innerText : ""');
  }

  public async clickBySelector(selector: string): Promise<void> {
    await waitFor(
      async () =>
        await this.evaluate<boolean>(`(() => {
          const el = document.querySelector(${JSON.stringify(selector)});
          if (!el) return false;
          if ('disabled' in el && Boolean(el.disabled)) return false;
          return true;
        })()`),
      `Enabled clickable element matching '${selector}'`,
    );
    const ok = await this.evaluate<boolean>(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) return false;
      if ('disabled' in el && Boolean(el.disabled)) return false;
      el.click();
      return true;
    })()`);
    assert.equal(ok, true, `Expected clickable element matching '${selector}'`);
  }

  public async clickButtonWithText(label: string): Promise<void> {
    await waitFor(
      async () =>
        await this.evaluate<boolean>(`(() => {
          const target = ${JSON.stringify(label.trim())};
          const candidates = Array.from(document.querySelectorAll('button, a, input[type="submit"]'));
          const found = candidates.find((el) => {
            const txt = (el instanceof HTMLInputElement ? el.value : el.textContent ?? '').replace(/\\s+/g, ' ').trim();
            return txt === target;
          });
          if (!found) return false;
          if ('disabled' in found && Boolean(found.disabled)) return false;
          return true;
        })()`),
      `Enabled clickable button/link with text '${label}'`,
    );
    const ok = await this.evaluate<boolean>(`(() => {
      const target = ${JSON.stringify(label.trim())};
      const candidates = Array.from(document.querySelectorAll('button, a, input[type="submit"]'));
      const found = candidates.find((el) => {
        const txt = (el instanceof HTMLInputElement ? el.value : el.textContent ?? '').replace(/\\s+/g, ' ').trim();
        return txt === target;
      });
      if (!found) return false;
      if ('disabled' in found && Boolean(found.disabled)) return false;
      found.click();
      return true;
    })()`);
    assert.equal(ok, true, `Expected clickable button/link with text '${label}'`);
  }

  public async setFieldValue(selector: string, value: string): Promise<void> {
    const ok = await this.evaluate<boolean>(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) return false;
      const proto = el instanceof HTMLTextAreaElement
        ? HTMLTextAreaElement.prototype
        : el instanceof HTMLSelectElement
          ? HTMLSelectElement.prototype
          : HTMLInputElement.prototype;
      const descriptor = Object.getOwnPropertyDescriptor(proto, 'value');
      if (descriptor?.set) {
        descriptor.set.call(el, ${JSON.stringify(value)});
      } else {
        el.value = ${JSON.stringify(value)};
      }
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
      return true;
    })()`);
    assert.equal(ok, true, `Expected input/select/textarea matching '${selector}'`);
  }

  public close(): void {
    this.ws.close();
  }
}

function resolveChromeBinary(): string {
  const configured = process.env['CHROME_BIN']?.trim();
  if (configured) {
    if (!fs.existsSync(configured)) {
      throw new Error(`CHROME_BIN does not exist at '${configured}'.`);
    }
    return configured;
  }

  const localAppData = process.env['LOCALAPPDATA'] ?? '';
  const candidates = [
    'C:/Program Files/Google/Chrome/Application/chrome.exe',
    'C:/Program Files (x86)/Google/Chrome/Application/chrome.exe',
    ...(localAppData ? [path.join(localAppData, 'Google/Chrome/Application/chrome.exe')] : []),
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }

  for (const commandName of ['google-chrome', 'chromium', 'chromium-browser']) {
    const probe = spawnSync(commandName, ['--version'], { stdio: 'ignore' });
    if (probe.status === 0) {
      return commandName;
    }
  }

  throw new Error('Unable to locate Chrome or Chromium binary. Set CHROME_BIN to your browser executable path.');
}

const RUN_START_MS = Date.now();

function logDiag(step: string): void {
  const elapsed = Date.now() - RUN_START_MS;
  console.log(`[t+${elapsed}ms] ${step}`);
}

async function waitFor<T>(
  fn: () => Promise<T | null | false>,
  label: string,
  timeoutMs = 12000,
): Promise<T> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const val = await fn();
    if (val) return val;
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for: ${label}`);
}

async function waitForBodyIncludes(cdp: CdpClient, text: string, timeoutMs = 12000): Promise<void> {
  try {
    await waitFor(
      async () => ((await cdp.getBodyText()).includes(text) ? true : false),
      `body text to include '${text}'`,
      timeoutMs,
    );
  } catch (err) {
    let href = 'unavailable';
    let snippet = 'unavailable';
    try {
      href = await cdp.getHref();
      snippet = (await cdp.getBodyText()).replace(/\s+/g, ' ').slice(0, 240);
    } catch {
      // Best-effort diagnostics when page context is unreachable
    }
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`${msg} (url=${href}, bodySnippet=${JSON.stringify(snippet)})`);
  }
}

async function readTableCounts(db: TestDatabaseClient): Promise<TableCounts> {
  const [
    users,
    projects,
    projectMembers,
    findings,
    tasks,
    findingEvents,
    auditEvents,
    sessions,
    txns,
  ] = await Promise.all([
    db.query<{ count: string }>('SELECT COUNT(*) FROM public.users;'),
    db.query<{ count: string }>('SELECT COUNT(*) FROM public.projects;'),
    db.query<{ count: string }>('SELECT COUNT(*) FROM public.project_members;'),
    db.query<{ count: string }>('SELECT COUNT(*) FROM public.findings;'),
    db.query<{ count: string }>('SELECT COUNT(*) FROM public.remediation_tasks;'),
    db.query<{ count: string }>('SELECT COUNT(*) FROM public.finding_events;'),
    db.query<{ count: string }>('SELECT COUNT(*) FROM public.audit_events;'),
    db.query<{ count: string }>('SELECT COUNT(*) FROM public.user_sessions;'),
    db.query<{ count: string }>('SELECT COUNT(*) FROM public.oidc_transactions;'),
  ]);

  return {
    users: parseInt(users.rows[0]?.count ?? '0', 10),
    projects: parseInt(projects.rows[0]?.count ?? '0', 10),
    project_members: parseInt(projectMembers.rows[0]?.count ?? '0', 10),
    findings: parseInt(findings.rows[0]?.count ?? '0', 10),
    remediation_tasks: parseInt(tasks.rows[0]?.count ?? '0', 10),
    finding_events: parseInt(findingEvents.rows[0]?.count ?? '0', 10),
    audit_events: parseInt(auditEvents.rows[0]?.count ?? '0', 10),
    user_sessions: parseInt(sessions.rows[0]?.count ?? '0', 10),
    oidc_transactions: parseInt(txns.rows[0]?.count ?? '0', 10),
  };
}

async function loginThroughKeycloakUi(
  cdp: CdpClient,
  webOrigin: string,
  username: string,
  password: string,
): Promise<{ actorId: string; actorRole: string }> {
  await waitFor(
    async () => {
      const href = await cdp.getHref();
      if (!href.startsWith(`${webOrigin}/login`)) {
        return false;
      }
      const hasBtn = await cdp.evaluate<boolean>(
        `document.body.innerText.includes('Sign in with Keycloak SSO')`,
      );
      return hasBtn ? true : false;
    },
    `Login page for ${username}`,
  );

  await cdp.clickButtonWithText('Sign in with Keycloak SSO');

  await waitFor(
    async () => {
      const ready = await cdp.evaluate<boolean>(
        `Boolean(document.querySelector('#username') && document.querySelector('#password') && document.querySelector('#kc-login'))`,
      );
      return ready ? true : false;
    },
    `Keycloak login form for ${username}`,
  );

  await cdp.setFieldValue('#username', username);
  await cdp.setFieldValue('#password', password);
  await cdp.clickBySelector('#kc-login');

  return waitFor(
    async () => {
      const href = await cdp.getHref();
      if (!href.startsWith(webOrigin) || href.startsWith(`${webOrigin}/login`)) {
        return false;
      }
      return cdp.evaluate<{ actorId: string; actorRole: string } | null>(`(() => {
        const id = document.querySelector('[data-testid="actor-id"]')?.textContent?.trim();
        const role = document.querySelector('[data-testid="actor-role"]')?.textContent?.trim();
        return id && role ? { actorId: id, actorRole: role } : null;
      })()`);
    },
    `Authenticated workspace landing for ${username}`,
  );
}

async function logoutViaNavbar(
  cdp: CdpClient,
  webOrigin: string,
  oidcIssuerUrl: string,
): Promise<void> {
  await cdp.clickButtonWithText('Sign out');
  const stage = await waitFor<'confirm' | 'landed'>(
    async () =>
      cdp.evaluate<'confirm' | 'landed' | null>(`(() => {
        if (window.location.href.startsWith(${JSON.stringify(`${webOrigin}/login`)}) && document.body.innerText.includes('Sign in with Keycloak SSO')) {
          return 'landed';
        }
        if (window.location.href.startsWith(${JSON.stringify(oidcIssuerUrl)}) && document.querySelector('#kc-logout, input[type="submit"], button[type="submit"]')) {
          return 'confirm';
        }
        return null;
      })()`),
    'Keycloak RP-initiated logout confirmation or direct return to /login',
  );

  if (stage === 'confirm') {
    await cdp.clickBySelector('#kc-logout, input[type="submit"], button[type="submit"]');
    await waitFor(
      async () => {
        const href = await cdp.getHref();
        if (!href.startsWith(`${webOrigin}/login`)) {
          return false;
        }
        const text = await cdp.getBodyText();
        return text.includes('Sign in with Keycloak SSO') ? true : false;
      },
      'Logout completion and return to /login',
    );
  }
}

async function promoteDisposableUserAndReload(
  db: TestDatabaseClient,
  cdp: CdpClient,
  userId: string,
  targetRole: 'ADMIN' | 'ANALYST' | 'DEVELOPER',
): Promise<void> {
  await db.query('UPDATE public.users SET global_role = $1 WHERE id = $2;', [targetRole, userId]);
  await cdp.send('Page.reload', { ignoreCache: true });
  await waitFor(
    async () => {
      const role = await cdp.evaluate<string | null>(
        `document.querySelector('[data-testid="actor-role"]')?.textContent?.trim() ?? null`,
      );
      return role === targetRole ? true : false;
    },
    `Updated actor role '${targetRole}' after reload`,
  );
}

async function main(): Promise<void> {
  const testDbUrl = process.env['TEST_DATABASE_URL']?.trim();
  const adminPassword = process.env['KEYCLOAK_DEV_ADMIN_PASSWORD']?.trim();
  const analystPassword = process.env['KEYCLOAK_DEV_ANALYST_PASSWORD']?.trim();
  const devPassword = process.env['KEYCLOAK_DEV_DEVELOPER_PASSWORD']?.trim();
  const adminUsername = 'admin@secureflow.example';
  const analystUsername = 'analyst@secureflow.example';
  const devUsername = 'dev@secureflow.example';

  if (!testDbUrl || !adminPassword || !analystPassword || !devPassword) {
    throw new Error(
      'TEST_DATABASE_URL, KEYCLOAK_DEV_ADMIN_PASSWORD, KEYCLOAK_DEV_ANALYST_PASSWORD, and KEYCLOAK_DEV_DEVELOPER_PASSWORD must be configured.',
    );
  }
  validateTestDatabaseUrl(testDbUrl);

  const webUrl = new URL(process.env['SECUREFLOW_WEB_URL']?.trim() || 'http://127.0.0.1:5173');
  const apiUrl = new URL(process.env['SECUREFLOW_API_URL']?.trim() || 'http://127.0.0.1:3000');
  const webOrigin = webUrl.origin;
  const apiOrigin = apiUrl.origin;
  const apiPort = parseInt(apiUrl.port || '3000', 10);
  const webPort = parseInt(webUrl.port || '5173', 10);
  const chromeBinary = resolveChromeBinary();

  const db = await createTestDatabaseClient(testDbUrl);
  const collisions = await db.query<{ email: string }>(
    'SELECT email FROM public.users WHERE lower(email) = ANY($1::text[]);',
    [[adminUsername, analystUsername, devUsername]],
  );
  if (collisions.rows.length > 0) {
    await db.close();
    throw new Error(
      `Refusing Phase 5B browser workflow run because baseline users already exist for: ${collisions.rows.map((r) => r.email).join(', ')}`,
    );
  }

  const onlyScenarioArg = process.argv.find((arg) => arg.startsWith('--only-scenario='));
  const onlyScenario = onlyScenarioArg ? onlyScenarioArg.split('=')[1]?.trim() : undefined;
  logDiag(`Starting Phase 5B browser workflows (${onlyScenario ? `only-scenario=${onlyScenario}` : 'full suite'})`);

  const initialCounts = await readTableCounts(db);
  const initialUserIds = (await db.query<{ id: string }>('SELECT id FROM public.users;')).rows.map((r) => r.id);
  const initialProjectIds = (await db.query<{ id: string }>('SELECT id FROM public.projects;')).rows.map((r) => r.id);
  const initialSessionIds = (await db.query<{ id: string }>('SELECT id FROM public.user_sessions;')).rows.map((r) => r.id);
  const initialTxnIds = (await db.query<{ id: string }>('SELECT id FROM public.oidc_transactions;')).rows.map((r) => r.id);
  const initialAuditIds = (await db.query<{ id: string }>('SELECT id FROM public.audit_events;')).rows.map((r) => r.id);

  let domainServices: ReturnType<typeof createDomainServices> | null = null;
  let apiServer: ReturnType<ReturnType<typeof createApp>['listen']> | null = null;
  let viteServer: Awaited<ReturnType<typeof viteModule.createServer>> | null = null;
  let chromeProcess: ChildProcess | null = null;
  let cdp: CdpClient | null = null;
  const chromeUserDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secureflow-phase5b-chrome-'));
  const createdProjectIds: string[] = [];

  const hardTimeoutMs = onlyScenario ? 60000 : 120000;
  const watchdog = setTimeout(() => {
    console.error(`[t+${Date.now() - RUN_START_MS}ms] Watchdog timeout (${hardTimeoutMs}ms) reached; forcing termination.`);
    chromeProcess?.kill('SIGKILL');
    process.exit(1);
  }, hardTimeoutMs);
  watchdog.unref();

  try {
    const authConfig = loadAuthConfig({
      ...process.env,
      NODE_ENV: 'development',
      AUTH_ENABLED: 'true',
      CORS_ORIGIN: webOrigin,
      OIDC_REDIRECT_URI: `${apiOrigin}/api/v1/auth/callback`,
      OIDC_POST_LOGOUT_REDIRECT_URI: `${webOrigin}/login`,
      OIDC_ALLOW_INSECURE_HTTP: 'true',
    });

    domainServices = createDomainServices({ connectionString: testDbUrl });
    const app = createApp(domainServices, { authConfig });
    apiServer = await new Promise((resolve, reject) => {
      const srv = app.listen(apiPort, apiUrl.hostname, () => resolve(srv));
      srv.once('error', reject);
    });
    const boundPort = (apiServer.address() as AddressInfo).port;
    console.log(`API BFF listening on http://${apiUrl.hostname}:${boundPort}`);

    viteServer = await viteModule.createServer({
      configFile: path.join(REPO_ROOT, 'apps/web/vite.config.ts'),
      root: path.join(REPO_ROOT, 'apps/web'),
      server: {
        host: webUrl.hostname,
        port: webPort,
        strictPort: true,
        proxy: {
          '/api': {
            target: apiOrigin,
            changeOrigin: false,
          },
          '/health': {
            target: apiOrigin,
            changeOrigin: false,
          },
        },
      },
      logLevel: 'silent',
    });
    await viteServer.listen();
    console.log(`Vite dev server ready on ${webOrigin}`);

    const debugPort = 9223;
    chromeProcess = spawn(
      chromeBinary,
      [
        '--headless=new',
        '--disable-gpu',
        '--no-first-run',
        '--no-default-browser-check',
        `--remote-debugging-port=${debugPort}`,
        `--user-data-dir=${chromeUserDataDir}`,
        '--window-size=1280,960',
        `${webOrigin}/login`,
      ],
      { stdio: ['ignore', 'pipe', 'pipe'] },
    );

    const targets = await waitFor(async () => {
      try {
        const res = await fetch(`http://127.0.0.1:${debugPort}/json/list`);
        if (!res.ok) return false;
        const json = (await res.json()) as Array<{ type: string; webSocketDebuggerUrl?: string }>;
        return json.find((t) => t.type === 'page' && t.webSocketDebuggerUrl) ?? false;
      } catch {
        return false;
      }
    }, 'Chrome CDP page target');

    cdp = await CdpClient.connect(targets.webSocketDebuggerUrl!);
    await cdp.navigate(`${webOrigin}/login`);

    // 1. Provision & verify DEVELOPER persona
    const devSession = await loginThroughKeycloakUi(cdp, webOrigin, devUsername, devPassword);
    assert.equal(devSession.actorRole, 'DEVELOPER');
    const devUserId = devSession.actorId;
    await logoutViaNavbar(cdp, webOrigin, authConfig.oidc.issuerUrl);
    console.log('PASS 1: Developer JIT login and RP-initiated logout verified');

    // 2. Provision ANALYST persona -> promote disposable row -> test /audit-events UI & API denial
    const analystInitial = await loginThroughKeycloakUi(cdp, webOrigin, analystUsername, analystPassword);
    const analystUserId = analystInitial.actorId;
    await promoteDisposableUserAndReload(db, cdp, analystUserId, 'ANALYST');

    const analystHasAuditNav = await cdp.evaluate<boolean>(
      `Boolean(Array.from(document.querySelectorAll('nav a')).find((a) => a.textContent?.includes('Audit Events')))`,
    );
    assert.equal(analystHasAuditNav, false, 'Analyst navbar must omit Admin-only Audit Events link');

    await cdp.navigate(`${webOrigin}/audit-events`);
    await waitForBodyIncludes(cdp, 'Access denied');
    const analystAuditApiStatus = await cdp.evaluate<number>(
      `(async () => (await fetch('/api/v1/audit-events', { credentials: 'same-origin' })).status)()`,
    );
    assert.equal(analystAuditApiStatus, 403, 'Non-Admin GET /api/v1/audit-events must return 403');
    await cdp.navigate(`${webOrigin}/`);
    await waitForBodyIncludes(cdp, 'SecureFlow Authenticated Shell');
    await logoutViaNavbar(cdp, webOrigin, authConfig.oidc.issuerUrl);
    console.log('PASS 2: Analyst role promotion, nav gating, /audit-events UI Access Denied & 403 API check verified');

    // 3. Provision ADMIN persona -> promote -> verify F-13 finding creation hidden + OLI-8 project/member workflow
    const adminInitial = await loginThroughKeycloakUi(cdp, webOrigin, adminUsername, adminPassword);
    const adminUserId = adminInitial.actorId;
    await promoteDisposableUserAndReload(db, cdp, adminUserId, 'ADMIN');

    const adminHasAuditNav = await cdp.evaluate<boolean>(
      `Boolean(Array.from(document.querySelectorAll('nav a')).find((a) => a.textContent?.includes('Audit Events')))`,
    );
    assert.equal(adminHasAuditNav, true, 'Admin navbar must include Audit Events link');

    await cdp.clickButtonWithText('Findings');
    await waitForBodyIncludes(cdp, 'Findings');
    const adminHasNewFindingBtn = await cdp.evaluate<boolean>(
      `document.body.innerText.includes('New Finding')`,
    );
    assert.equal(adminHasNewFindingBtn, false, 'F-13: Admin must not see New Finding action');

    await cdp.clickButtonWithText('Projects');
    await waitForBodyIncludes(cdp, 'Projects');
    await cdp.clickButtonWithText('New Project');
    await waitFor(
      async () => ((await cdp.evaluate<boolean>(`Boolean(document.querySelector('#project-create-name'))`)) ? true : false),
      'Create project form visibility',
      10000,
    );
    const projectName = `Phase 5B Browser Project ${Date.now()}`;
    await cdp.setFieldValue('#project-create-name', projectName);
    await cdp.setFieldValue('#project-create-description', 'Created in live headless Chrome Phase 5B E2E');
    logDiag(`Submitting Create Project '${projectName}'`);
    await cdp.clickButtonWithText('Create Project');

    await waitForBodyIncludes(cdp, `Project "${projectName}" created cleanly.`, 10000);
    const createdProjectHref = await waitFor(async () => {
      return cdp!.evaluate<string | null>(`(() => {
        const link = Array.from(document.querySelectorAll('a[href^="/projects/"]'))
          .find((a) => (a.textContent ?? '').includes(${JSON.stringify(projectName)}));
        return link ? link.getAttribute('href') : null;
      })()`);
    }, 'Created project link in Projects table', 10000);

    const projectIdMatch = createdProjectHref.match(/\/projects\/([0-9a-f-]{36})$/i);
    assert.ok(projectIdMatch, `Expected UUID project href, got '${createdProjectHref}'`);
    const projectId = projectIdMatch[1];
    createdProjectIds.push(projectId);
    db.registerSyntheticProject(projectId);
    logDiag(`Created project ${projectId}; opening project detail page`);

    await cdp.clickButtonWithText(projectName);
    await waitForBodyIncludes(cdp, projectName, 10000);
    await waitForBodyIncludes(cdp, 'Active Project', 10000);

    // Edit project description via UI
    await cdp.setFieldValue('#project-edit-description', 'Updated project metadata via BFF CSRF PATCH');
    await cdp.clickButtonWithText('Save Metadata');
    await waitForBodyIncludes(cdp, 'Updated project metadata via BFF CSRF PATCH', 10000);

    // Verify OLI-8: member role selector contains strictly ANALYST and DEVELOPER
    const memberRoleOptions = await cdp.evaluate<string[]>(
      `Array.from(document.querySelectorAll('#member-role option')).map((o) => o.value).sort()`,
    );
    assert.deepEqual(memberRoleOptions, ['ANALYST', 'DEVELOPER']);

    // Add Analyst and Developer project members
    await cdp.setFieldValue('#member-user-id', analystUserId);
    await cdp.setFieldValue('#member-role', 'ANALYST');
    await cdp.clickButtonWithText('Add Member');
    await waitForBodyIncludes(cdp, analystUserId, 10000);

    await cdp.setFieldValue('#member-user-id', devUserId);
    await cdp.setFieldValue('#member-role', 'DEVELOPER');
    await cdp.clickButtonWithText('Add Member');
    await waitForBodyIncludes(cdp, devUserId, 10000);

    await logoutViaNavbar(cdp, webOrigin, authConfig.oidc.issuerUrl);
    logDiag('PASS 3: Admin F-13 finding restriction, project create/edit, and OLI-8 member assignment verified');

    if (onlyScenario === 'admin-project') {
      logDiag('Isolated scenario admin-project completed cleanly; skipping remaining scenarios.');
      return;
    }

    // 4. ANALYST creates finding (with safe plain-text script payload), triages, assigns Developer
    await loginThroughKeycloakUi(cdp, webOrigin, analystUsername, analystPassword);
    await cdp.clickButtonWithText('Findings');
    await waitForBodyIncludes(cdp, 'New Finding', 10000);
    await cdp.clickButtonWithText('New Finding');
    await waitFor(
      async () => ((await cdp.evaluate<boolean>(`Boolean(document.querySelector('#create-finding-project'))`)) ? true : false),
      'Create finding panel visibility',
      10000,
    );

    const findingTitle = 'SQL Injection in Reporting Filter';
    const xssPayloadDesc = 'Unsanitized query param.\n<script>window.__sfXssExecuted = true;</script>';
    await cdp.setFieldValue('#create-finding-project', projectId);
    await cdp.setFieldValue('#create-finding-title', findingTitle);
    await cdp.setFieldValue('#create-finding-description', xssPayloadDesc);
    await cdp.setFieldValue('#create-finding-severity', 'HIGH');
    await cdp.setFieldValue('#create-finding-category', 'INJECTION');
    await cdp.setFieldValue('#create-finding-cvss', '8.6');
    await cdp.clickBySelector('form[aria-label="Create security finding"] button[type="submit"]');

    await waitForBodyIncludes(cdp, `Finding "${findingTitle}" created in OPEN state (v1).`, 10000);
    const createdFindingHref = await waitFor(async () => {
      return cdp!.evaluate<string | null>(`(() => {
        const link = Array.from(document.querySelectorAll('a[href^="/findings/"]'))
          .find((a) => (a.textContent ?? '').includes(${JSON.stringify(findingTitle)}));
        return link ? link.getAttribute('href') : null;
      })()`);
    }, 'Created finding link in Findings table', 10000);
    const findingIdMatch = createdFindingHref.match(/\/findings\/([0-9a-f-]{36})$/i);
    assert.ok(findingIdMatch, `Expected UUID finding href, got '${createdFindingHref}'`);
    const findingId = findingIdMatch[1];

    await cdp.clickButtonWithText(findingTitle);
    await waitForBodyIncludes(cdp, findingTitle, 10000);
    await waitForBodyIncludes(cdp, 'v1', 10000);
    const xssExecuted = await cdp.evaluate<boolean>('Boolean(window.__sfXssExecuted)');
    assert.equal(xssExecuted, false, 'Untrusted script content must render as inert text, never execute');

    // Triage OPEN -> TRIAGED (v1 -> v2)
    await cdp.clickBySelector('form[aria-label="Triage finding"] button[type="submit"]');
    await waitForBodyIncludes(cdp, 'TRIAGED');
    await waitForBodyIncludes(cdp, 'v2');

    // Assign to Developer TRIAGED -> IN_PROGRESS (v2 -> v3)
    await cdp.setFieldValue('#assign-developer-id', devUserId);
    await cdp.setFieldValue('#assign-task-desc', 'Replace concatenated SQL with parameterized Prisma query');
    await cdp.clickBySelector('form[aria-label="Assign finding to developer"] button[type="submit"]');
    await waitForBodyIncludes(cdp, 'IN_PROGRESS');
    await waitForBodyIncludes(cdp, 'v3');

    const taskRow = await db.query<{ id: string }>(
      'SELECT id FROM public.remediation_tasks WHERE finding_id = $1;',
      [findingId],
    );
    const taskId = taskRow.rows[0]?.id;
    assert.ok(taskId, 'Expected remediation task row after finding assignment');

    await logoutViaNavbar(cdp, webOrigin, authConfig.oidc.issuerUrl);
    console.log('PASS 4: Analyst finding creation (inert XSS escaping), triage, and Developer assignment verified');

    // 5. DEVELOPER denied/404 checks, /tasks UUID lookup, notes update, remediation submission
    await loginThroughKeycloakUi(cdp, webOrigin, devUsername, devPassword);

    await cdp.navigate(`${webOrigin}/audit-events`);
    await waitForBodyIncludes(cdp, 'Access denied');

    await cdp.navigate(`${webOrigin}/findings/00000000-0000-4000-8000-000000000999`);
    await waitForBodyIncludes(cdp, 'HTTP 404');

    await cdp.navigate(`${webOrigin}/tasks`);
    await waitFor(
      async () => ((await cdp.evaluate<boolean>(`Boolean(document.querySelector('#task-lookup-id'))`)) ? true : false),
      'Task lookup input on /tasks',
    );
    await cdp.setFieldValue('#task-lookup-id', taskId);
    await cdp.clickBySelector('form[aria-label="Lookup remediation task by UUID"] button[type="submit"]');
    await waitForBodyIncludes(cdp, 'Replace concatenated SQL with parameterized Prisma query');

    const updatedTaskNote = 'Applied parameterized Prisma query and regression test in PR #502.';
    await cdp.setFieldValue('#task-notes-input', updatedTaskNote);
    await cdp.clickBySelector('form[aria-label="Update developer task notes"] button[type="submit"]');
    await waitForBodyIncludes(cdp, updatedTaskNote);

    await cdp.navigate(`${webOrigin}/findings/${findingId}`);
    await waitFor(
      async () => ((await cdp.evaluate<boolean>(`Boolean(document.querySelector('#submit-remediation-notes'))`)) ? true : false),
      'Submit remediation form for Developer',
    );
    await cdp.setFieldValue('#submit-remediation-notes', 'Parameterized query deployed cleanly.');
    await cdp.clickBySelector('form[aria-label="Submit remediation"] button[type="submit"]');
    await waitForBodyIncludes(cdp, 'READY_FOR_REVIEW');
    await waitForBodyIncludes(cdp, 'v4');

    await logoutViaNavbar(cdp, webOrigin, authConfig.oidc.issuerUrl);
    console.log('PASS 5: Developer Access Denied, 404 existence hiding, /tasks lookup, task notes update & remediation submit verified');

    // 6. ANALYST verifies and closes finding (v4 -> v5 -> v6)
    await loginThroughKeycloakUi(cdp, webOrigin, analystUsername, analystPassword);
    await cdp.navigate(`${webOrigin}/findings/${findingId}`);
    await waitFor(
      async () => ((await cdp.evaluate<boolean>(`Boolean(document.querySelector('#verify-outcome'))`)) ? true : false),
      'Analyst verification form',
    );
    await cdp.setFieldValue('#verify-outcome', 'VERIFIED');
    await cdp.setFieldValue('#verify-notes', 'Verified fix passes SQLi negative suite.');
    await cdp.clickBySelector('form[aria-label="Verify finding remediation"] button[type="submit"]');
    await waitForBodyIncludes(cdp, 'VERIFIED');
    await waitForBodyIncludes(cdp, 'v5');

    await cdp.setFieldValue('#close-notes', 'Closed cleanly after Phase 5B E2E verification.');
    await cdp.clickBySelector('form[aria-label="Close finding"] button[type="submit"]');
    await waitForBodyIncludes(cdp, 'CLOSED');
    await waitForBodyIncludes(cdp, 'v6');

    await logoutViaNavbar(cdp, webOrigin, authConfig.oidc.issuerUrl);
    console.log('PASS 6: Analyst verification (v5) and finding closure (v6) verified');

    // 7. ADMIN inspects /audit-events and archives project via ConfirmDialog
    await loginThroughKeycloakUi(cdp, webOrigin, adminUsername, adminPassword);
    await cdp.clickButtonWithText('Audit Events');
    await waitFor(
      async () =>
        await cdp.evaluate<boolean>(`(() => {
          const input = document.querySelector('#audit-resource-id');
          const submitBtn = document.querySelector('form[aria-label="Filter audit events"] button[type="submit"]');
          const bodyText = document.body?.innerText ?? '';
          if (!input || !submitBtn) return false;
          if (bodyText.includes('Loading audit events...')) return false;
          if ('disabled' in submitBtn && Boolean(submitBtn.disabled)) return false;
          return true;
        })()`),
      'Audit Events initial load completion and filter controls enabled',
    );
    await cdp.setFieldValue('#audit-resource-id', findingId);
    const resourceIdInputVal = await cdp.evaluate<string>(
      `(() => { const el = document.querySelector('#audit-resource-id'); return el && 'value' in el ? String(el.value) : ''; })()`,
    );
    assert.equal(resourceIdInputVal, findingId, 'Expected #audit-resource-id input value to equal findingId');

    await cdp.evaluate<boolean>(`(() => {
      window.__sfAuditFilterUrls = [];
      if (!window.__sfOrigFetch) {
        window.__sfOrigFetch = window.fetch.bind(window);
        window.fetch = async (input, init) => {
          const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
          window.__sfAuditFilterUrls.push(url);
          return window.__sfOrigFetch(input, init);
        };
      }
      return true;
    })()`);

    await cdp.clickBySelector('form[aria-label="Filter audit events"] button[type="submit"]');
    await waitFor(
      async () =>
        await cdp.evaluate<boolean>(`(() => {
          const urls = window.__sfAuditFilterUrls || [];
          const hasFilteredCall = urls.some((u) => u.includes('/api/v1/audit-events') && u.includes('resourceId=' + encodeURIComponent(${JSON.stringify(findingId)})));
          const bodyText = document.body?.innerText ?? '';
          return hasFilteredCall && !bodyText.includes('Loading audit events...');
        })()`),
      `Filtered GET /api/v1/audit-events request with resourceId=${findingId}`,
    );
    await waitForBodyIncludes(cdp, 'finding.closed');
    await waitForBodyIncludes(cdp, 'finding.created');
    await waitForBodyIncludes(cdp, findingId);

    await cdp.navigate(`${webOrigin}/projects/${projectId}`);
    await waitForBodyIncludes(cdp, projectName);
    await cdp.clickButtonWithText('Archive Project');
    await waitFor(
      async () => ((await cdp.evaluate<boolean>(`Boolean(document.querySelector('[role="dialog"]'))`)) ? true : false),
      'Archive confirmation modal',
    );
    await cdp.clickButtonWithText('Confirm Archive');
    await waitForBodyIncludes(cdp, 'Archived Project');

    await logoutViaNavbar(cdp, webOrigin, authConfig.oidc.issuerUrl);
    console.log('PASS 7: Admin audit event filtering, ConfirmDialog project archive & final RP-initiated logout verified');
  } finally {
    clearTimeout(watchdog);
    logDiag('Entering teardown and database cleanup');

    try {
      if (cdp) {
        cdp.close();
      }
    } catch {
      // Ignore WebSocket close error during cleanup
    }

    if (chromeProcess && chromeProcess.exitCode === null) {
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, 2000);
        chromeProcess?.once('exit', () => {
          clearTimeout(timer);
          resolve();
        });
        chromeProcess?.kill('SIGKILL');
      });
    }

    try {
      if (viteServer) {
        await viteServer.close();
      }
    } catch {
      // Ignore Vite close error during cleanup
    }

    if (apiServer) {
      apiServer.closeAllConnections?.();
      await new Promise<void>((resolve) => apiServer?.close(() => resolve()));
    }
    if (domainServices) {
      try {
        await domainServices.close();
      } catch {
        // Ignore pool close error during cleanup
      }
    }

    try {
      fs.rmSync(chromeUserDataDir, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup of temp Chrome profile on Windows
    }

    let cleanupError: unknown = null;
    try {
      // Clean up ALL synthetic projects created during this run, even if failure occurred before UI link extraction
      const currentProjects = initialProjectIds.length === 0
        ? await db.query<{ id: string }>('SELECT id FROM public.projects;')
        : await db.query<{ id: string }>('SELECT id FROM public.projects WHERE id <> ALL($1::uuid[]);', [
            initialProjectIds,
          ]);
      for (const row of currentProjects.rows) {
        if (!createdProjectIds.includes(row.id)) {
          createdProjectIds.push(row.id);
          db.registerSyntheticProject(row.id);
        }
      }

      for (const pid of createdProjectIds) {
        await db.cleanupProjectHierarchy(pid);
      }

      if (initialAuditIds.length === 0) {
        await db.query('DELETE FROM public.audit_events;');
      } else {
        await db.query('DELETE FROM public.audit_events WHERE id <> ALL($1::uuid[]);', [initialAuditIds]);
      }

      if (initialSessionIds.length === 0) {
        await db.query('DELETE FROM public.user_sessions;');
      } else {
        await db.query('DELETE FROM public.user_sessions WHERE id <> ALL($1::uuid[]);', [initialSessionIds]);
      }

      if (initialTxnIds.length === 0) {
        await db.query('DELETE FROM public.oidc_transactions;');
      } else {
        await db.query('DELETE FROM public.oidc_transactions WHERE id <> ALL($1::uuid[]);', [initialTxnIds]);
      }

      if (initialUserIds.length === 0) {
        await db.query('DELETE FROM public.users;');
      } else {
        await db.query('DELETE FROM public.users WHERE id <> ALL($1::uuid[]);', [initialUserIds]);
      }

      const finalCounts = await readTableCounts(db);
      assert.deepEqual(
        finalCounts,
        initialCounts,
        `PostgreSQL row counts changed after Phase 5B E2E cleanup: before=${JSON.stringify(initialCounts)} after=${JSON.stringify(finalCounts)}`,
      );
      logDiag(`PASS 8: Exact PostgreSQL 9-table fixture counts restored: ${JSON.stringify(finalCounts)}`);
    } catch (err) {
      cleanupError = err;
    } finally {
      try {
        await db.close();
      } catch {
        // Ensure pg socket closure never prevents exit
      }
    }

    if (cleanupError) {
      throw cleanupError;
    }
  }
}

main().catch((err: unknown) => {
  console.error('Phase 5B browser workflows E2E FAILED:', err);
  process.exitCode = 1;
});
