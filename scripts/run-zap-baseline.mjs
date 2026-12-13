/**
 * SecureFlow — Isolated OWASP ZAP Passive Baseline & Automation Framework Assessment Runner
 *
 * Implements P7-05 / P7-08 isolated passive DAST execution against a disposable,
 * network-isolated `secureflow-zap-test` Compose environment:
 *   1. Starts disposable PostgreSQL 17 (`127.0.0.1:15433`, DB `secureflow_zap_test`),
 *      verifies DB identity, applies Prisma migrations, and seeds synthetic fixtures.
 *   2. Starts disposable Keycloak 26.8.2, REST API, MCP Resource Server, and hardened
 *      Frontend static bundle server exclusively on `secureflow-zap-test_zap-internal` (`internal: true`).
 *   3. Verifies internal Docker network isolation (`Internal: true`, zero default gateway)
 *      without issuing external internet requests.
 *   4. Executes official `zap-baseline.py` scans (passive-only, form submission disabled,
 *      conservative `1000ms` pacing <= 60 req/min) against Frontend, REST API, and MCP Server.
 *   5. Executes an in-network MCP JSON-RPC semantic authorization verifier + official
 *      ZAP Automation Framework (`requestor` + `passiveScan-wait` + `report`) passive
 *      assessment covering unauthenticated routes, negative-auth BOLA checks, 404 resource
 *      checks, authenticated BFF API read routes, and authenticated MCP tool calls.
 *   6. Evaluates all outputs against `infra/zap/zap-acceptance-policy.json`, writes raw
 *      reports ONLY to `--report-dir` outside Git, stores a sanitized summary JSON, and
 *      always tears down `secureflow-zap-test`.
 */

import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { evaluateZapPolicy } from './evaluate-zap-policy.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');
const ZAP_COMPOSE_FILE = path.join(REPO_ROOT, 'infra/zap/compose.zap.yaml');
const REALM_TEMPLATE_FILE = path.join(REPO_ROOT, 'infra/keycloak/secureflow-realm.json');
const COMPOSE_PROJECT = 'secureflow-zap-test';
const INTERNAL_NETWORK = `${COMPOSE_PROJECT}_zap-internal`;

const ZAP_IMMUTABLE_IMAGE =
  'ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c';
const NODE_IMMUTABLE_IMAGE =
  'node@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4';

const requireDomain = createRequire(path.join(REPO_ROOT, 'packages/domain/package.json'));
const pg = requireDomain('pg');

const SYNTHETIC_IDS = {
  adminUserId: '11111111-1111-4111-8111-111111111101',
  foreignAnalystUserId: '11111111-1111-4111-8111-111111111102',
  alphaProjectId: '22222222-2222-4222-8222-222222222201',
  betaProjectId: '22222222-2222-4222-8222-222222222202',
  alphaFindingId: '33333333-3333-4333-8333-333333333301',
  betaFindingId: '33333333-3333-4333-8333-333333333302',
  alphaTaskId: '44444444-4444-4444-8444-444444444401',
};

function sanitizeLogText(text) {
  return String(text ?? '')
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]{10,}/gi, 'Bearer [REDACTED_TOKEN]')
    .replace(/(sf_session|__Host-sf_session)=[^;\s"'<]+/gi, '$1=[REDACTED_SESSION]')
    .replace(/postgres(?:ql)?:\/\/[^:\s]+:[^@\s]+@/gi, 'postgresql://[REDACTED]:[REDACTED]@')
    .replace(/eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, '[REDACTED_JWT]');
}

function parseArgs(argv) {
  let reportDir = '';
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--report-dir' && argv[i + 1]) {
      reportDir = path.resolve(argv[i + 1]);
      i += 1;
    }
  }
  if (!reportDir) {
    reportDir = path.join(os.tmpdir(), `secureflow-zap-reports-${Date.now()}`);
  }
  const relToRepo = path.relative(REPO_ROOT, reportDir);
  if (!relToRepo.startsWith('..') && !path.isAbsolute(relToRepo)) {
    throw new Error(
      `Refusing --report-dir inside repository (${reportDir}); raw ZAP reports must be stored outside the public Git repo.`,
    );
  }
  return { reportDir };
}

function toDockerMountPath(winOrPosixPath) {
  return path.resolve(winOrPosixPath).replace(/\\/g, '/');
}

function ensureContainerWritableDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true });
  if (process.platform !== 'win32') {
    fs.chmodSync(dirPath, 0o777);
  }
}

function randomSecret(bytes = 24) {
  return crypto.randomBytes(bytes).toString('hex');
}

function runCommand(cmd, args, options = {}) {
  try {
    return execFileSync(cmd, args, {
      cwd: options.cwd ?? REPO_ROOT,
      env: options.env ?? process.env,
      encoding: 'utf8',
      timeout: options.timeout ?? 300_000,
      stdio: options.stdio ?? 'pipe',
    });
  } catch (err) {
    const stderr = sanitizeLogText(err?.stderr ?? '');
    const msg = sanitizeLogText(err instanceof Error ? err.message : String(err));
    throw new Error(`${msg}${stderr ? `\n${stderr}` : ''}`);
  }
}

function runDockerCommandAllowNonZero(args, timeout = 300_000) {
  const startedAt = Date.now();
  try {
    const stdout = execFileSync('docker', args, {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout,
      stdio: 'pipe',
    });
    return { exitCode: 0, durationMs: Date.now() - startedAt, stdout, stderr: '' };
  } catch (err) {
    const exitCode = typeof err?.status === 'number' ? err.status : 1;
    const stdout = typeof err?.stdout === 'string' ? err.stdout : '';
    const stderr = typeof err?.stderr === 'string' ? err.stderr : '';
    return { exitCode, durationMs: Date.now() - startedAt, stdout, stderr };
  }
}

function buildDisposableRealmConfig() {
  const realm = JSON.parse(fs.readFileSync(REALM_TEMPLATE_FILE, 'utf8'));

  const mcpScope = (realm.clientScopes ?? []).find((s) => s.name === 'mcp:tools:read');
  if (!mcpScope) {
    throw new Error('Expected mcp:tools:read clientScope in realm template');
  }
  for (const mapper of mcpScope.protocolMappers ?? []) {
    if (mapper.name === 'mcp-resource-uri-audience' && mapper.config) {
      mapper.config['included.custom.audience'] = 'http://zap-mcp:13001/mcp';
    }
  }

  const bffClient = (realm.clients ?? []).find((c) => c.clientId === 'secureflow-bff');
  if (!bffClient) {
    throw new Error('Expected secureflow-bff client in realm template');
  }
  bffClient.redirectUris = [
    'http://zap-api:13000/api/v1/auth/callback',
    'http://zap-web:14173/api/v1/auth/callback',
  ];
  bffClient.webOrigins = ['http://zap-api:13000', 'http://zap-web:14173'];
  bffClient.attributes = {
    ...(bffClient.attributes ?? {}),
    'post.logout.redirect.uris': 'http://zap-web:14173/login##http://zap-api:13000/login',
  };

  const mcpClient = (realm.clients ?? []).find((c) => c.clientId === 'secureflow-mcp-client');
  if (!mcpClient) {
    throw new Error('Expected secureflow-mcp-client in realm template');
  }
  mcpClient.redirectUris = [
    'http://zap-mcp:13001/oauth/callback',
    'http://127.0.0.1:6274/oauth/callback',
  ];
  mcpClient.webOrigins = ['http://zap-mcp:13001', 'http://127.0.0.1:6274'];

  return realm;
}

async function seedDisposableDatabase(dbUrl) {
  const client = new pg.Client({ connectionString: dbUrl });
  await client.connect();
  try {
    const idCheck = await client.query(
      `SELECT current_database() AS db_name, version() AS pg_version, inet_server_port() AS server_port`,
    );
    const row = idCheck.rows[0];
    if (row?.db_name !== 'secureflow_zap_test') {
      throw new Error(`Unsafe database target: expected secureflow_zap_test, got ${row?.db_name}`);
    }

    await client.query(
      `INSERT INTO public.users (id, sub, email, display_name, global_role, is_active, created_at, updated_at)
       VALUES
         ($1::uuid, 'zap-seed-admin-sub', 'zap-admin@example.com', 'ZAP Synthetic Admin', 'ADMIN', true, NOW(), NOW()),
         ($2::uuid, 'zap-seed-foreign-analyst-sub', 'zap-foreign-analyst@example.com', 'ZAP Foreign Analyst', 'ANALYST', true, NOW(), NOW())
       ON CONFLICT (id) DO NOTHING;`,
      [SYNTHETIC_IDS.adminUserId, SYNTHETIC_IDS.foreignAnalystUserId],
    );

    await client.query(
      `INSERT INTO public.projects (id, name, slug, description, is_active, created_by_id, created_at, updated_at)
       VALUES
         ($1::uuid, 'ZAP Alpha Assessment Project', 'zap-alpha-assessment', 'Synthetic authorized project for OWASP ZAP passive observation', true, $3::uuid, NOW(), NOW()),
         ($2::uuid, 'ZAP Beta Restricted Project', 'zap-beta-restricted', 'Synthetic unauthorized project for BOLA existence-hiding verification', true, $3::uuid, NOW(), NOW())
       ON CONFLICT (id) DO NOTHING;`,
      [SYNTHETIC_IDS.alphaProjectId, SYNTHETIC_IDS.betaProjectId, SYNTHETIC_IDS.adminUserId],
    );

    await client.query(
      `INSERT INTO public.findings (
         id, project_id, title, description, severity, category, status, created_by_id, is_deleted, version, created_at, updated_at
       )
       VALUES
         (
           $1::uuid,
           $3::uuid,
           'Synthetic TLS Header Verification Sample',
           'Synthetic low-sensitivity finding record used for passive ZAP HTTP inspection.',
           'MEDIUM'::finding_severity,
           'CONFIG_EXPOSURE'::finding_category,
           'TRIAGED'::finding_status,
           $5::uuid,
           false,
           1,
           NOW(),
           NOW()
         ),
         (
           $2::uuid,
           $4::uuid,
           'Synthetic Confidential Cross-Project Record',
           'Unauthorized cross-project synthetic finding; must remain hidden (HTTP 404).',
           'HIGH'::finding_severity,
           'ACCESS_CONTROL'::finding_category,
           'OPEN'::finding_status,
           $6::uuid,
           false,
           1,
           NOW(),
           NOW()
         )
       ON CONFLICT (id) DO NOTHING;`,
      [
        SYNTHETIC_IDS.alphaFindingId,
        SYNTHETIC_IDS.betaFindingId,
        SYNTHETIC_IDS.alphaProjectId,
        SYNTHETIC_IDS.betaProjectId,
        SYNTHETIC_IDS.adminUserId,
        SYNTHETIC_IDS.foreignAnalystUserId,
      ],
    );

    await client.query(
      `INSERT INTO public.remediation_tasks (
         id, finding_id, assigned_to_id, assigned_by_id, description, notes, status, created_at, updated_at
       )
       VALUES (
         $1::uuid,
         $2::uuid,
         $3::uuid,
         $3::uuid,
         'Synthetic passive remediation task verification.',
         'Synthetic passive verification remediation note.',
         'IN_PROGRESS'::remediation_task_status,
         NOW(),
         NOW()
       )
       ON CONFLICT (id) DO NOTHING;`,
      [SYNTHETIC_IDS.alphaTaskId, SYNTHETIC_IDS.alphaFindingId, SYNTHETIC_IDS.adminUserId],
    );
  } finally {
    await client.end();
  }
}

async function promoteAnalystMembership(dbUrl, analystSub) {
  const client = new pg.Client({ connectionString: dbUrl });
  await client.connect();
  try {
    const userRes = await client.query(
      `UPDATE public.users
       SET global_role = 'ANALYST', updated_at = NOW()
       WHERE sub = $1
       RETURNING id;`,
      [analystSub],
    );
    const analystId = userRes.rows[0]?.id;
    if (!analystId) {
      throw new Error(`Expected JIT-provisioned analyst user with sub=${analystSub}`);
    }
    await client.query(
      `INSERT INTO public.project_members (id, project_id, user_id, role, added_by_id, created_at, updated_at)
       VALUES ($1::uuid, $2::uuid, $3::uuid, 'ANALYST'::project_role, $4::uuid, NOW(), NOW())
       ON CONFLICT (project_id, user_id) DO NOTHING;`,
      [crypto.randomUUID(), SYNTHETIC_IDS.alphaProjectId, analystId, SYNTHETIC_IDS.adminUserId],
    );
    return analystId;
  } finally {
    await client.end();
  }
}

function createAutomationPlanYaml({
  cookieHeader,
  mcpAccessToken,
  alphaProjectId,
  betaProjectId,
  alphaFindingId,
}) {
  const webOrigin = 'http://zap-web:14173';
  const apiOrigin = 'http://zap-api:13000';
  const mcpOrigin = 'http://zap-mcp:13001';
  const kcOrigin = 'http://zap-keycloak:8080';
  const cookieEscaped = cookieHeader.replace(/'/g, "''");
  const bearerEscaped = `Bearer ${mcpAccessToken}`.replace(/'/g, "''");
  const mcpInitData = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: {
      protocolVersion: '2025-11-25',
      capabilities: {},
      clientInfo: { name: 'secureflow-zap-passive-observer', version: '1.0.0' },
    },
  });
  const mcpToolsListData = JSON.stringify({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/list',
    params: {},
  });
  const mcpListFindingsData = JSON.stringify({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: {
      name: 'list_my_findings',
      arguments: { page: 1, limit: 10 },
    },
  });
  const mcpGetDetailsData = JSON.stringify({
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: {
      name: 'get_finding_details',
      arguments: { findingId: alphaFindingId },
    },
  });
  const mcpGetRemediationData = JSON.stringify({
    jsonrpc: '2.0',
    id: 5,
    method: 'tools/call',
    params: {
      name: 'get_remediation_summary',
      arguments: { findingId: alphaFindingId },
    },
  });
  const mcpUnauthorizedData = JSON.stringify({
    jsonrpc: '2.0',
    id: 6,
    method: 'tools/call',
    params: {
      name: 'get_finding_details',
      arguments: { findingId: SYNTHETIC_IDS.betaFindingId },
    },
  });

  return `env:
  contexts:
    - name: "SecureFlow-Isolated-Passive"
      urls:
        - "${webOrigin}"
        - "${apiOrigin}"
        - "${mcpOrigin}"
      includePaths:
        - "${webOrigin}/.*"
        - "${apiOrigin}/.*"
        - "${mcpOrigin}/.*"
      excludePaths:
        - "${apiOrigin}/api/v1/auth/logout.*"
        - "${apiOrigin}/api/v1/auth/callback.*"
        - "${kcOrigin}/.*"
  parameters:
    failOnError: true
    failOnWarning: false
    progressToStdout: true

jobs:
  - type: passiveScan-config
    parameters:
      maxAlertsPerRule: 15
      scanOnlyInScope: true
      enableTags: false

  - type: requestor
    parameters:
      user: ""
    requests:
      - name: "Frontend Root"
        url: "${webOrigin}/"
        method: "GET"
        responseCode: 200
      - name: "Frontend Login SPA Route"
        url: "${webOrigin}/login"
        method: "GET"
        responseCode: 200
      - name: "Frontend Missing Asset (404)"
        url: "${webOrigin}/assets/missing-check.js"
        method: "GET"
        responseCode: 404
      - name: "Frontend Missing Robots (404)"
        url: "${webOrigin}/robots.txt"
        method: "GET"
        responseCode: 404
      - name: "API Health Ready"
        url: "${apiOrigin}/health/ready"
        method: "GET"
        responseCode: 200
      - name: "API Unauthenticated Auth Me (401)"
        url: "${apiOrigin}/api/v1/auth/me"
        method: "GET"
        responseCode: 401
      - name: "API Unauthenticated Projects (401)"
        url: "${apiOrigin}/api/v1/projects"
        method: "GET"
        responseCode: 401
      - name: "API Unauthenticated Findings (401)"
        url: "${apiOrigin}/api/v1/findings"
        method: "GET"
        responseCode: 401
      - name: "API Unauthenticated Unknown /api/v1 Route (401)"
        url: "${apiOrigin}/api/v1/not-found-check"
        method: "GET"
        responseCode: 401
      - name: "MCP Protected Resource Metadata (/mcp)"
        url: "${mcpOrigin}/.well-known/oauth-protected-resource/mcp"
        method: "GET"
        responseCode: 200
      - name: "MCP Protected Resource Metadata (root)"
        url: "${mcpOrigin}/.well-known/oauth-protected-resource"
        method: "GET"
        responseCode: 200
      - name: "MCP Unauthenticated POST (401)"
        url: "${mcpOrigin}/mcp"
        method: "POST"
        responseCode: 401
        headers:
          - "Content-Type: application/json"
          - "Accept: application/json, text/event-stream"
        data: '${mcpInitData}'
      - name: "MCP Unknown Route (404)"
        url: "${mcpOrigin}/not-found-check"
        method: "GET"
        responseCode: 404
      - name: "API Authenticated Auth Me"
        url: "${apiOrigin}/api/v1/auth/me"
        method: "GET"
        responseCode: 200
        headers:
          - 'Cookie: ${cookieEscaped}'
          - "Origin: ${webOrigin}"
      - name: "API Authenticated Projects List"
        url: "${apiOrigin}/api/v1/projects"
        method: "GET"
        responseCode: 200
        headers:
          - 'Cookie: ${cookieEscaped}'
          - "Origin: ${webOrigin}"
      - name: "API Authenticated Authorized Project Detail"
        url: "${apiOrigin}/api/v1/projects/${alphaProjectId}"
        method: "GET"
        responseCode: 200
        headers:
          - 'Cookie: ${cookieEscaped}'
          - "Origin: ${webOrigin}"
      - name: "API Authenticated Unauthorized Project BOLA (404)"
        url: "${apiOrigin}/api/v1/projects/${betaProjectId}"
        method: "GET"
        responseCode: 404
        headers:
          - 'Cookie: ${cookieEscaped}'
          - "Origin: ${webOrigin}"
      - name: "API Authenticated Findings List"
        url: "${apiOrigin}/api/v1/findings"
        method: "GET"
        responseCode: 200
        headers:
          - 'Cookie: ${cookieEscaped}'
          - "Origin: ${webOrigin}"
      - name: "API Authenticated Finding Detail"
        url: "${apiOrigin}/api/v1/findings/${alphaFindingId}"
        method: "GET"
        responseCode: 200
        headers:
          - 'Cookie: ${cookieEscaped}'
          - "Origin: ${webOrigin}"
      - name: "MCP Authenticated Initialize"
        url: "${mcpOrigin}/mcp"
        method: "POST"
        responseCode: 200
        headers:
          - "Content-Type: application/json"
          - "Accept: application/json, text/event-stream"
          - 'Authorization: ${bearerEscaped}'
        data: '${mcpInitData}'
      - name: "MCP Authenticated tools/list"
        url: "${mcpOrigin}/mcp"
        method: "POST"
        responseCode: 200
        headers:
          - "Content-Type: application/json"
          - "Accept: application/json, text/event-stream"
          - 'Authorization: ${bearerEscaped}'
        data: '${mcpToolsListData}'
      - name: "MCP Authenticated list_my_findings"
        url: "${mcpOrigin}/mcp"
        method: "POST"
        responseCode: 200
        headers:
          - "Content-Type: application/json"
          - "Accept: application/json, text/event-stream"
          - 'Authorization: ${bearerEscaped}'
        data: '${mcpListFindingsData}'
      - name: "MCP Authenticated get_finding_details"
        url: "${mcpOrigin}/mcp"
        method: "POST"
        responseCode: 200
        headers:
          - "Content-Type: application/json"
          - "Accept: application/json, text/event-stream"
          - 'Authorization: ${bearerEscaped}'
        data: '${mcpGetDetailsData}'
      - name: "MCP Authenticated get_remediation_summary"
        url: "${mcpOrigin}/mcp"
        method: "POST"
        responseCode: 200
        headers:
          - "Content-Type: application/json"
          - "Accept: application/json, text/event-stream"
          - 'Authorization: ${bearerEscaped}'
        data: '${mcpGetRemediationData}'
      - name: "MCP Authenticated Cross-Project BOLA (tool error / hidden)"
        url: "${mcpOrigin}/mcp"
        method: "POST"
        responseCode: 200
        headers:
          - "Content-Type: application/json"
          - "Accept: application/json, text/event-stream"
          - 'Authorization: ${bearerEscaped}'
        data: '${mcpUnauthorizedData}'

  - type: passiveScan-wait
    parameters:
      maxDuration: 5

  - type: outputSummary
    parameters:
      format: Long
      summaryFile: "/zap/wrk/zap-af-passive-summary.json"

  - type: report
    parameters:
      template: "traditional-json"
      reportDir: "/zap/wrk/"
      reportFile: "zap-af-passive.json"
      reportTitle: "SecureFlow Passive Automation Framework Report"
      displayReport: false

  - type: report
    parameters:
      template: "traditional-html"
      reportDir: "/zap/wrk/"
      reportFile: "zap-af-passive.html"
      reportTitle: "SecureFlow Passive Automation Framework Report"
      displayReport: false

  - type: report
    parameters:
      template: "traditional-xml"
      reportDir: "/zap/wrk/"
      reportFile: "zap-af-passive.xml"
      reportTitle: "SecureFlow Passive Automation Framework Report"
      displayReport: false
`;
}

function summarizeZapJsonReport(jsonPath) {
  if (!fs.existsSync(jsonPath)) {
    return { alerts: [], siteCount: 0, totalInstances: 0 };
  }
  const raw = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
  const alerts = [];
  let totalInstances = 0;
  for (const site of raw.site ?? []) {
    for (const alert of site.alerts ?? []) {
      const instances = Array.isArray(alert.instances) ? alert.instances : [];
      totalInstances += instances.length;
      const sanitizedUris = Array.from(
        new Set(
          instances.map((inst) => {
            try {
              const u = new URL(inst.uri);
              return `${u.origin}${u.pathname}`;
            } catch {
              return String(inst.uri ?? '');
            }
          }),
        ),
      );
      const sampleEvidences = Array.from(
        new Set(
          instances
            .map((i) =>
              sanitizeLogText([i.evidence ?? '', i.otherinfo ?? ''].filter(Boolean).join(' | ').slice(0, 260)),
            )
            .filter(Boolean),
        ),
      );
      alerts.push({
        pluginid: String(alert.pluginid ?? ''),
        alertRef: String(alert.alertRef ?? ''),
        name: String(alert.name ?? alert.alert ?? ''),
        riskcode: String(alert.riskcode ?? ''),
        riskdesc: String(alert.riskdesc ?? ''),
        confidence: String(alert.confidence ?? ''),
        cweid: String(alert.cweid ?? ''),
        wascid: String(alert.wascid ?? ''),
        count: Number.parseInt(String(alert.count ?? instances.length), 10) || instances.length,
        endpoints: sanitizedUris,
        sampleMethods: Array.from(new Set(instances.map((i) => i.method).filter(Boolean))),
        sampleEvidences,
      });
    }
  }
  return {
    zapVersion: raw['@version'] ?? null,
    siteCount: (raw.site ?? []).length,
    totalInstances,
    alerts,
  };
}

function redactReportFiles(reportDir) {
  for (const name of fs.readdirSync(reportDir)) {
    const full = path.join(reportDir, name);
    if (!fs.statSync(full).isFile()) continue;
    if (
      name.endsWith('.json') ||
      name.endsWith('.html') ||
      name.endsWith('.xml') ||
      name.endsWith('.yaml') ||
      name.endsWith('.yml')
    ) {
      let content = fs.readFileSync(full, 'utf8');
      content = content.replace(/Bearer\s+[A-Za-z0-9._~+/=-]{20,}/gi, 'Bearer [REDACTED_TOKEN]');
      content = content.replace(/(sf_session|__Host-sf_session)=[^;\s"'<]+/gi, '$1=[REDACTED_SESSION]');
      const tmp = `${full}.redacted-${process.pid}`;
      fs.writeFileSync(tmp, content, { encoding: 'utf8', mode: 0o600 });
      fs.renameSync(tmp, full);
    }
  }
}

function countContainer429Responses() {
  let count = 0;
  for (const container of ['secureflow-zap-api', 'secureflow-zap-mcp']) {
    const res = runDockerCommandAllowNonZero(['logs', container], 15_000);
    const combined = `${res.stdout}\n${res.stderr}`;
    const matches = combined.match(/"statusCode":429|"status":429|HTTP\/1\.[01]"\s+429/g);
    if (matches) {
      count += matches.length;
    }
  }
  return count;
}

async function main() {
  const { reportDir } = parseArgs(process.argv.slice(2));
  ensureContainerWritableDir(reportDir);

  const workTmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sf-zap-work-'));
  const realmImportDir = path.join(workTmpDir, 'keycloak-import');
  const authOutDir = path.join(workTmpDir, 'auth-out');
  const afPlanDir = path.join(workTmpDir, 'af-plan');
  if (process.platform !== 'win32') {
    fs.chmodSync(workTmpDir, 0o711);
  }
  ensureContainerWritableDir(realmImportDir);
  if (process.platform === 'win32') {
    ensureContainerWritableDir(authOutDir);
  } else {
    fs.mkdirSync(authOutDir, { recursive: true, mode: 0o700 });
    fs.chmodSync(authOutDir, 0o700);
  }
  ensureContainerWritableDir(afPlanDir);

  const zapPgPort = '15433';
  const zapPgUser = 'zap_assessment';
  const zapPgPass = randomSecret(16);
  const zapDbName = 'secureflow_zap_test';
  const zapDbUrl = `postgresql://${zapPgUser}:${zapPgPass}@127.0.0.1:${zapPgPort}/${zapDbName}?schema=public`;

  const composeEnv = {
    ...process.env,
    ZAP_POSTGRES_PORT: zapPgPort,
    ZAP_POSTGRES_USER: zapPgUser,
    ZAP_POSTGRES_PASSWORD: zapPgPass,
    ZAP_POSTGRES_DB: zapDbName,
    ZAP_KEYCLOAK_ADMIN_USER: 'zap-kc-admin',
    ZAP_KEYCLOAK_ADMIN_PASSWORD: randomSecret(16),
    ZAP_OIDC_CLIENT_SECRET: randomSecret(24),
    ZAP_KEYCLOAK_ADMIN_USER_PASSWORD: randomSecret(16),
    ZAP_KEYCLOAK_ANALYST_USER_PASSWORD: randomSecret(16),
    ZAP_KEYCLOAK_DEV_USER_PASSWORD: randomSecret(16),
    ZAP_REALM_IMPORT_DIR: toDockerMountPath(realmImportDir),
    ZAP_NODE_IMAGE: NODE_IMMUTABLE_IMAGE,
  };

  let realmJson = buildDisposableRealmConfig();
  fs.writeFileSync(
    path.join(realmImportDir, 'secureflow-realm.json'),
    JSON.stringify(realmJson, null, 2),
    'utf8',
  );
  realmJson = null;

  const composeBaseArgs = ['compose', '-p', COMPOSE_PROJECT, '-f', ZAP_COMPOSE_FILE];
  const results = {
    zapImage: ZAP_IMMUTABLE_IMAGE,
    nodeImage: NODE_IMMUTABLE_IMAGE,
    internalNetwork: INTERNAL_NETWORK,
    pacingPolicy: {
      spiderRequestWaitTimeMs: 1000,
      maxSpiderReqPerMinTheoretical: 60,
      cooldownBeforeAfMs: 2000,
    },
    baselineScans: [],
    mcpSemantics: null,
    automationFramework: null,
    isolationVerification: null,
    rateLimit429Count: 0,
    policyEvaluation: null,
  };

  try {
    console.log('=== [1/8] Building disposable SecureFlow runtime image for isolated assessment ===');
    runCommand('docker', [...composeBaseArgs, 'build'], { env: composeEnv, timeout: 600_000 });

    console.log('=== [2/8] Starting disposable PostgreSQL 17 and verifying identity ===');
    runCommand('docker', [...composeBaseArgs, 'up', '-d', '--wait', 'zap-postgres'], { env: composeEnv });

    const prismaCliPath = path.join(REPO_ROOT, 'packages/domain/node_modules/prisma/build/index.js');
    runCommand(process.execPath, [prismaCliPath, 'migrate', 'deploy'], {
      cwd: path.join(REPO_ROOT, 'packages/domain'),
      env: { ...process.env, DATABASE_URL: zapDbUrl },
    });
    await seedDisposableDatabase(zapDbUrl);
    console.log('✅ Verified disposable database secureflow_zap_test and seeded synthetic fixtures.');

    console.log('=== [3/8] Starting isolated Keycloak, REST API, MCP Server, and hardened Web server ===');
    runCommand(
      'docker',
      [...composeBaseArgs, 'up', '-d', '--wait', 'zap-keycloak', 'zap-api', 'zap-mcp', 'zap-web'],
      { env: composeEnv, timeout: 300_000 },
    );

    console.log('=== [4/8] Verifying internal Docker network isolation (no external requests) ===');
    const netInspectRaw = runCommand('docker', ['network', 'inspect', INTERNAL_NETWORK, '--format', '{{.Internal}}']);
    const networkInternal = netInspectRaw.trim() === 'true';
    const netCheck = runDockerCommandAllowNonZero([
      'run',
      '--rm',
      '--network',
      INTERNAL_NETWORK,
      '--entrypoint',
      'sh',
      ZAP_IMMUTABLE_IMAGE,
      '-c',
      [
        'if awk \'$2 == "00000000" { found=1 } END { exit found ? 1 : 0 }\' /proc/net/route; then echo NO_DEFAULT_GATEWAY=true; else echo NO_DEFAULT_GATEWAY=false; exit 1; fi',
        'echo WEB_STATUS=$(curl -s -o /dev/null -w "%{http_code}" http://zap-web:14173/)',
        'echo API_STATUS=$(curl -s -o /dev/null -w "%{http_code}" http://zap-api:13000/health/ready)',
        'echo MCP_PRM_STATUS=$(curl -s -o /dev/null -w "%{http_code}" http://zap-mcp:13001/.well-known/oauth-protected-resource/mcp)',
      ].join('; '),
    ]);
    const noDefaultGateway = netCheck.stdout.includes('NO_DEFAULT_GATEWAY=true');
    const targetsReachable =
      netCheck.stdout.includes('WEB_STATUS=200') &&
      netCheck.stdout.includes('API_STATUS=200') &&
      netCheck.stdout.includes('MCP_PRM_STATUS=200');
    results.isolationVerification = {
      exitCode: netCheck.exitCode,
      networkInternal,
      noDefaultGateway,
      targetsReachable,
      output: netCheck.stdout.trim().split(/\r?\n/),
    };
    console.log(netCheck.stdout.trim());
    if (netCheck.exitCode !== 0 || !networkInternal || !noDefaultGateway || !targetsReachable) {
      throw new Error('Internal Docker network isolation or local target reachability check failed.');
    }

    console.log('=== [5/8] Executing official OWASP ZAP passive baseline scans (zap-baseline.py) ===');
    const baselineTargets = [
      { component: 'frontend', url: 'http://zap-web:14173/', prefix: 'zap-baseline-frontend' },
      { component: 'api', url: 'http://zap-api:13000/health/ready', prefix: 'zap-baseline-api' },
      {
        component: 'mcp',
        url: 'http://zap-mcp:13001/.well-known/oauth-protected-resource/mcp',
        prefix: 'zap-baseline-mcp',
      },
    ];

    // Conservative pacing: requestWaitTime=1000ms limits single-threaded spider to <= 60 req/min
    // (safely below SecureFlow's 120 req/60s API and MCP rate limits).
    const spiderOptions =
      '-config spider.postForm=false -config spider.processForm=false -config spider.maxDepth=3 -config spider.maxChildren=25 -config spider.thread=1 -config spider.requestWaitTime=1000 -config connection.timeoutInSecs=10';

    const pscanHelperHostPath = path.join(REPO_ROOT, 'infra/zap/zap-pscan-api.py');

    for (const target of baselineTargets) {
      console.log(`Running zap-baseline.py against ${target.component} (${target.url})...`);
      const queueStatusFile = `${target.prefix}-queue.json`;
      const res = runDockerCommandAllowNonZero([
        'run',
        '--rm',
        '--network',
        INTERNAL_NETWORK,
        '-v',
        `${toDockerMountPath(reportDir)}:/zap/wrk:rw`,
        '-v',
        `${toDockerMountPath(pscanHelperHostPath)}:/zap/plan/zap-pscan-api.py:ro`,
        '-e',
        `ZAP_QUEUE_STATUS_FILE=${queueStatusFile}`,
        ZAP_IMMUTABLE_IMAGE,
        'zap-baseline.py',
        '-t',
        target.url,
        '-d',
        '-m',
        '1',
        '-D',
        '5',
        '-T',
        '3',
        '--hook',
        '/zap/plan/zap-pscan-api.py',
        '-z',
        spiderOptions,
        '-J',
        `${target.prefix}.json`,
        '-r',
        `${target.prefix}.html`,
        '-x',
        `${target.prefix}.xml`,
      ]);
      const parsed = summarizeZapJsonReport(path.join(reportDir, `${target.prefix}.json`));
      const queueStatusPath = path.join(reportDir, queueStatusFile);
      const passiveQueue = fs.existsSync(queueStatusPath)
        ? JSON.parse(fs.readFileSync(queueStatusPath, 'utf8'))
        : null;
      const consoleLines = sanitizeLogText(`${res.stdout}\n${res.stderr}`)
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) =>
          /^(PASS:|WARN-NEW:|FAIL-NEW:|Total of|Automation Framework|Job spider|Job passiveScan-wait|FAIL-IN-PROGRESS)/.test(
            line,
          ),
        );
      results.baselineScans.push({
        component: target.component,
        targetUrl: target.url,
        exitCode: res.exitCode,
        durationMs: res.durationMs,
        consoleHighlights: consoleLines,
        passiveQueue,
        summary: parsed,
      });
      console.log(
        `  -> ${target.component}: exitCode=${res.exitCode}, duration=${res.durationMs}ms, uniqueAlerts=${parsed.alerts.length}, instances=${parsed.totalInstances}, recordsToScanFinal=${String(passiveQueue?.recordsToScanFinal ?? 'missing')}`,
      );
    }

    console.log('=== [6/8] Acquiring ephemeral auth & verifying MCP JSON-RPC authorization semantics ===');
    const dockerHostUserArgs =
      typeof process.getuid === 'function' && typeof process.getgid === 'function'
        ? ['--user', `${process.getuid()}:${process.getgid()}`]
        : [];
    runCommand(
      'docker',
      [
        'run',
        '--rm',
        ...dockerHostUserArgs,
        '--network',
        INTERNAL_NETWORK,
        '-v',
        `${toDockerMountPath(REPO_ROOT)}/infra/zap/acquire-synthetic-auth.mjs:/opt/acquire-synthetic-auth.mjs:ro`,
        '-v',
        `${toDockerMountPath(authOutDir)}:/out:rw`,
        '-e',
        'API_BASE_URL=http://zap-api:13000',
        '-e',
        'KEYCLOAK_ISSUER_URL=http://zap-keycloak:8080/realms/secureflow',
        '-e',
        'MCP_RESOURCE_URL=http://zap-mcp:13001/mcp',
        '-e',
        'ANALYST_USERNAME=analyst@secureflow.example',
        '-e',
        `ANALYST_PASSWORD=${composeEnv.ZAP_KEYCLOAK_ANALYST_USER_PASSWORD}`,
        '-e',
        'AUTH_OUT_PATH=/out/auth.json',
        NODE_IMMUTABLE_IMAGE,
        'node',
        '/opt/acquire-synthetic-auth.mjs',
      ],
      { stdio: 'pipe' },
    );

    const authFile = path.join(authOutDir, 'auth.json');
    const authData = JSON.parse(fs.readFileSync(authFile, 'utf8'));
    await promoteAnalystMembership(zapDbUrl, authData.sub);

    runCommand(
      'docker',
      [
        'run',
        '--rm',
        ...dockerHostUserArgs,
        '--network',
        INTERNAL_NETWORK,
        '-v',
        `${toDockerMountPath(REPO_ROOT)}/infra/zap/verify-mcp-semantics.mjs:/opt/verify-mcp-semantics.mjs:ro`,
        '-v',
        `${toDockerMountPath(authOutDir)}:/out:rw`,
        '-e',
        'AUTH_IN_PATH=/out/auth.json',
        '-e',
        'SEMANTICS_OUT_PATH=/out/mcp-semantics.json',
        '-e',
        'MCP_RESOURCE_URL=http://zap-mcp:13001/mcp',
        '-e',
        `ALPHA_FINDING_ID=${SYNTHETIC_IDS.alphaFindingId}`,
        '-e',
        `BETA_FINDING_ID=${SYNTHETIC_IDS.betaFindingId}`,
        NODE_IMMUTABLE_IMAGE,
        'node',
        '/opt/verify-mcp-semantics.mjs',
      ],
      { stdio: 'pipe' },
    );
    fs.rmSync(authFile, { force: true });

    const semanticsPath = path.join(authOutDir, 'mcp-semantics.json');
    results.mcpSemantics = JSON.parse(fs.readFileSync(semanticsPath, 'utf8'));
    fs.rmSync(semanticsPath, { force: true });
    console.log(`✅ MCP JSON-RPC semantic verification passed (${results.mcpSemantics.checksPassed}/8 checks).`);

    await new Promise((r) => setTimeout(r, 2000));

    console.log('=== [7/8] Executing Automation Framework passive scan (unauth + auth API + MCP) ===');
    const afYamlContent = createAutomationPlanYaml({
      cookieHeader: authData.cookieHeader,
      mcpAccessToken: authData.mcpAccessToken,
      alphaProjectId: SYNTHETIC_IDS.alphaProjectId,
      betaProjectId: SYNTHETIC_IDS.betaProjectId,
      alphaFindingId: SYNTHETIC_IDS.alphaFindingId,
    });
    const afPlanPath = path.join(afPlanDir, 'zap-af-passive.yaml');
    fs.writeFileSync(afPlanPath, afYamlContent, { mode: 0o644 });

    const afRes = runDockerCommandAllowNonZero([
      'run',
      '--rm',
      '--network',
      INTERNAL_NETWORK,
      '-v',
      `${toDockerMountPath(reportDir)}:/zap/wrk:rw`,
      '-v',
      `${toDockerMountPath(afPlanDir)}:/zap/plan:ro`,
      '-v',
      `${toDockerMountPath(pscanHelperHostPath)}:/zap/helpers/zap-pscan-api.py:ro`,
      '--entrypoint',
      'python3',
      ZAP_IMMUTABLE_IMAGE,
      '/zap/helpers/zap-pscan-api.py',
      '--run-af-plan',
      '/zap/plan/zap-af-passive.yaml',
      '--evidence-out',
      '/zap/wrk/zap-af-execution-evidence.json',
    ]);
    fs.rmSync(afPlanPath, { force: true });

    redactReportFiles(reportDir);

    const afParsed = summarizeZapJsonReport(path.join(reportDir, 'zap-af-passive.json'));
    const afSummaryPath = path.join(reportDir, 'zap-af-passive-summary.json');
    const afOutputSummary = fs.existsSync(afSummaryPath)
      ? JSON.parse(fs.readFileSync(afSummaryPath, 'utf8'))
      : null;
    const afEvidencePath = path.join(reportDir, 'zap-af-execution-evidence.json');
    const afEvidence = fs.existsSync(afEvidencePath)
      ? JSON.parse(fs.readFileSync(afEvidencePath, 'utf8'))
      : null;

    const afConsoleHighlights = sanitizeLogText(`${afRes.stdout}\n${afRes.stderr}`)
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);

    const passiveQueue = afEvidence?.passiveQueue ?? null;
    const executedRequests = Array.isArray(afEvidence?.executedRequests)
      ? afEvidence.executedRequests
      : [];
    const passiveScanDrained = Boolean(
      passiveQueue &&
        passiveQueue.source === 'zap_local_management_api' &&
        passiveQueue.timedOut === false &&
        passiveQueue.recordsToScanFinal === 0 &&
        passiveQueue.activeTasksFinal === 0,
    );

    results.automationFramework = {
      exitCode: afRes.exitCode,
      durationMs: afRes.durationMs,
      requestCount: executedRequests.length,
      passiveScanDrained,
      passiveQueue,
      planErrors: Array.isArray(afEvidence?.planErrors) ? afEvidence.planErrors : [],
      planWarnings: Array.isArray(afEvidence?.planWarnings) ? afEvidence.planWarnings : [],
      executedRequests,
      consoleHighlights: afConsoleHighlights,
      outputSummary: afOutputSummary,
      summary: afParsed,
    };
    console.log(
      `  -> automationFramework: exitCode=${afRes.exitCode}, requests=${executedRequests.length}, passiveScanDrained=${passiveScanDrained}, recordsToScanFinal=${String(passiveQueue?.recordsToScanFinal ?? 'missing')}, uniqueAlerts=${afParsed.alerts.length}, instances=${afParsed.totalInstances}`,
    );

    results.rateLimit429Count = countContainer429Responses();
    const policyEval = evaluateZapPolicy(results);
    results.policyEvaluation = policyEval;

    const sanitizedSummaryPath = path.join(reportDir, 'zap-7b3a-sanitized-summary.json');
    fs.writeFileSync(sanitizedSummaryPath, JSON.stringify(results, null, 2), 'utf8');
    console.log(`✅ Sanitized assessment summary saved outside repo: ${sanitizedSummaryPath}`);
    console.log(`=== Policy Evaluation: passed=${policyEval.passed}, approvedDispositions=${policyEval.approvedMatches.length}, violations=${policyEval.violations.length} ===`);
    if (!policyEval.passed) {
      for (const v of policyEval.violations) {
        console.error(`❌ POLICY VIOLATION: ${v}`);
      }
      process.exitCode = 1;
    }
  } finally {
    console.log('=== [8/8] Cleaning up disposable secureflow-zap-test containers, networks, volumes, and runtime temp dir ===');
    try {
      runCommand('docker', [...composeBaseArgs, 'down', '-v', '--rmi', 'local'], {
        env: composeEnv,
        timeout: 120_000,
      });
    } catch (cleanupErr) {
      console.error('Warning during disposable Compose cleanup:', sanitizeLogText(cleanupErr));
    }
    fs.rmSync(workTmpDir, { recursive: true, force: true });
    console.log('✅ Disposable ZAP assessment environment cleaned up.');
  }
}

main().catch((err) => {
  console.error('ZAP assessment runner failed:', sanitizeLogText(err instanceof Error ? err.message : String(err)));
  process.exit(1);
});
