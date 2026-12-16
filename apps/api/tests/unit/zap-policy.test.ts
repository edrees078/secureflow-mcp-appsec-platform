import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  evaluateZapPolicy,
  loadZapAcceptancePolicy,
} from '../../../../scripts/evaluate-zap-policy.mjs';
import {
  buildAcquireAuthDockerArgs,
  buildScopedSubprocessEnv,
  cleanupAssessmentEnvironment,
  createPrivateTempLayout,
  createSecretRedactor,
  createUniqueAssessmentRunDir,
  exportSanitizedReportArtifacts,
  generateRunId,
  runCommand,
  validateAndPrepareReportRootDir,
  verifyCurrentRunArtifact,
  verifyCurrentRunQueueArtifact,
  writePrivateFileAtomic,
} from '../../../../scripts/run-zap-baseline.mjs';

function createQueueTelemetry(messagesObserved = 5) {
  return {
    source: 'zap_local_management_api',
    recordsToScanFinal: 0,
    activeTasksFinal: 0,
    maxObservedQueueDepth: 3,
    timedOut: false,
    drainWaitSeconds: 0.5,
    urlsObserved: messagesObserved,
    messagesObserved,
  };
}

function createPassingExecutedRequests(policy: ReturnType<typeof loadZapAcceptancePolicy>) {
  return (policy.requiredAutomationOperations as Array<{
    method: string;
    origin: string;
    path: string;
    expectedStatus: number;
    operationTag?: string;
  }>).map((op, idx) => ({
    id: String(idx + 1),
    method: op.method,
    origin: op.origin,
    path: op.path,
    url: `${op.origin}${op.path}`,
    statusCode: op.expectedStatus,
    ...(op.operationTag ? { operationTag: op.operationTag } : {}),
  }));
}

function createPassingSummary(policy = loadZapAcceptancePolicy()) {
  return {
    isolationVerification: {
      exitCode: 0,
      networkInternal: true,
      noDefaultGateway: true,
      targetsReachable: true,
    },
    rateLimit429Count: 0,
    mcpSemantics: {
      passed: true,
      checksPassed: 8,
    },
    baselineScans: [
      {
        component: 'frontend',
        targetUrl: 'http://zap-web:14173/',
        exitCode: 2,
        passiveQueue: createQueueTelemetry(7),
        consoleHighlights: ['Total of 5 URLs'],
        summary: {
          siteCount: 1,
          alerts: [
            {
              pluginid: '10027',
              name: 'Information Disclosure - Suspicious Comments',
              riskcode: '0',
              endpoints: ['http://zap-web:14173/assets/index-Abc123.js'],
              sampleEvidences: ['m().max(200) | detected in likely comment: n.state.matches.length'],
            },
            {
              pluginid: '10109',
              name: 'Modern Web Application',
              riskcode: '0',
              endpoints: ['http://zap-web:14173/'],
              sampleEvidences: ['<script type="module" crossorigin src="/assets/index-Abc123.js"></script>'],
            },
          ],
        },
      },
      {
        component: 'api',
        targetUrl: 'http://zap-api:13000/health/ready',
        exitCode: 0,
        passiveQueue: createQueueTelemetry(6),
        consoleHighlights: ['Total of 6 URLs'],
        summary: { siteCount: 1, alerts: [] },
      },
      {
        component: 'mcp',
        targetUrl: 'http://zap-mcp:13001/.well-known/oauth-protected-resource/mcp',
        exitCode: 2,
        passiveQueue: createQueueTelemetry(8),
        consoleHighlights: ['Total of 8 URLs'],
        summary: {
          siteCount: 1,
          alerts: [
            {
              pluginid: '10098',
              name: 'Cross-Domain Misconfiguration',
              riskcode: '2',
              endpoints: [
                'http://zap-mcp:13001/.well-known/oauth-protected-resource',
                'http://zap-mcp:13001/.well-known/oauth-protected-resource/mcp',
              ],
              sampleEvidences: ['Access-Control-Allow-Origin: *'],
            },
          ],
        },
      },
    ],
    automationFramework: {
      exitCode: 2,
      requestCount: 25,
      passiveScanDrained: true,
      passiveQueue: createQueueTelemetry(25),
      planErrors: [],
      planWarnings: [],
      executedRequests: createPassingExecutedRequests(policy),
      outputSummary: { pass: 60, warn: 2, fail: 0 },
      summary: {
        siteCount: 3,
        alerts: [
          {
            pluginid: '10098',
            name: 'Cross-Domain Misconfiguration',
            riskcode: '2',
            endpoints: [
              'http://zap-mcp:13001/.well-known/oauth-protected-resource',
              'http://zap-mcp:13001/.well-known/oauth-protected-resource/mcp',
            ],
            sampleEvidences: ['Access-Control-Allow-Origin: *'],
          },
          {
            pluginid: '10109',
            name: 'Modern Web Application',
            riskcode: '0',
            endpoints: ['http://zap-web:14173/', 'http://zap-web:14173/login'],
            sampleEvidences: ['<script type="module"'],
          },
        ],
      },
    },
  };
}

describe('OWASP ZAP Acceptance Policy Evaluator', () => {
  const policy = loadZapAcceptancePolicy();

  it('passes when all required scans, 25 explicit operations, isolation, semantic checks, management-API queue drains, and narrow dispositions hold', () => {
    const res = evaluateZapPolicy(createPassingSummary(policy), policy);
    expect(res.passed).toBe(true);
    expect(res.violations).toEqual([]);
    expect(res.matchedOperationsCount).toBe(25);
    expect(res.approvedMatches.length).toBeGreaterThanOrEqual(4);
  });

  it('fails on unresolved confirmed defects (10038, 10020, 10021) or unexpected rule IDs', () => {
    const withCspMissing = createPassingSummary();
    withCspMissing.baselineScans[0]?.summary.alerts.push({
      pluginid: '10038',
      name: 'Content Security Policy (CSP) Header Not Set',
      riskcode: '2',
      endpoints: ['http://zap-web:14173/'],
      sampleEvidences: [''],
    });
    const res1 = evaluateZapPolicy(withCspMissing, policy);
    expect(res1.passed).toBe(false);
    expect(res1.violations.some((v) => v.includes('10038'))).toBe(true);

    const withUnknownRule = createPassingSummary();
    withUnknownRule.baselineScans[1]?.summary.alerts.push({
      pluginid: '90022',
      name: 'Application Error Disclosure',
      riskcode: '2',
      endpoints: ['http://zap-api:13000/api/v1/findings'],
      sampleEvidences: ['stack trace'],
    });
    const res2 = evaluateZapPolicy(withUnknownRule, policy);
    expect(res2.passed).toBe(false);
    expect(res2.violations.some((v) => v.includes('90022'))).toBe(true);
  });

  it('fails if approved exception rule 10098 expands to /mcp or rule 10027 changes evidence', () => {
    const expandedCors = createPassingSummary();
    expandedCors.baselineScans[2]!.summary.alerts[0]!.endpoints.push('http://zap-mcp:13001/mcp');
    const res1 = evaluateZapPolicy(expandedCors, policy);
    expect(res1.passed).toBe(false);
    expect(res1.violations.some((v) => v.includes('10098'))).toBe(true);

    const changedComment = createPassingSummary();
    changedComment.baselineScans[0]!.summary.alerts[0]!.sampleEvidences = ['// TODO secret internal API key'];
    const res2 = evaluateZapPolicy(changedComment, policy);
    expect(res2.passed).toBe(false);
    expect(res2.violations.some((v) => v.includes('10027'))).toBe(true);
  });

  it('fails on missing passive queue completion, scanner exit code 3, HTTP 429, or failed MCP semantic checks', () => {
    const badQueue = createPassingSummary();
    badQueue.automationFramework.passiveScanDrained = false;
    expect(evaluateZapPolicy(badQueue, policy).passed).toBe(false);

    const scannerError = createPassingSummary();
    scannerError.baselineScans[0]!.exitCode = 3;
    expect(evaluateZapPolicy(scannerError, policy).passed).toBe(false);

    const hit429 = createPassingSummary();
    hit429.rateLimit429Count = 1;
    expect(evaluateZapPolicy(hit429, policy).passed).toBe(false);

    const failedMcp = createPassingSummary();
    failedMcp.mcpSemantics.passed = false;
    expect(evaluateZapPolicy(failedMcp, policy).passed).toBe(false);
  });

  it('rejects missing operation, duplicate substitution, wrong destination/status, non-zero passive queue, timeout, or planErrors', () => {
    const missingOne = createPassingSummary(policy);
    missingOne.automationFramework.executedRequests.pop();
    const resMissing = evaluateZapPolicy(missingOne, policy);
    expect(resMissing.passed).toBe(false);
    expect(resMissing.matchedOperationsCount).toBe(24);
    expect(resMissing.violations.some((v) => v.includes('op-25-mcp-auth-cross-project-bola'))).toBe(true);

    const duplicatedSub = createPassingSummary(policy);
    const idxDetails = duplicatedSub.automationFramework.executedRequests.findIndex(
      (r) => r.operationTag === 'tools/call:get_finding_details:alpha',
    );
    duplicatedSub.automationFramework.executedRequests[idxDetails] = {
      ...duplicatedSub.automationFramework.executedRequests[idxDetails]!,
      operationTag: 'initialize',
    };
    const resDup = evaluateZapPolicy(duplicatedSub, policy);
    expect(resDup.passed).toBe(false);
    expect(resDup.violations.some((v) => v.includes('op-23-mcp-auth-get-details'))).toBe(true);

    const badOrigin = createPassingSummary(policy);
    badOrigin.automationFramework.executedRequests[0]!.origin = 'http://evil.example';
    expect(evaluateZapPolicy(badOrigin, policy).passed).toBe(false);

    const nonZeroBaselineQueue = createPassingSummary(policy);
    nonZeroBaselineQueue.baselineScans[0]!.passiveQueue.recordsToScanFinal = 2;
    expect(evaluateZapPolicy(nonZeroBaselineQueue, policy).passed).toBe(false);

    const timedOutAfQueue = createPassingSummary(policy);
    timedOutAfQueue.automationFramework.passiveQueue.timedOut = true;
    expect(evaluateZapPolicy(timedOutAfQueue, policy).passed).toBe(false);

    const planErrs = createPassingSummary(policy);
    planErrs.automationFramework.planErrors = ['Requestor failed'];
    expect(evaluateZapPolicy(planErrs, policy).passed).toBe(false);
  });
});

describe('OWASP ZAP Runner Security Hardening (7B.3f)', () => {
  const createdTempDirs: string[] = [];

  function makeTempRoot(prefix = 'sf-zap-test-'): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    createdTempDirs.push(dir);
    return dir;
  }

  afterEach(() => {
    while (createdTempDirs.length > 0) {
      const dir = createdTempDirs.pop()!;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('Defect 1 (Credential Disclosure): passes ANALYST_PASSWORD via scoped env without argv leakage and redacts runtime secrets and subprocess errors', () => {
    const synthPassword = ['synth', 'analyst', 'marker', '01'].join('-');
    const synthPgPass = ['synth', 'pg', 'marker', '02'].join('-');
    const synthCookieVal = ['synth', 'cookie', 'marker', '03'].join('-');
    const synthBearer = ['synth', 'bearer', 'marker', '04', 'value'].join('-');
    const synthJwt = [
      Buffer.from(JSON.stringify({ alg: 'RS256' })).toString('base64url'),
      Buffer.from(JSON.stringify({ sub: 'synthetic-user' })).toString('base64url'),
      ['synth', 'sig', 'marker', '05'].join('-'),
    ].join('.');

    const args = buildAcquireAuthDockerArgs({
      authOutDir: path.join(os.tmpdir(), 'synth-auth-out'),
    });
    const envFlagIdx = args.indexOf('ANALYST_PASSWORD');
    expect(envFlagIdx).toBeGreaterThan(0);
    expect(args[envFlagIdx - 1]).toBe('-e');
    expect(args.some((a) => a.includes('ANALYST_PASSWORD='))).toBe(false);
    expect(args.some((a) => a.includes(synthPassword))).toBe(false);

    const scopedEnv = buildScopedSubprocessEnv(
      { ANALYST_PASSWORD: synthPassword },
      {
        PATH: '/usr/bin',
        HOME: '/home/runner',
        UNRELATED_HOST_SECRET: ['synth', 'unrelated', 'marker'].join('-'),
      },
    );
    expect(scopedEnv.ANALYST_PASSWORD).toBe(synthPassword);
    expect(scopedEnv.PATH).toBe('/usr/bin');
    expect(scopedEnv.UNRELATED_HOST_SECRET).toBeUndefined();

    const redactor = createSecretRedactor();
    redactor.register(synthPassword);
    redactor.register(synthPgPass);
    redactor.register(`sf_session=${synthCookieVal}`);
    redactor.register(synthBearer);

    const rawLog = [
      `ANALYST_PASSWORD=${synthPassword}`,
      `postgresql://zap_assessment:${synthPgPass}@127.0.0.1:15433/secureflow_zap_test`,
      `Cookie: sf_session=${synthCookieVal}`,
      `Authorization: Bearer ${synthBearer}`,
      `jwt=${synthJwt}`,
    ].join('\n');
    const sanitized = redactor.sanitize(rawLog);
    expect(sanitized).not.toContain(synthPassword);
    expect(sanitized).not.toContain(synthPgPass);
    expect(sanitized).not.toContain(synthCookieVal);
    expect(sanitized).not.toContain(synthBearer);
    expect(sanitized).not.toContain(synthJwt);

    // Real failing subprocess must never dump raw args or stderr secrets
    let thrownMessage = '';
    try {
      runCommand(
        process.execPath,
        [
          '-e',
          `console.error("leak=" + process.env.ANALYST_PASSWORD + " Bearer ${synthBearer}"); process.exit(2);`,
        ],
        {
          env: buildScopedSubprocessEnv({ ANALYST_PASSWORD: synthPassword }),
          redactor,
        },
      );
    } catch (err) {
      thrownMessage = err instanceof Error ? err.message : String(err);
    }
    expect(thrownMessage).toContain('failed (exit=2)');
    expect(thrownMessage).not.toContain(synthPassword);
    expect(thrownMessage).not.toContain(synthBearer);
    expect(thrownMessage).not.toContain('Command failed:');
  });

  it('Defect 2 (Filesystem Permissions): enforces 0700 host containment with isolated leaf mounts on Linux and verifies Windows ACLs', () => {
    const baseRoot = makeTempRoot('sf-zap-perm-');
    const layout = createPrivateTempLayout(baseRoot);
    const scanStagingDir = layout.createScanStagingDir('baseline-api');
    const secretFile = path.join(layout.authOutDir, 'synthetic-auth.json');
    writePrivateFileAtomic(secretFile, JSON.stringify({ synthetic: true }), 0o600);

    expect(path.dirname(layout.realmImportDir)).toBe(layout.workTmpDir);
    expect(path.dirname(layout.authOutDir)).toBe(layout.workTmpDir);
    expect(path.dirname(layout.afPlanDir)).toBe(layout.workTmpDir);
    expect(path.dirname(layout.stagingRootDir)).toBe(layout.workTmpDir);
    expect(path.dirname(scanStagingDir)).toBe(layout.stagingRootDir);

    if (process.platform !== 'win32') {
      expect(fs.statSync(layout.workTmpDir).mode & 0o777).toBe(0o700);
      expect(fs.statSync(layout.authOutDir).mode & 0o777).toBe(0o700);
      expect(fs.statSync(layout.stagingRootDir).mode & 0o777).toBe(0o700);
      expect(fs.statSync(layout.realmImportDir).mode & 0o777).toBe(0o755);
      expect(fs.statSync(layout.afPlanDir).mode & 0o777).toBe(0o755);
      expect(fs.statSync(scanStagingDir).mode & 0o777).toBe(0o777);
      expect(fs.statSync(secretFile).mode & 0o777).toBe(0o600);
    } else {
      // Windows: verify private directory is not a reparse point and has no Everyone/BUILTIN\Users ACE
      expect(fs.lstatSync(layout.workTmpDir).isSymbolicLink()).toBe(false);
      const icaclsOut = execFileSync('icacls', [layout.workTmpDir], { encoding: 'utf8' });
      expect(icaclsOut).not.toMatch(/\bEveryone:/i);
      expect(icaclsOut).not.toMatch(/BUILTIN\\Users:/i);
    }
  });

  it('Defect 3 (Report Security): rejects repo-contained destinations and symlinks/junctions, and exports only sanitized 0600 artifacts', () => {
    const repoRoot = path.resolve(process.cwd(), '../..');
    expect(() => validateAndPrepareReportRootDir(path.join(repoRoot, 'tmp-zap-reports'), repoRoot)).toThrow(
      /inside repository/i,
    );

    const outerDir = makeTempRoot('sf-zap-export-');
    const realTarget = path.join(outerDir, 'real-reports');
    fs.mkdirSync(realTarget);
    const linkPath = path.join(outerDir, 'symlink-reports');
    fs.symlinkSync(realTarget, linkPath, process.platform === 'win32' ? 'junction' : 'dir');

    expect(() => validateAndPrepareReportRootDir(linkPath, repoRoot)).toThrow(/symlink or junction/i);

    const repoLinkPath = path.join(outerDir, 'repo-junction');
    fs.symlinkSync(repoRoot, repoLinkPath, process.platform === 'win32' ? 'junction' : 'dir');
    expect(() => validateAndPrepareReportRootDir(repoLinkPath, repoRoot)).toThrow(/symlink or junction/i);

    const validatedRoot = validateAndPrepareReportRootDir(realTarget, repoRoot);
    const runDir = createUniqueAssessmentRunDir(validatedRoot, generateRunId());

    const stagingDir = path.join(outerDir, 'private-staging');
    fs.mkdirSync(stagingDir);
    const synthToken = ['synth', 'export', 'bearer', 'marker', '9999'].join('-');
    const synthCookie = ['synth', 'export', 'cookie', 'marker', '8888'].join('-');
    const redactor = createSecretRedactor();
    redactor.register(synthToken);
    redactor.register(`sf_session=${synthCookie}`);

    fs.writeFileSync(
      path.join(stagingDir, 'zap-af-passive.json'),
      JSON.stringify({ evidence: `Bearer ${synthToken} sf_session=${synthCookie}` }),
      'utf8',
    );
    fs.writeFileSync(
      path.join(stagingDir, 'zap-af-passive.html'),
      `<p>Authorization: Bearer ${synthToken}</p>`,
      'utf8',
    );

    const exported = exportSanitizedReportArtifacts({
      stagingDir,
      destDir: runDir,
      expectedFilenames: ['zap-af-passive.json', 'zap-af-passive.html'],
      redactor,
    });
    expect(exported).toHaveLength(2);
    for (const exportedFile of exported) {
      const content = fs.readFileSync(exportedFile, 'utf8');
      expect(content).not.toContain(synthToken);
      expect(content).not.toContain(synthCookie);
      if (process.platform !== 'win32') {
        expect(fs.statSync(exportedFile).mode & 0o777).toBe(0o600);
      }
    }

    // Refuse unsupported extensions (e.g., raw AF YAML plans)
    fs.writeFileSync(path.join(stagingDir, 'plan.yaml'), 'secret: true', 'utf8');
    expect(() =>
      exportSanitizedReportArtifacts({
        stagingDir,
        destDir: runDir,
        expectedFilenames: ['plan.yaml'],
        redactor,
      }),
    ).toThrow(/unsupported artifact extension/i);
  });

  it('Defect 4 (Cleanup): fails closed on Docker teardown errors, leftover resources, or temp cleanup errors', () => {
    const synthSecret = ['synth', 'cleanup', 'marker', '77'].join('-');
    const redactor = createSecretRedactor();
    redactor.register(synthSecret);

    // 1. Docker down failure
    const tmp1 = makeTempRoot('sf-zap-clean-1-');
    const res1 = cleanupAssessmentEnvironment({
      runDockerDown: () => {
        throw new Error(`down failed with ${synthSecret}`);
      },
      inspectRemainingDockerResources: () => [],
      workTmpDir: tmp1,
      redactor,
    });
    expect(res1.ok).toBe(false);
    expect(res1.errors[0]).toContain('Docker Compose teardown failed');
    expect(res1.errors[0]).not.toContain(synthSecret);

    // 2. Leftover Docker resource detected during verification
    const tmp2 = makeTempRoot('sf-zap-clean-2-');
    const res2 = cleanupAssessmentEnvironment({
      runDockerDown: () => {},
      inspectRemainingDockerResources: () => ['container:deadbeef1234'],
      workTmpDir: tmp2,
      redactor,
    });
    expect(res2.ok).toBe(false);
    expect(res2.errors.some((e) => e.includes('container:deadbeef1234'))).toBe(true);

    // 3. Verified success only when both Docker and temp dir are clean
    const tmp3 = makeTempRoot('sf-zap-clean-3-');
    const res3 = cleanupAssessmentEnvironment({
      runDockerDown: () => {},
      inspectRemainingDockerResources: () => [],
      workTmpDir: tmp3,
      redactor,
    });
    expect(res3.ok).toBe(true);
    expect(res3.errors).toEqual([]);
    expect(fs.existsSync(tmp3)).toBe(false);
  });

  it('Defect 5 (Stale Evidence): uses unique run directories without deleting historical reports and rejects missing, stale, or mismatched artifacts', () => {
    const reportRoot = makeTempRoot('sf-zap-stale-');
    const historicalFile = path.join(reportRoot, 'historical-summary.json');
    fs.writeFileSync(historicalFile, '{"historical":true}', 'utf8');

    const runId1 = generateRunId(new Date('2026-12-16T10:00:00.000Z'));
    const runDir1 = createUniqueAssessmentRunDir(reportRoot, runId1);
    expect(fs.existsSync(historicalFile)).toBe(true);
    expect(() => createUniqueAssessmentRunDir(reportRoot, runId1)).toThrow();

    const scanStartedAtMs = Date.now();

    // Missing artifact rejected
    expect(() =>
      verifyCurrentRunArtifact(path.join(runDir1, 'missing.json'), {
        scanStartedAtMs,
        label: 'missing-report',
        requireJson: true,
      }),
    ).toThrow(/Missing current-run artifact/i);

    // Stale artifact rejected
    const staleFile = path.join(runDir1, 'stale-report.json');
    fs.writeFileSync(staleFile, JSON.stringify({ site: [{ '@name': 'http://zap-api:13000' }] }), 'utf8');
    const oldDate = new Date(scanStartedAtMs - 60_000);
    fs.utimesSync(staleFile, oldDate, oldDate);
    expect(() =>
      verifyCurrentRunArtifact(staleFile, {
        scanStartedAtMs,
        label: 'stale-report',
        requireJson: true,
        expectedOrigin: 'http://zap-api:13000',
      }),
    ).toThrow(/Stale artifact rejected/i);

    // Mismatched target origin rejected
    const mismatchedFile = path.join(runDir1, 'mismatched-report.json');
    fs.writeFileSync(
      mismatchedFile,
      JSON.stringify({ site: [{ '@name': 'http://zap-web:14173' }] }),
      'utf8',
    );
    expect(() =>
      verifyCurrentRunArtifact(mismatchedFile, {
        scanStartedAtMs,
        label: 'baseline-api-json',
        requireJson: true,
        expectedOrigin: 'http://zap-api:13000',
      }),
    ).toThrow(/Mismatched target origin/i);

    // Malformed queue artifact rejected
    const badQueueFile = path.join(runDir1, 'bad-queue.json');
    fs.writeFileSync(badQueueFile, JSON.stringify({ source: 'fake_source', recordsToScanFinal: 0 }), 'utf8');
    expect(() =>
      verifyCurrentRunQueueArtifact(badQueueFile, {
        scanStartedAtMs,
        label: 'baseline-api-queue',
      }),
    ).toThrow(/Malformed or mismatched queue telemetry/i);

    // Fresh, valid report and queue artifacts accepted
    const validReportFile = path.join(runDir1, 'valid-report.json');
    fs.writeFileSync(
      validReportFile,
      JSON.stringify({ site: [{ '@name': 'http://zap-api:13000', alerts: [] }] }),
      'utf8',
    );
    const { parsed } = verifyCurrentRunArtifact(validReportFile, {
      scanStartedAtMs,
      label: 'baseline-api-json',
      requireJson: true,
      expectedOrigin: 'http://zap-api:13000',
    });
    expect(parsed.site).toHaveLength(1);

    const validQueueFile = path.join(runDir1, 'valid-queue.json');
    fs.writeFileSync(validQueueFile, JSON.stringify(createQueueTelemetry(6)), 'utf8');
    const queue = verifyCurrentRunQueueArtifact(validQueueFile, {
      scanStartedAtMs,
      label: 'baseline-api-queue',
    });
    expect(queue.recordsToScanFinal).toBe(0);
    expect(fs.existsSync(historicalFile)).toBe(true);
  });
});
