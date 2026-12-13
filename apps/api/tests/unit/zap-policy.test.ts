import { describe, expect, it } from 'vitest';
import {
  evaluateZapPolicy,
  loadZapAcceptancePolicy,
} from '../../../../scripts/evaluate-zap-policy.mjs';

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
