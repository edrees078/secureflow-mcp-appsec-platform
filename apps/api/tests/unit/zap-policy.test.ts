import { describe, expect, it } from 'vitest';
import {
  evaluateZapPolicy,
  loadZapAcceptancePolicy,
} from '../../../../scripts/evaluate-zap-policy.mjs';

function createPassingSummary() {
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
        consoleHighlights: ['Total of 5 URLs', 'Job passiveScan-wait finished, time taken: 00:00:05'],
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
        consoleHighlights: ['Total of 6 URLs', 'Job passiveScan-wait finished, time taken: 00:00:05'],
        summary: { siteCount: 1, alerts: [] },
      },
      {
        component: 'mcp',
        targetUrl: 'http://zap-mcp:13001/.well-known/oauth-protected-resource/mcp',
        exitCode: 2,
        consoleHighlights: ['Total of 8 URLs', 'Job passiveScan-wait finished, time taken: 00:00:05'],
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

  it('passes when all required scans, isolation, semantic checks, queue drains, and narrow dispositions hold', () => {
    const res = evaluateZapPolicy(createPassingSummary(), policy);
    expect(res.passed).toBe(true);
    expect(res.violations).toEqual([]);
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
});
