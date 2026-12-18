import { describe, expect, it } from 'vitest';
import {
  evaluateDependencyAuditResult,
  formatAuditGateReport,
} from '../../../../scripts/check-dependency-audit.mjs';

function makeAuditPayload(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    actions: [],
    advisories: {},
    muted: [],
    metadata: {
      vulnerabilities: {
        info: 0,
        low: 0,
        moderate: 0,
        high: 0,
        critical: 0,
      },
      dependencies: 602,
      devDependencies: 0,
      optionalDependencies: 0,
      totalDependencies: 602,
    },
    ...overrides,
  });
}

describe('7E.1 Full Dependency Security Audit Gate (T-SC01)', () => {
  it('passes cleanly when full prod+dev audit reports zero vulnerabilities', () => {
    const result = evaluateDependencyAuditResult({
      status: 0,
      stdout: makeAuditPayload(),
      stderr: '',
    });

    expect(result.passed).toBe(true);
    expect(result.exitCode).toBe(0);
    expect(result.reason).toBe('PASSED_CLEAN');
    expect(result.counts).toEqual({ info: 0, low: 0, moderate: 0, high: 0, critical: 0 });
    expect(result.blockingAdvisories).toEqual([]);
    expect(result.lowerSeverityAdvisories).toEqual([]);
  });

  it('passes and accurately reports moderate/low/info advisories without blocking', () => {
    const stdout = makeAuditPayload({
      advisories: {
        '1001': {
          id: 1001,
          github_advisory_id: 'GHSA-mod-0001',
          module_name: 'example-mod',
          severity: 'moderate',
          title: 'Moderate synthetic advisory',
          patched_versions: '>=1.2.3',
        },
        '1002': {
          id: 1002,
          github_advisory_id: 'GHSA-low-0002',
          module_name: 'example-low',
          severity: 'low',
          title: 'Low synthetic advisory',
          patched_versions: '>=2.0.1',
        },
      },
      metadata: {
        vulnerabilities: {
          info: 0,
          low: 1,
          moderate: 1,
          high: 0,
          critical: 0,
        },
      },
    });

    const result = evaluateDependencyAuditResult({
      status: 1,
      stdout,
      stderr: '',
    });

    expect(result.passed).toBe(true);
    expect(result.exitCode).toBe(0);
    expect(result.reason).toBe('PASSED_WITH_LOWER_SEVERITY');
    expect(result.lowerSeverityAdvisories).toHaveLength(2);
    expect(result.lowerSeverityAdvisories.map((a: { id: string }) => a.id)).toEqual([
      'GHSA-mod-0001',
      'GHSA-low-0002',
    ]);

    const report = formatAuditGateReport(result);
    expect(report).toContain('moderate=1, low=1, info=0');
    expect(report).toContain('GHSA-mod-0001');
    expect(report).toContain('GHSA-low-0002');
  });

  it('blocks on high-severity advisories', () => {
    const stdout = makeAuditPayload({
      advisories: {
        '2001': {
          id: 2001,
          github_advisory_id: 'GHSA-high-2001',
          module_name: 'example-high',
          severity: 'high',
          title: 'High synthetic vulnerability',
          patched_versions: '>=3.4.5',
        },
      },
      metadata: {
        vulnerabilities: {
          info: 0,
          low: 0,
          moderate: 0,
          high: 1,
          critical: 0,
        },
      },
    });

    const result = evaluateDependencyAuditResult({
      status: 1,
      stdout,
      stderr: '',
    });

    expect(result.passed).toBe(false);
    expect(result.exitCode).toBe(1);
    expect(result.reason).toBe('BLOCKING_VULNERABILITIES');
    expect(result.blockingAdvisories).toHaveLength(1);
    expect(result.blockingAdvisories[0]).toMatchObject({
      id: 'GHSA-high-2001',
      moduleName: 'example-high',
      severity: 'high',
    });
  });

  it('blocks on critical-severity advisories', () => {
    const stdout = makeAuditPayload({
      advisories: {
        '3001': {
          id: 3001,
          github_advisory_id: 'GHSA-crit-3001',
          module_name: 'example-crit',
          severity: 'critical',
          title: 'Critical synthetic vulnerability',
          patched_versions: '>=9.0.0',
        },
      },
      metadata: {
        vulnerabilities: {
          info: 0,
          low: 0,
          moderate: 0,
          high: 0,
          critical: 1,
        },
      },
    });

    const result = evaluateDependencyAuditResult({
      status: 1,
      stdout,
      stderr: '',
    });

    expect(result.passed).toBe(false);
    expect(result.exitCode).toBe(1);
    expect(result.reason).toBe('BLOCKING_VULNERABILITIES');
    expect(formatAuditGateReport(result)).toContain('[CRITICAL] GHSA-crit-3001');
  });

  it('fails closed when advisories contain high/critical entries even if metadata counts say zero', () => {
    const stdout = makeAuditPayload({
      advisories: {
        '4001': {
          id: 4001,
          github_advisory_id: 'GHSA-mismatch-4001',
          module_name: 'mismatch-pkg',
          severity: 'high',
          title: 'Contradictory metadata advisory',
          patched_versions: '>=1.0.1',
        },
      },
    });

    const result = evaluateDependencyAuditResult({
      status: 0,
      stdout,
      stderr: '',
    });

    expect(result.passed).toBe(false);
    expect(result.exitCode).toBe(1);
    expect(result.reason).toBe('BLOCKING_VULNERABILITIES');
  });

  it('fails closed when muted/ignored advisories are present', () => {
    const stdout = makeAuditPayload({
      muted: ['GHSA-ignored-9999'],
    });

    const result = evaluateDependencyAuditResult({
      status: 0,
      stdout,
      stderr: '',
    });

    expect(result.passed).toBe(false);
    expect(result.exitCode).toBe(1);
    expect(result.reason).toBe('MUTED_ADVISORIES_FORBIDDEN');
    expect(result.mutedCount).toBe(1);
  });

  it('fails closed on registry error JSON responses', () => {
    const stdout = JSON.stringify({
      error: {
        code: 'ERR_PNPM_AUDIT_BAD_RESPONSE',
        summary: 'The audit endpoint returned 503 Service Unavailable',
      },
    });

    const result = evaluateDependencyAuditResult({
      status: 1,
      stdout,
      stderr: '',
    });

    expect(result.passed).toBe(false);
    expect(result.exitCode).toBe(1);
    expect(result.reason).toBe('REGISTRY_ERROR');
  });

  it('fails closed on malformed JSON, empty output, missing metadata, or execution errors', () => {
    expect(
      evaluateDependencyAuditResult({ status: 1, stdout: '{not-valid-json', stderr: '' }).reason,
    ).toBe('MALFORMED_JSON');

    expect(evaluateDependencyAuditResult({ status: 1, stdout: '', stderr: 'network down' }).reason).toBe(
      'EMPTY_OUTPUT',
    );

    expect(
      evaluateDependencyAuditResult({
        status: 0,
        stdout: JSON.stringify({ advisories: {} }),
        stderr: '',
      }).reason,
    ).toBe('MISSING_METADATA');

    expect(
      evaluateDependencyAuditResult({
        status: null,
        stdout: '',
        stderr: '',
        error: new Error('ETIMEDOUT'),
      }).reason,
    ).toBe('EXECUTION_ERROR');

    expect(
      evaluateDependencyAuditResult({
        status: 1,
        stdout: makeAuditPayload(),
        stderr: 'unexpected CLI failure',
      }).reason,
    ).toBe('UNEXPECTED_NONZERO_EXIT');
  });
});
