#!/usr/bin/env node
/**
 * SecureFlow — Fail-Closed Full Dependency Security Audit Gate (7E.1 / T-SC01)
 *
 * Runs `pnpm audit --json` across all workspace dependencies (production + development),
 * blocks High and Critical advisories, accurately reports lower-severity advisories
 * (Moderate, Low, Info), forbids muted/ignored advisories, and fails closed on registry
 * errors, execution failures, or malformed/contradictory audit payloads.
 */

import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const REQUIRED_SEVERITY_KEYS = ['info', 'low', 'moderate', 'high', 'critical'];
export const BLOCKING_SEVERITIES = new Set(['high', 'critical']);
export const REPORTABLE_LOWER_SEVERITIES = new Set(['moderate', 'low', 'info']);

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isNonNegativeSafeInt(value) {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function normalizeSeverity(raw) {
  if (typeof raw !== 'string') {
    return null;
  }
  const normalized = raw.trim().toLowerCase();
  return REQUIRED_SEVERITY_KEYS.includes(normalized) ? normalized : null;
}

function summarizeAdvisory(idKey, rawAdvisory) {
  const advisory = isPlainObject(rawAdvisory) ? rawAdvisory : {};
  const severity = normalizeSeverity(advisory.severity);
  const advisoryId =
    typeof advisory.github_advisory_id === 'string' && advisory.github_advisory_id.trim().length > 0
      ? advisory.github_advisory_id.trim()
      : String(advisory.id ?? idKey);
  const moduleName =
    typeof advisory.module_name === 'string' && advisory.module_name.trim().length > 0
      ? advisory.module_name.trim()
      : 'unknown';
  const title =
    typeof advisory.title === 'string' && advisory.title.trim().length > 0
      ? advisory.title.trim()
      : 'Untitled advisory';
  const patchedVersions =
    typeof advisory.patched_versions === 'string' && advisory.patched_versions.trim().length > 0
      ? advisory.patched_versions.trim()
      : 'unspecified';

  return {
    id: advisoryId,
    moduleName,
    severity,
    title,
    patchedVersions,
  };
}

/**
 * Pure, deterministic evaluator for `pnpm audit --json` command results.
 * Fails closed on any execution error, registry error, malformed JSON, missing
 * vulnerability metadata, muted advisories, or high/critical findings.
 */
export function evaluateDependencyAuditResult(execResult) {
  if (!isPlainObject(execResult)) {
    return {
      passed: false,
      exitCode: 1,
      reason: 'MALFORMED_RESULT',
      message: 'Audit execution result is missing or malformed.',
      counts: null,
      blockingAdvisories: [],
      lowerSeverityAdvisories: [],
      mutedCount: 0,
    };
  }

  if (execResult.error) {
    const errMsg =
      execResult.error instanceof Error ? execResult.error.message : String(execResult.error);
    return {
      passed: false,
      exitCode: 1,
      reason: 'EXECUTION_ERROR',
      message: `Failed to execute pnpm audit: ${errMsg}`,
      counts: null,
      blockingAdvisories: [],
      lowerSeverityAdvisories: [],
      mutedCount: 0,
    };
  }

  if (execResult.signal) {
    return {
      passed: false,
      exitCode: 1,
      reason: 'EXECUTION_SIGNAL',
      message: `pnpm audit terminated by signal ${String(execResult.signal)}.`,
      counts: null,
      blockingAdvisories: [],
      lowerSeverityAdvisories: [],
      mutedCount: 0,
    };
  }

  const stdout = typeof execResult.stdout === 'string' ? execResult.stdout.trim() : '';
  if (stdout.length === 0) {
    return {
      passed: false,
      exitCode: 1,
      reason: 'EMPTY_OUTPUT',
      message: 'pnpm audit produced empty stdout (possible registry or CLI failure).',
      counts: null,
      blockingAdvisories: [],
      lowerSeverityAdvisories: [],
      mutedCount: 0,
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(stdout);
  } catch (err) {
    const parseMsg = err instanceof Error ? err.message : String(err);
    return {
      passed: false,
      exitCode: 1,
      reason: 'MALFORMED_JSON',
      message: `pnpm audit output is not valid JSON: ${parseMsg}`,
      counts: null,
      blockingAdvisories: [],
      lowerSeverityAdvisories: [],
      mutedCount: 0,
    };
  }

  if (!isPlainObject(parsed)) {
    return {
      passed: false,
      exitCode: 1,
      reason: 'MALFORMED_PAYLOAD',
      message: 'pnpm audit JSON root must be an object.',
      counts: null,
      blockingAdvisories: [],
      lowerSeverityAdvisories: [],
      mutedCount: 0,
    };
  }

  if (parsed.error !== undefined) {
    const errorCode =
      isPlainObject(parsed.error) && typeof parsed.error.code === 'string'
        ? parsed.error.code
        : 'REGISTRY_ERROR';
    const errorSummary =
      isPlainObject(parsed.error) && typeof parsed.error.summary === 'string'
        ? parsed.error.summary
        : typeof parsed.error === 'string'
          ? parsed.error
          : 'Registry audit request failed';
    return {
      passed: false,
      exitCode: 1,
      reason: 'REGISTRY_ERROR',
      message: `pnpm audit reported registry/audit error (${errorCode}): ${errorSummary}`,
      counts: null,
      blockingAdvisories: [],
      lowerSeverityAdvisories: [],
      mutedCount: 0,
    };
  }

  if (!isPlainObject(parsed.metadata) || !isPlainObject(parsed.metadata.vulnerabilities)) {
    return {
      passed: false,
      exitCode: 1,
      reason: 'MISSING_METADATA',
      message: 'pnpm audit JSON is missing metadata.vulnerabilities.',
      counts: null,
      blockingAdvisories: [],
      lowerSeverityAdvisories: [],
      mutedCount: 0,
    };
  }

  const rawVulns = parsed.metadata.vulnerabilities;
  const counts = {};
  for (const key of REQUIRED_SEVERITY_KEYS) {
    if (!isNonNegativeSafeInt(rawVulns[key])) {
      return {
        passed: false,
        exitCode: 1,
        reason: 'INVALID_COUNTS',
        message: `pnpm audit metadata.vulnerabilities.${key} must be a non-negative integer.`,
        counts: null,
        blockingAdvisories: [],
        lowerSeverityAdvisories: [],
        mutedCount: 0,
      };
    }
    counts[key] = rawVulns[key];
  }

  if (!isPlainObject(parsed.advisories)) {
    return {
      passed: false,
      exitCode: 1,
      reason: 'MISSING_ADVISORIES',
      message: 'pnpm audit JSON is missing advisories map.',
      counts,
      blockingAdvisories: [],
      lowerSeverityAdvisories: [],
      mutedCount: 0,
    };
  }

  const mutedList = Array.isArray(parsed.muted) ? parsed.muted : [];
  if (mutedList.length > 0) {
    return {
      passed: false,
      exitCode: 1,
      reason: 'MUTED_ADVISORIES_FORBIDDEN',
      message: `Ignored/muted advisories are forbidden by policy (${mutedList.length} muted).`,
      counts,
      blockingAdvisories: [],
      lowerSeverityAdvisories: [],
      mutedCount: mutedList.length,
    };
  }

  const blockingAdvisories = [];
  const lowerSeverityAdvisories = [];

  for (const [idKey, rawAdvisory] of Object.entries(parsed.advisories)) {
    const summary = summarizeAdvisory(idKey, rawAdvisory);
    if (!summary.severity) {
      return {
        passed: false,
        exitCode: 1,
        reason: 'UNKNOWN_ADVISORY_SEVERITY',
        message: `Advisory ${summary.id} (${summary.moduleName}) has unrecognized severity.`,
        counts,
        blockingAdvisories,
        lowerSeverityAdvisories,
        mutedCount: 0,
      };
    }
    if (BLOCKING_SEVERITIES.has(summary.severity)) {
      blockingAdvisories.push(summary);
    } else if (REPORTABLE_LOWER_SEVERITIES.has(summary.severity)) {
      lowerSeverityAdvisories.push(summary);
    }
  }

  const totalVulns =
    counts.info + counts.low + counts.moderate + counts.high + counts.critical;
  const exitStatus = typeof execResult.status === 'number' ? execResult.status : null;

  // If pnpm exited non-zero without reporting any vulnerabilities, fail closed on unexpected CLI/network error.
  if (exitStatus !== 0 && totalVulns === 0 && blockingAdvisories.length === 0) {
    return {
      passed: false,
      exitCode: 1,
      reason: 'UNEXPECTED_NONZERO_EXIT',
      message: `pnpm audit exited with status ${String(exitStatus)} despite reporting 0 vulnerabilities.`,
      counts,
      blockingAdvisories,
      lowerSeverityAdvisories,
      mutedCount: 0,
    };
  }

  if (counts.high > 0 || counts.critical > 0 || blockingAdvisories.length > 0) {
    return {
      passed: false,
      exitCode: 1,
      reason: 'BLOCKING_VULNERABILITIES',
      message: `Blocked: found ${counts.critical} critical and ${counts.high} high severity vulnerabilities (${blockingAdvisories.length} blocking advisory records).`,
      counts,
      blockingAdvisories,
      lowerSeverityAdvisories,
      mutedCount: 0,
    };
  }

  return {
    passed: true,
    exitCode: 0,
    reason: totalVulns > 0 ? 'PASSED_WITH_LOWER_SEVERITY' : 'PASSED_CLEAN',
    message:
      totalVulns > 0
        ? `Passed with ${totalVulns} non-blocking lower-severity advisories (moderate=${counts.moderate}, low=${counts.low}, info=${counts.info}).`
        : 'Passed: 0 vulnerabilities across production and development dependencies.',
    counts,
    blockingAdvisories: [],
    lowerSeverityAdvisories,
    mutedCount: 0,
  };
}

export function runPnpmFullAudit(cwd = process.cwd()) {
  const npmExecPath = process.env['npm_execpath'];
  const opts = {
    cwd,
    encoding: 'utf8',
    maxBuffer: 20 * 1024 * 1024,
    timeout: 120_000,
    shell: false,
  };

  if (npmExecPath && npmExecPath.toLowerCase().includes('pnpm') && npmExecPath.endsWith('.cjs')) {
    return spawnSync(process.execPath, [npmExecPath, 'audit', '--json'], opts);
  }

  if (process.platform === 'win32') {
    return spawnSync('cmd.exe', ['/d', '/s', '/c', 'pnpm audit --json'], opts);
  }

  return spawnSync('pnpm', ['audit', '--json'], opts);
}

export function formatAuditGateReport(evaluation) {
  const lines = [];
  lines.push('SecureFlow — Full Dependency Security Audit Gate (Prod & Dev)');
  if (evaluation.counts) {
    const c = evaluation.counts;
    lines.push(
      `Vulnerability Counts: critical=${c.critical}, high=${c.high}, moderate=${c.moderate}, low=${c.low}, info=${c.info}`,
    );
  }
  lines.push(`Result: ${evaluation.passed ? 'PASS' : 'FAIL'} (${evaluation.reason})`);
  lines.push(`Detail: ${evaluation.message}`);

  if (evaluation.blockingAdvisories.length > 0) {
    lines.push('Blocking Advisories (High / Critical):');
    for (const adv of evaluation.blockingAdvisories) {
      lines.push(
        `  - [${adv.severity.toUpperCase()}] ${adv.id} | ${adv.moduleName} | ${adv.title} (patched: ${adv.patchedVersions})`,
      );
    }
  }

  if (evaluation.lowerSeverityAdvisories.length > 0) {
    lines.push('Reported Lower-Severity Advisories (Non-Blocking):');
    for (const adv of evaluation.lowerSeverityAdvisories) {
      lines.push(
        `  - [${adv.severity.toUpperCase()}] ${adv.id} | ${adv.moduleName} | ${adv.title} (patched: ${adv.patchedVersions})`,
      );
    }
  }

  return lines.join('\n');
}

function main() {
  const execResult = runPnpmFullAudit(process.cwd());
  const evaluation = evaluateDependencyAuditResult(execResult);
  const report = formatAuditGateReport(evaluation);

  if (evaluation.passed) {
    process.stdout.write(`${report}\n`);
    process.exit(0);
  } else {
    process.stderr.write(`${report}\n`);
    process.exit(evaluation.exitCode || 1);
  }
}

const isDirectExecution =
  typeof process.argv[1] === 'string' &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectExecution) {
  main();
}
