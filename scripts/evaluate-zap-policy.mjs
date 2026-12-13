import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_POLICY_PATH = path.resolve(SCRIPT_DIR, '../infra/zap/zap-acceptance-policy.json');

export function loadZapAcceptancePolicy(policyPath = DEFAULT_POLICY_PATH) {
  return JSON.parse(fs.readFileSync(policyPath, 'utf8'));
}

function isOriginAllowed(rawUri, allowedOrigins) {
  try {
    const parsed = new URL(rawUri);
    return allowedOrigins.includes(parsed.origin);
  } catch {
    return false;
  }
}

function matchesApprovedDisposition(alert, component, policy) {
  const candidates = (policy.approvedDispositions ?? []).filter(
    (d) =>
      d.pluginid === String(alert.pluginid) &&
      d.allowedComponents.includes(component) &&
      d.allowedRiskCodes.includes(String(alert.riskcode)),
  );
  if (candidates.length === 0) {
    return { ok: false, reason: `No approved disposition for rule ${alert.pluginid} on ${component} (risk=${alert.riskcode})` };
  }

  const endpoints = Array.isArray(alert.endpoints) ? alert.endpoints : [];
  if (endpoints.length === 0) {
    return { ok: false, reason: `Rule ${alert.pluginid} missing endpoints for disposition validation` };
  }

  const evidences = Array.isArray(alert.sampleEvidences) ? alert.sampleEvidences : [];
  const disposition = candidates.find((d) => {
    const regexes = d.allowedEndpointPatterns.map((p) => new RegExp(p));
    const allEndpointsMatch = endpoints.every((ep) => regexes.some((rx) => rx.test(ep)));
    if (!allEndpointsMatch) return false;
    if (d.requiredEvidenceSubstring) {
      return evidences.some((ev) => String(ev).includes(d.requiredEvidenceSubstring));
    }
    return true;
  });

  if (!disposition) {
    return {
      ok: false,
      reason: `Rule ${alert.pluginid} on ${component} deviated from approved endpoints or evidence (${JSON.stringify(endpoints)})`,
    };
  }

  return { ok: true, disposition };
}

/**
 * Evaluates a sanitized ZAP assessment summary against the checked-in acceptance policy.
 * Never treats missing coverage, unverified passive queue completion, or scanner errors as passing.
 */
export function evaluateZapPolicy(results, policy = loadZapAcceptancePolicy()) {
  const violations = [];
  const approvedMatches = [];

  if (!results || typeof results !== 'object') {
    return { passed: false, violations: ['Assessment summary payload is missing or invalid'], approvedMatches };
  }

  // 1. Isolation verification
  const iso = results.isolationVerification;
  if (
    !iso ||
    iso.exitCode !== 0 ||
    iso.networkInternal !== true ||
    iso.noDefaultGateway !== true ||
    iso.targetsReachable !== true
  ) {
    violations.push('Internal network isolation or local target reachability verification did not pass.');
  }

  // 2. Pacing & rate-limit check
  const count429 = Number(results.rateLimit429Count ?? -1);
  if (!Number.isInteger(count429) || count429 < 0 || count429 > (policy.maxRateLimit429Count ?? 0)) {
    violations.push(`Observed unexpected HTTP 429 rate-limit responses: ${String(results.rateLimit429Count)}`);
  }

  // 3. MCP JSON-RPC semantic checks
  if (!results.mcpSemantics || results.mcpSemantics.passed !== true || (results.mcpSemantics.checksPassed ?? 0) < 8) {
    violations.push('MCP JSON-RPC semantic authorization checks did not pass completely.');
  }

  // 4. Baseline scans coverage, exit codes, passive queue drain, and alerts
  const baselineScans = Array.isArray(results.baselineScans) ? results.baselineScans : [];
  for (const requiredComp of policy.requiredBaselineComponents ?? []) {
    const scan = baselineScans.find((s) => s.component === requiredComp);
    if (!scan) {
      violations.push(`Missing required baseline scan for component '${requiredComp}'.`);
      continue;
    }
    if (scan.exitCode !== 0 && scan.exitCode !== 2) {
      violations.push(`Baseline scan '${requiredComp}' exited with non-passing status ${scan.exitCode}.`);
    }
    const highlights = Array.isArray(scan.consoleHighlights) ? scan.consoleHighlights : [];
    if (!highlights.some((l) => /Job passiveScan-wait finished/i.test(l))) {
      violations.push(`Baseline scan '${requiredComp}' lacks passiveScan-wait completion evidence.`);
    }
    if ((scan.summary?.siteCount ?? 0) < 1) {
      violations.push(`Baseline scan '${requiredComp}' analyzed 0 sites.`);
    }
    for (const alert of scan.summary?.alerts ?? []) {
      for (const ep of alert.endpoints ?? []) {
        if (!isOriginAllowed(ep, policy.allowedAuthorizedOrigins ?? [])) {
          violations.push(`Out-of-scope endpoint detected in '${requiredComp}' baseline: ${ep}`);
        }
      }
      if ((policy.forbiddenPluginIds ?? []).includes(String(alert.pluginid))) {
        violations.push(`Confirmed security defect rule ${alert.pluginid} (${alert.name}) remains unresolved on '${requiredComp}'.`);
        continue;
      }
      const disp = matchesApprovedDisposition(alert, requiredComp, policy);
      if (!disp.ok) {
        violations.push(disp.reason);
      } else {
        approvedMatches.push({ component: requiredComp, pluginid: alert.pluginid, classification: disp.disposition.classification });
      }
    }
  }

  // 5. Automation Framework coverage, queue completion, and alerts
  const af = results.automationFramework;
  if (!af) {
    violations.push('Missing Automation Framework passive assessment results.');
  } else {
    if (af.exitCode !== 0 && af.exitCode !== 2) {
      violations.push(`Automation Framework exited with scanner error code ${af.exitCode}.`);
    }
    if ((af.outputSummary?.fail ?? 1) !== 0) {
      violations.push(`Automation Framework reported ${af.outputSummary?.fail} FAIL checks.`);
    }
    if ((af.requestCount ?? 0) < (policy.minimumAutomationRequests ?? 24)) {
      violations.push(`Insufficient Automation Framework request coverage (${af.requestCount ?? 0} < ${policy.minimumAutomationRequests ?? 24}).`);
    }
    if (af.passiveScanDrained !== true) {
      violations.push('Automation Framework lacks passiveScan-wait queue completion evidence.');
    }
    for (const alert of af.summary?.alerts ?? []) {
      for (const ep of alert.endpoints ?? []) {
        if (!isOriginAllowed(ep, policy.allowedAuthorizedOrigins ?? [])) {
          violations.push(`Out-of-scope endpoint detected in Automation Framework: ${ep}`);
        }
      }
      if ((policy.forbiddenPluginIds ?? []).includes(String(alert.pluginid))) {
        violations.push(`Confirmed security defect rule ${alert.pluginid} (${alert.name}) remains unresolved in Automation Framework.`);
        continue;
      }
      const disp = matchesApprovedDisposition(alert, 'automationFramework', policy);
      if (!disp.ok) {
        violations.push(disp.reason);
      } else {
        approvedMatches.push({ component: 'automationFramework', pluginid: alert.pluginid, classification: disp.disposition.classification });
      }
    }
  }

  return {
    passed: violations.length === 0,
    violations,
    approvedMatches,
  };
}

const isMainEntry =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMainEntry) {
  const summaryPath = process.argv[2];
  if (!summaryPath) {
    console.error('Usage: node scripts/evaluate-zap-policy.mjs <sanitized-summary.json>');
    process.exit(1);
  }
  const summary = JSON.parse(fs.readFileSync(summaryPath, 'utf8'));
  const evaluation = evaluateZapPolicy(summary);
  console.log(JSON.stringify(evaluation, null, 2));
  process.exit(evaluation.passed ? 0 : 1);
}
