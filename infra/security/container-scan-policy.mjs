/**
 * SecureFlow — Container Image Vulnerability Scan Policy, Inventory & VEX Evaluator (Checkpoint 8C / P7-10)
 *
 * Pure, deterministic policy evaluator for Trivy image vulnerability scans covering
 * all deployable first-party and third-party runtime images in `infra/demo/compose.demo.yaml`.
 *
 * Security Policy Invariants (Fail-Closed):
 *   1. Uses a digest-pinned, verified Trivy container image (`aquasec/trivy:0.69.3`).
 *   2. Scans BOTH OS packages and application dependencies (`os,library`).
 *   3. Blocks ANY unresolved `CRITICAL` or `HIGH` vulnerability (including unfixed
 *      vulnerabilities — zero silent `--ignore-unfixed`, zero blanket suppressions).
 *   4. Only individually enumerated, unexpired (<= 90-day) VEX `not_affected` statements
 *      verified against exact CVE, package, version, target, immutable image digest / base
 *      digest, and live binary SHA-256 (for derived wrappers) may classify a finding as
 *      evidence-backed `not_affected`. Expired, mismatched, wildcard, or malformed VEX
 *      entries fail closed.
 *   5. Retains raw counts alongside `not_affected`, remaining affected/unverified, and
 *      effective blocking counts in sanitized summaries.
 */

export const PINNED_TRIVY_VERSION = '0.69.3';
export const PINNED_TRIVY_IMAGE =
  'aquasec/trivy:0.69.3@sha256:bcc376de8d77cfe086a917230e818dc9f8528e3c852f7b1aff648949b6258d1c';

export const REPORTED_SEVERITIES = Object.freeze([
  'CRITICAL',
  'HIGH',
  'MEDIUM',
  'LOW',
  'UNKNOWN',
]);

export const BLOCKING_SEVERITIES = new Set(['CRITICAL', 'HIGH']);
export const MAX_VEX_VALIDITY_DAYS = 90;
const ALLOWED_VEX_JUSTIFICATIONS = new Set([
  'vulnerable_code_not_present',
  'inline_mitigations_already_exist',
]);
const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/;
const CVE_ID_REGEX = /^CVE-\d{4}-\d{4,}$/;

/**
 * Complete deployable image inventory matching `infra/demo/compose.demo.yaml`.
 */
export const REQUIRED_DEMO_DEPLOYABLE_IMAGES = Object.freeze([
  Object.freeze({
    service: 'demo-api',
    image: 'secureflow-api:demo',
    kind: 'first-party',
    dockerfileTarget: 'runtime-api',
    dockerfilePath: 'infra/docker/Dockerfile',
  }),
  Object.freeze({
    service: 'demo-mcp',
    image: 'secureflow-mcp-server:demo',
    kind: 'first-party',
    dockerfileTarget: 'runtime-mcp',
    dockerfilePath: 'infra/docker/Dockerfile',
  }),
  Object.freeze({
    service: 'demo-web',
    image: 'secureflow-web:demo',
    kind: 'first-party',
    dockerfileTarget: 'runtime-web',
    dockerfilePath: 'infra/docker/Dockerfile',
  }),
  Object.freeze({
    service: 'demo-db-init',
    image: 'secureflow-migrator:demo',
    kind: 'first-party',
    dockerfileTarget: 'runtime-migrator',
    dockerfilePath: 'infra/docker/Dockerfile',
  }),
  Object.freeze({
    service: 'demo-proxy',
    image: 'secureflow-proxy:demo',
    kind: 'first-party',
    dockerfileTarget: null,
    dockerfilePath: 'infra/demo/Dockerfile.proxy',
  }),
  Object.freeze({
    service: 'demo-postgres',
    image: 'secureflow-postgres:demo',
    kind: 'first-party',
    dockerfileTarget: null,
    dockerfilePath: 'infra/demo/Dockerfile.postgres',
  }),
  Object.freeze({
    service: 'demo-keycloak',
    image:
      'quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165',
    kind: 'third-party',
    dockerfileTarget: null,
    dockerfilePath: null,
  }),
]);

export function createEmptySeverityCounts() {
  return {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    UNKNOWN: 0,
  };
}

/**
 * Extracts active `image:` declarations from a Docker Compose YAML document
 * (ignoring commented lines) to verify inventory completeness.
 */
export function extractComposeImageRefs(composeYamlText) {
  if (typeof composeYamlText !== 'string') {
    throw new Error('Compose YAML content must be a string.');
  }
  const activeLines = composeYamlText.replace(/^\s*#.*$/gm, '');
  const matches = [...activeLines.matchAll(/^\s{4}image:\s*(\S+)\s*$/gm)];
  return matches.map((m) => m[1]).filter(Boolean);
}

export function normalizeSeverity(rawSeverity) {
  const upper = String(rawSeverity ?? 'UNKNOWN')
    .trim()
    .toUpperCase();
  return REPORTED_SEVERITIES.includes(upper) ? upper : 'UNKNOWN';
}

export function validateTrivyDbMetadata(rawMetadata) {
  if (!rawMetadata || typeof rawMetadata !== 'object') {
    throw new Error('CONTAINER SCAN FAILURE: Missing or invalid Trivy vulnerability DB metadata.');
  }
  const version = Number(rawMetadata.Version);
  const updatedAt = typeof rawMetadata.UpdatedAt === 'string' ? rawMetadata.UpdatedAt.trim() : '';
  const nextUpdate =
    typeof rawMetadata.NextUpdate === 'string' ? rawMetadata.NextUpdate.trim() : '';
  if (!Number.isInteger(version) || version < 1 || !updatedAt || !nextUpdate) {
    throw new Error(
      'CONTAINER SCAN FAILURE: Incomplete Trivy vulnerability DB metadata (Version/UpdatedAt/NextUpdate required).',
    );
  }
  return { version, updatedAt, nextUpdate };
}

/**
 * Strictly validates a structured VEX disposition document fail-closed.
 * Rejects wildcards, missing evidence/approval, unsupported statuses, or expired / >90-day entries.
 */
export function validateVexDocument(vexDoc, { now = new Date() } = {}) {
  if (vexDoc === null || vexDoc === undefined) {
    return { statements: [] };
  }
  if (typeof vexDoc !== 'object' || vexDoc.schemaVersion !== 1 || !Array.isArray(vexDoc.statements)) {
    throw new Error('VEX VALIDATION FAILURE: Invalid VEX document schemaVersion or statements array.');
  }
  const generatedMs = Date.parse(String(vexDoc.generatedAt ?? ''));
  if (!Number.isFinite(generatedMs)) {
    throw new Error('VEX VALIDATION FAILURE: Invalid or missing VEX generatedAt timestamp.');
  }

  const nowMs = now instanceof Date ? now.getTime() : Date.parse(String(now));
  const maxWindowMs = MAX_VEX_VALIDITY_DAYS * 24 * 60 * 60 * 1000;
  const validatedStatements = [];

  for (const stmt of vexDoc.statements) {
    if (!stmt || typeof stmt !== 'object') {
      throw new Error('VEX VALIDATION FAILURE: Malformed VEX statement entry.');
    }
    const cve = String(stmt.vulnerabilityId ?? '').trim();
    if (!CVE_ID_REGEX.test(cve)) {
      throw new Error(`VEX VALIDATION FAILURE: Invalid or wildcard vulnerabilityId '${cve}'.`);
    }
    if (stmt.status !== 'not_affected') {
      throw new Error(`VEX VALIDATION FAILURE: Only 'not_affected' status is permitted (${cve}).`);
    }
    if (!ALLOWED_VEX_JUSTIFICATIONS.has(stmt.justification)) {
      throw new Error(
        `VEX VALIDATION FAILURE: Unsupported justification '${String(stmt.justification)}' for ${cve}.`,
      );
    }

    for (const field of ['service', 'image', 'pkgName', 'installedVersion', 'targetMatch', 'evidence', 'approvedBy', 'advisoryId']) {
      const val = typeof stmt[field] === 'string' ? stmt[field].trim() : '';
      if (!val || val.includes('*')) {
        throw new Error(
          `VEX VALIDATION FAILURE: Missing or wildcard field '${field}' in VEX entry for ${cve}.`,
        );
      }
    }

    if (!Array.isArray(stmt.revalidationTriggers) || stmt.revalidationTriggers.length === 0) {
      throw new Error(`VEX VALIDATION FAILURE: Missing revalidationTriggers for ${cve}.`);
    }

    const expiresMs = Date.parse(String(stmt.expiresAt ?? ''));
    if (!Number.isFinite(expiresMs)) {
      throw new Error(`VEX VALIDATION FAILURE: Invalid expiresAt timestamp for ${cve}.`);
    }
    if (expiresMs <= nowMs) {
      throw new Error(`VEX VALIDATION FAILURE: VEX entry for ${cve} has expired (${stmt.expiresAt}).`);
    }
    if (expiresMs - generatedMs > maxWindowMs) {
      throw new Error(
        `VEX VALIDATION FAILURE: VEX entry for ${cve} exceeds ${MAX_VEX_VALIDITY_DAYS}-day maximum validity.`,
      );
    }

    const hasImageDigest =
      typeof stmt.expectedImageDigest === 'string' && stmt.expectedImageDigest.includes('@sha256:');
    const hasBinaryIdentity =
      typeof stmt.binaryPath === 'string' &&
      stmt.binaryPath.startsWith('/') &&
      typeof stmt.expectedBinarySha256 === 'string' &&
      SHA256_HEX_REGEX.test(stmt.expectedBinarySha256) &&
      typeof stmt.expectedBaseImageDigest === 'string' &&
      stmt.expectedBaseImageDigest.includes('@sha256:');

    if (!hasImageDigest && !hasBinaryIdentity) {
      throw new Error(
        `VEX VALIDATION FAILURE: Entry for ${cve} must pin either expectedImageDigest or (expectedBaseImageDigest + binaryPath + expectedBinarySha256).`,
      );
    }

    validatedStatements.push(stmt);
  }

  return {
    documentId: String(vexDoc.documentId ?? 'unknown'),
    generatedAt: vexDoc.generatedAt,
    statements: validatedStatements,
  };
}

function matchesVexStatement(finding, report, stmt, provenance) {
  if (
    finding.vulnerabilityId !== stmt.vulnerabilityId ||
    finding.service !== stmt.service ||
    finding.image !== stmt.image ||
    finding.pkgName !== stmt.pkgName ||
    finding.installedVersion !== stmt.installedVersion ||
    !finding.target.includes(stmt.targetMatch)
  ) {
    return false;
  }

  if (stmt.expectedImageDigest) {
    const repoDigests = report.repoDigests ?? [];
    if (!repoDigests.includes(stmt.expectedImageDigest)) {
      return false;
    }
  }

  if (stmt.expectedBaseImageDigest) {
    const actualBase = provenance?.baseImageDigests?.[finding.service];
    if (actualBase !== stmt.expectedBaseImageDigest) {
      return false;
    }
  }

  if (stmt.binaryPath && stmt.expectedBinarySha256) {
    const actualSha = provenance?.binaryDigests?.[finding.service]?.[stmt.binaryPath];
    if (actualSha !== stmt.expectedBinarySha256) {
      return false;
    }
  }

  return true;
}

export function parseTrivyImageReport({
  service,
  image,
  kind,
  imageId,
  repoDigests = [],
  rawJson,
}) {
  if (!image || typeof image !== 'string') {
    throw new Error('CONTAINER SCAN FAILURE: Missing image reference for report parsing.');
  }
  if (!imageId || typeof imageId !== 'string') {
    throw new Error(`CONTAINER SCAN FAILURE: Missing Docker image ID for '${image}'.`);
  }
  if (typeof rawJson !== 'string' || rawJson.trim().length === 0) {
    throw new Error(`CONTAINER SCAN FAILURE: Empty Trivy JSON output for '${image}'.`);
  }

  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error(`CONTAINER SCAN FAILURE: Malformed Trivy JSON output for '${image}'.`);
  }

  if (
    !parsed ||
    typeof parsed !== 'object' ||
    typeof parsed.SchemaVersion !== 'number' ||
    parsed.SchemaVersion < 2
  ) {
    throw new Error(
      `CONTAINER SCAN FAILURE: Invalid or unsupported Trivy JSON SchemaVersion for '${image}'.`,
    );
  }

  if (!Array.isArray(parsed.Results) || parsed.Results.length === 0) {
    throw new Error(
      `CONTAINER SCAN FAILURE: Trivy produced zero scannable targets (Results) for '${image}'.`,
    );
  }

  const counts = createEmptySeverityCounts();
  const unfixedCounts = createEmptySeverityCounts();
  const findings = [];
  const scannedClasses = new Set();
  const scannedTargets = [];

  for (const result of parsed.Results) {
    if (!result || typeof result !== 'object') {
      continue;
    }
    const targetName = String(result.Target ?? 'unknown');
    const targetClass = String(result.Class ?? 'unknown');
    scannedTargets.push(targetName);
    scannedClasses.add(targetClass);

    const vulns = Array.isArray(result.Vulnerabilities) ? result.Vulnerabilities : [];
    for (const v of vulns) {
      const severity = normalizeSeverity(v?.Severity);
      const fixedVersion =
        typeof v?.FixedVersion === 'string' && v.FixedVersion.trim().length > 0
          ? v.FixedVersion.trim()
          : null;

      counts[severity] += 1;
      if (!fixedVersion) {
        unfixedCounts[severity] += 1;
      }

      findings.push({
        service: service ?? 'unknown',
        image,
        target: targetName,
        targetClass,
        vulnerabilityId: String(v?.VulnerabilityID ?? 'UNKNOWN-ID'),
        pkgName: String(v?.PkgName ?? 'unknown-pkg'),
        installedVersion: String(v?.InstalledVersion ?? 'unknown'),
        fixedVersion,
        severity,
        status: String(v?.Status ?? (fixedVersion ? 'fixed' : 'affected')),
      });
    }
  }

  return {
    service: service ?? 'unknown',
    image,
    kind: kind ?? 'unknown',
    imageId,
    repoDigests: Array.isArray(repoDigests) ? [...repoDigests] : [],
    artifactType: String(parsed.ArtifactType ?? 'container_image'),
    scannedClasses: Array.from(scannedClasses).sort(),
    scannedTargetCount: scannedTargets.length,
    counts,
    unfixedCounts,
    totalFindings: findings.length,
    findings,
  };
}

/**
 * Evaluates all scanned image reports against the fail-closed P7-10 security policy
 * and optional strictly validated VEX `not_affected` document.
 */
export function evaluateContainerScanPolicy({
  expectedImages = REQUIRED_DEMO_DEPLOYABLE_IMAGES,
  imageReports = [],
  scannerVersion,
  dbMetadata,
  scannerErrors = [],
  vexDocument = null,
  provenance = null,
  now = new Date(),
}) {
  const reasons = [];

  if (typeof scannerVersion !== 'string' || scannerVersion.trim().length === 0) {
    reasons.push('Missing or invalid Trivy scanner version.');
  }

  let validatedDb = null;
  try {
    validatedDb = validateTrivyDbMetadata(dbMetadata);
  } catch (err) {
    reasons.push(err instanceof Error ? err.message : String(err));
  }

  let validatedVex = { statements: [] };
  try {
    validatedVex = validateVexDocument(vexDocument, { now });
  } catch (err) {
    reasons.push(err instanceof Error ? err.message : String(err));
  }

  if (Array.isArray(scannerErrors) && scannerErrors.length > 0) {
    for (const errMsg of scannerErrors) {
      reasons.push(`Scanner error: ${String(errMsg)}`);
    }
  }

  const reportByImage = new Map();
  for (const rep of imageReports) {
    if (rep && typeof rep.image === 'string') {
      reportByImage.set(rep.image, rep);
    }
  }

  const missingImages = [];
  for (const expected of expectedImages) {
    if (!reportByImage.has(expected.image)) {
      missingImages.push(expected.image);
    }
  }
  if (missingImages.length > 0) {
    reasons.push(`Incomplete scan coverage: missing reports for ${missingImages.join(', ')}`);
  }

  const rawCounts = createEmptySeverityCounts();
  const totalUnfixedCounts = createEmptySeverityCounts();
  const notAffectedCounts = createEmptySeverityCounts();
  const effectiveCounts = createEmptySeverityCounts();
  const notAffectedFindings = [];
  const blockingFindings = [];
  const allFindings = [];

  for (const expected of expectedImages) {
    const rep = reportByImage.get(expected.image);
    if (!rep) {
      continue;
    }
    if (!rep.imageId) {
      reasons.push(`Missing Docker image ID in report for ${expected.image}`);
    }
    for (const sev of REPORTED_SEVERITIES) {
      rawCounts[sev] += Number(rep.counts?.[sev] ?? 0);
      totalUnfixedCounts[sev] += Number(rep.unfixedCounts?.[sev] ?? 0);
    }
    for (const finding of rep.findings ?? []) {
      allFindings.push(finding);
      const matchedVex = validatedVex.statements.find((stmt) =>
        matchesVexStatement(finding, rep, stmt, provenance),
      );
      if (matchedVex) {
        notAffectedCounts[finding.severity] += 1;
        notAffectedFindings.push({
          ...finding,
          vexAdvisoryId: matchedVex.advisoryId,
          vexJustification: matchedVex.justification,
          vexExpiresAt: matchedVex.expiresAt,
        });
      } else {
        effectiveCounts[finding.severity] += 1;
        if (BLOCKING_SEVERITIES.has(finding.severity)) {
          blockingFindings.push(finding);
        }
      }
    }
  }

  if (blockingFindings.length > 0) {
    reasons.push(
      `Blocked by policy: ${effectiveCounts.CRITICAL} CRITICAL and ${effectiveCounts.HIGH} HIGH unresolved/affected vulnerabilities detected across deployable images.`,
    );
  }

  const passed = reasons.length === 0;
  let status = 'FAILED';
  if (passed) {
    const nonBlockingEffective =
      effectiveCounts.MEDIUM + effectiveCounts.LOW + effectiveCounts.UNKNOWN;
    if (nonBlockingEffective === 0 && notAffectedFindings.length === 0) {
      status = 'PASSED_CLEAN';
    } else if (notAffectedFindings.length > 0) {
      status = 'PASSED_WITH_VERIFIED_VEX_AND_LOWER_SEVERITY';
    } else {
      status = 'PASSED_WITH_LOWER_SEVERITY';
    }
  }

  return {
    passed,
    status,
    scannerImage: PINNED_TRIVY_IMAGE,
    scannerVersion: scannerVersion ?? null,
    dbMetadata: validatedDb,
    vexDocumentId: validatedVex.documentId ?? null,
    coverage: {
      expectedCount: expectedImages.length,
      scannedCount: expectedImages.length - missingImages.length,
      missingImages,
    },
    totalCounts: rawCounts,
    rawCounts,
    totalUnfixedCounts,
    notAffectedCounts,
    effectiveCounts,
    notAffectedFindings,
    blockingFindings,
    allFindings,
    imageReports,
    reasons,
  };
}

export function formatSanitizedScanSummary(evaluation) {
  const lines = [];
  lines.push('=== SecureFlow — Container Image Security Scan Summary (Trivy / P7-10) ===');
  lines.push(`Scanner Image:          ${evaluation.scannerImage}`);
  lines.push(`Scanner Version:        ${evaluation.scannerVersion ?? 'UNKNOWN'}`);
  if (evaluation.dbMetadata) {
    lines.push(
      `Vuln DB:                v${evaluation.dbMetadata.version} (updated=${evaluation.dbMetadata.updatedAt})`,
    );
  }
  if (evaluation.vexDocumentId) {
    lines.push(`VEX Manifest:           ${evaluation.vexDocumentId}`);
  }
  lines.push(
    `Coverage:               ${evaluation.coverage.scannedCount}/${evaluation.coverage.expectedCount} deployable images`,
  );
  lines.push(
    `Raw Findings:           CRITICAL=${evaluation.rawCounts.CRITICAL}, HIGH=${evaluation.rawCounts.HIGH}, MEDIUM=${evaluation.rawCounts.MEDIUM}, LOW=${evaluation.rawCounts.LOW}, UNKNOWN=${evaluation.rawCounts.UNKNOWN}`,
  );
  lines.push(
    `VEX not_affected:       CRITICAL=${evaluation.notAffectedCounts.CRITICAL}, HIGH=${evaluation.notAffectedCounts.HIGH}, MEDIUM=${evaluation.notAffectedCounts.MEDIUM}, LOW=${evaluation.notAffectedCounts.LOW}, UNKNOWN=${evaluation.notAffectedCounts.UNKNOWN}`,
  );
  lines.push(
    `Effective Remaining:    CRITICAL=${evaluation.effectiveCounts.CRITICAL}, HIGH=${evaluation.effectiveCounts.HIGH}, MEDIUM=${evaluation.effectiveCounts.MEDIUM}, LOW=${evaluation.effectiveCounts.LOW}, UNKNOWN=${evaluation.effectiveCounts.UNKNOWN}`,
  );
  lines.push(
    `Effective Blocking:     CRITICAL=${evaluation.effectiveCounts.CRITICAL}, HIGH=${evaluation.effectiveCounts.HIGH}`,
  );
  lines.push(`Policy Result:          ${evaluation.passed ? 'PASS' : 'FAIL'} (${evaluation.status})`);
  lines.push('');

  for (const rep of evaluation.imageReports) {
    const digestSummary = rep.repoDigests?.[0] ?? 'local-build';
    lines.push(
      `- [${rep.service}] ${rep.image} (${rep.kind}) | id=${rep.imageId.slice(0, 19)} | digest=${digestSummary} | classes=${rep.scannedClasses.join(',')}`,
    );
    lines.push(
      `    raw counts: CRIT=${rep.counts.CRITICAL} HIGH=${rep.counts.HIGH} MED=${rep.counts.MEDIUM} LOW=${rep.counts.LOW} UNK=${rep.counts.UNKNOWN}`,
    );
    for (const f of rep.findings) {
      lines.push(
        `    * [${f.severity}] ${f.vulnerabilityId} | pkg=${f.pkgName}@${f.installedVersion} | fixed=${f.fixedVersion ?? 'UNFIXED'} | target=${f.target}`,
      );
    }
  }

  if (evaluation.notAffectedFindings.length > 0) {
    lines.push('');
    lines.push(`Evidence-Backed VEX not_affected Findings (${evaluation.notAffectedFindings.length}):`);
    for (const f of evaluation.notAffectedFindings) {
      lines.push(
        `  - [${f.severity}] ${f.vulnerabilityId} (${f.vexAdvisoryId}) | ${f.service} | ${f.pkgName}@${f.installedVersion} | ${f.vexJustification} | expires=${f.vexExpiresAt}`,
      );
    }
  }

  if (evaluation.blockingFindings.length > 0) {
    lines.push('');
    lines.push(`Effective Blocking Findings (${evaluation.blockingFindings.length}):`);
    for (const f of evaluation.blockingFindings) {
      lines.push(
        `  - [${f.severity}] ${f.vulnerabilityId} | ${f.service} | ${f.pkgName}@${f.installedVersion} | fixed=${f.fixedVersion ?? 'UNFIXED'} | target=${f.target}`,
      );
    }
  }

  if (evaluation.reasons.length > 0) {
    lines.push('');
    lines.push('Policy Failure Reasons:');
    for (const r of evaluation.reasons) {
      lines.push(`  - ${r}`);
    }
  }

  return lines.join('\n');
}
