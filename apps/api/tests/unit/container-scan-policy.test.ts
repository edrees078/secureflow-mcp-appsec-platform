import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  PINNED_TRIVY_IMAGE,
  PINNED_TRIVY_VERSION,
  REQUIRED_DEMO_DEPLOYABLE_IMAGES,
  evaluateContainerScanPolicy,
  extractComposeImageRefs,
  formatSanitizedScanSummary,
  parseTrivyImageReport,
  validateTrivyDbMetadata,
  validateVexDocument,
} from '../../../../infra/security/container-scan-policy.mjs';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(TEST_DIR, '../../../..');
const DEMO_COMPOSE_PATH = path.join(REPO_ROOT, 'infra/demo/compose.demo.yaml');
const VEX_DOC_PATH = path.join(REPO_ROOT, 'infra/security/container-scan-vex.json');

const VALID_DB_META = {
  Version: 2,
  UpdatedAt: '2026-12-28T13:15:19Z',
  NextUpdate: '2026-12-29T13:15:19Z',
};

function makeTrivyJson(vulnerabilities = []) {
  return JSON.stringify({
    SchemaVersion: 2,
    ArtifactType: 'container_image',
    Results: [
      {
        Target: '/scan/test.tar (alpine 3.25.1)',
        Class: 'os-pkgs',
        Vulnerabilities: vulnerabilities,
      },
    ],
  });
}

function makeCleanReportsForAllImages() {
  return REQUIRED_DEMO_DEPLOYABLE_IMAGES.map((item, idx) =>
    parseTrivyImageReport({
      service: item.service,
      image: item.image,
      kind: item.kind,
      imageId: `sha256:${String(idx + 1).repeat(64)}`,
      repoDigests: [],
      rawJson: makeTrivyJson([]),
    }),
  );
}

describe('8C / P7-10 Container Image Vulnerability Scan Policy (Trivy)', () => {
  it('pins Trivy by exact version and SHA-256 digest and keeps scan inventory synchronized with compose.demo.yaml', () => {
    expect(PINNED_TRIVY_VERSION).toBe('0.69.3');
    expect(PINNED_TRIVY_IMAGE).toMatch(/^aquasec\/trivy:0\.69\.3@sha256:[a-f0-9]{64}$/);

    const composeYaml = fs.readFileSync(DEMO_COMPOSE_PATH, 'utf8');
    const composeImages = extractComposeImageRefs(composeYaml).sort();
    const policyImages = REQUIRED_DEMO_DEPLOYABLE_IMAGES.map((i) => i.image).sort();

    expect(composeImages).toHaveLength(7);
    expect(policyImages).toEqual(composeImages);
  });

  it('passes cleanly when all 7 deployable images report zero CRITICAL/HIGH findings and accurately reports lower severities', () => {
    const cleanReports = makeCleanReportsForAllImages();
    const cleanEval = evaluateContainerScanPolicy({
      imageReports: cleanReports,
      scannerVersion: PINNED_TRIVY_VERSION,
      dbMetadata: VALID_DB_META,
    });
    expect(cleanEval.passed).toBe(true);
    expect(cleanEval.status).toBe('PASSED_CLEAN');
    expect(cleanEval.coverage.scannedCount).toBe(7);

    const reportsWithLower = [...cleanReports];
    reportsWithLower[0] = parseTrivyImageReport({
      service: REQUIRED_DEMO_DEPLOYABLE_IMAGES[0].service,
      image: REQUIRED_DEMO_DEPLOYABLE_IMAGES[0].image,
      kind: REQUIRED_DEMO_DEPLOYABLE_IMAGES[0].kind,
      imageId: `sha256:${'a'.repeat(64)}`,
      rawJson: makeTrivyJson([
        {
          VulnerabilityID: 'CVE-2026-00001',
          PkgName: 'sample-pkg',
          InstalledVersion: '1.0.0',
          FixedVersion: '1.0.1',
          Severity: 'MEDIUM',
        },
        {
          VulnerabilityID: 'CVE-2026-00002',
          PkgName: 'sample-pkg',
          InstalledVersion: '1.0.0',
          Severity: 'LOW',
        },
        {
          VulnerabilityID: 'CVE-2026-00003',
          PkgName: 'sample-pkg',
          InstalledVersion: '1.0.0',
          Severity: 'UNKNOWN',
        },
      ]),
    });

    const lowerEval = evaluateContainerScanPolicy({
      imageReports: reportsWithLower,
      scannerVersion: PINNED_TRIVY_VERSION,
      dbMetadata: VALID_DB_META,
    });
    expect(lowerEval.passed).toBe(true);
    expect(lowerEval.status).toBe('PASSED_WITH_LOWER_SEVERITY');
    expect(lowerEval.totalCounts).toEqual({
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 1,
      LOW: 1,
      UNKNOWN: 1,
    });
    expect(lowerEval.totalUnfixedCounts.LOW).toBe(1);
    const summary = formatSanitizedScanSummary(lowerEval);
    expect(summary).toContain('CVE-2026-00001');
    expect(summary).toContain('fixed=UNFIXED');
  });

  it('fails closed on CRITICAL or HIGH vulnerabilities including unfixed findings (no silent ignore-unfixed)', () => {
    const reports = makeCleanReportsForAllImages();
    reports[6] = parseTrivyImageReport({
      service: REQUIRED_DEMO_DEPLOYABLE_IMAGES[6].service,
      image: REQUIRED_DEMO_DEPLOYABLE_IMAGES[6].image,
      kind: REQUIRED_DEMO_DEPLOYABLE_IMAGES[6].kind,
      imageId: `sha256:${'f'.repeat(64)}`,
      rawJson: makeTrivyJson([
        {
          VulnerabilityID: 'CVE-2026-99999',
          PkgName: 'example-unfixed-pkg',
          InstalledVersion: '2.0.0',
          Severity: 'HIGH',
        },
      ]),
    });

    const res = evaluateContainerScanPolicy({
      imageReports: reports,
      scannerVersion: PINNED_TRIVY_VERSION,
      dbMetadata: VALID_DB_META,
    });
    expect(res.passed).toBe(false);
    expect(res.status).toBe('FAILED');
    expect(res.totalCounts.HIGH).toBe(1);
    expect(res.totalUnfixedCounts.HIGH).toBe(1);
    expect(res.blockingFindings).toHaveLength(1);
  });

  it('fails closed on missing/invalid vulnerability DB, scanner errors, incomplete image coverage, and malformed Trivy JSON', () => {
    expect(() => validateTrivyDbMetadata(null)).toThrow(/Missing or invalid Trivy vulnerability DB/i);
    expect(() =>
      parseTrivyImageReport({
        service: 'demo-api',
        image: 'secureflow-api:demo',
        kind: 'first-party',
        imageId: 'sha256:abc',
        rawJson: 'not-json',
      }),
    ).toThrow(/Malformed Trivy JSON/i);
    expect(() =>
      parseTrivyImageReport({
        service: 'demo-api',
        image: 'secureflow-api:demo',
        kind: 'first-party',
        imageId: 'sha256:abc',
        rawJson: JSON.stringify({ SchemaVersion: 2, Results: [] }),
      }),
    ).toThrow(/zero scannable targets/i);

    const incomplete = evaluateContainerScanPolicy({
      imageReports: makeCleanReportsForAllImages().slice(0, 6),
      scannerVersion: PINNED_TRIVY_VERSION,
      dbMetadata: VALID_DB_META,
    });
    expect(incomplete.passed).toBe(false);
    expect(incomplete.coverage.missingImages).toHaveLength(1);

    const withError = evaluateContainerScanPolicy({
      imageReports: makeCleanReportsForAllImages(),
      scannerVersion: PINNED_TRIVY_VERSION,
      dbMetadata: VALID_DB_META,
      scannerErrors: ['trivy timed out'],
    });
    expect(withError.passed).toBe(false);
    expect(withError.reasons.join(' ')).toMatch(/trivy timed out/i);
  });

  it('enforces strict VEX validation: accepts verified not_affected entries and fails closed on expiry, changed binary/image identity, or unlisted CRIT/HIGH', () => {
    const vexDoc = JSON.parse(fs.readFileSync(VEX_DOC_PATH, 'utf8'));
    const validNow = new Date('2026-12-28T12:00:00Z');
    const validated = validateVexDocument(vexDoc, { now: validNow });
    expect(validated.statements).toHaveLength(31);

    // 1. Expired VEX fails closed
    expect(() =>
      validateVexDocument(vexDoc, { now: new Date('2027-04-01T00:00:00Z') }),
    ).toThrow(/has expired/i);

    // 2. Matching VEX entry classifies CVE-2025-68121 as not_affected while retaining raw counts
    const baseReports = makeCleanReportsForAllImages();
    const pgIdx = REQUIRED_DEMO_DEPLOYABLE_IMAGES.findIndex((i) => i.service === 'demo-postgres');
    const pgItem = REQUIRED_DEMO_DEPLOYABLE_IMAGES[pgIdx];
    baseReports[pgIdx] = parseTrivyImageReport({
      service: pgItem.service,
      image: pgItem.image,
      kind: pgItem.kind,
      imageId: `sha256:${'d'.repeat(64)}`,
      rawJson: JSON.stringify({
        SchemaVersion: 2,
        ArtifactType: 'container_image',
        Results: [
          {
            Target: 'usr/local/bin/gosu',
            Class: 'lang-pkgs',
            Vulnerabilities: [
              {
                VulnerabilityID: 'CVE-2025-68121',
                PkgName: 'stdlib',
                InstalledVersion: 'v1.24.6',
                FixedVersion: '1.24.13',
                Severity: 'CRITICAL',
              },
            ],
          },
        ],
      }),
    });

    const matchingProvenance = {
      baseImageDigests: {
        'demo-postgres':
          'postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325',
      },
      binaryDigests: {
        'demo-postgres': {
          '/usr/local/bin/gosu':
            'b1892636c281590f34bc63c1118f058cd9de66c4ea463772e3909672d8b302ac',
        },
      },
    };

    const okEval = evaluateContainerScanPolicy({
      imageReports: baseReports,
      scannerVersion: PINNED_TRIVY_VERSION,
      dbMetadata: VALID_DB_META,
      vexDocument: vexDoc,
      provenance: matchingProvenance,
      now: validNow,
    });
    expect(okEval.passed).toBe(true);
    expect(okEval.rawCounts.CRITICAL).toBe(1);
    expect(okEval.notAffectedCounts.CRITICAL).toBe(1);
    expect(okEval.effectiveCounts.CRITICAL).toBe(0);
    const summary = formatSanitizedScanSummary(okEval);
    expect(summary).toContain('Raw Findings:');
    expect(summary).toContain('VEX not_affected:');
    expect(summary).toContain('Effective Blocking:');

    // 3. Changed gosu binary SHA-256 fails closed
    const changedBinaryEval = evaluateContainerScanPolicy({
      imageReports: baseReports,
      scannerVersion: PINNED_TRIVY_VERSION,
      dbMetadata: VALID_DB_META,
      vexDocument: vexDoc,
      provenance: {
        ...matchingProvenance,
        binaryDigests: {
          'demo-postgres': {
            '/usr/local/bin/gosu': '0'.repeat(64),
          },
        },
      },
      now: validNow,
    });
    expect(changedBinaryEval.passed).toBe(false);
    expect(changedBinaryEval.effectiveCounts.CRITICAL).toBe(1);

    // 4. Unlisted new HIGH CVE fails closed even when VEX is valid
    const withNewHigh = [...baseReports];
    withNewHigh[0] = parseTrivyImageReport({
      service: REQUIRED_DEMO_DEPLOYABLE_IMAGES[0].service,
      image: REQUIRED_DEMO_DEPLOYABLE_IMAGES[0].image,
      kind: REQUIRED_DEMO_DEPLOYABLE_IMAGES[0].kind,
      imageId: `sha256:${'e'.repeat(64)}`,
      rawJson: makeTrivyJson([
        {
          VulnerabilityID: 'CVE-2026-88888',
          PkgName: 'new-vuln-pkg',
          InstalledVersion: '1.0.0',
          Severity: 'HIGH',
        },
      ]),
    });
    const unlistedEval = evaluateContainerScanPolicy({
      imageReports: withNewHigh,
      scannerVersion: PINNED_TRIVY_VERSION,
      dbMetadata: VALID_DB_META,
      vexDocument: vexDoc,
      provenance: matchingProvenance,
      now: validNow,
    });
    expect(unlistedEval.passed).toBe(false);
    expect(unlistedEval.effectiveCounts.HIGH).toBe(1);
  });
});
