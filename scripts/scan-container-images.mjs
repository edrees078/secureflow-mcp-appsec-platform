/**
 * SecureFlow — Reproducible Trivy Container Image Security Scanner (Checkpoint 8C / P7-10)
 *
 * Scans ALL deployable runtime images referenced by `infra/demo/compose.demo.yaml`
 * (both first-party multi-stage runtime targets and third-party supporting runtime images)
 * using the digest-pinned `aquasec/trivy:0.69.3` container without mounting the Docker socket:
 *   1. Verifies pinned Trivy image and version (`0.69.3`).
 *   2. Optionally builds/pulls missing demo images (`--ensure-images`).
 *   3. Verifies all 7 deployable images exist locally and records exact Image IDs & RepoDigests.
 *   4. Downloads the Trivy vulnerability DB once into a controlled cache directory and
 *      validates `db/metadata.json` fail-closed.
 *   5. Exports each image to an isolated temp tar (`docker save`) and runs Trivy in
 *      hardened offline mode (`--network=none`, `--read-only`, `--cap-drop=ALL`,
 *      `--security-opt=no-new-privileges:true`, `--scanners vuln`, `--pkg-types os,library`).
 *   6. Evaluates all reports fail-closed (blocking any unresolved CRITICAL/HIGH finding,
 *      scanner error, DB error, or incomplete coverage) and prints a sanitized summary.
 *   7. Cleans up temporary scan artifacts in `finally`.
 *
 * Usage:
 *   pnpm run security:scan:containers
 *   node scripts/scan-container-images.mjs --ensure-images
 *   node scripts/scan-container-images.mjs --cache-dir <dir>
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  PINNED_TRIVY_IMAGE,
  PINNED_TRIVY_VERSION,
  REQUIRED_DEMO_DEPLOYABLE_IMAGES,
  evaluateContainerScanPolicy,
  formatSanitizedScanSummary,
  parseTrivyImageReport,
} from '../infra/security/container-scan-policy.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');
const DOCKERFILE_PATH = path.join(REPO_ROOT, 'infra/docker/Dockerfile');
const VEX_DOCUMENT_PATH = path.join(REPO_ROOT, 'infra/security/container-scan-vex.json');
const DEFAULT_SCAN_TIMEOUT_MS = 180_000;
const DB_DOWNLOAD_TIMEOUT_MS = 180_000;

function toDockerMountPath(hostPath) {
  const resolved = path.resolve(hostPath);
  return process.platform === 'win32' ? resolved.replace(/\\/g, '/') : resolved;
}

function parseArgs(argv) {
  const opts = {
    ensureImages: false,
    cacheDir: '',
    timeoutMs: DEFAULT_SCAN_TIMEOUT_MS,
    jsonOut: '',
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--ensure-images') {
      opts.ensureImages = true;
    } else if (arg === '--cache-dir' && argv[i + 1]) {
      opts.cacheDir = path.resolve(argv[i + 1]);
      i += 1;
    } else if (arg === '--timeout-ms' && argv[i + 1]) {
      const parsed = Number.parseInt(argv[i + 1], 10);
      if (!Number.isInteger(parsed) || parsed < 10_000 || parsed > 600_000) {
        throw new Error(`Invalid --timeout-ms value: ${argv[i + 1]}`);
      }
      opts.timeoutMs = parsed;
      i += 1;
    } else if (arg === '--json-out' && argv[i + 1]) {
      opts.jsonOut = path.resolve(argv[i + 1]);
      i += 1;
    } else {
      throw new Error(`Unknown or incomplete argument: ${arg}`);
    }
  }
  return opts;
}

function runDocker(args, { timeout = DEFAULT_SCAN_TIMEOUT_MS, stdio = 'pipe' } = {}) {
  return execFileSync('docker', args, {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    stdio,
    timeout,
    maxBuffer: 64 * 1024 * 1024,
  });
}

function inspectImageIfPresent(imageRef) {
  try {
    const raw = runDocker(['image', 'inspect', imageRef], { timeout: 15_000 });
    const list = JSON.parse(raw);
    if (Array.isArray(list) && list.length > 0) {
      return list[0];
    }
  } catch {
    return null;
  }
  return null;
}

function ensurePinnedTrivyImage() {
  if (!inspectImageIfPresent(PINNED_TRIVY_IMAGE)) {
    console.log(`[container-scan] Pulling pinned Trivy image: ${PINNED_TRIVY_IMAGE}`);
    runDocker(['pull', PINNED_TRIVY_IMAGE], { stdio: 'inherit', timeout: 180_000 });
  }
  const versionOut = runDocker(
    [
      'run',
      '--rm',
      '--network=none',
      '--read-only',
      '--cap-drop=ALL',
      '--security-opt=no-new-privileges:true',
      PINNED_TRIVY_IMAGE,
      '--version',
    ],
    { timeout: 30_000 },
  );
  const match = versionOut.match(/Version:\s*([0-9]+\.[0-9]+\.[0-9]+)/i);
  const detectedVersion = match?.[1] ?? '';
  if (detectedVersion !== PINNED_TRIVY_VERSION) {
    throw new Error(
      `Pinned Trivy version mismatch: expected '${PINNED_TRIVY_VERSION}', got '${detectedVersion || 'unknown'}'`,
    );
  }
  return detectedVersion;
}

function ensureRequiredImagesPresent(ensureImages) {
  const inspected = [];
  for (const item of REQUIRED_DEMO_DEPLOYABLE_IMAGES) {
    let info = inspectImageIfPresent(item.image);
    if (!info && ensureImages) {
      if (item.kind === 'first-party' && item.dockerfileTarget) {
        console.log(
          `[container-scan] Building first-party runtime image ${item.image} (target=${item.dockerfileTarget})`,
        );
        runDocker(
          [
            'build',
            '-f',
            DOCKERFILE_PATH,
            '--target',
            item.dockerfileTarget,
            '-t',
            item.image,
            REPO_ROOT,
          ],
          { stdio: 'inherit', timeout: 600_000 },
        );
      } else if (item.kind === 'first-party' && item.dockerfilePath) {
        const dfPath = path.join(REPO_ROOT, item.dockerfilePath);
        console.log(`[container-scan] Building wrapper image ${item.image} (${item.dockerfilePath})`);
        runDocker(['build', '-f', dfPath, '-t', item.image, path.dirname(dfPath)], {
          stdio: 'inherit',
          timeout: 300_000,
        });
      } else {
        console.log(`[container-scan] Pulling third-party runtime image ${item.image}`);
        runDocker(['pull', item.image], { stdio: 'inherit', timeout: 300_000 });
      }
      info = inspectImageIfPresent(item.image);
    }

    if (!info) {
      throw new Error(
        `Required deployable image '${item.image}' (${item.service}) is not present in local Docker daemon. Run with --ensure-images or build/pull demo images first.`,
      );
    }

    inspected.push({
      ...item,
      imageId: String(info.Id ?? ''),
      repoDigests: Array.isArray(info.RepoDigests) ? info.RepoDigests : [],
    });
  }
  return inspected;
}

function downloadAndVerifyTrivyDb(cacheDir) {
  const trivyTmpDir = path.join(cacheDir, 'tmp');
  fs.mkdirSync(trivyTmpDir, { recursive: true, mode: 0o700 });
  const posixUserArgs =
    typeof process.getuid === 'function' && typeof process.getgid === 'function'
      ? ['--user', `${process.getuid()}:${process.getgid()}`]
      : [];

  console.log('[container-scan] Updating Trivy vulnerability + Java databases into controlled cache...');
  try {
    runDocker(
      [
        'run',
        '--rm',
        ...posixUserArgs,
        '--read-only',
        '--tmpfs',
        '/tmp:rw,noexec,nosuid,size=64m',
        '--cap-drop=ALL',
        '--security-opt=no-new-privileges:true',
        '-e',
        'TMPDIR=/trivy-cache/tmp',
        '-v',
        `${toDockerMountPath(cacheDir)}:/trivy-cache:rw`,
        PINNED_TRIVY_IMAGE,
        'image',
        '--download-db-only',
        '--cache-dir',
        '/trivy-cache',
        '--quiet',
      ],
      { timeout: DB_DOWNLOAD_TIMEOUT_MS, stdio: 'pipe' },
    );

    runDocker(
      [
        'run',
        '--rm',
        ...posixUserArgs,
        '--read-only',
        '--tmpfs',
        '/tmp:rw,noexec,nosuid,size=64m',
        '--cap-drop=ALL',
        '--security-opt=no-new-privileges:true',
        '-e',
        'TMPDIR=/trivy-cache/tmp',
        '-v',
        `${toDockerMountPath(cacheDir)}:/trivy-cache:rw`,
        PINNED_TRIVY_IMAGE,
        'image',
        '--download-java-db-only',
        '--cache-dir',
        '/trivy-cache',
        '--quiet',
      ],
      { timeout: DB_DOWNLOAD_TIMEOUT_MS * 3, stdio: 'pipe' },
    );
  } finally {
    fs.rmSync(trivyTmpDir, { recursive: true, force: true });
  }

  const metaPath = path.join(cacheDir, 'db', 'metadata.json');
  const javaMetaPath = path.join(cacheDir, 'java-db', 'metadata.json');
  if (!fs.existsSync(metaPath) || !fs.existsSync(javaMetaPath)) {
    throw new Error(
      'Trivy vulnerability/Java database download did not produce required metadata.json files.',
    );
  }
  return JSON.parse(fs.readFileSync(metaPath, 'utf8'));
}

function scanSingleImageArchive({ item, cacheDir, workDir, timeoutMs }) {
  const tarPath = path.join(workDir, `${item.service}.tar`);
  const posixUserArgs =
    typeof process.getuid === 'function' && typeof process.getgid === 'function'
      ? ['--user', `${process.getuid()}:${process.getgid()}`]
      : [];

  try {
    runDocker(['save', '-o', tarPath, item.image], { timeout: timeoutMs });

    const rawJson = runDocker(
      [
        'run',
        '--rm',
        ...posixUserArgs,
        '--network=none',
        '--read-only',
        '--tmpfs',
        '/tmp:rw,noexec,nosuid,size=512m',
        '--cap-drop=ALL',
        '--security-opt=no-new-privileges:true',
        '-v',
        `${toDockerMountPath(cacheDir)}:/trivy-cache:rw`,
        '-v',
        `${toDockerMountPath(workDir)}:/scan:ro`,
        PINNED_TRIVY_IMAGE,
        'image',
        '--input',
        `/scan/${item.service}.tar`,
        '--skip-db-update',
        '--skip-java-db-update',
        '--cache-dir',
        '/trivy-cache',
        '--scanners',
        'vuln',
        '--pkg-types',
        'os,library',
        '--format',
        'json',
        '--quiet',
      ],
      { timeout: timeoutMs },
    );

    return parseTrivyImageReport({
      service: item.service,
      image: item.image,
      kind: item.kind,
      imageId: item.imageId,
      repoDigests: item.repoDigests,
      rawJson,
    });
  } finally {
    fs.rmSync(tarPath, { force: true });
  }
}

function collectImageProvenance(images, vexDocument) {
  const baseImageDigests = {};
  const binaryDigests = {};

  for (const item of images) {
    if (item.dockerfilePath) {
      const dfText = fs.readFileSync(path.join(REPO_ROOT, item.dockerfilePath), 'utf8');
      const fromMatch = dfText.match(/^\s*FROM\s+(\S+)/m);
      if (fromMatch?.[1]) {
        baseImageDigests[item.service] = fromMatch[1];
      }
    }
  }

  const binaryTargetsByService = new Map();
  for (const stmt of vexDocument?.statements ?? []) {
    if (stmt?.service && stmt?.binaryPath) {
      if (!binaryTargetsByService.has(stmt.service)) {
        binaryTargetsByService.set(stmt.service, new Set());
      }
      binaryTargetsByService.get(stmt.service).add(stmt.binaryPath);
    }
  }

  for (const [service, paths] of binaryTargetsByService.entries()) {
    const imgItem = images.find((i) => i.service === service);
    if (!imgItem) continue;
    binaryDigests[service] = {};
    for (const binPath of paths) {
      const out = runDocker(
        [
          'run',
          '--rm',
          '--network=none',
          '--read-only',
          '--cap-drop=ALL',
          '--security-opt=no-new-privileges:true',
          '--entrypoint',
          'sha256sum',
          imgItem.image,
          binPath,
        ],
        { timeout: 30_000 },
      ).trim();
      const sha = out.split(/\s+/)[0] ?? '';
      binaryDigests[service][binPath] = sha;
    }
  }

  return { baseImageDigests, binaryDigests };
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sf-trivy-work-'));
  const ownsCacheDir = !opts.cacheDir;
  const cacheDir = opts.cacheDir || fs.mkdtempSync(path.join(os.tmpdir(), 'sf-trivy-cache-'));

  try {
    const scannerVersion = ensurePinnedTrivyImage();
    const images = ensureRequiredImagesPresent(opts.ensureImages);
    const vexDocument = fs.existsSync(VEX_DOCUMENT_PATH)
      ? JSON.parse(fs.readFileSync(VEX_DOCUMENT_PATH, 'utf8'))
      : null;
    const provenance = collectImageProvenance(images, vexDocument);
    const dbMetadata = downloadAndVerifyTrivyDb(cacheDir);

    const imageReports = [];
    const scannerErrors = [];

    for (const item of images) {
      console.log(`[container-scan] Scanning [${item.service}] ${item.image} ...`);
      try {
        const report = scanSingleImageArchive({
          item,
          cacheDir,
          workDir,
          timeoutMs: opts.timeoutMs,
        });
        imageReports.push(report);
      } catch (err) {
        scannerErrors.push(
          `${item.image}: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    const evaluation = evaluateContainerScanPolicy({
      expectedImages: REQUIRED_DEMO_DEPLOYABLE_IMAGES,
      imageReports,
      scannerVersion,
      dbMetadata,
      scannerErrors,
      vexDocument,
      provenance,
    });

    console.log('');
    console.log(formatSanitizedScanSummary(evaluation));

    if (opts.jsonOut) {
      fs.writeFileSync(opts.jsonOut, JSON.stringify(evaluation, null, 2), {
        encoding: 'utf8',
        mode: 0o600,
      });
    }

    if (!evaluation.passed) {
      process.exit(1);
    }
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
    if (ownsCacheDir) {
      fs.rmSync(cacheDir, { recursive: true, force: true });
    }
  }
}

try {
  main();
} catch (err) {
  console.error(
    `Container security scan failed: ${err instanceof Error ? err.message : String(err)}`,
  );
  process.exit(1);
}
