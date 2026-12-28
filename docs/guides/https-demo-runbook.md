# SecureFlow — Isolated Local HTTPS Demo & Operational Runbook (Checkpoints 8B.2 / 8B.3)

This guide provides **Windows PowerShell** operational procedures to start, verify, back up, restore, troubleshoot, and tear down the isolated local HTTPS demonstration stack (`secureflow-demo`) without modifying the developer Docker Compose stack (`compose.yaml`, ports `5433` / `8080`, databases `secureflow_dev` / `secureflow_test`) or automatically modifying system certificate stores.

---

## 1. Architecture & Dedicated Demo Origins

- **Single Loopback Edge Ingress:** `127.0.0.1:8443` (`secureflow-demo-proxy`, `nginx:1.27.5-alpine` running non-root `101:101` with `read_only: true`, `cap_drop: [ALL]`, and `stop_grace_period: 12s`).
- **Zero Backend Host Exposure:** `demo-postgres`, `demo-keycloak`, `demo-api`, `demo-mcp`, and `demo-web` publish **zero** host ports.
- **Dedicated Local HTTPS Origins (RFC 6761 `.localhost`):**
  - **Web SPA & BFF API:** `https://app.secureflow.localhost:8443`
  - **Keycloak 26.8.2 OIDC Issuer:** `https://auth.secureflow.localhost:8443/realms/secureflow`
  - **MCP OAuth 2.1 Resource Server:** `https://mcp.secureflow.localhost:8443/mcp`
- **Bounded Log Retention & Redaction:** Every container enforces Docker `json-file` rotation (`max-size: "10m"`, `max-file: "3"`). Nginx logs `$request_method $uri` without query strings (`$args`), API/MCP use Pino redaction, and lifecycle/backup scripts never print passwords, tokens, private keys, or dump contents.
- **Bounded Graceful Shutdown:** All long-running demo services declare explicit `stop_grace_period` (`15s` for PostgreSQL/Keycloak, `12s` for API/MCP/Web/Proxy), and the API, MCP, and Web Node servers enforce idempotent `SIGTERM`/`SIGINT` handlers with idle-connection draining and a 10-second forced-exit ceiling.

---

## 2. Startup, Health Verification & Shutdown (Windows PowerShell)

### Start the HTTPS Demo Stack (Safe Repeated Startup)

```powershell
Set-Location D:\GitProjects\secureflow-mcp-appsec-platform
pnpm run demo:up
```

- Builds the hardened multi-stage runtime images, generates local gitignored `infra/demo/.runtime/` TLS certificates and ephemeral CSPRNG synthetic credentials, applies Prisma 7 migrations, provisions the least-privilege `secureflow_app` role, and verifies all 6 containers plus HTTPS readiness endpoints.
- **Safe Repeated Startup:** If `secureflow-demo` resources and a matching `.runtime/demo-compose-env.json` already exist, `demo:up` reuses the existing runtime configuration safely without rotating PostgreSQL credentials out from under `demo_postgres_data`. If orphaned `secureflow-demo` resources exist without matching `.runtime/` state, `demo:up` performs fail-closed cleanup of `secureflow-demo`-only resources before a fresh boot.
- **Fail-Closed Startup Cleanup:** If a fresh boot fails partway through, `demo:up` automatically removes `secureflow-demo`-only containers, networks, volumes, and `.runtime/` without touching developer `secureflow-postgres` or `secureflow-keycloak`.

### Retrieve Synthetic Login Credentials & Access the Application

```powershell
Get-Content .\infra\demo\.runtime\demo-access.json
Start-Process "https://app.secureflow.localhost:8443"
```

- Modern Chromium, Edge, and Firefox browsers natively resolve `*.secureflow.localhost` to `127.0.0.1` without editing `hosts`.
- Sign in using the ephemeral `analyst@secureflow.example`, `dev@secureflow.example`, or `admin@secureflow.example` credential from `infra/demo/.runtime/demo-access.json`.

### Health & Status Verification

```powershell
pnpm run demo:health
pnpm run demo:status
```

`pnpm run demo:health` verifies that `secureflow-demo-db-init` exited `0`, all six runtime containers report `running (healthy)`, and all three HTTPS readiness endpoints (`/health/ready`, OIDC discovery, and MCP protected-resource metadata) return HTTP `200` using the local Name-Constrained CA.

### Container Image Vulnerability Scanning (Trivy / P7-10)

```powershell
# Scan all 7 deployable demo images using digest-pinned Trivy 0.69.3 (builds/pulls if needed)
node scripts/scan-container-images.mjs --ensure-images

# Or scan already-built local demo images directly
pnpm run security:scan:containers
```

The scanner uses digest-pinned `aquasec/trivy:0.69.3`, downloads the vulnerability and Java DBs into a controlled temporary cache, scans exported image archives offline (`--network=none`, `--read-only`, `--cap-drop=ALL`, zero Docker socket mount), enforces a fail-closed `CRITICAL/HIGH = 0` gate across all 7 deployable images, and validates any evidence-backed `not_affected` entries in `infra/security/container-scan-vex.json` against exact CVE, package/version, immutable image/base digest, live binary SHA-256, and 90-day expiry.

### Stop & Scrub the HTTPS Demo Stack (Safe Repeated Shutdown)

```powershell
pnpm run demo:down
```

`pnpm run demo:down` stops containers with a bounded `--timeout 15`, removes only `secureflow-demo` containers, networks, and `demo_postgres_data`, deletes `infra/demo/.runtime/`, and fails closed if any `secureflow-demo` resource remains. Running `demo:down` repeatedly is safe and idempotent. Developer `secureflow-postgres` and `secureflow-keycloak` remain untouched.

---

## 3. PostgreSQL Backup & Recovery (Isolated Demo Databases Only)

The backup/restore workflow covers both **`secureflow_demo`** (application schema/data) and **`keycloak_demo`** (persistent OIDC realm, client, and synthetic user records) using PostgreSQL custom archives (`pg_dump --format=custom` / `pg_restore`).

### Security & Privilege Guardrails

- **Strict Target Isolation:** Refuses `secureflow_dev`, `secureflow_test`, `keycloak`, `postgres`, `template0`, `template1`, and developer containers (`secureflow-postgres`, `secureflow-keycloak`). Target validation runs **before** any service stop or destructive database operation.
- **Privilege Separation & Credential Protection:** Backup and restore require the privileged demo owner role (`secureflow_demo_owner`), explicitly refuse `secureflow_app`, and pass `PGPASSWORD` exclusively via child-process environment variables (`docker exec -e PGPASSWORD`) rather than command-line arguments. After restore, `demo-db-init` (`DEMO_SEED_SYNTHETIC=false`) re-applies least-privilege `secureflow_app` grants and append-only `audit_events` / `finding_events` enforcement without altering restored rows.
- **External Artifact Containment:** Backup bundles MUST be stored outside the public repository (default on Windows: `%LOCALAPPDATA%\secureflow-demo-backups\<backup-id>`, POSIX: `$XDG_STATE_HOME/secureflow-demo-backups/<backup-id>`). Any path inside the Git repository, or containing symbolic links / Windows junctions along the target or ancestor path, is rejected fail-closed.
- **Integrity vs. Authenticity & Trusted Restore Inputs:** Every bundle includes `backup-manifest.json` (metadata and SHA-256 checksums only—zero credentials or row dumps). Restore verifies non-symlink regular files, `PGDMP` magic headers, byte sizes, and exact SHA-256 digests before touching any database. **Important:** SHA-256 checksums in `backup-manifest.json` are **integrity checks** (detecting accidental corruption or truncation), **not** an independent cryptographic authenticity or signature guarantee—an adversary with write access to both `.dump` and `backup-manifest.json` could recompute digests. Restore inputs must therefore originate exclusively from trusted, access-controlled (and encrypted when archived) backups.
- **Cross-Database Consistency (Application & Keycloak):** `demo:backup` runs sequential `pg_dump --format=custom` snapshots for `secureflow_demo` and `keycloak_demo`. Each individual database dump is transactionally consistent (PostgreSQL MVCC snapshot), but there is **no cross-database atomic barrier** if writes occur concurrently between the two dumps. For a strictly synchronized cross-DB snapshot in the local demo, pause interactive traffic before running `demo:backup`; production environments require managed PITR / coordinated WAL archiving.
- **Fail-Closed Restoration:** `demo:restore` always stops dependent services (`demo-proxy`, `demo-web`, `demo-api`, `demo-mcp`, `demo-keycloak`) before dropping/recreating isolated demo databases and restarts them **only** after `pg_restore --exit-on-error`, `secureflow_app` grant re-provisioning, and manifest row-count verification all succeed. A failed or interrupted restore leaves dependent services stopped rather than exposing a partially restored deployment as healthy.

### Create a Verified Backup

```powershell
# Default external location under %LOCALAPPDATA%\secureflow-demo-backups\<backup-id>
pnpm run demo:backup

# Or specify an explicit directory outside the repository
node scripts/demo-backup.mjs --out "C:\Users\$env:USERNAME\secureflow-backups\demo-snapshot-1"
```

### Restore a Verified Backup

```powershell
# Replace <EXTERNAL_BACKUP_DIR> with the bundle directory printed by demo:backup
pnpm run demo:restore -- --from "<EXTERNAL_BACKUP_DIR>"
```

`demo:restore` verifies bundle integrity first, gracefully stops dependent demo services (`--timeout 15`), drops and recreates only `secureflow_demo` and `keycloak_demo`, restores both archives with `--exit-on-error`, re-provisions `secureflow_app` least-privilege grants, verifies post-restore row counts against `backup-manifest.json`, restarts dependent services, and waits for healthy readiness.

### Automated End-to-End Backup/Recovery Verification (Disposable Stack)

```powershell
pnpm run demo:verify:backup
```

Runs a complete disposable round-trip: repeated `demo:up`, `demo:health`, synthetic marker insertion, external backup, 8 fail-closed negative checks (in-repo path, forbidden DBs/container/role, corrupted dump, forged non-`PGDMP`, incomplete bundle), simulated data loss, full restore, `secureflow_app` `42501` check, restored HTTPS Keycloak/API/MCP verification, repeated `demo:down`, and temp artifact scrub.

### Encryption at Rest & Credential Handling

- `pg_dump --format=custom` compresses data but does **not** encrypt it. Before moving or archiving any backup bundle off-host or to long-term storage, encrypt the bundle directory with an authenticated cipher (e.g., `age`, `gpg --symmetric --cipher-algo AES256`, or a BitLocker/FileVault-encrypted volume) and store the decryption key separately in a password manager or KMS.
- Never place raw `.dump` files, `.env` files, or `infra/demo/.runtime/` contents inside the Git repository or shared unencrypted folders.
- On **Linux/macOS (POSIX)**, the scripts enforce owner-only `0700` directory and `0600` file permissions via `chmod`.
- On **Windows**, Node's `fs.chmodSync` does not modify NTFS ACLs; keep backups under your user-private profile directory (`%LOCALAPPDATA%\secureflow-demo-backups`, which inherits user-only NTFS ACLs), or explicitly restrict custom directories outside `%LOCALAPPDATA%` using `icacls "<DIR>" /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F"`.

---

## 4. Recovery Troubleshooting

- **`BACKUP SAFETY REFUSAL: Backup artifacts must be stored outside the public repository`**: Pass an `--out` or `--from` path outside `D:\GitProjects\secureflow-mcp-appsec-platform`.
- **`BACKUP INTEGRITY FAILURE: SHA-256 checksum mismatch` or `PGDMP header`**: The archive is corrupted, truncated, or tampered. Do not force-restore; use an earlier verified backup bundle.
- **Restore fails with `Missing infra/demo/.runtime/demo-compose-env.json`**: Ensure the isolated `secureflow-demo` stack is running (`pnpm run demo:up`) before running `demo:restore`.
- **Container stays `unhealthy` after startup or restore**: Inspect bounded logs for the specific demo container (`docker logs --tail 80 secureflow-demo-api` or `secureflow-demo-keycloak`), verify Docker Desktop memory (>= 4 GB recommended for Keycloak 26.8.2 + PG17), or reset cleanly with `pnpm run demo:down` followed by `pnpm run demo:up`.
- **Port `8443` already in use**: Override `DEMO_HTTPS_PORT` (e.g. `$env:DEMO_HTTPS_PORT = "9443"; pnpm run demo:up`) before starting a fresh stack.

---

## 5. Secret Handling

- All demo credentials (PostgreSQL owner, `secureflow_app`, Keycloak bootstrap/users, OIDC client secret) and TLS certificates are generated per-instance using CSPRNG into gitignored `infra/demo/.runtime/` (`0700` dir, `0600` JSON/key files).
- Ephemeral Root CA private key is discarded in memory and never written to disk.
- `pnpm run demo:down` permanently deletes `infra/demo/.runtime/`. Never commit, copy into docs, or paste `demo-access.json` or `demo-compose-env.json` into logs or issues.

---

## 6. User-Required Certificate Trust & Exact-Thumbprint Removal (Optional)

`pnpm run demo:up`, `pnpm run demo:verify`, and `pnpm run demo:verify:backup` **never** install certificates into Windows or system trust stores automatically. To browse `https://app.secureflow.localhost:8443` without a browser warning while the demo is running:

### Import Demo Root CA into `Cert:\CurrentUser\Root` (User-Run Only)

```powershell
$demoCa = Import-Certificate `
  -FilePath ".\infra\demo\.runtime\tls\ca\ca.crt" `
  -CertStoreLocation "Cert:\CurrentUser\Root"
$demoCaThumbprint = $demoCa.Thumbprint
Write-Host "Imported Name-Constrained Demo CA Thumbprint: $demoCaThumbprint"
```

Record `$demoCaThumbprint` before running `pnpm run demo:down` (or read it beforehand via `(New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (Resolve-Path ".\infra\demo\.runtime\tls\ca\ca.crt")).Thumbprint`).

### Remove Demo Root CA by Exact Thumbprint After Stopping the Demo

```powershell
# Replace $demoCaThumbprint with the exact thumbprint recorded at import (never use wildcards)
Remove-Item -LiteralPath "Cert:\CurrentUser\Root\$demoCaThumbprint" -Confirm:$false
Test-Path -LiteralPath "Cert:\CurrentUser\Root\$demoCaThumbprint"  # Must return False
```

---

## 7. Private Evidence Preservation (`.agent-context/` — Maintainer Action Required)

Private AppSec evidence in `.agent-context/` (`PROJECT_STATE.md`, `7D-THREAT-VERIFICATION-MATRIX.md`, `PHASE8-PLAN.md`) is excluded locally via `.git/info/exclude` and must **never** be committed to the public repository.

Until the maintainer confirms an encrypted offline backup exists, this requirement remains **PENDING (UNVERIFIED)**. To create and verify an offline encrypted archive outside the repository (Windows PowerShell example using `age` or `gpg`):

```powershell
# 1. Create an archive strictly outside the repository
$backupDir = Join-Path $env:LOCALAPPDATA "secureflow-private-evidence-backups"
New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$zipPath = Join-Path $backupDir "agent-context-$stamp.zip"
$encPath = "$zipPath.gpg"
Compress-Archive -Path ".\.agent-context\*" -DestinationPath $zipPath -Force

# 2. Encrypt with AES-256 (passphrase stored in your offline password manager) and remove plaintext zip
gpg --symmetric --cipher-algo AES256 --output $encPath $zipPath
Remove-Item -LiteralPath $zipPath -Force

# 3. Record SHA-256 and test decryption into a temporary directory, then scrub the temp directory
(Get-FileHash -Path $encPath -Algorithm SHA256).Hash
```

Store `$encPath` on an encrypted offline medium/vault separate from this workstation, verify decryption succeeds, and then record confirmation in `.agent-context/PROJECT_STATE.md`.

---

## 8. Remaining Production Limitations (Local Demo vs. Internet-Facing Production)

This stack is a **local production-like demonstration environment** (per Decision D6; public deployment `P8-10` is deferred). Deploying to a public multi-user production environment requires:

1. **Local vs. Distributed Rate Limiting:** Edge Nginx `limit_req`/`limit_conn` zones and API/MCP in-memory rate-limit stores are **single-node local only**. Multi-replica production deployments require a shared distributed store (e.g., managed Redis) plus an external edge WAF/DDoS protection layer.
2. **Local Ephemeral PKI vs. Managed TLS:** Local Name-Constrained self-signed certificates are strictly for `*.secureflow.localhost` loopback use; production requires automated public/enterprise PKI (e.g., Let's Encrypt / ACM) with automated rotation and HSTS preload evaluation.
3. **Logical `pg_dump` vs. Continuous PITR:** Local `pg_dump`/`pg_restore` provides point-in-time snapshots for the disposable demo; production requires managed PostgreSQL with automated encrypted WAL archiving / Point-in-Time Recovery (PITR), off-region replicas, and scheduled restore drills.
4. **Local Container Logs vs. Append-Only External SIEM:** Docker `json-file` rotation (`10m` x `3`) bounds local disk usage; production requires shipping redacted structured logs and audit telemetry to an external append-only SIEM with alerting (`T-R03` / `T-I03`).
5. **Runtime Secret Injection vs. Dedicated KMS/Vault:** Ephemeral `.runtime/` files are scoped to local demo execution; production requires a cloud Secrets Manager / Vault with short-lived dynamic credentials and automated rotation.
6. **Single-Host Loopback Availability:** Running all services on one host via `127.0.0.1:8443` provides no multi-AZ failover or horizontal autoscaling.
