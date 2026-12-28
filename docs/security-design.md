# SecureFlow — Security Architecture & Design Summary

> **Status:** Pre-release (`0.1.0` on `main`, Checkpoint 8D)
> **Scope:** Sanitized architectural security overview covering implemented controls, container vulnerability disclosures, CI/CD gates, and residual risks.
> **Non-Claim Notice:** This document describes implemented engineering controls and verified test coverage. It makes **no** claim of absolute security, zero container vulnerabilities, OWASP certification, or internet-facing production certification.

---

## 1. Security Objectives & System Scope

SecureFlow is an Application Security (AppSec) findings and remediation lifecycle platform designed for Security Analysts, Software Developers, Administrators, and authorized AI assistants connecting through the Model Context Protocol (MCP).

- **What SecureFlow Does:** Centralizes security findings, project memberships, role- and object-level access controls, remediation tasks, verification workflows, append-only audit trails, and read-only MCP tool access for authorized AI clients.
- **What SecureFlow Does Not Do:** SecureFlow does **not** perform automated penetration testing or active vulnerability scanning against arbitrary external websites.
- **Deployment Scope (Decision D6):** The repository provides a local development stack (`compose.yaml`) and an isolated local HTTPS demonstration stack (`infra/demo/compose.demo.yaml`). Public internet-facing deployment (`P8-10`) is intentionally deferred.

---

## 2. Trust Boundaries & Data Flows

SecureFlow enforces a modular monolith topology (`eslint-plugin-boundaries` + `tests/boundaries/`) with two strictly separated entry adapters—the browser Backend-for-Frontend (BFF) REST API (`apps/api`) and the OAuth 2.1 MCP Resource Server (`apps/mcp-server`)—both delegating business logic and authorization to `@secureflow/domain`.

```mermaid
flowchart LR
  subgraph Host["Host Loopback (127.0.0.1:8443)"]
    Browser["Browser User"]
    McpClient["Authorized MCP Client"]
  end

  subgraph Edge["Edge Network (demo-edge)"]
    Proxy["Nginx Reverse Proxy<br/>TLS 1.2/1.3 + HSTS + Rate Limits<br/>101:101 read-only"]
    Web["Web SPA Server<br/>apps/web (zero node_modules)<br/>CSP + XFO + nosniff"]
    Api["REST BFF API<br/>apps/api (Express 5)<br/>Session + CSRF + RBAC"]
    Mcp["MCP Resource Server<br/>apps/mcp-server (SDK v2)<br/>OAuth 2.1 + Read-Only Tools"]
    KC["Keycloak 26.8.4<br/>OIDC / OAuth 2.1 IdP"]
  end

  subgraph Backend["Internal Network (demo-backend, internal: true)"]
    Init["One-Shot Migrator<br/>demo-db-init<br/>Owner Role + Provisioning"]
    PG[("PostgreSQL 17<br/>secureflow_demo + keycloak_demo<br/>secureflow_app least privilege")]
  end

  Browser -->|"HTTPS (app.secureflow.localhost)"| Proxy
  Browser -->|"HTTPS OIDC (auth.secureflow.localhost)"| Proxy
  McpClient -->|"HTTPS Bearer (mcp.secureflow.localhost)"| Proxy

  Proxy -->|"Static SPA"| Web
  Proxy -->|"/api/*, /health/*"| Api
  Proxy -->|"/mcp, /.well-known/*"| Mcp
  Proxy -->|"/realms/*, /resources/*"| KC

  Api -->|"OIDC / JWKS over HTTPS"| Proxy
  Mcp -->|"JWKS over HTTPS"| Proxy
  Api -->|"secureflow_app"| PG
  Mcp -->|"secureflow_app"| PG
  KC -->|"keycloak_demo"| PG
  Init -.->|"Migrations & Grants (exits 0)"| PG
```

### Primary Trust Boundaries

1. **Host-to-Edge Boundary (`127.0.0.1:8443`):** Only `demo-proxy` publishes a host port (`127.0.0.1`-bound). Backend services (`demo-postgres`, `demo-keycloak`, `demo-api`, `demo-mcp`, `demo-web`) expose zero host ports.
2. **Edge-to-Backend Network Isolation:** `demo-backend` is declared `internal: true` (no external egress), isolating `demo-postgres` and `demo-db-init` from `demo-proxy` and `demo-web`.
3. **Browser vs. MCP Credential Isolation:** Browser sessions use server-managed `HttpOnly` cookies + `X-CSRF-Token`; MCP uses OAuth 2.1 `Authorization: Bearer` tokens bound to the canonical MCP resource URI. Cookies are rejected on `/mcp`, and BFF tokens are rejected by the MCP verifier.
4. **Privilege-Separated Database Boundary:** One-shot `demo-db-init` runs Prisma 7 migrations and provisions `secureflow_app` using owner credentials, then exits (`restart: "no"`). Long-running `demo-api` and `demo-mcp` containers receive only `secureflow_app` credentials.
5. **Untrusted AI / User Content Boundary:** Finding descriptions, titles, task descriptions, and remediation notes are treated as untrusted user data; MCP tool outputs include explicit `untrustedDataNotice` framing and never trigger write operations.

---

## 3. Authentication Architecture

### 3.1 Browser OIDC/PKCE & BFF Session Architecture

- **Identity Provider:** Keycloak (`26.8.2` in local dev `compose.yaml`; digest-pinned `26.8.4` in isolated HTTPS `infra/demo/compose.demo.yaml`).
- **Confidential BFF Client (`secureflow-bff`):** Uses Authorization Code Flow with mandatory PKCE (`S256`), `state`, and `nonce` validation via `openid-client`. Redirect and post-logout redirect URIs are validated against explicit allowlists.
- **Server-Managed Sessions:** OAuth tokens are never exposed to browser JavaScript (`localStorage`/`sessionStorage` are not used for auth). Sessions are stored server-side in PostgreSQL (`user_sessions`), rotated on authentication, and bound to a per-session anti-CSRF token.
- **Fail-Closed Production Env Validation:** `apps/api/src/config/env.ts` rejects placeholder secrets, insecure HTTP OIDC URLs (`OIDC_ALLOW_INSECURE_HTTP=false`), insecure cookies, and test database markers when `NODE_ENV=production`.

### 3.2 MCP OAuth 2.1 Resource Server Authentication

```mermaid
sequenceDiagram
  autonumber
  participant Client as "MCP Client"
  participant MCP as "apps/mcp-server"
  participant KC as "Keycloak IdP"
  participant PG as "PostgreSQL (secureflow_app)"

  Client->>MCP: POST /mcp (unauthenticated)
  MCP-->>Client: 401 Unauthorized + WWW-Authenticate (PRM URL, scope=mcp:tools:read)
  Client->>MCP: GET /.well-known/oauth-protected-resource/mcp
  MCP-->>Client: RFC 9728 Protected Resource Metadata
  Client->>KC: OAuth 2.1 Authorization Code + PKCE (S256) + resource URI
  KC-->>Client: Resource-bound RS256 Access Token (aud=MCP URI, scope=mcp:tools:read)
  Client->>MCP: POST /mcp (Authorization: Bearer token)
  MCP->>KC: Verify signature via JWKS (allowlisted asymmetric algs)
  MCP->>PG: AuthService.resolveMcpTokenActor(sub)
  PG-->>MCP: Authoritative ActorContext (role, isActive, memberships)
  MCP-->>Client: Isolated per-request McpServer read-only tool result + untrustedDataNotice
```

Key enforcement controls in `apps/mcp-server/src/auth/token-verifier.ts`:
- **Strict Header & Algorithm Checks:** Rejects missing/duplicate `Authorization` headers, cookies, tokens exceeding `16,384` bytes, `alg=none`, and symmetric `HS*` algorithms. Only allowlisted asymmetric algorithms (`RS*`, `PS*`, `ES*`, `EdDSA`) verified against remote JWKS are accepted.
- **Canonical Resource & Client Binding:** Requires exact `iss`, mandatory `exp`, `azp`/`client_id` in `MCP_ALLOWED_CLIENT_IDS` (`secureflow-mcp-client`; rejects `secureflow-bff`), OIDC ID token rejection, exact RFC 8707 `aud` match to `MCP_RESOURCE_URL`, and `mcp:tools:read` scope (`403 insufficient_scope` if absent).
- **No Auto-Provisioning:** `AuthService.resolveMcpTokenActor()` resolves the token `sub` against PostgreSQL `users` and `project_members`. Unknown subjects fail with `401`; deactivated accounts (`is_active = false`) or unverified emails fail with `403`.
- **Read-Only Tool Surface:** Only `list_my_findings`, `get_finding_details`, and `get_remediation_summary` are registered on a stateless per-request `McpServer`. Unregistered or write-capable tool names fail closed with JSON-RPC `-32602`.

---

## 4. Authorization, BOLA/IDOR Defenses & Separation of Duties

All authorization decisions are server-authoritative and implemented in `packages/domain/src/policy/` (`FindingPolicy`, `TaskPolicy`, `ProjectPolicy`, `AuditPolicy`, and `query-scopes.ts`).

| Global Role | Projects & Memberships | Findings Visibility & Writes | Remediation Tasks & Verification |
|---|---|---|---|
| `ADMIN` | Full project and membership management | Visibility across projects; administrative status override (`CLOSED` / `REOPENED`) | Full audit visibility across projects |
| `SECURITY_ANALYST` | Member projects only | Read/create/update/triage findings in member projects; assign tasks; **verify/reject** fixes | Cannot bypass project membership |
| `DEVELOPER` | Member projects only | **Assigned findings only** (Decision D4) within member projects | Update own assigned task (`IN_PROGRESS` → `SUBMITTED`); **cannot** create, triage, delete, or self-verify findings |

- **BOLA / IDOR & Existence Hiding:** Every resource lookup checks project membership and role-specific ownership via `deriveFindingQueryScope()` and policy evaluators. Unauthorized object lookups return `RESOURCE_NOT_FOUND` (existence hiding) rather than leaking cross-project resource IDs.
- **Separation of Duties:** Developers can submit remediation work (`READY_FOR_REVIEW`), while Security Analysts independently verify (`VERIFIED`) or reject fixes.
- **Concurrency Integrity:** Findings use optimistic locking (`version`) to prevent lost updates and race-condition state transitions.

---

## 5. Web, Transport & HTTP Security Controls

- **CSRF Protection (`apps/api/src/middleware/csrf.ts`):** All state-changing browser requests require exact `Origin` (or fallback `Referer`) allowlist matching, `Sec-Fetch-Site` (`same-origin` / `same-site`) enforcement, duplicate-header rejection, and a session-bound `X-CSRF-Token` verified via SHA-256 + `crypto.timingSafeEqual`.
- **Cookie Security:** In `NODE_ENV=production` HTTPS mode, session and OIDC transaction cookies use `__Host-` prefixes (`__Host-sf_session`, `__Host-sf_oidc_txn`) with `HttpOnly`, `Secure`, `SameSite=Lax`, and `Path=/`.
- **Content Security Policy & Frontend Headers (`apps/web/security/http-headers.mjs`):** Production bundle delivery enforces `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'` (plus `upgrade-insecure-requests` over HTTPS), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: same-origin`. Browser Zod runs with `jitless: true` so `'unsafe-eval'` is never needed.
- **CORS:** Strict origin allowlist on `apps/api`. On `apps/mcp-server`, global `originValidation` and `hostHeaderValidation` reject untrusted cross-origin and DNS-rebinding requests; only credential-free public RFC 9728 metadata endpoints (`/.well-known/oauth-protected-resource*`) emit read-only `Access-Control-Allow-Origin: *` without credentials.
- **TLS, HSTS & Proxy Hardening:** `demo-proxy` terminates TLS using a per-instance Name-Constrained local X.509v3 CA (`*.secureflow.localhost`; `ca.key` is discarded in memory and never written to disk), emits a single `Strict-Transport-Security` header, strips untrusted client forwarding headers, and sets verified `X-Forwarded-*` headers consumed by Express with `TRUST_PROXY_HOPS=1`.

---

## 6. Input Validation, Rate Limiting & Security Logging

- **Input Validation:** Shared Zod v4 `.strict()` schemas in `packages/schemas/` validate request bodies, path/query parameters, and MCP tool inputs/outputs, rejecting unknown properties. MCP enforces a 64-element input complexity cap and a `256 KiB` body limit (`MCP_MAX_BODY_BYTES`).
- **Rate Limiting:**
  - Edge Nginx `limit_req` and `limit_conn` zones throttle bursts at the reverse proxy.
  - Application-layer `BoundedMemoryRateLimitStore` (`apps/api/src/middleware/rate-limit.ts`) caps tracked keys (`10,000` default) and **fails closed** under table saturation (shedding new untracked keys rather than evicting active throttled counters).
- **Structured Logging & Redaction:**
  - `apps/api` and `apps/mcp-server` emit structured JSON via Pino with multi-level redaction of `Authorization` headers, cookies, tokens, passwords, and PostgreSQL credentials.
  - MCP tool invocations emit exactly one sanitized `mcp.tool.invocation` record per authenticated `tools/call` using positive-allowlist argument redaction (`[REDACTED_SEARCH_QUERY]`, `[UNREGISTERED_TOOL]`, `[REDACTED_UNRECOGNIZED_ARGS]`).
  - Nginx logs `$request_method $uri` without query strings (`$args`).

---

## 7. PostgreSQL Least Privilege & Audit Immutability

- **Role Separation:** `scripts/provision-app-db-role.mjs` provisions `secureflow_app` with `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, and `NOINHERIT`. Schema ownership and Prisma migrations remain restricted to the separate owner role executed only by one-shot `demo-db-init` (or explicit dev migration commands).
- **Append-Only Audit Trails:** `secureflow_app` is granted `SELECT` and `INSERT` (never `UPDATE`, `DELETE`, or `TRUNCATE`) on `audit_events` and `finding_events`, reinforced by PostgreSQL triggers/grants. Both unit/integration tests (`db:test:audit-immutability`) and the isolated HTTPS demo verifier (`demo:verify`) assert PostgreSQL `42501` (`insufficient_privilege`) denials across privileged and mutating operations.

---

## 8. Container Isolation & Hardened Runtime Architecture

All deployable runtime containers in `infra/demo/compose.demo.yaml` enforce defense-in-depth runtime controls:

- **Multi-Stage Builds (`infra/docker/Dockerfile`):** Digest-pinned `node:24-alpine` base, frozen-lockfile builds confined to builder stages, pruned production dependencies, zero `node_modules` in `runtime-web`, stripped global package managers (`npm`, `npx`, `yarn`, `corepack`, `pnpm`), removed `@secureflow/domain/testing`, `.d.ts`, and `.map` files, and zero `ARG`/`ENV` secrets.
- **Runtime Sandboxing:** Non-root execution (`USER node` / `1000:1000` for app/migrator containers; `101:101` for `demo-proxy`), `read_only: true` root filesystems with bounded `noexec,nosuid` `/tmp` `tmpfs` (`64m`), `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, container healthchecks, bounded `stop_grace_period` (`12s`–`15s`), and Docker `json-file` log rotation (`max-size: 10m`, `max-file: 3`).

---

## 9. Backup & Restore Verification

Isolated PostgreSQL backup and recovery (`scripts/demo-backup.mjs`, `scripts/demo-restore.mjs`, `scripts/verify-demo-backup-restore.mjs`) covers both `secureflow_demo` and `keycloak_demo`:

- **Target & Path Safety:** Fail-closed refusal of non-demo databases (`secureflow_dev`, `secureflow_test`, `postgres`, `keycloak`), developer containers, in-repository paths, and symbolic links / Windows junctions along target or ancestor directories.
- **Credential Hygiene:** Requires the demo owner role (rejects `secureflow_app`) and passes `PGPASSWORD` strictly via child-process environment variables (`docker exec -e PGPASSWORD`), never command-line arguments.
- **Integrity Verification:** Validates regular files, `PGDMP` headers, byte sizes, and `backup-manifest.json` SHA-256 digests before touching databases. SHA-256 digests verify **integrity** (against corruption/truncation), not cryptographic authenticity; restore inputs must come from trusted, access-controlled (and encrypted when archived) backups.
- **Fail-Closed Restore & Re-Provisioning:** Stops dependent services before dropping/recreating demo databases, runs `pg_restore --exit-on-error`, re-runs `demo-db-init` (`DEMO_SEED_SYNTHETIC=false`) to re-apply `secureflow_app` grants and append-only protections, verifies row counts, and restarts services only if all checks pass.

---

## 10. CI/CD Security Gates & Verification Pipeline

Protected `main` enforces three mandatory GitHub Actions jobs (`.github/workflows/ci.yml`), all using 40-character SHA-pinned actions, `permissions: contents: read`, and `persist-credentials: false`:

1. **`Build, Lint & Test`:** Frozen-lockfile install, fail-closed prod+dev dependency audit (`pnpm run security:audit:deps`), Docker Compose validation, Gitleaks (git history + directory), `scan-secrets.mjs`, Prisma 7 validation, TypeScript build/typecheck, ESLint + boundary rules, and unit/API/web/MCP/Trivy-policy tests (**923 normalized checks** across the full suite).
2. **`Live Docker Smoke, PostgreSQL 17, Keycloak 26.8.2 & MCP Integration`:** Live PostgreSQL 17 + Keycloak 26.8.2 integration suites, audit-immutability tests, full isolated HTTPS demo verification (`demo:verify` including headless Chromium login/dashboard/logout and MCP OAuth 2.1 checks), mandatory 7-image Trivy + VEX container scan gate (`security:scan:containers`), disposable backup/restore round-trip (`demo:verify:backup`), and verified teardown.
3. **`OWASP ZAP Passive Baseline`:** Isolated `internal: true` Compose stack (`secureflow-zap-test`) running digest-pinned OWASP ZAP `2.17.1` in strictly passive mode with fail-closed acceptance policy (`scripts/evaluate-zap-policy.mjs`) and zero raw report uploads.

Additional continuous controls:
- **CodeQL:** Default setup analyzing `actions`, `javascript-typescript`, and `python`, enforced via active repository ruleset `29912187` (`high_or_higher` security alerts, `errors`). *Documented platform limitation:* CodeQL merge protection excludes Dependabot PRs analyzed by default setup; Dependabot PRs remain gated by the 3 mandatory CI jobs and human review.
- **Secret Scanning:** GitHub native Secret Scanning, GitGuardian, Gitleaks, and `scan-secrets.mjs` (0 open alerts on `main`).
- **Dependency Alerts:** Dependabot enabled alongside the mandatory fail-closed `pnpm run security:audit:deps` CI gate (0 open alerts on `main`).

---

## 11. Container Security Disclosure (Trivy & VEX Policy)

SecureFlow scans all **7 deployable container images** defined in `infra/demo/compose.demo.yaml` using digest-pinned `aquasec/trivy:0.69.3@sha256:bcc376de8d77cfe086a917230e818dc9f8528e3c852f7b1aff648949b6258d1c` in offline archive-scan mode (`--network=none`, `--read-only`, `--cap-drop=ALL`, zero Docker socket mount). The policy (`infra/security/container-scan-policy.mjs`) scans both OS packages and application libraries without `--ignore-unfixed` and blocks any unresolved `CRITICAL` or `HIGH` finding.

### 11.1 Actual Deployable Image Inventory (Reconciled)

> **Inventory Reconciliation Note:** An earlier Checkpoint 8C summary informally listed `mcp-client` among first-party images. The actual implemented Compose inventory in [infra/demo/compose.demo.yaml](../infra/demo/compose.demo.yaml) and [infra/security/container-scan-policy.mjs](../infra/security/container-scan-policy.mjs) contains **no** deployed `mcp-client` container image (the MCP CLI client is a local verification/demo harness in `apps/mcp-server/tests/demo/`). The fourth first-party application image is **`secureflow-migrator:demo`** (`demo-db-init`, the one-shot database migrator and `secureflow_app` provisioner).

| # | Compose Service | Image Reference | Role / Kind | Raw Counts (`CRIT/HIGH/MED/LOW/UNK`) | Effective Blocking (`CRIT/HIGH`) |
|---|---|---|---|---|---|
| 1 | `demo-api` | `secureflow-api:demo` | First-party (`runtime-api`) | `0 / 0 / 0 / 0 / 0` | `0 / 0` |
| 2 | `demo-mcp` | `secureflow-mcp-server:demo` | First-party (`runtime-mcp`) | `0 / 0 / 0 / 0 / 0` | `0 / 0` |
| 3 | `demo-web` | `secureflow-web:demo` | First-party (`runtime-web`) | `0 / 0 / 0 / 0 / 0` | `0 / 0` |
| 4 | `demo-db-init` | `secureflow-migrator:demo` | First-party (`runtime-migrator`) | `0 / 0 / 0 / 0 / 0` | `0 / 0` |
| 5 | `demo-proxy` | `secureflow-proxy:demo` | First-party wrapper (`nginx:1.30.9-alpine`) | `0 / 0 / 1 / 0 / 0` | `0 / 0` |
| 6 | `demo-postgres` | `secureflow-postgres:demo` | First-party wrapper (`postgres:17-alpine`) | Includes `30 HIGH` (`gosu`, VEX `not_affected`) + lower/unknown (`krb5-libs`) | `0 / 0` |
| 7 | `demo-keycloak` | `quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cd...` | Third-party IdP | Includes `1 CRIT` (`CVE-2026-91403`, VEX `not_affected`) + lower-severity items | `0 / 0` |

### 11.2 Vulnerability Reduction & VEX Disposition Summary

- **Initial Baseline (Pre-8C Remediation):** **551** raw vulnerability occurrences across the stack prior to base-image digest upgrades, targeted Alpine security updates, and wrapper hardening.
- **Final Verified Baseline (7/7 Images):** **131** raw vulnerability occurrences (`1 CRITICAL`, `30 HIGH`, `63 MEDIUM`, `36 LOW`, `1 UNKNOWN`).
- **Verified VEX `not_affected` Dispositions:** **31** individually enumerated, evidence-backed statements in [infra/security/container-scan-vex.json](../infra/security/container-scan-vex.json) (`1 CRITICAL`, `30 HIGH`):
  - **1 CRITICAL (`CVE-2026-91403` / `RHSB-2026-012` on `demo-keycloak`):** `inline_mitigations_already_exist` — RHEL OpenJDK delegates trust to system `ca-certificates` (`2026.2.92_v9.0.319-90.3.el9_8`), verified via symlink and `keytool -list -v` confirming compromised roots/intermediates are absent.
  - **30 HIGH (Go stdlib CVEs on `/usr/local/bin/gosu` in `demo-postgres`, including `CVE-2026-39822`):** `vulnerable_code_not_present` — binary symbol/package audit of live `/usr/local/bin/gosu` (pinned to SHA-256 `b1892636c281590f34bc63c1118f058cd9de66c4ea463772e3909672d8b302ac` and base digest `postgres:17-alpine@sha256:84962f84...`) confirms the affected Go standard library packages/functions are not linked into the binary.
- **Effective Blocking Findings:** **`0 CRITICAL`, `0 HIGH`** under the verified VEX policy.
- **Remaining Non-Blocking Findings:** **63 `MEDIUM`**, **36 `LOW`**, and **1 `UNKNOWN`** (`CVE-2026-155441` on `krb5-libs@1.22.4-r0` in `secureflow-postgres:demo`).

### 11.3 Maintenance & Follow-Up Obligations

1. **VEX Expiration & Revalidation (`2027-03-28T00:00:00Z`):** Every VEX statement enforces a strict 90-day ceiling expiring **`2027-03-28T00:00:00Z`**. The CI scanner fails closed after expiry or upon any change to image digest, base digest, package version, `/usr/local/bin/gosu` SHA-256, or Java trust-store configuration.
2. **`CVE-2026-155441` (`krb5-libs`):** Monitor Alpine upstream for a patched `krb5-libs` release in `postgres:17-alpine` and rebuild/rescan `secureflow-postgres:demo` once available.
3. **Scoped `pnpm.overrides` Removal:**
   - Remove `"@modelcontextprotocol/node@2.1.2>hono": "4.13.26"` from `package.json` once a compatible `@modelcontextprotocol/node` release resolves `hono >= 4.13.26` natively (`GHSA-fchq-xxfc-3c5m`).
   - Remove `"prisma@7.10.1>mysql2": "3.25.0"` from `package.json` once a compatible Prisma release resolves `mysql2 >= 3.25.0` natively (`GHSA-f763-mv98-7rv9`).

---

## 12. Residual Risks & Production Deployment Limitations

SecureFlow's isolated HTTPS demo validates production-style security controls locally, but deploying SecureFlow to an internet-facing multi-user production environment requires additional operational infrastructure:

1. **Single-Node Rate Limiting:** Nginx `limit_req`/`limit_conn` and Express `BoundedMemoryRateLimitStore` are per-process/single-node. Multi-replica deployments require a shared distributed store (e.g., Redis) and an external edge WAF/DDoS service.
2. **Local Ephemeral PKI:** The Name-Constrained `*.secureflow.localhost` CA is strictly for local loopback testing. Production requires automated public or enterprise PKI (e.g., Let's Encrypt or ACM) with lifecycle rotation.
3. **Logical Backup Consistency:** `demo:backup` runs sequential `pg_dump` snapshots for `secureflow_demo` and `keycloak_demo` (each MVCC-consistent individually, without a cross-database atomic barrier). Production requires managed PostgreSQL with encrypted continuous WAL archiving / Point-in-Time Recovery (PITR) and off-region replication.
4. **Local Container Logs vs. External SIEM:** Docker `json-file` rotation (`10m` x `3`) bounds local disk usage but does not provide tamper-evident off-host retention or alerting. Production requires shipping structured logs and audit telemetry to an external append-only SIEM.
5. **Local Ephemeral Secrets vs. KMS/Vault:** Local `.runtime/` secret files are scoped to disposable demos. Production requires a managed Secrets Manager / Vault with dynamic credential rotation.
6. **Single-Host Availability & Multi-Tenancy:** The current MVP is single-organization (Decision D10) and single-host loopback without multi-AZ failover or horizontal autoscaling.
7. **Dependabot / CodeQL Ruleset Boundary:** GitHub's CodeQL merge-protection ruleset excludes Dependabot PRs analyzed by default setup; those PRs rely on the 3 mandatory CI jobs and maintainer review.

---

## 13. Related Security & Operational Documentation

- [SECURITY.md](../SECURITY.md) — Vulnerability disclosure policy and private reporting channel.
- [docs/04-authorization-matrix.md](04-authorization-matrix.md) — Role permissions and negative authorization test cases.
- [docs/05-threat-model.md](05-threat-model.md) — STRIDE threat model and OWASP ASVS v5.0.0 mapping.
- [docs/guides/https-demo-runbook.md](guides/https-demo-runbook.md) — Isolated HTTPS demo operations, certificate trust, and backup/restore procedures.
- [docs/guides/mcp-local-client-runbook.md](guides/mcp-local-client-runbook.md) — MCP OAuth 2.1 architecture, tool schemas, and sanitized log inspection.
- [docs/security/zap-baseline-assessment-7b3a.md](security/zap-baseline-assessment-7b3a.md) — Isolated OWASP ZAP passive baseline triage and acceptance policy.
