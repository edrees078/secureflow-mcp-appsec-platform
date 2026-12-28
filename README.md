# SecureFlow — AppSec Finding & Remediation Management Platform

[![SecureFlow CI](https://github.com/edrees078/secureflow-mcp-appsec-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/edrees078/secureflow-mcp-appsec-platform/actions/workflows/ci.yml)
![Node.js 24 LTS](https://img.shields.io/badge/Node.js-24%20LTS-339933?logo=node.js&logoColor=white)
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)

SecureFlow is a security-first **Application Security (AppSec) findings and remediation lifecycle platform** with a hardened **Model Context Protocol (MCP)** integration for authorized AI agents. It gives **Security Analysts**, **Software Developers**, and **Administrators** a single, auditable system of record to triage vulnerabilities, assign remediation tasks, verify fixes under separation of duties, and expose strictly scoped read-only context to AI assistants.

> **Scope Clarification:** SecureFlow manages application security findings and remediation workflows. It does **not** currently provide automated penetration testing or active vulnerability scanning against arbitrary external websites.

> **Release Status:** Pre-release (`0.1.0` on `main`). No `v1.0.0` release has been published yet.

---

## Key Capabilities

- **Projects & Membership Isolation:** Scoped project workspaces with explicit membership management and server-authoritative authorization.
- **Role-Based & Object-Level Access Control:** Enforces `ADMIN`, `SECURITY_ANALYST`, and `DEVELOPER` roles (`packages/domain/src/policy/`), limiting Developers strictly to assigned findings within member projects (Decision D4) with existence-hiding `RESOURCE_NOT_FOUND` responses to prevent BOLA/IDOR.
- **Findings & Remediation Lifecycle:** Full transactional workflow (`OPEN` → `TRIAGED` → `IN_PROGRESS` → `READY_FOR_REVIEW` → `VERIFIED` / `CLOSED` / `REOPENED`) with optimistic concurrency locking (`version`), remediation task tracking (`PENDING`, `IN_PROGRESS`, `SUBMITTED`, `APPROVED`, `REJECTED`), and Analyst/Developer separation of duties.
- **Immutable Audit Trails:** Append-only `audit_events` and `finding_events` tables enforced at the PostgreSQL layer via the least-privilege `secureflow_app` runtime role.
- **Hardened Web BFF Authentication:** Keycloak OIDC Authorization Code + PKCE (`S256`), server-side PostgreSQL sessions, `HttpOnly`/`SameSite=Lax` cookies (`__Host-` + `Secure` over HTTPS), session-bound CSRF protection, and strict CSP without `'unsafe-eval'`.
- **Secured Read-Only MCP Integration:** Streamable HTTP MCP server (`@modelcontextprotocol/server@2.4.0`) with RFC 9728 Protected Resource Metadata discovery, OAuth 2.1 PKCE (`S256`) Bearer authentication, RFC 8707 canonical audience binding, `mcp:tools:read` scope enforcement, PostgreSQL `ActorContext` resolution, and prompt-injection framing (`untrustedDataNotice`). Exposed tools: `list_my_findings`, `get_finding_details`, and `get_remediation_summary`.

---

## Architecture Overview

SecureFlow is built as a modular monolith with ESLint-enforced package boundaries (`apps/web`, `apps/api`, `apps/mcp-server`, `packages/domain`, `packages/schemas`, `packages/shared`). In the isolated HTTPS demo stack (`infra/demo/compose.demo.yaml`), a single loopback Nginx edge proxy terminates TLS and routes traffic across isolated internal networks:

```mermaid
flowchart LR
  User["Browser User<br/>(Analyst / Dev / Admin)"] -->|"HTTPS :8443<br/>app / auth .secureflow.localhost"| Proxy
  Agent["Authorized MCP Client<br/>(OAuth 2.1 PKCE S256)"] -->|"HTTPS :8443<br/>mcp.secureflow.localhost"| Proxy

  subgraph Edge["demo-edge Network"]
    Proxy["Nginx Reverse Proxy<br/>(secureflow-proxy:demo)"]
    Web["React + Vite SPA<br/>(secureflow-web:demo)"]
    Api["Express 5 REST BFF<br/>(secureflow-api:demo)"]
    Mcp["MCP Resource Server<br/>(secureflow-mcp-server:demo)"]
    KC["Keycloak 26.8.4<br/>(OIDC / OAuth 2.1 IdP)"]
  end

  subgraph Backend["demo-backend (internal: true)"]
    Migrator["One-Shot Migrator<br/>(secureflow-migrator:demo)"]
    PG[("PostgreSQL 17<br/>(secureflow-postgres:demo)")]
  end

  Proxy --> Web
  Proxy --> Api
  Proxy --> Mcp
  Proxy --> KC
  Api -->|"secureflow_app"| PG
  Mcp -->|"secureflow_app"| PG
  KC -->|"keycloak_demo"| PG
  Migrator -.->|"Migrations + Grants"| PG
```

For trust boundaries, threat mitigations, and security invariants, see [docs/security-design.md](docs/security-design.md).

---

## Technology Stack

| Layer | Technology |
|---|---|
| **Runtime & Tooling** | Node.js `24.x` LTS, pnpm `9.15.4`, TypeScript `6.0.3`, ESLint `9.39.5` + `eslint-plugin-boundaries` |
| **Frontend** | React `19`, Vite `8`, React Router `7`, hardened static server (`apps/web/server/serve-dist.mjs`) |
| **REST BFF API** | Express `5.3.0`, Helmet `8.3.0`, CORS, `express-rate-limit`, `openid-client` `6.8.9`, Pino `10.4.0`, Zod `4.6.7` |
| **MCP Server** | Official MCP TypeScript SDK v2 (`@modelcontextprotocol/server@2.4.0`, `@modelcontextprotocol/express@2.0.2`), `jose` `6.2.17` |
| **Database & ORM** | PostgreSQL `17` Alpine, Prisma ORM `7.10.1` (`@prisma/adapter-pg`) |
| **Identity Provider** | Keycloak `26.8.2` (local dev `compose.yaml`) / digest-pinned `26.8.4` (isolated HTTPS demo) |
| **Edge Proxy (Demo)** | Digest-pinned `nginx:1.30.9-alpine` (non-root `101:101`, read-only) |
| **Testing & Security** | Vitest `5.0.5`, Supertest, Playwright, CodeQL, Gitleaks, GitGuardian, OWASP ZAP `2.17.1`, Trivy `0.69.3` |

---

## Prerequisites

- **Node.js 24 LTS** (`>=24.0.0 <25.0.0`)
- **pnpm 9.15.4** (`corepack enable && corepack prepare pnpm@9.15.4 --activate`)
- **Docker Desktop** (Linux containers / WSL 2 on Windows, >= 4 GB RAM recommended for Keycloak + PostgreSQL)

---

## Quick Start: Isolated Local HTTPS Demo (Windows PowerShell)

The isolated HTTPS demo stack (`secureflow-demo`) runs all services behind `127.0.0.1:8443` with zero backend host ports, `NODE_ENV=production`, least-privilege `secureflow_app` DB access, and ephemeral CSPRNG synthetic credentials—without touching the local dev stack (`compose.yaml`).

### 1. Clone and Install

```powershell
git clone https://github.com/edrees078/secureflow-mcp-appsec-platform.git
Set-Location secureflow-mcp-appsec-platform
pnpm install --frozen-lockfile
```

### 2. Start the Isolated HTTPS Demo Stack

```powershell
pnpm run demo:up
```

### 3. Verify Health & Access the Application

```powershell
pnpm run demo:health
Get-Content .\infra\demo\.runtime\demo-access.json
Start-Process "https://app.secureflow.localhost:8443"
```

- Modern Chromium, Edge, and Firefox browsers resolve `*.secureflow.localhost` to `127.0.0.1` natively without editing `hosts`.
- Sign in with the ephemeral synthetic credentials printed in `infra/demo/.runtime/demo-access.json` (`analyst@secureflow.example`, `dev@secureflow.example`, or `admin@secureflow.example`).
- **Demo Origins:**
  - Web & BFF API: `https://app.secureflow.localhost:8443`
  - Keycloak OIDC Issuer: `https://auth.secureflow.localhost:8443/realms/secureflow`
  - MCP Resource Server: `https://mcp.secureflow.localhost:8443/mcp`

### 4. Optional: Trust & Remove the Local Demo Root CA (User-Run Only)

`demo:up` never modifies system certificate stores automatically. To eliminate browser warnings while the demo is running:

```powershell
# Import Name-Constrained local Demo CA into CurrentUser store and record thumbprint
$demoCa = Import-Certificate `
  -FilePath ".\infra\demo\.runtime\tls\ca\ca.crt" `
  -CertStoreLocation "Cert:\CurrentUser\Root"
$demoCaThumbprint = $demoCa.Thumbprint
Write-Host "Imported Demo CA Thumbprint: $demoCaThumbprint"
```

After stopping the demo, remove the certificate by its **exact thumbprint** (never use wildcards):

```powershell
Remove-Item -LiteralPath "Cert:\CurrentUser\Root\$demoCaThumbprint" -Confirm:$false
Test-Path -LiteralPath "Cert:\CurrentUser\Root\$demoCaThumbprint"  # Must return False
```

### 5. Stop & Scrub the Demo Stack

```powershell
pnpm run demo:down
```

Stops all `secureflow-demo` containers cleanly, removes only `secureflow-demo` volumes/networks, and deletes gitignored `infra/demo/.runtime/`.

---

## Local Development Setup

For iterative development with hot reload against the local PostgreSQL 17 (`127.0.0.1:5433`) and Keycloak 26.8.2 (`127.0.0.1:8080`) stack:

```powershell
# 1. Create local .env from template (gitignored; never commit .env)
Copy-Item .env.example .env

# 2. Start PostgreSQL 17 and Keycloak 26.8.2
pnpm run db:up
pnpm run db:status

# 3. Apply Prisma 7 migrations and generate client
pnpm --filter @secureflow/domain exec prisma migrate deploy
pnpm run build

# 4. Run services in separate terminals
pnpm run dev:api   # http://127.0.0.1:3000
pnpm run dev:mcp   # http://127.0.0.1:3001/mcp
pnpm run dev:web   # http://127.0.0.1:5173
```

> [!WARNING]
> **Preserve Dev Volumes:** Use `pnpm run db:down` (`docker compose down`) to stop the dev stack. Never run `docker compose down -v`, which permanently deletes the `postgres_data` named volume.

---

## Testing & DevSecOps Verification

Protected `main` enforces three mandatory GitHub Actions checks ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) covering **923 normalized automated checks** plus live integration, container scanning, backup/restore, and passive DAST gates:

| Command | Purpose |
|---|---|
| `pnpm run build && pnpm run typecheck && pnpm run lint` | Prisma 7 client generation, strict TypeScript build, ESLint + boundary rules |
| `pnpm test` | Architectural boundary, domain unit, API, web, MCP, and Trivy/VEX policy tests |
| `pnpm run security:audit:deps` | Fail-closed full production + dev dependency audit |
| `pnpm run security:gitleaks:dir` / `pnpm run security:scan-secrets` | Local workspace secret and credential scans |
| `pnpm run demo:verify` | End-to-end isolated HTTPS demo verification (Chromium auth, MCP OAuth 2.1, DB privilege denials) |
| `pnpm run security:scan:containers` | Digest-pinned Trivy `0.69.3` scan across all 7 deployable images with fail-closed VEX policy |
| `pnpm run demo:verify:backup` | Disposable PostgreSQL logical backup/restore round-trip + negative safety checks |
| `pnpm run security:zap:baseline` | Isolated OWASP ZAP `2.17.1` passive baseline with fail-closed acceptance policy |

Additional continuous repository controls: CodeQL default setup with active merge-protection ruleset, Dependabot alerts, GitHub Secret Scanning, and GitGuardian.

---

## Documentation & Runbooks

| Document | Description |
|---|---|
| [docs/security-design.md](docs/security-design.md) | Security architecture, trust boundaries, container/VEX disclosure, and residual risks |
| [SECURITY.md](SECURITY.md) | Supported versions, safe testing rules, and private vulnerability disclosure policy |
| [docs/guides/https-demo-runbook.md](docs/guides/https-demo-runbook.md) | Isolated HTTPS demo startup, certificate trust, backup/restore, and troubleshooting |
| [docs/guides/mcp-local-client-runbook.md](docs/guides/mcp-local-client-runbook.md) | MCP OAuth 2.1 flow, read-only tool schemas, CLI client harness, and log inspection |
| [docs/guides/local-database-setup.md](docs/guides/local-database-setup.md) | Local PostgreSQL 17 Docker setup and database operations |
| [docs/guides/authentication-architecture-and-dev-runbook.md](docs/guides/authentication-architecture-and-dev-runbook.md) | Keycloak OIDC / BFF authentication architecture and local dev runbook |
| [docs/guides/phase4-bff-authentication-and-logout.md](docs/guides/phase4-bff-authentication-and-logout.md) | BFF login, session rotation, CSRF, and logout flow specification |
| [docs/security/zap-baseline-assessment-7b3a.md](docs/security/zap-baseline-assessment-7b3a.md) | Isolated OWASP ZAP passive baseline triage and policy enforcement |
| [docs/01-product-requirements.md](docs/01-product-requirements.md) | Product requirements and functional scope |
| [docs/02-architecture.md](docs/02-architecture.md) | System architecture and Architecture Decision Register (D1–D10) |
| [docs/03-data-model.md](docs/03-data-model.md) | PostgreSQL relational schema, constraints, and audit model |
| [docs/04-authorization-matrix.md](docs/04-authorization-matrix.md) | Role/action matrix and negative authorization test cases |
| [docs/05-threat-model.md](docs/05-threat-model.md) | STRIDE threat analysis and OWASP ASVS v5.0.0 mapping |

---

## Limitations & Maintenance Obligations

- **Local Demo vs. Internet-Facing Production:** Public cloud deployment (`P8-10`) is deferred per Decision D6. Moving to internet-facing production requires distributed rate limiting (e.g., Redis), managed TLS/PKI, managed PostgreSQL PITR, an external append-only SIEM, and a dedicated KMS/Vault (detailed in [docs/security-design.md §12](docs/security-design.md#12-residual-risks--production-deployment-limitations)).
- **Container Vulnerability & VEX Revalidation:** The 7 deployable demo images currently pass with `0` effective blocking `CRITICAL`/`HIGH` findings (`131` raw occurrences reduced from `551`, with `31` evidence-backed `not_affected` VEX entries and `63 MEDIUM` / `36 LOW` / `1 UNKNOWN` remaining). All 31 VEX entries expire on **`2027-03-28T00:00:00Z`** and must be revalidated prior to expiry or upon any base-image, digest, package, `/usr/local/bin/gosu`, or Java trust-store change.
- **Tracked Follow-Ups:** Monitor Alpine upstream for `CVE-2026-155441` (`krb5-libs` in `secureflow-postgres:demo`), and remove the scoped `pnpm.overrides` for `@modelcontextprotocol/node@2.1.2>hono` and `prisma@7.10.1>mysql2` once upstream releases resolve those transitive versions natively.

---

## License

SecureFlow is licensed under the **MIT License** — see [LICENSE](LICENSE).

Third-party open-source packages and container base images included or referenced by this project remain subject to their respective licenses and copyright notices.
