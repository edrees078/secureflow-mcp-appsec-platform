# SecureFlow — Authentication Architecture, Local Startup Root-Cause Analysis, and Operations Guide

> **Document Scope:** Phase 5B Baseline (`HEAD 809dd14f7656535822db3c0c47788a5ea9d5be28` plus local Phase 5B & callback/bfcache fixes)
> **Status:** Authoritative local technical reference & development runbook (uncommitted documentation deliverable)

---

## Part A — Local Authentication Incident Root-Cause Investigation & Environment Comparison

### 1. Observed Local Symptom & Dynamic Environment Snapshot

When attempting manual browser login in Chrome against the local Vite (`http://127.0.0.1:5173`) and Express BFF (`http://127.0.0.1:3000`) servers, `GET /api/v1/auth/login?returnTo=%2F` returned:

```json
HTTP 401 UNAUTHORIZED
{ "error": { "code": "UNAUTHORIZED", "message": "Authentication required to access this resource" } }
```

Dynamic host inspection (`Get-NetTCPConnection`, `Get-CimInstance Win32_Process`, `docker compose ps`) recorded:

- `127.0.0.1:8080`: Listening (`secureflow-keycloak`, `quay.io/keycloak/keycloak:26.8.2`, healthy; OIDC discovery HTTP `200`).
- `127.0.0.1:5433`: Listening (`secureflow-postgres`, `postgres:17-alpine`, healthy).
- Root `.env` exists and defines `DATABASE_URL`, `TEST_DATABASE_URL`, `NODE_ENV`, `KEYCLOAK_*`, and `OIDC_*`, **but omits `AUTH_ENABLED` and `OIDC_ALLOW_INSECURE_HTTP`**.
- `apps/api/.env`, `apps/web/.env`, and `packages/domain/.env`: **MISSING**.

### 2. Exact Source-Code Failure Trace (Why `GET /api/v1/auth/login` Returned `401`)

1. **Environment defaults when `.env` is missing or `AUTH_ENABLED` is omitted:**
   In [apps/api/src/config/env.ts](../../apps/api/src/config/env.ts#L8-L37):
   - Line 9 calls `dotenv.config()` with no explicit path, reading only `${process.cwd()}/.env`.
   - Line 37 defines `AUTH_ENABLED: z.enum(['true', 'false']).default('false')`, transformed on line 167 to `AUTH_ENABLED: data.AUTH_ENABLED === 'true'`.
   - Lines 11–12 & 168–171 fall back `DATABASE_URL` to `DEV_DEFAULT_DATABASE_URL`.
2. **Server bootstrap skips `loadAuthConfig`:**
   In [apps/api/src/server.ts](../../apps/api/src/server.ts#L12-L13):
   ```ts
   const authConfig = env.AUTH_ENABLED ? loadAuthConfig(process.env) : undefined;
   const app = createApp(domainServices, authConfig ? { authConfig } : undefined);
   ```
   When `env.AUTH_ENABLED` is `false`, `authConfig` is `undefined`.
3. **Express mounts fail-closed guard instead of `/api/v1/auth`:**
   In [apps/api/src/app.ts](../../apps/api/src/app.ts#L69-L107):
   ```ts
   const authService = services?.authService;
   const authEnabled = authConfig?.authEnabled === true && Boolean(authService);
   if (authEnabled && services && authService && authConfig) {
     // mounts createAuthRouter at /api/v1/auth and createApiRouter behind sessionAuth + csrf
   } else if (services) {
     app.use('/api/v1', requireAuth, createApiRouter(services));
   } else {
     app.use('/api/v1', requireAuth, ...);
   }
   ```
   Because `authEnabled` is `false`, `createAuthRouter` is **never mounted**. Any request to `/api/v1/auth/login` matches `app.use('/api/v1', requireAuth, ...)`.
4. **Fail-closed middleware returns HTTP `401`:**
   In [apps/api/src/middleware/auth.ts](../../apps/api/src/middleware/auth.ts#L16-L22), `requireAuth` forwards `new UnauthorizedError('Authentication required to access this resource')`, which [apps/api/src/middleware/error-handler.ts](../../apps/api/src/middleware/error-handler.ts) serializes as HTTP `401 UNAUTHORIZED`.

> **Architectural Verdict:** This `401` is intentional **fail-closed defense-in-depth** — operational `/api/v1/*` routes refuse unauthenticated access whenever BFF auth is not explicitly enabled and validated. The defect is strictly in local startup configuration, working-directory `.env` resolution, and missing bind error handling in `server.ts`.

### 3. Startup Method Comparison (A vs. B vs. C)

| Startup Method | Effective `cwd` | `.env` Loaded? | `AUTH_ENABLED` | `OIDC_ALLOW_INSECURE_HTTP` | Target DB | Outcome & Root Cause |
| --- | --- | --- | --- | --- | --- | --- |
| **A.** `pnpm --filter @secureflow/api run dev` (or `pnpm run dev:api`) | `apps/api/` | **No** (`apps/api/.env` missing; `dotenv.config()` checks `cwd` only) | `false` (default) | `undefined` (not triggered) | `DEV_DEFAULT_DATABASE_URL` (`secureflow_dev`) | **Starts unauthenticated on `:3000`**; `hasPartialOidcConfig` is `false`; all `/api/v1/*` including `/api/v1/auth/login` return **`401 UNAUTHORIZED`**. |
| **B1.** `node --env-file=.env --import=tsx apps/api/src/server.ts` (from root, using current `.env` as-is) | Repo root | Yes (root `.env`) | `false` (omitted in `.env`) | `false` (omitted in `.env`) | `secureflow_dev` | **Crashes immediately on boot** (`env.ts:191`) because `OIDC_ISSUER_URL` triggers `hasPartialOidcConfig` (`env.ts:120-163`), and `loadAuthConfig` (`auth.ts:322-325`) rejects `http://127.0.0.1:8080/...` without `OIDC_ALLOW_INSECURE_HTTP=true`. |
| **B2.** Same as B1, plus `AUTH_ENABLED=true`, `OIDC_ALLOW_INSECURE_HTTP=true`, `CORS_ORIGIN`, etc., **when `:3000` is already bound** | Repo root | Yes | `true` | `true` | `secureflow_dev` | **`server.ts:15` lacks `server.on('error', ...)`** -> unhandled `EADDRINUSE` exit before `"SecureFlow API server listening"`; stale Method A listener stays on `:3000` serving `401`. |
| **B3.** Same as B2 after freeing port `:3000` | Repo root | Yes | `true` | `true` | `secureflow_dev` | **Starts authenticated BFF** (`createAuthRouter` mounted; `/api/v1/auth/login` -> `302` to Keycloak). |
| **C.** `pnpm run test:web:browser` / `pnpm run test:web:browser:phase5b` | Repo root | Yes (`dotenv.config({ path: REPO_ROOT/.env })`) | Explicitly injected `'true'` | Explicitly injected `'true'` | `TEST_DATABASE_URL` (`secureflow_test`) | **Always succeeds**; attaches `srv.once('error', reject)` (`phase5b-browser-workflows.mts:510`), binds API + Vite programmatically inside one process. |

### 4. Proposed Developer-Experience Improvements (Proposal Only — Not Applied)

These three optional changes are **not applied** without approval:

1. **Monorepo Root `.env` Fallback in `apps/api/src/config/env.ts`:**
   - **Proposal:** Check whether `.env` exists in `process.cwd()`; if absent and root `.env` (`path.resolve(__dirname, '../../../.env')`) exists, load root `.env` (`dotenv.config({ path: rootEnvPath })`). Shell environment variables always retain precedence.
   - **Security Impact:** Zero weakening — all `Zod` and `loadAuthConfig` validations, production `HTTPS`/`localhost`/placeholder rejections, and fail-closed `requireAuth` behavior remain unchanged.
2. **Explicit Port-Bind Error Handler in `apps/api/src/server.ts`:**
   - **Proposal:** Attach `server.on('error', (err) => { logger.fatal({ err, port: env.PORT }, 'SecureFlow API failed to bind port'); process.exit(1); })` alongside `SIGINT`/`SIGTERM`.
   - **Security Impact:** Neutral/positive — surfaces `EADDRINUSE` cleanly instead of leaving developers thinking a healthy server replaced a stale listener.
3. **Explicit Dev Auth Flags in `.env.example` / Root `.env` and `dev:api:auth` Script in `package.json`:**
   - **Proposal:** Document `OIDC_ALLOW_INSECURE_HTTP=true` in `.env.example` (with warning that `NODE_ENV=production` rejects `true`) and provide an explicit root `dev:api:auth` script using `--env-file=.env` + `AUTH_ENABLED=true` + `OIDC_ALLOW_INSECURE_HTTP=true` + port preflight.
   - **Security Impact:** Safe because `env.ts:81-87` and `auth.ts:292-296` unconditionally reject `OIDC_ALLOW_INSECURE_HTTP=true` whenever `NODE_ENV=production`.

---

## Part B — Reliable Standalone Windows PowerShell Runbook (Development DB Only)

> **Isolation Guarantees:** Targets strictly `secureflow_dev` (`127.0.0.1:5433`). **Never** modifies or runs destructive commands against `secureflow_test`. Keeps `CORS_ORIGIN=http://127.0.0.1:5173`, `OIDC_REDIRECT_URI=http://127.0.0.1:3000/api/v1/auth/callback`, and `OIDC_POST_LOGOUT_REDIRECT_URI=http://127.0.0.1:5173/login` aligned on **`127.0.0.1`**.

### Step 1: Verify Docker Infrastructure (PostgreSQL & Keycloak)

```powershell
Set-Location D:\GitProjects\secureflow-mcp-appsec-platform
docker compose ps
# If stopped: pnpm run db:up
```

Verify Keycloak OIDC discovery returns HTTP `200`:

```powershell
curl.exe -s -o NUL -w "keycloak_discovery=%{http_code}`n" http://127.0.0.1:8080/realms/secureflow/.well-known/openid-configuration
```

### Step 2: Inspect & Clear Stale Listeners on Ports `3000` and `5173`

```powershell
Get-NetTCPConnection -LocalPort 3000,5173 -State Listen -ErrorAction SilentlyContinue |
  Select-Object LocalAddress,LocalPort,OwningProcess | Format-Table -AutoSize
```

If any stale `node.exe` / `tsx` / `vite` listener owns `3000` or `5173`, inspect its command line first (`Get-CimInstance Win32_Process -Filter "ProcessId=<PID>" | Select-Object ProcessId,CommandLine`) and terminate only that SecureFlow dev process (`Stop-Process -Id <PID> -Force`) — **never** stop PID `12332` / Docker Desktop (`8080`, `5433`).

### Step 3: Start Express BFF API in Authenticated Mode (Terminal 1)

```powershell
Set-Location D:\GitProjects\secureflow-mcp-appsec-platform
$env:NODE_ENV = 'development'
$env:AUTH_ENABLED = 'true'
$env:OIDC_ALLOW_INSECURE_HTTP = 'true'
$env:CORS_ORIGIN = 'http://127.0.0.1:5173'
$env:OIDC_REDIRECT_URI = 'http://127.0.0.1:3000/api/v1/auth/callback'
$env:OIDC_POST_LOGOUT_REDIRECT_URI = 'http://127.0.0.1:5173/login'
node --env-file=.env --import=tsx apps/api/src/server.ts
```

Confirm `"SecureFlow API server listening"` with `"port": 3000`, `"corsOrigin": "http://127.0.0.1:5173"`, and no fatal errors.

### Step 4: Start Vite React Dev Server (Terminal 2)

```powershell
Set-Location D:\GitProjects\secureflow-mcp-appsec-platform
pnpm run dev:web
```

Confirm Vite binds strictly to `http://127.0.0.1:5173` (`strictPort: true` in `apps/web/vite.config.ts`).

### Step 5: Smoke-Test `/health/ready` and `/api/v1/auth/login` Before Opening Chrome

```powershell
curl.exe -s -o NUL -w "api_ready=%{http_code}`n" http://127.0.0.1:3000/health/ready
curl.exe -s -o NUL -w "vite_proxy_ready=%{http_code}`n" http://127.0.0.1:5173/health/ready
curl.exe -s -D - -o NUL http://127.0.0.1:5173/api/v1/auth/login?returnTo=%2F | Select-String "^(HTTP/|Location:|Set-Cookie:)"
```

Expected: `200`, `200`, then **`HTTP/1.1 302 Found`** with `Location: http://127.0.0.1:8080/realms/secureflow/protocol/openid-connect/auth?...` and `Set-Cookie: sf_oidc_txn=...; Max-Age=...; Path=/; HttpOnly; SameSite=Lax`.

### Step 6: Manual Chrome Usage

Open **`http://127.0.0.1:5173/login`** (not `localhost`, so DevTools cookie host and origin match `127.0.0.1` consistently).

### Step 7: Clean Shutdown

- Press `Ctrl+C` in Terminal 2 (Vite) and Terminal 1 (BFF API triggers graceful `SIGTERM`/`SIGINT` -> closes HTTP server and `domainServices` pool).
- Do **not** run `docker compose down -v` (that destroys PostgreSQL volumes). Use `pnpm run db:down` (`docker compose down`) only if stopping containers.

---

## Part C — Source-Code-Grounded Authentication Architecture & Workflow Guide

### 1. High-Level Architecture & Trust Boundaries

SecureFlow implements the **Backend-for-Frontend (BFF) Confidential Client** pattern:

```text
+-----------------------+     Same-Origin (:5173)     +--------------------------+
| React SPA (apps/web)  | --------------------------> | Vite Dev Proxy (:5173)   |
| - Zero OAuth tokens   |  /api/* , /health/*         | - /api, /health -> :3000 |
| - In-memory CSRF only |  credentials: 'same-origin' | - changeOrigin: false    |
+-----------------------+                             +--------------------------+
           ^                                                       |
           | Browser Top-Level Navigation                          v
           | (:5173/login <-> :8080 <-> :3000/callback) +--------------------------+
           +------------------------------------------> | Express BFF (apps/api)   |
                                                        | - Confidential OIDC RP   |
+-----------------------+    Server-to-Server Back-Ch.  | - SHA-256 Cookie Lookup  |
| Keycloak 26.8.2 (:8080)| <--------------------------> | - CSRF + Origin + Fetch  |
| - Realm: secureflow   |  Discovery / JWKS / Token     | - Rebuilds ActorContext  |
| - PKCE S256 + secret  |                               +--------------------------+
+-----------------------+                                          |
                                                                   v
                                                        +--------------------------+
                                                        | PostgreSQL 17 (:5433)    |
                                                        | - oidc_transactions      |
                                                        | - user_sessions          |
                                                        | - users, project_members |
                                                        | - audit_events           |
                                                        +--------------------------+
```

**Why BFF instead of browser SPA OAuth?**
- **No tokens in browser JavaScript:** `access_token`, `refresh_token`, and `id_token` never enter `localStorage`, `sessionStorage`, `window`, or readable cookies (`AuthContext.tsx` lines 69–72). XSS cannot exfiltrate OAuth tokens.
- **Confidential OIDC client:** `OIDC_CLIENT_SECRET` stays solely inside `apps/api` (`OpenIdConnectClient` -> `ClientSecretBasic` / `ClientSecretPost`). Keycloak requires confidential client authentication plus PKCE S256 (`infra/keycloak/secureflow-realm.json` lines 19–28).
- **Same-origin cookie security:** `apps/web/vite.config.ts` proxies `/api` and `/health` (`changeOrigin: false`) to `127.0.0.1:3000`, so the SPA issues fetch requests exclusively to `http://127.0.0.1:5173/api/...` with `credentials: 'same-origin'` (`apps/web/src/api/client.ts` L194).

---

### 2. End-to-End OIDC Authentication & Session Flow (Mermaid Sequence Diagram)

```mermaid
sequenceDiagram
    autonumber
    participant Browser as Browser / React SPA (:5173)
    participant Vite as Vite Proxy (:5173)
    participant BFF as Express BFF (:3000)
    participant DB as PostgreSQL (:5433)
    participant KC as Keycloak 26.8.2 (:8080)

    Note over Browser,BFF: Step 1-2: Unauthenticated Visit & Session Probe
    Browser->>Vite: GET /workspace (loads SPA)
    Browser->>Vite: GET /api/v1/auth/me (credentials: same-origin)
    Vite->>BFF: Proxy GET /api/v1/auth/me
    BFF-->>Browser: 401 Unauthorized (no valid sf_session)
    Browser->>Browser: ProtectedRoute redirects to /login?returnTo=%2Fworkspace

    Note over Browser,KC: Step 3-8: Top-Level Login Initiation (PKCE S256)
    Browser->>Vite: Click Sign-In -> GET /api/v1/auth/login?returnTo=%2Fworkspace
    Vite->>BFF: Proxy GET /api/v1/auth/login
    BFF->>DB: createOidcTransaction() -> INSERT oidc_transactions (SHA-256 txn & state hashes, nonce, code_verifier)
    BFF->>KC: (if uncached) OIDC Discovery + JWKS check
    BFF-->>Browser: 302 Location: http://127.0.0.1:8080/.../auth?code_challenge=...&state=...&nonce=... + Set-Cookie: sf_oidc_txn (HttpOnly, SameSite=Lax)

    Note over Browser,KC: Step 9-10: User Authentication at Keycloak
    Browser->>KC: Top-level GET /realms/secureflow/protocol/openid-connect/auth
    KC-->>Browser: Render login page -> User submits credentials
    KC-->>Browser: 302 Location: http://127.0.0.1:3000/api/v1/auth/callback?code=...&state=...

    Note over Browser,DB: Step 11-16: Single-Use Callback, Back-Channel Exchange & Session Establishment
    Browser->>BFF: GET http://127.0.0.1:3000/api/v1/auth/callback?code=...&state=... (Cookie: sf_oidc_txn)
    BFF->>DB: consumeAtomically(sha256(rawTxnToken)) [UPDATE ... WHERE consumed_at IS NULL AND expires_at > NOW() RETURNING *]
    BFF->>BFF: Constant-time check sha256(state) == consumed.stateHash
    BFF->>KC: Back-channel POST /token (code + code_verifier + client_secret + expectedNonce + expectedState)
    KC-->>BFF: ID Token (RS256 verified against JWKS: iss, aud, exp, sub, nonce, email, email_verified, sid)
    BFF->>DB: Transaction: advisory locks -> FOR UPDATE users -> conflict/active check -> JIT DEVELOPER (0 memberships) -> revoke >5 oldest -> INSERT user_sessions (sha256(token), csrf_token) -> APPEND audit auth.login_succeeded
    BFF-->>Browser: 302 Location: http://127.0.0.1:5173/workspace + Set-Cookie: sf_session (HttpOnly, SameSite=Lax) + Clear sf_oidc_txn

    Note over Browser,BFF: Step 17-20: SPA Hydration & Protected Mutation
    Browser->>Vite: GET /api/v1/auth/me (Cookie: sf_session)
    Vite->>BFF: Proxy GET /api/v1/auth/me -> resolveSessionActor() -> rebuild ActorContext
    BFF-->>Browser: 200 { actor, sessionId, csrfToken } (CSRF held strictly in React/client memory)
    Browser->>Vite: POST /api/v1/findings/:id/triage (Cookie: sf_session + Header: X-CSRF-Token)
    Vite->>BFF: sessionAuth -> csrfMiddleware -> Domain Transaction (Locks + OCC + Audit) -> 200 OK
```

---

### 3. Detailed Lifecycle Walkthrough (Steps 1–20)

1. **Initial Route Visit (`ProtectedRoute.tsx`):** User visits `http://127.0.0.1:5173/workspace`. `AuthProvider` initializes `status='loading'` and calls `apiClient.getMe({ suppressAuthErrorEvents: true })` ([AuthContext.tsx](../../apps/web/src/auth/AuthContext.tsx#L236-L260)).
2. **Unauthenticated Fail-Closed (`auth.ts` -> `ProtectedRoute.tsx`):** BFF returns HTTP `401` when no valid session cookie is present. `AuthProvider` clears in-memory state and sets `status='unauthenticated'`. `ProtectedRoute` redirects to `/login?returnTo=%2Fworkspace` using `sanitizeReturnToPath()` ([navigation.ts](../../apps/web/src/auth/navigation.ts)) to reject open redirects (`//`, `\`, schemes).
3. **Initiating Sign-In (`LoginPage.tsx`):** User clicks **Sign in with Keycloak SSO**, triggering `window.location.assign('/api/v1/auth/login?returnTo=...')` — a full top-level navigation.
4. **Return Path Validation (`routes/v1/auth.ts` L161-166):** BFF accepts relative `returnTo` only if it starts with `/`, does not start with `//`, and does not contain `\`, defaulting otherwise to `'/'`.
5. **Transaction Creation (`AuthService.createOidcTransaction` L367-408):** Generates four 256-bit CSPRNG `base64url` values (`rawTxnToken`, `state`, `nonce`, `codeVerifier`), computes SHA-256 PKCE `S256` challenge, hashes `rawTxnToken` and `state` with SHA-256, and inserts into `oidc_transactions` (`ttlSeconds` default `300`, configurable `30`–`900`). Raw `txnToken` and `state` are **never** stored plaintext in PostgreSQL.
6. **Discovery Verification (`OpenIdConnectClient.performDiscovery` L252-316):** Uses `openid-client` v6 with `enableNonRepudiationChecks`, validates `authorization_endpoint`, `token_endpoint`, `jwks_uri`, and confirms `S256` PKCE support if advertised.
7. **Authorization Redirect (`routes/v1/auth.ts` L168-171):** Sets `Cache-Control: no-store`, sets `sf_oidc_txn=<rawTxnToken>; Max-Age=...; Path=/; HttpOnly; SameSite=Lax` (or `__Host-sf_oidc_txn` with `Secure` in production), and responds `302` to Keycloak's `authorization_endpoint`.
8. **User Authenticates at Keycloak (`:8080`):** Browser authenticates at Keycloak `secureflow` realm (`standardFlowEnabled: true`, `publicClient: false`, `directAccessGrantsEnabled: false`).
9. **Authorization Code Redirect to BFF Callback:** Keycloak redirects browser (`302`) to `OIDC_REDIRECT_URI` (`http://127.0.0.1:3000/api/v1/auth/callback?code=...&state=...`). Because `sf_oidc_txn` has `SameSite=Lax` and `Path=/`, a top-level cross-site GET redirect attaches it cleanly.
10. **Callback Cookie Extraction (`routes/v1/auth.ts` L180-184):** `readOidcTxnCookie` rejects missing, duplicate, or malformed cookies via strict parser (`cookies.ts`), clears `sf_oidc_txn`, and throws `UnauthorizedError` (`401`).
11. **Single-Use Atomic Consumption (`PrismaOidcTransactionRepository.consumeAtomically` L101-129):** Executes atomic SQL:
    ```sql
    UPDATE "oidc_transactions"
    SET "consumed_at" = $now
    WHERE "txn_token_hash" = $txnTokenHash
      AND "consumed_at" IS NULL
      AND "expires_at" > $now
    RETURNING ...
    ```
    PostgreSQL row locking guarantees at most one concurrent request consumes the transaction; any replay, expired row, or race returns `null` -> `auth.login_failed` (`MISSING_OR_EXPIRED_OIDC_TRANSACTION`) + HTTP `401`.
12. **Constant-Time `state` Verification (`AuthService.consumeOidcTransaction` L450-461):** Hashes callback `state` (parsed from URL or validated by `openid-client`) and checks `sha256(state)` against `consumed.stateHash` using `timingSafeEqual` + byte-length check. Mismatch logs `auth.login_failed` (`OIDC_STATE_MISMATCH`) + HTTP `401`.
13. **Back-Channel Code Exchange & ID Token Verification (`OpenIdConnectClient.exchangeAuthorizationCode` L418-516):** Validates callback origin+path matches allowlisted `OIDC_REDIRECT_URI`, calls `client.authorizationCodeGrant(...)` with `expectedState`, `expectedNonce`, `pkceCodeVerifier`, `idTokenExpected: true` using configured `ClientSecretBasic` / `ClientSecretPost`. Verifies RS256 signature via JWKS, `iss`, `aud`/`azp`, `exp`/`nbf`, `nonce`, and requires non-empty `sub`, `iss`, and `email` + `emailVerified` + optional `sid`.
14. **Identity Resolution, Conflict Prevention & Least-Privilege JIT (`AuthService.establishAuthenticatedSession` L486-696):**
    - Rejects unverified emails (`emailVerified !== true` -> `EMAIL_NOT_VERIFIED` audit + `403`).
    - Acquires canonical transaction-scoped PostgreSQL advisory locks (`email` -> `sub`) and `SELECT ... FOR UPDATE` on `users`.
    - Never auto-links conflicting subjects (`EMAIL_SUB_CONFLICT` -> `403`).
    - Rejects deactivated users (`isActive === false` -> `USER_DEACTIVATED` audit + `403`).
    - Unknown verified user is JIT-provisioned strictly with `globalRole = 'DEVELOPER'` and `0` `project_members` rows — **all Keycloak `realmRoles` claims are ignored** (`auth.user_jit_provisioned` audit records `ignoredIdpRoleClaimsCount`).
15. **Bounded Session Creation & Concurrent Eviction (`AuthService` L629-679, `PrismaSessionRepository.create` L57-72):**
    - If active sessions `>= 5` (`MAX_ACTIVE_SESSIONS_PER_USER`), revokes oldest sessions (`MAX_CONCURRENT_SESSIONS_EXCEEDED`).
    - Generates 256-bit CSPRNG `rawSessionToken` (stores SHA-256 `sessionTokenHash` in `user_sessions`), plus 256-bit CSPRNG `csrfToken` (`randomBytes(32).toString('base64url')`).
    - Sets `idleExpiresAt` (default `1800s`) and `expiresAt` (default `28800s`), stores `oidcSid`, `ipAddress`, `userAgent`, and appends atomic `auth.login_succeeded` inside the same transaction.
16. **Browser Session Cookie & Safe SPA Redirect (`routes/v1/auth.ts` L211-228):** Clears `sf_oidc_txn`, sets `sf_session=<rawSessionToken>; Max-Age=...; Path=/; HttpOnly; SameSite=Lax`, and redirects (`resolveBrowserPostLoginRedirect`) from `127.0.0.1:3000` back to matching allowed origin `http://127.0.0.1:5173/workspace`.
17. **SPA Rehydration (`GET /api/v1/auth/me`):** Vite proxies `/api/v1/auth/me` with `sf_session` to BFF `:3000`. `createSessionAuthMiddleware` resolves the session in PostgreSQL, constructs `req.actor`, `req.sessionId`, and `req.sessionCsrfToken`. `/me` returns `{ data: { actor, sessionId, csrfToken } }`.
18. **In-Memory CSRF Storage (`client.ts` L169, `334-342`):** `apiClient.setCsrfToken(csrfToken)` holds the token strictly inside JavaScript closure memory (`inMemoryCsrfToken`). Never written to storage or cookies.
19. **Authoritative Request Execution:** Every API request resolves the live PostgreSQL user + role + memberships per request (`resolveSessionActor`) and validates domain policies inside database transactions.
20. **Logout:** `POST /api/v1/auth/logout` validates `sf_session` + CSRF middleware, builds Keycloak `end_session_endpoint`, revokes DB session (`USER_LOGOUT`) + audits `auth.logout`, clears cookies, and SPA navigates browser to Keycloak logout URL.

---

### 4. Cookies, Database Schema, and Hostname Consistency

#### Cookies Matrix (`apps/api/src/auth/cookies.ts`)

| Cookie Purpose | Development Cookie | Production Cookie | Flags Enforced | Contents | Lifetime |
| --- | --- | --- | --- | --- | --- |
| **OIDC Transaction** | `sf_oidc_txn` | `__Host-sf_oidc_txn` | `HttpOnly; SameSite=Lax; Path=/` (+ `Secure` in prod; no `Domain`) | 256-bit CSPRNG opaque token (only SHA-256 hash stored in `oidc_transactions.txn_token_hash`) | `OIDC_TXN_TTL_SECONDS` (default `300s`, single-use cleared on `/callback`) |
| **User Session** | `sf_session` | `__Host-sf_session` | `HttpOnly; SameSite=Lax; Path=/` (+ `Secure` in prod; no `Domain`) | 256-bit CSPRNG opaque token (only SHA-256 hash stored in `user_sessions.session_token_hash`) | `SESSION_ABSOLUTE_TIMEOUT_SECONDS` (default `28800s` = 8h; idle `1800s` = 30m) |

- **Strict Extraction (`extractNamedCookie`):** Rejects duplicate cookies with the same name (`status: 'duplicate'`), header control characters, header size `> 16 KiB`, pair count `> 100`, or value `> 4096`, and **never** falls back from `__Host-sf_*` to `sf_*`.

#### Database Tables (`packages/domain/prisma/schema.prisma`)

- **`user_sessions` (`UserSession`):** `id` (UUID), `user_id` (FK -> `users.id`), `session_token_hash` (unique SHA-256), `csrf_token`, `oidc_sid`, `ip_address`, `user_agent`, `created_at`, `last_active_at`, `idle_expires_at`, `expires_at`, `revoked_at`, `revoke_reason`.
- **`oidc_transactions` (`OidcTransaction`):** `id` (UUID), `txn_token_hash` (unique SHA-256), `state_hash` (unique SHA-256), `nonce`, `code_verifier`, `return_to`, `created_at`, `expires_at`, `consumed_at`.
- **Additional Integrity Indexes:** Case-insensitive unique email index (`20261111202000_add_users_email_lower_unique_index`) prevents mixed-case duplicate identities.

#### Hostname Consistency (`127.0.0.1` vs `localhost`)

- Browsers treat `127.0.0.1` and `localhost` as **different cookie hosts and web origins**.
- If a user visits `http://localhost:5173` while `OIDC_REDIRECT_URI` is `http://127.0.0.1:3000/api/v1/auth/callback`, `sf_oidc_txn` is set for `localhost` (via Vite proxy), Keycloak sends the callback to `127.0.0.1:3000`, `127.0.0.1` lacks the `localhost` `sf_oidc_txn` cookie, and `/callback` fails with `HTTP 401: OIDC transaction cookie missing or invalid`. Similarly, post-login session cookie set on `127.0.0.1:3000` is shared with `127.0.0.1:5173`, **not** `localhost:5173` (port is ignored for cookie matching on a host, hostname must match!).
- In development only, `resolveBrowserPostLoginRedirect()` (`routes/v1/auth.ts` L20-61) maps callback redirects on loopback (`127.0.0.1:3000` -> `127.0.0.1:5173`) back to the matching allowed origin with the exact same hostname.

---

### 5. Authentication vs. Authoritative Authorization, F-13, SoD, and BOLA

1. **Middleware Chain Order (`apps/api/src/app.ts`):**
   `requestIdMiddleware` -> `createSecurityMiddleware` (Helmet + CORS) -> `httpLoggerMiddleware` (sensitive headers/URLs redacted) -> `/health` -> `/api/v1/auth` -> `/api/v1` (`sessionAuth`, `csrf`, `createApiRouter`).
2. **Per-Request Authoritative Identity (`AuthService.resolveSessionActor`):**
   Every request verifies `revokedAt === null`, `expiresAt > now`, `idleExpiresAt > now`, fetches live `userRepo.findAuthoritativeUser(session.userId)` from PostgreSQL (`isActive`, `globalRole`, `project_members`), debounces sliding idle updates (`>= 60s`), and builds a fresh immutable `ActorContext`. Reactivated/demoted/deactivated/removed memberships take effect immediately (`updateUserGlobalRole` and `deactivateUser` also revoke all active sessions atomically).
3. **Key Authorization Policies (`packages/domain/src/policy/`):**
   - **Least-Privilege JIT (`auth-service.ts` L598-608):** New verified OIDC users start as `DEVELOPER` with `0` memberships regardless of Keycloak `realmRoles`.
   - **Admin Separation of Duties (`F-13`, `FindingPolicy` L44-50, L179-186, L222-228, L267-274 & `TaskPolicy`):** `ADMIN` governs projects, memberships, users, and audit logs (`/api/v1/audit-events`, `AuditPolicy`), plus exceptional `force_close` / `force_reopen`, but is **explicitly forbidden (`403 FORBIDDEN`)** from creating, triaging, assigning, submitting remediation on, verifying, or closing findings/tasks operationally.
   - **Developer Assignment Scope (`deriveFindingQueryScope` L90-97, `FindingPolicy` L140-152, L240-248):** Developers only view findings assigned to them in projects where they are members and can only `submit_remediation` on their assigned findings.
   - **Verification Separation of Duties (`OLI-7`, `FindingPolicy` L294-315):** Only a project `ANALYST` can verify findings (`READY_FOR_REVIEW` -> `VERIFIED`/`REOPENED`), and never if `remediationSubmitterId === actor.id` or missing.
   - **BOLA Existence Hiding (`HTTP 404` vs `403`):** Non-members probing `/api/v1/projects/:id`, findings, or tasks receive `HTTP 404 RESOURCE_NOT_FOUND` (`ProjectPolicy` L72-81, `FindingPolicy` L126-132, L145-151) instead of `403`, preventing cross-tenant resource ID enumeration.
   - **Transactional Locking & OCC (`FindingService.triageFinding` L525-619):** Revalidates `users` (`SHARE`), `projects` (`UPDATE`), `project_members` (`SHARE`), `findings` (`UPDATE`), checks `lockedFinding.version === parsed.expectedVersion` (throwing `409 Conflict` on mismatch), enforces `OPEN -> TRIAGED`, atomically increments `version`, and appends `FindingEvent` + `AuditEvent` in one transaction.

---

### 6. CSRF Defense-in-Depth (`createCsrfMiddleware` + `apiClient`)

Every mutating request (`POST`, `PUT`, `PATCH`, `DELETE`) under `/api/v1/*` and `POST /api/v1/auth/logout` passes through `sessionAuth` then `createCsrfMiddleware` (`apps/api/src/middleware/csrf.ts`):

1. **Method Classification:** `GET`, `HEAD` bypass CSRF checks; `OPTIONS` checks exact single `Origin` against allowlist if present.
2. **Fetch Metadata (`validateFetchMetadata` L118-131):** Rejects duplicate `Sec-Fetch-Site` headers; if present, allows **only** `'same-origin'` or `'same-site'` (cross-site requests get `403`).
3. **Origin / Referer Strict Allowlist (`validateRequestOrigin` L77-113):** Rejects duplicates, `'null'`, non-http/s schemes, or unlisted origins; if **neither** `Origin` nor `Referer` is sent, fails closed with `403`.
4. **Synchronizer Token Verification (`csrf.ts` L189-211):** Compares single `X-CSRF-Token` header (max length `256`) against `req.sessionCsrfToken` (stored in `user_sessions.csrf_token`) via `timingSafeEqual` over SHA-256 digests + exact byte-length match.

**Concrete Example — `POST /api/v1/findings/:id/triage`:**
1. React sends `credentials: 'same-origin'` (`Cookie: sf_session=...`) + `X-CSRF-Token: <inMemoryCsrfToken>` (`client.ts` L186-195).
2. Browser attaches `Origin: http://127.0.0.1:5173` and `Sec-Fetch-Site: same-origin`.
3. `sessionAuth` resolves `req.actor` and `req.sessionCsrfToken` from `user_sessions`.
4. `csrfMiddleware` passes Fetch Metadata (`same-origin`), `Origin` (`http://127.0.0.1:5173`), and constant-time `X-CSRF-Token` equality.
5. `triage` controller validates UUID param & body (`expectedVersion`) -> calls `findingService.triageFinding(req.actor, id, body)` -> transactional locks + OCC + audit -> returns `200 OK`.

---

### 7. Logout, Keycloak SSO, Back-Channel Limitation, and History/Back-Forward Consistency

1. **RP-Initiated Logout (`POST /api/v1/auth/logout`):**
   - Protected by `sessionAuthMiddleware` and `csrfMiddleware`.
   - `flowCoordinator.buildLogoutUrl` builds Keycloak `end_session_endpoint` with allowlisted `post_logout_redirect_uri` and non-secret `client_id`.
   - `authService.revokeSession` marks `user_sessions.revoked_at = NOW()`, `revoke_reason = 'USER_LOGOUT'` inside a DB transaction alongside `auth.logout` audit.
   - BFF sends `Set-Cookie` clearing both `sf_session` and `sf_oidc_txn` (`Max-Age=0`), SPA clears in-memory state (`clearInMemoryAuth`), and navigates to `endSessionUrl` so Keycloak also terminates its SSO cookie (`KEYCLOAK_SESSION`).
2. **Back-Channel Logout Limitation:**
   - Although `AuthService.revokeSessionsByOidcSid` (`auth-service.ts` L957-968) and `user_sessions.oidc_sid` exist at the domain/schema level, **no Express `/api/v1/auth/backchannel-logout` endpoint is mounted yet** (`apps/api/src/routes/v1/auth.ts` mounts only `/login`, `/callback`, `/me`, `/logout`). Signing out directly inside another Keycloak client without hitting SecureFlow's BFF leaves an existing SecureFlow `sf_session` active until idle/absolute expiry or BFF logout.
3. **Back/Forward Browser History & `bfcache` Handling:**
   - All `/api/v1/auth/*` responses set `Cache-Control: no-store` (`routes/v1/auth.ts` L153-156).
   - Browser HTML failures on `GET /callback` render a safe `renderCallbackRecoveryHtml` recovery page (`[data-testid="oidc-callback-recovery"]`, lines 87–116 & 234–265) instead of raw JSON, offering links to `/login?authError=callback_failed` or a fresh `/api/v1/auth/login` retry. (API clients with `Accept: application/json` still receive JSON `401`/`400`.)
   - `AuthProvider` (`AuthContext.tsx` L267-288) listens to `pageshow` (when `event.persisted === true`, immediately clears in-memory CSRF/user/session, shows `loading`, and calls `verifySession({ maskExistingSession: true })` against `GET /api/v1/auth/me`) and `popstate` (revalidates `GET /api/v1/auth/me`), preventing stale React auth snapshots restored from browser `bfcache` from lingering when the server session is absent or revoked.

---

### 8. Security Failure Modes Reference (All 14 Scenarios)

| # | Scenario | Rejecting Layer & Exact Check | HTTP Status | Database & Cookie Effect | Audit Event | UI Behavior |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `AUTH_ENABLED=false` or omitted in `.env` | `app.ts` L70-107 + `requireAuth` (`middleware/auth.ts:16`) | `401 Unauthorized` | No session/txn rows created; routes unmounted | None (`requireAuth`) | `AuthProvider` -> `/login` (if clicking login directly, browser sees JSON `401`) |
| 2 | `sf_oidc_txn` missing/tampered or wrong host (`localhost` vs `127.0.0.1`) | `routes/v1/auth.ts:180-184` (`readOidcTxnCookie`) | `401 Unauthorized` | Clears `sf_oidc_txn`; no session created | None at route pre-check (if DB missing -> `MISSING_OR_EXPIRED_OIDC_TRANSACTION`) | Browser gets `[data-testid="oidc-callback-recovery"]` HTML recovery page; API gets JSON `401` |
| 3 | Replayed `GET /api/v1/auth/callback` | `oidc-transaction.repository.ts:105-123` (`WHERE consumed_at IS NULL`) | `401 Unauthorized` | Row already `consumed_at != NULL` -> 0 rows updated; clears `sf_oidc_txn` | `auth.login_failed` (`MISSING_OR_EXPIRED_OIDC_TRANSACTION`, `actorId: null`) | Browser sees callback recovery page; existing valid `sf_session` (if from prior login) stays intact in DB & `/me` |
| 4 | Expired `oidc_transactions` (`> 300s`) | `oidc-transaction.repository.ts:111` (`AND expires_at > $now`) | `401 Unauthorized` | 0 rows consumed; clears `sf_oidc_txn` | `auth.login_failed` (`MISSING_OR_EXPIRED_OIDC_TRANSACTION`) | Browser sees callback recovery page (`HTTP status: 401`) |
| 5 | Forged/mismatched `state` parameter | `AuthService.consumeOidcTransaction:450-461` (`constantTimeEqualStrings`) | `401 Unauthorized` | Transaction already burned (`consumed_at` set); no session created | `auth.login_failed` (`OIDC_STATE_MISMATCH`) | Browser sees callback recovery page |
| 6 | Wrong PKCE `code_verifier` or tampered `code` | `OpenIdConnectClient.exchangeAuthorizationCode:469-477` (Keycloak `/token` rejects) | `401 Unauthorized` (`OIDC_TOKEN_EXCHANGE_FAILED`) | Transaction already burned; `completeAuthorizationCallback` records failure; no session | `auth.login_failed` | Browser sees callback recovery page |
| 7 | Forged/expired/wrong-audience/wrong-nonce ID token | `openid-client` + `classifyOidcClientError` (`oidc-client.ts:123-196`) | `401 Unauthorized` | Transaction burned; no user/session created | `auth.login_failed` | Browser sees callback recovery page |
| 8 | `email_verified === false` | `AuthService.establishAuthenticatedSession:496-506` | `403 Forbidden` | Transaction burned; rollback; no user/session created | `auth.login_failed` (`EMAIL_NOT_VERIFIED`, `actorId: null`) | Browser sees callback recovery page (`HTTP status: 403`) |
| 9 | Deactivated user (`users.is_active = false`) | `AuthService` L570-580 (login) or `resolveSessionActor:815-818` (active request) | `403 Forbidden` | Login rejected; active requests revoke all active sessions (`USER_DEACTIVATED`) | `auth.login_failed` (`USER_DEACTIVATED`, `actorId: subUser.id`) | `ProtectedRoute` / `AuthProvider` renders `AccessDeniedView` |
| 10 | Email/subject collision (`EMAIL_SUB_CONFLICT`) | `AuthService` L556-568, L583-596 (under advisory & `FOR UPDATE` locks) | `403 Forbidden` | Refuses auto-link; no session created | `auth.login_failed` (`EMAIL_SUB_CONFLICT`, `actorId: null`) | Callback recovery page (`HTTP status: 403`) |
| 11 | Missing/wrong `X-CSRF-Token` or cross-site `Origin`/`Sec-Fetch-Site` | `createCsrfMiddleware` (`csrf.ts:77-211`) | `403 Forbidden` | Controller & DB transaction never execute; session stays valid | Optional HTTP error log (no mutation) | `apiClient` triggers `onForbidden` authNotice (`access_denied`) |
| 12 | Cross-project / unauthorized object access (BOLA) | `ProjectPolicy`, `FindingPolicy`, `TaskPolicy`, `derive*QueryScope` | `404 RESOURCE_NOT_FOUND` (non-member/unassigned) or `403 FORBIDDEN` (role violation / F-13) | Zero rows mutated (`EntityNotFoundError` / `ForbiddenError`) | No mutation audit | `404`/`403` error displayed cleanly |
| 13 | Revoked or expired session (`sf_session`) | `AuthService.resolveSessionActor:794-807` | `401 Unauthorized` | If expired on check, marks `revoked_at` (`ABSOLUTE_TIMEOUT_EXPIRED` / `IDLE_TIMEOUT_EXPIRED`) | Session marked revoked | `apiClient` `onUnauthorized` clears memory -> redirects to `/login` (`session_expired`) |
| 14 | Browser `Back`/`Forward` after callback/logout (`bfcache`) | `routes/v1/auth.ts` (`Cache-Control: no-store`) + `AuthContext.tsx:267-288` (`pageshow`/`popstate`) | `401` (if no/revoked session) or `200` (if prior valid session still active) | Server state unaffected | No false session created | `pageshow` (`persisted=true`) masks state as `loading` and revalidates `/api/v1/auth/me` immediately |

---

## Part D — Focused End-to-End Verification Results (Development Database)

Executed finite self-contained verification against `DATABASE_URL` (`127.0.0.1:5433/secureflow_dev`), live Docker Keycloak (`127.0.0.1:8080`), Express BFF (`127.0.0.1:3000`), Vite (`127.0.0.1:5173`), and headless Chrome via CDP (all temporary processes stopped cleanly on exit):

| Check | Result Observed | Details |
| --- | --- | --- |
| **Config A (empty `cwd` / Method A)** | `AUTH_ENABLED=false` | Matches `pnpm --filter @secureflow/api dev` starting from `apps/api/` where `.env` is absent |
| **Config B1 & B2 (`envSchema`)** | Failed boot (`HTTP OIDC_ISSUER_URL requires explicit OIDC_ALLOW_INSECURE_HTTP=true in development/test`) | Reproduced with root `.env` keys when `OIDC_ALLOW_INSECURE_HTTP=true` is omitted |
| **1. `/health/ready`** | **PASS (`200`)** | Both direct API (`:3000`) and Vite proxy (`:5173`) returned `200` |
| **2. `/api/v1/auth/login`** | **PASS (`302`)** | Redirected to `http://127.0.0.1:8080/realms/secureflow/protocol/openid-connect/auth?...` and set `HttpOnly` `sf_oidc_txn` cookie |
| **3. Browser -> Keycloak -> React** | **PASS** | Unauthenticated `/workspace` -> `/login` -> Keycloak `dev@secureflow.example` -> `/callback` -> `http://127.0.0.1:5173/workspace` |
| **4. `/api/v1/auth/me`** | **PASS (`200` post-login)** | Initial anonymous probe returned `[401,401]`; post-login hydration returned `[200,200]` (`role=DEVELOPER`, `csrfStatus="Loaded in memory"`) |
| **5. Session Cookie Attributes** | **PASS (`HttpOnly`)** | `sf_session`: `httpOnly=true`, `sameSite=Lax`, `path=/`, `secure=false` (dev mode) |
| **6. Protected API Request** | **PASS (`200`)** | Browser `GET /api/v1/projects?limit=1` returned HTTP `200` (`dataIsArray=true`) |
| **7. Logout & DB Revocation** | **PASS** | `user_sessions` row had `revoked_at=null`, `oidc_sid!=null` before logout; after `POST /api/v1/auth/logout`, updated to `revoked_at!=null`, `revoke_reason=USER_LOGOUT` |
| **8. Post-Logout Revalidation** | **PASS (`401`)** | Replay of captured `sf_session` cookie AND in-browser `/api/v1/auth/me` both returned HTTP `401` |
| **9. Port & Workspace Cleanliness** | **PASS** | Temporary Chrome, Vite, and API servers stopped cleanly; `secureflow_test` untouched; zero commits/pushes performed |
