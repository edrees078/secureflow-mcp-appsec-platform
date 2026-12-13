# SecureFlow — OWASP ZAP Passive Baseline Assessment & Triage Record

**Status:** Checkpoint 7B.3b Remediated & Automated Policy Enforced (Pending Protected Main Merge Review)
**Tool & Provenance:** OWASP ZAP `2.17.1` (`ghcr.io/zaproxy/zaproxy:stable`, immutable digest `sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c`)
**Scan Mode:** Strictly Passive (`zap-baseline.py` with `spider.postForm=false`, `spider.processForm=false`, `spider.requestWaitTime=1000`; Automation Framework `requestor` + `passiveScan-wait` + `report`). Zero active scanning, zero fuzzing, zero external targets.

> Note: Raw ZAP HTML/JSON/XML artifacts are kept strictly outside the repository (`unredactedBearer=0`, `unredactedCookie=0`). No claim of "100% secure" or "OWASP certified" is made.

---

## 1. Isolated Assessment Architecture & Controls

- **Compose Project:** `secureflow-zap-test` ([infra/zap/compose.zap.yaml](../../infra/zap/compose.zap.yaml)) using pinned `node@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4`, `postgres:17-alpine`, and `quay.io/keycloak/keycloak:26.8.2`.
- **Network Isolation:** `secureflow-zap-test_zap-internal` uses `driver: bridge` and `internal: true` (verified via Docker network inspection and `/proc/net/route` having zero default gateway `00000000`, without making external internet requests).
- **Database Isolation:** Ephemeral `secureflow_zap_test` on `127.0.0.1:15433`, initialized with Prisma ORM 7 migrations and synthetic fixtures only. Never connects to `secureflow_dev` or historical `secureflow_test`.
- **Rate-Limit Pacing:** Single-threaded baseline spider configured with `spider.requestWaitTime=1000` (theoretical ceiling `<= 60 req/min`, safely below SecureFlow's `120 req/60s` API/MCP rate limiters), plus a `2000ms` cooldown prior to Automation Framework execution and container log verification confirming `0` HTTP `429` responses.

---

## 2. Frontend Remediation Applied (Checkpoint 7B.3b)

1. **Reusable Header Policy ([apps/web/security/http-headers.mjs](../../apps/web/security/http-headers.mjs)):**
   - Enforces `Content-Security-Policy`: `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'` (`production-bundle` mode; appends `upgrade-insecure-requests` and `Strict-Transport-Security` only when `https: true`).
   - Enforces `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: same-origin` across HTML, JS, CSS, SPA fallback, and genuine `404`/`403`/`405` error responses.
2. **Hardened Bundle Delivery ([apps/web/server/serve-dist.mjs](../../apps/web/server/serve-dist.mjs) & [apps/web/vite.config.ts](../../apps/web/vite.config.ts)):**
   - Serves compiled `apps/web/dist` with strict MIME mapping, immutable `max-age=31536000, immutable` caching for hashed `/assets/*`, `Cache-Control: no-cache` for HTML, `Cache-Control: no-store` for errors, and genuine `404` responses for missing assets or missing extensioned paths (`/robots.txt`, `/sitemap.xml`, `/assets/*.js`).
   - Browser runtime executes Zod in CSP-safe `jitless: true` mode ([apps/web/src/api/csp-zod-init.ts](../../apps/web/src/api/csp-zod-init.ts)) so zero `Function("")` JIT probes occur under `script-src 'self'` without `'unsafe-eval'`.

---

## 3. Finding Triage & Disposition Matrix (Before vs After 7B.3b)

| ZAP Rule ID | Risk | Confidence | Component | Classification | 7B.3a -> 7B.3b Status & Rationale |
|---|---|---|---|---|---|
| `10038` (`10038-1`) | Medium | High (`3`) | Frontend (`zap-web`) | `CONFIRMED SECURITY DEFECT` | **REMEDIATED:** `Content-Security-Policy` header added across HTML, JS, CSS, SPA fallback, and 404 responses (`3 -> 0` baseline instances, `2 -> 0` AF instances). Verified actively blocking inline scripts and `eval` in real Chromium. |
| `10020` (`10020-1`) | Medium | Medium (`2`) | Frontend (`zap-web`) | `CONFIRMED SECURITY DEFECT` | **REMEDIATED:** `X-Frame-Options: DENY` and CSP `frame-ancestors 'none'` added (`3 -> 0` baseline instances, `2 -> 0` AF instances). |
| `10021` | Low | Medium (`2`) | Frontend (`zap-web`) | `CONFIRMED SECURITY DEFECT` | **REMEDIATED:** `X-Content-Type-Options: nosniff` added across HTML, CSS, JS, and 404 responses (`5 -> 0` baseline instances, `2 -> 0` AF instances). |
| `10098` | Medium | Medium (`2`) | MCP Server (`zap-mcp`) | `EXPECTED SECURITY BEHAVIOR` | **VERIFIED & NARROWLY APPROVED:** Credential-free public RFC 9728 metadata endpoints (`/.well-known/oauth-protected-resource`, `/.well-known/oauth-protected-resource/mcp`) emit read-only `GET`/`OPTIONS` `Access-Control-Allow-Origin: *` without `Access-Control-Allow-Credentials` and with `Cache-Control: no-store`; global `originValidation` rejects untrusted cross-origin `Origin` headers with `403`, and `/mcp` enforces Bearer auth + Host/Origin validation (`0` alerts). |
| `10027` | Informational | Medium (`2`) | Frontend JS Bundle (`zap-web`) | `FALSE POSITIVE CANDIDATE` | **VERIFIED FALSE POSITIVE:** Regex `\bUSER\b` matches minified `react-router-dom` v7.18.5 `<Navigate>` warning string (`"in response to some user interaction or state change"`) in `/assets/index-*.js`; zero developer comments, secrets, or internal URLs exist. Narrowly matched by bundle path + evidence substring. |
| `10109` | Informational | Medium (`2`) | Frontend (`zap-web`) | `EXPECTED SECURITY BEHAVIOR` | **DOCUMENTED:** Expected React Vite ES module `<script type="module">` SPA detection on `/` and `/login`. |
| Transport / TLS (`10035`, `10011` context) | Medium (Prod Context) | N/A | All | `ENVIRONMENT-SPECIFIC FINDING` | **PHASE 8 OBLIGATION (`P8-10`):** Local assessment ran over isolated HTTP (`NODE_ENV=development`); TLS termination, `Strict-Transport-Security`, `__Host-sf_session` `Secure` cookies, and `OIDC_ALLOW_INSECURE_HTTP=false` remain required in Phase 8 production deployment. |

---

## 4. Acceptance Policy Enforcement (No Silent Suppressions)

Evaluated via [scripts/evaluate-zap-policy.mjs](../../scripts/evaluate-zap-policy.mjs) against [infra/zap/zap-acceptance-policy.json](../../infra/zap/zap-acceptance-policy.json):
- Fails CI if `10038`, `10055`, `10020`, `10021`, or any unapproved rule appears.
- Fails CI if `10098`, `10027`, or `10109` deviates from its exact approved component, endpoint regex, risk level, or evidence predicate.
- Fails CI if `passiveScan-wait` drain evidence is missing, if MCP JSON-RPC semantic authorization checks (`8/8`) fail, if HTTP `429` > `0`, if network isolation fails, or if any scanner exits with code `1` or `3`.
