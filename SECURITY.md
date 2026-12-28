# Security Policy

## Supported Versions

SecureFlow is currently in **pre-release development** (`0.1.0` on the `main` branch; `v1.0.0` has not yet been tagged or released). Security fixes are applied to `main` only.

| Version / Branch | Supported | Notes |
|---|---|---|
| `main` (`0.1.0` pre-release) | Yes | Active development and security maintenance |
| Older commits and feature branches | No | Not maintained after merge |

---

## Reporting a Vulnerability

**Do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Please report suspected security vulnerabilities privately using **GitHub Private Vulnerability Reporting** for this repository:

- **Private Reporting Channel:** [Report a vulnerability via GitHub Security Advisories](https://github.com/edrees078/secureflow-mcp-appsec-platform/security/advisories/new)

### What to Include in a Report

To help triage and reproduce the issue safely, please include:

- A clear description of the vulnerability and the affected component, endpoint, or file path.
- Reproduction steps or a minimal proof of concept using synthetic test data.
- Expected versus observed behavior and your assessment of security impact.
- Relevant commit SHA, runtime versions (Node.js, Docker, OS), and configuration mode (`development` vs. isolated HTTPS `demo`).

**Sensitive Information Hygiene:** Do not include real personal data, production credentials, OIDC client secrets, live session cookies, bearer tokens, or private keys in reports.

---

## Scope

### In Scope

- Application source code in `apps/api`, `apps/mcp-server`, `apps/web`, `packages/domain`, `packages/schemas`, and `packages/shared`.
- Authentication, session management, CSRF, authorization (RBAC / BOLA / IDOR / separation of duties), MCP OAuth 2.1 token validation, and prompt-injection boundary controls.
- Database privilege separation, audit-event immutability, and backup/restore safety guards.
- Container definitions, reverse-proxy configuration, and security tooling in `infra/`, `scripts/`, and `.github/workflows/`.

### Out of Scope

- Vulnerabilities in third-party upstream dependencies or base images unless they are demonstrably exploitable in SecureFlow's configuration or bypass SecureFlow's documented security controls.
- Browser warnings caused by the local, self-signed, Name-Constrained demo Certificate Authority (`*.secureflow.localhost`) prior to optional user-initiated trust.
- Issues that require pre-existing host root access, Docker daemon compromise, or write access to the developer workstation.
- Automated denial-of-service testing against GitHub infrastructure or third-party services.
- Social engineering or physical attacks.

---

## Safe Testing Guidance

- Perform security testing **only** against your own local, isolated instance of SecureFlow (`compose.yaml` or `infra/demo/compose.demo.yaml`) using synthetic data.
- Never target external hosts, third-party services, or shared infrastructure.
- SecureFlow is a security findings and remediation workflow platform, not an external penetration-testing scanner; do not submit real third-party vulnerability disclosures or live exploit payloads into the repository.

---

## Report Handling & Disclosure Process

1. **Acknowledgment:** Reports submitted through GitHub Private Vulnerability Reporting are reviewed by the maintainer as promptly as possible (best-effort target: initial acknowledgment within 7 days).
2. **Confidential Triage:** All report details remain confined to the private GitHub Security Advisory while the issue is reproduced, assessed, and remediated.
3. **Remediation & Verification:** Confirmed vulnerabilities are fixed on a private or coordinated branch with deterministic regression tests added where appropriate.
4. **Coordinated Disclosure:** Once a fix is merged to `main`, the maintainer will coordinate advisory publication and credit preferences with the reporter. Please allow reasonable time for remediation before any public disclosure.
5. **No Guarantee of Bounty:** SecureFlow is an open-source project and does not currently operate a paid bug bounty program.

---

## Security Architecture Reference

For details on SecureFlow's trust boundaries, authentication, authorization, container hardening, CI/CD security gates, and documented limitations, see [docs/security-design.md](docs/security-design.md).
