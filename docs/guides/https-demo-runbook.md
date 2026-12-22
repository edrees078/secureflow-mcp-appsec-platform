# SecureFlow — Isolated Local HTTPS Demo Runbook (Checkpoint 8B.2)

This guide provides exact **Windows PowerShell** instructions to start, access, and tear down the isolated local HTTPS demonstration stack (`secureflow-demo`) without modifying the developer Docker Compose stack (`compose.yaml`, ports `5433` / `8080`, databases `secureflow_dev` / `secureflow_test`) or automatically modifying system certificate stores.

---

## 1. Architecture & Dedicated Demo Origins

- **Single Loopback Edge Ingress:** `127.0.0.1:8443` (`secureflow-demo-proxy`, `nginx:1.27.5-alpine` running non-root `101:101` with `read_only: true` and `cap_drop: [ALL]`).
- **Zero Backend Host Exposure:** `demo-postgres`, `demo-keycloak`, `demo-api`, `demo-mcp`, and `demo-web` publish **zero** host ports.
- **Dedicated Local HTTPS Origins (RFC 6761 `.localhost`):**
  - **Web SPA & BFF API:** `https://app.secureflow.localhost:8443`
  - **Keycloak 26.8.2 OIDC Issuer:** `https://auth.secureflow.localhost:8443/realms/secureflow`
  - **MCP OAuth 2.1 Resource Server:** `https://mcp.secureflow.localhost:8443/mcp`
- **Local Ephemeral TLS Material:** Generated per-instance under gitignored `infra/demo/.runtime/tls/`:
  - Ephemeral Root CA private key is discarded in memory and **never** persisted to disk.
  - `ca/ca.crt` enforces critical RFC 5280 `NameConstraints` restricting trust exclusively to `secureflow.localhost` and `*.secureflow.localhost`.

---

## 2. Start, Access, and Stop (Windows PowerShell)

### Start the HTTPS Demo Stack

```powershell
Set-Location D:\GitProjects\secureflow-mcp-appsec-platform
pnpm run demo:up
```

`pnpm run demo:up` builds the hardened multi-stage runtime images, generates local `.runtime/` TLS certificates and ephemeral CSPRNG synthetic account credentials, applies Prisma 7 migrations, provisions the least-privilege `secureflow_app` database role, and waits until all six runtime containers report `healthy`.

### Retrieve Synthetic Login Credentials & Access the Application

```powershell
Get-Content .\infra\demo\.runtime\demo-access.json
Start-Process "https://app.secureflow.localhost:8443"
```

- Modern Chromium, Edge, and Firefox browsers natively resolve `*.secureflow.localhost` to `127.0.0.1` without editing `C:\Windows\System32\drivers\etc\hosts`.
- Use the ephemeral `analyst@secureflow.example`, `dev@secureflow.example`, or `admin@secureflow.example` password printed from `infra/demo/.runtime/demo-access.json`.

### Check Demo Container Status

```powershell
pnpm run demo:status
```

### Stop & Scrub the HTTPS Demo Stack

```powershell
pnpm run demo:down
```

`pnpm run demo:down` removes only `secureflow-demo` containers, networks, and `demo_postgres_data`, and deletes `infra/demo/.runtime/`. Developer `secureflow-postgres` and `secureflow-keycloak` remain untouched.

---

## 3. User-Required Certificate Trust Step (Separate & Optional)

`pnpm run demo:up` and `pnpm run demo:verify` **never** install certificates into Windows or system trust stores automatically. To browse `https://app.secureflow.localhost:8443` interactively in Chrome or Edge without a browser certificate warning, import the Name-Constrained demo Root CA into your **CurrentUser** (non-Administrator) certificate store while the demo is running, and remove it after stopping the demo:

### Import Demo Root CA into `Cert:\CurrentUser\Root` (User-Run Only)

```powershell
$demoCa = Import-Certificate `
  -FilePath ".\infra\demo\.runtime\tls\ca\ca.crt" `
  -CertStoreLocation "Cert:\CurrentUser\Root"
$demoCaThumbprint = $demoCa.Thumbprint
Write-Host "Imported Name-Constrained Demo CA Thumbprint: $demoCaThumbprint"
```

Record `$demoCaThumbprint` (or read it from the certificate before running `pnpm run demo:down`: `(New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (Resolve-Path ".\infra\demo\.runtime\tls\ca\ca.crt")).Thumbprint`).

### Remove Demo Root CA by Exact Thumbprint After Stopping the Demo

```powershell
# Replace <EXACT_THUMBPRINT> with the thumbprint recorded at import (never use wildcards)
Remove-Item -LiteralPath "Cert:\CurrentUser\Root\$demoCaThumbprint" -Confirm:$false
```

To verify removal, confirm `Test-Path -LiteralPath "Cert:\CurrentUser\Root\$demoCaThumbprint"` returns `False`.
