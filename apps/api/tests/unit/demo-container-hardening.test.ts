import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import {
  DEMO_SYNTHETIC_IDS,
  buildDemoRealmConfig,
  validateDemoDatabaseInitConfig,
} from '../../../../infra/demo/demo-db-safety.mjs';
import {
  DEMO_HTTPS_HOSTNAMES,
  createDemoTlsMaterial,
} from '../../../../infra/demo/generate-demo-tls.mjs';
import { createApp, resolveValidatedTrustProxySetting } from '../../src/app.js';
import { loadEnv } from '../../src/config/env.js';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(TEST_DIR, '../../../..');
const DOCKERFILE_PATH = path.join(REPO_ROOT, 'infra/docker/Dockerfile');
const DOCKERIGNORE_PATH = path.join(REPO_ROOT, 'infra/docker/Dockerfile.dockerignore');
const DEMO_COMPOSE_PATH = path.join(REPO_ROOT, 'infra/demo/compose.demo.yaml');
const DEMO_PROXY_DOCKERFILE_PATH = path.join(REPO_ROOT, 'infra/demo/Dockerfile.proxy');
const DEMO_NGINX_CONF_PATH = path.join(REPO_ROOT, 'infra/demo/nginx.demo.conf');
const DEV_COMPOSE_PATH = path.join(REPO_ROOT, 'compose.yaml');
const REALM_TEMPLATE_PATH = path.join(REPO_ROOT, 'infra/keycloak/secureflow-realm.json');

describe('8B.1 / 8B.2 Hardened Runtime Images, HTTPS Reverse Proxy & Demo DB Privilege Wiring', () => {
  it('enforces pinned Node 24 digest, frozen lockfile, non-root USER node, stripped build tools, and zero credentials in Dockerfile', () => {
    const dockerfile = fs.readFileSync(DOCKERFILE_PATH, 'utf8');

    expect(dockerfile).toContain(
      'FROM node@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS base',
    );
    expect(dockerfile).toContain('corepack prepare pnpm@9.15.4 --activate');
    expect(dockerfile).toContain('pnpm install --frozen-lockfile');
    expect(dockerfile).toContain('pnpm install --prod --frozen-lockfile --filter @secureflow/api...');
    expect(dockerfile).toContain(
      'pnpm install --prod --frozen-lockfile --filter @secureflow/mcp-server...',
    );

    for (const target of ['runtime-api', 'runtime-mcp', 'runtime-web', 'runtime-migrator']) {
      expect(dockerfile).toContain(`FROM runtime-base AS ${target}`);
    }
    const userNodeMatches = dockerfile.match(/^USER node$/gm) ?? [];
    expect(userNodeMatches).toHaveLength(4);
    expect(dockerfile).toContain('--chown=root:root');

    expect(dockerfile).toContain('/usr/local/bin/npm');
    expect(dockerfile).toContain('/usr/local/bin/corepack');
    expect(dockerfile).toContain('rm -rf packages/domain/dist/testing');

    expect(dockerfile).not.toMatch(/^\s*(?:ARG|ENV)\s+.*(?:SECRET|PASSWORD|TOKEN|KEY|DATABASE_URL)/im);
    expect(dockerfile).not.toMatch(/postgres(?:ql)?:\/\/[^/\s]+:[^@\s]+@/i);
  });

  it('enforces deny-by-default build context in Dockerfile.dockerignore excluding private evidence, certs, and secrets', () => {
    const dockerignore = fs.readFileSync(DOCKERIGNORE_PATH, 'utf8');
    const nonCommentLines = dockerignore
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith('#'));

    expect(nonCommentLines[0]).toBe('*');
    expect(nonCommentLines).toContain('.git');
    expect(nonCommentLines).toContain('.agent-context');
    expect(nonCommentLines).toContain('**/.env');
    expect(nonCommentLines).toContain('**/.env.*');
    expect(nonCommentLines).toContain('**/*.key');
    expect(nonCommentLines).toContain('**/*.crt');
    expect(nonCommentLines).toContain('**/node_modules');
  });

  it('enforces single 127.0.0.1 HTTPS reverse proxy ingress, zero backend host ports, production HTTPS config, and DB privilege separation in compose.demo.yaml', () => {
    const demoCompose = fs.readFileSync(DEMO_COMPOSE_PATH, 'utf8');
    const demoComposeActiveYaml = demoCompose.replace(/^\s*#.*$/gm, '');
    const devCompose = fs.readFileSync(DEV_COMPOSE_PATH, 'utf8');

    // Developer compose.yaml remains untouched on secureflow / 5433 / postgres_data
    expect(devCompose).toContain('name: secureflow');
    expect(devCompose).toContain('container_name: secureflow-postgres');
    expect(devCompose).toContain('postgres_data:/var/lib/postgresql/data');

    // Isolated project, volume, databases, and internal backend network
    expect(demoComposeActiveYaml).toContain('name: secureflow-demo');
    expect(demoComposeActiveYaml).toContain('demo_postgres_data:/var/lib/postgresql/data');
    expect(demoComposeActiveYaml).toContain('secureflow_demo');
    expect(demoComposeActiveYaml).toContain('keycloak_demo');
    expect(demoComposeActiveYaml).not.toContain('secureflow_dev');
    expect(demoComposeActiveYaml).not.toContain('secureflow_test');
    expect(demoComposeActiveYaml).toMatch(
      /demo-backend:\s*\r?\n\s*driver:\s*bridge\s*\r?\n\s*internal:\s*true/,
    );

    // Version- and digest-pinned reverse proxy wrapper with non-root user 101:101, read_only, cap_drop ALL
    const proxyDockerfile = fs.readFileSync(DEMO_PROXY_DOCKERFILE_PATH, 'utf8');
    expect(proxyDockerfile).toContain(
      'FROM nginx:1.30.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce',
    );
    expect(proxyDockerfile).toContain('USER 101:101');
    expect(demoComposeActiveYaml).toContain('image: secureflow-proxy:demo');
    expect(demoComposeActiveYaml).toContain('dockerfile: Dockerfile.proxy');
    expect(demoComposeActiveYaml).toContain('user: "101:101"');

    // ONLY demo-proxy publishes a host port, and it is strictly bound to 127.0.0.1
    const beforeProxy = demoComposeActiveYaml.split('  demo-proxy:')[0] ?? '';
    expect(beforeProxy).not.toMatch(/^\s*ports:/m);
    const portBindings = [...demoComposeActiveYaml.matchAll(/^\s*-\s*"([^"]+:\d+)"/gm)].map(
      (m) => m[1] ?? '',
    );
    expect(portBindings).toHaveLength(1);
    expect(portBindings[0]).toBe('127.0.0.1:${DEMO_HTTPS_PORT:-8443}:8443');

    // Production HTTPS & trusted proxy settings across Keycloak, API, MCP, and Web
    expect(demoComposeActiveYaml).toContain('command: start --import-realm');
    expect(demoComposeActiveYaml).toContain('KC_PROXY_HEADERS: xforwarded');
    expect(demoComposeActiveYaml).toContain('KC_HOSTNAME_STRICT: "true"');
    expect(demoComposeActiveYaml).toContain('TRUST_PROXY_HOPS: "1"');
    expect(demoComposeActiveYaml).toContain('OIDC_ALLOW_INSECURE_HTTP: "false"');
    expect(demoComposeActiveYaml).toContain('SESSION_COOKIE_SECURE: "true"');
    expect(demoComposeActiveYaml).toContain('WEB_HTTPS: "true"');

    // demo-api and demo-mcp use DEMO_APP_DB_USER (secureflow_app) & ca.crt only (never owner DB pass or TLS private keys)
    const apiToProxySection = (demoComposeActiveYaml.split('  demo-api:')[1] ?? '').split(
      '  demo-proxy:',
    )[0] ?? '';
    expect(apiToProxySection).not.toContain('DEMO_POSTGRES_PASSWORD');
    expect(apiToProxySection).not.toContain('DEMO_POSTGRES_USER');
    expect(apiToProxySection).not.toContain('DEMO_TLS_PROXY_DIR');
    expect(apiToProxySection).toContain('${DEMO_APP_DB_USER:-secureflow_app}');
    expect(apiToProxySection).toContain('${DEMO_APP_DB_PASSWORD:?');
    expect(apiToProxySection).toContain('condition: service_completed_successfully');
    expect(apiToProxySection).toContain('read_only: true');
    expect(apiToProxySection).toContain('no-new-privileges:true');
    expect(apiToProxySection).toContain('- ALL');
  });

  it('hardens nginx.demo.conf with TLS 1.2/1.3, header overwriting, query-scrubbed logs, HSTS, rate limits, and unbuffered MCP Streamable HTTP', () => {
    const nginxConf = fs.readFileSync(DEMO_NGINX_CONF_PATH, 'utf8').replace(/^\s*#.*$/gm, '');

    expect(nginxConf).toContain('server_tokens off;');
    expect(nginxConf).toContain('ssl_protocols TLSv1.2 TLSv1.3;');
    expect(nginxConf).toContain('ssl_session_tickets off;');
    expect(nginxConf).toContain('Strict-Transport-Security "max-age=31536000; includeSubDomains" always;');
    expect(nginxConf).toContain('proxy_hide_header Strict-Transport-Security;');

    // Must overwrite X-Forwarded-For with $remote_addr (never append via $proxy_add_x_forwarded_for)
    expect(nginxConf).toContain('proxy_set_header X-Forwarded-For $remote_addr;');
    expect(nginxConf).not.toContain('$proxy_add_x_forwarded_for');
    expect(nginxConf).toContain('proxy_set_header Forwarded "";');
    expect(nginxConf).toContain('proxy_set_header X-Forwarded-Proto https;');

    // Access logs must use $uri (no query string $request / $args) so OAuth codes never leak
    expect(nginxConf).toContain('"$request_method $uri $server_protocol"');
    expect(nginxConf).not.toContain('$args');

    // Edge rate limiting + MCP Streamable HTTP unbuffered streaming
    expect(nginxConf).toContain('limit_req_status 429;');
    expect(nginxConf).toContain('proxy_buffering off;');
    expect(nginxConf).toContain('return 421');
  });

  it('rejects developer/test databases, host PG ports, short passwords, and non-separated DB roles in validateDemoDatabaseInitConfig', () => {
    const validPass = 'a'.repeat(24);

    expect(() =>
      validateDemoDatabaseInitConfig({
        adminDatabaseUrl: 'postgresql://secureflow:pass@demo-postgres:5432/secureflow_dev',
        appRoleName: 'secureflow_app',
        appPassword: validPass,
      }),
    ).toThrow(/forbidden from targeting database 'secureflow_dev'/i);

    expect(() =>
      validateDemoDatabaseInitConfig({
        adminDatabaseUrl: 'postgresql://secureflow:pass@demo-postgres:5432/secureflow_test',
        appRoleName: 'secureflow_app',
        appPassword: validPass,
      }),
    ).toThrow(/forbidden from targeting database 'secureflow_test'/i);

    expect(() =>
      validateDemoDatabaseInitConfig({
        adminDatabaseUrl: 'postgresql://secureflow:pass@127.0.0.1:5433/secureflow_demo',
        appRoleName: 'secureflow_app',
        appPassword: validPass,
      }),
    ).toThrow(/refuses loopback port 5433/i);

    expect(() =>
      validateDemoDatabaseInitConfig({
        adminDatabaseUrl: 'postgresql://secureflow_app:pass@demo-postgres:5432/secureflow_demo',
        appRoleName: 'secureflow_app',
        appPassword: validPass,
      }),
    ).toThrow(/must be distinct from the privileged migration owner role/i);

    expect(() =>
      validateDemoDatabaseInitConfig({
        adminDatabaseUrl: 'postgresql://demo_owner:pass@demo-postgres:5432/secureflow_demo',
        appRoleName: 'secureflow_app',
        appPassword: 'short',
      }),
    ).toThrow(/at least 16 characters/i);

    const accepted = validateDemoDatabaseInitConfig({
      adminDatabaseUrl: 'postgresql://demo_owner:pass@demo-postgres:5432/secureflow_demo?schema=public',
      appRoleName: 'secureflow_app',
      appPassword: validPass,
    });
    expect(accepted).toEqual({
      database: 'secureflow_demo',
      host: 'demo-postgres',
      port: 5432,
      ownerRole: 'demo_owner',
      appRoleName: 'secureflow_app',
    });
  });

  it('derives HTTPS demo realm configuration with sslRequired=all, exact redirect URIs, env-var placeholders, and synthetic user IDs', () => {
    const baseRealm = JSON.parse(fs.readFileSync(REALM_TEMPLATE_PATH, 'utf8'));
    const derived = buildDemoRealmConfig(baseRealm, {
      apiPublicOrigin: 'https://app.secureflow.localhost:8443',
      webPublicOrigin: 'https://app.secureflow.localhost:8443',
      mcpResourceUrl: 'https://mcp.secureflow.localhost:8443/mcp',
    });

    expect(derived.sslRequired).toBe('all');

    const bff = derived.clients.find((c: { clientId: string }) => c.clientId === 'secureflow-bff');
    expect(bff.secret).toBe('${OIDC_CLIENT_SECRET}');
    expect(bff.redirectUris).toEqual(['https://app.secureflow.localhost:8443/api/v1/auth/callback']);
    expect(bff.attributes['post.logout.redirect.uris']).toBe(
      'https://app.secureflow.localhost:8443/login',
    );

    const mcpScope = derived.clientScopes.find(
      (s: { name: string }) => s.name === 'mcp:tools:read',
    );
    const audMapper = mcpScope.protocolMappers.find(
      (m: { name: string }) => m.name === 'mcp-resource-uri-audience',
    );
    expect(audMapper.config['included.custom.audience']).toBe(
      'https://mcp.secureflow.localhost:8443/mcp',
    );

    const analyst = derived.users.find(
      (u: { email: string }) => u.email === 'analyst@secureflow.example',
    );
    expect(analyst.id).toBe(DEMO_SYNTHETIC_IDS.analystUserId);
    expect(analyst.credentials[0].value).toBe('${KEYCLOAK_DEV_ANALYST_PASSWORD}');
  });

  it('generates Name-Constrained X.509v3 demo TLS material bound strictly to *.secureflow.localhost SANs', () => {
    const material = createDemoTlsMaterial();
    const ca = new crypto.X509Certificate(material.caCertPem);
    const leaf = new crypto.X509Certificate(material.leafCertPem);

    expect(ca.ca).toBe(true);
    expect(leaf.ca).toBe(false);
    expect(leaf.verify(ca.publicKey)).toBe(true);
    for (const host of DEMO_HTTPS_HOSTNAMES) {
      expect(leaf.checkHost(host)).toBe(host);
    }
    expect(leaf.checkHost('evil.example')).toBeUndefined();
    expect(() =>
      createDemoTlsMaterial({ hostnames: ['evil.example'] }),
    ).toThrow(/violates permitted NameConstraints/i);
  });

  it('enforces explicit bounded numeric TRUST_PROXY_HOPS and prevents forged leftmost X-Forwarded-For spoofing', async () => {
    expect(resolveValidatedTrustProxySetting(undefined)).toBe(false);
    expect(resolveValidatedTrustProxySetting(0)).toBe(false);
    expect(resolveValidatedTrustProxySetting(1)).toBe(1);
    expect(() => resolveValidatedTrustProxySetting(-1)).toThrow(/between 0 and 10/);
    expect(() => resolveValidatedTrustProxySetting(11)).toThrow(/between 0 and 10/);
    expect(() => loadEnv({ TRUST_PROXY_HOPS: 'true' })).toThrow(/Invalid environment configuration/);

    // With trustProxyHops=1, Express trusts only 1 proxy hop (the direct peer) and ignores extra leftmost forged hops
    const appSingleHop = createApp(undefined, {
      trustProxyHops: 1,
      rateLimit: {
        health: { windowMs: 60_000, limit: 2 },
      },
    });

    const r1 = await request(appSingleHop)
      .get('/health/ready')
      .set('X-Forwarded-For', '198.51.100.1, 203.0.113.10');
    const r2 = await request(appSingleHop)
      .get('/health/ready')
      .set('X-Forwarded-For', '198.51.100.2, 203.0.113.10');
    const r3 = await request(appSingleHop)
      .get('/health/ready')
      .set('X-Forwarded-For', '198.51.100.3, 203.0.113.10');

    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    expect(r3.status).toBe(429);
  });
});
