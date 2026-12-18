import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  DEMO_SYNTHETIC_IDS,
  buildDemoRealmConfig,
  validateDemoDatabaseInitConfig,
} from '../../../../infra/demo/demo-db-safety.mjs';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(TEST_DIR, '../../../..');
const DOCKERFILE_PATH = path.join(REPO_ROOT, 'infra/docker/Dockerfile');
const DOCKERIGNORE_PATH = path.join(REPO_ROOT, 'infra/docker/Dockerfile.dockerignore');
const DEMO_COMPOSE_PATH = path.join(REPO_ROOT, 'infra/demo/compose.demo.yaml');
const DEV_COMPOSE_PATH = path.join(REPO_ROOT, 'compose.yaml');
const REALM_TEMPLATE_PATH = path.join(REPO_ROOT, 'infra/keycloak/secureflow-realm.json');

describe('8B.1 Hardened Multi-Stage Runtime Images & Demo DB Privilege Wiring', () => {
  it('enforces pinned Node 24 digest, frozen lockfile, non-root USER node, stripped build tools, and zero credentials in Dockerfile', () => {
    const dockerfile = fs.readFileSync(DOCKERFILE_PATH, 'utf8');

    expect(dockerfile).toContain(
      'FROM node@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4 AS base',
    );
    expect(dockerfile).toContain('corepack prepare pnpm@9.15.4 --activate');
    expect(dockerfile).toContain('pnpm install --frozen-lockfile');
    expect(dockerfile).toContain('pnpm install --prod --frozen-lockfile --filter @secureflow/api...');
    expect(dockerfile).toContain(
      'pnpm install --prod --frozen-lockfile --filter @secureflow/mcp-server...',
    );

    // Must define all 4 targets with non-root USER node and root-owned immutable files
    for (const target of ['runtime-api', 'runtime-mcp', 'runtime-web', 'runtime-migrator']) {
      expect(dockerfile).toContain(`FROM runtime-base AS ${target}`);
    }
    const userNodeMatches = dockerfile.match(/^USER node$/gm) ?? [];
    expect(userNodeMatches).toHaveLength(4);
    expect(dockerfile).toContain('--chown=root:root');

    // Must strip global package managers from runtime-base and domain testing helpers from runtime apps
    expect(dockerfile).toContain('/usr/local/bin/npm');
    expect(dockerfile).toContain('/usr/local/bin/corepack');
    expect(dockerfile).toContain('rm -rf packages/domain/dist/testing');

    // Must never declare ARG/ENV secrets or embed user:password credentials
    expect(dockerfile).not.toMatch(/^\s*(?:ARG|ENV)\s+.*(?:SECRET|PASSWORD|TOKEN|KEY|DATABASE_URL)/im);
    expect(dockerfile).not.toMatch(/postgres(?:ql)?:\/\/[^/\s]+:[^@\s]+@/i);
  });

  it('enforces deny-by-default build context in Dockerfile.dockerignore excluding private evidence and secrets', () => {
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
    expect(nonCommentLines).toContain('**/node_modules');
  });

  it('isolates compose.demo.yaml from developer compose.yaml and separates privileged migrations from secureflow_app runtime', () => {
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

    // demo-postgres publishes zero host ports; edge services bind strictly to 127.0.0.1
    const pgBlock = demoCompose.split('  demo-db-init:')[0] ?? '';
    expect(pgBlock).not.toMatch(/^\s*ports:/m);
    const portBindings = [...demoCompose.matchAll(/^\s*-\s*"([^"]+:\d+)"/gm)].map((m) => m[1] ?? '');
    expect(portBindings.length).toBeGreaterThanOrEqual(4);
    for (const binding of portBindings) {
      expect(binding.startsWith('127.0.0.1:')).toBe(true);
    }

    // demo-api and demo-mcp use DEMO_APP_DB_USER (secureflow_app) & DEMO_APP_DB_PASSWORD, never DEMO_POSTGRES_PASSWORD
    const apiAndMcpSection = demoCompose.split('  demo-api:')[1] ?? '';
    expect(apiAndMcpSection).not.toContain('DEMO_POSTGRES_PASSWORD');
    expect(apiAndMcpSection).not.toContain('DEMO_POSTGRES_USER');
    expect(apiAndMcpSection).toContain('${DEMO_APP_DB_USER:-secureflow_app}');
    expect(apiAndMcpSection).toContain('${DEMO_APP_DB_PASSWORD:?');
    expect(apiAndMcpSection).toContain('condition: service_completed_successfully');

    // Hardening flags on runtime services
    expect(apiAndMcpSection).toContain('read_only: true');
    expect(apiAndMcpSection).toContain('no-new-privileges:true');
    expect(apiAndMcpSection).toContain('- ALL');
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

  it('derives isolated demo realm configuration preserving env-var secret placeholders and deterministic synthetic user IDs', () => {
    const baseRealm = JSON.parse(fs.readFileSync(REALM_TEMPLATE_PATH, 'utf8'));
    const derived = buildDemoRealmConfig(baseRealm, {
      apiPublicOrigin: 'http://demo-api:3000',
      webPublicOrigin: 'http://demo-web:4173',
      mcpResourceUrl: 'http://demo-mcp:3001/mcp',
    });

    const bff = derived.clients.find((c: { clientId: string }) => c.clientId === 'secureflow-bff');
    expect(bff.secret).toBe('${OIDC_CLIENT_SECRET}');
    expect(bff.redirectUris).toContain('http://demo-web:4173/api/v1/auth/callback');

    const analyst = derived.users.find(
      (u: { email: string }) => u.email === 'analyst@secureflow.example',
    );
    expect(analyst.id).toBe(DEMO_SYNTHETIC_IDS.analystUserId);
    expect(analyst.credentials[0].value).toBe('${KEYCLOAK_DEV_ANALYST_PASSWORD}');
  });
});
