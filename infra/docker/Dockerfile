# ==============================================================================
# SecureFlow — Hardened Multi-Stage Production & Demo Runtime Images (8B.1)
# ==============================================================================
# Targets:
#   - runtime-api      : @secureflow/api (Express 5 REST BFF, Prisma 7 runtime)
#   - runtime-mcp      : @secureflow/mcp-server (MCP SDK v2 Streamable HTTP RS)
#   - runtime-web      : @secureflow/web (Hardened zero-dependency SPA server)
#   - runtime-migrator : One-shot Prisma 7 migrator & `secureflow_app` provisioner
#
# Security Invariants:
#   1. Digest-pinned Node.js 24 LTS Alpine base image (`node:24-alpine`).
#   2. Pinned `pnpm@9.15.4` + `--frozen-lockfile` confined strictly to build stages.
#   3. Global package managers (`npm`, `npx`, `yarn`, `corepack`, `pnpm`) stripped
#      from `runtime-base`.
#   4. Zero `ARG` or `ENV` credentials; Prisma client codegen uses a credential-less
#      local placeholder URI inside `builder` only.
#   5. `@secureflow/domain/testing`, `.d.ts`, and `.map` artifacts removed from
#      application runtime images.
#   6. Application files owned by `root:root` and executed as non-root `USER node`.
# ==============================================================================

FROM node@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS base

# ------------------------------------------------------------------------------
# Stage: Hardened Runtime Base (no npm/npx/yarn/corepack/pnpm)
# ------------------------------------------------------------------------------
FROM base AS runtime-base

RUN apk upgrade --no-cache busybox busybox-binsh ssl_client \
  && rm -rf \
  /usr/local/lib/node_modules/npm \
  /usr/local/lib/node_modules/corepack \
  /usr/local/bin/npm \
  /usr/local/bin/npx \
  /usr/local/bin/corepack \
  /usr/local/bin/yarn \
  /usr/local/bin/yarnpkg \
  /opt/yarn*

WORKDIR /app

# ------------------------------------------------------------------------------
# Stage: Monorepo Builder (compiles Prisma 7 client, TypeScript, and Vite SPA)
# ------------------------------------------------------------------------------
FROM base AS builder

WORKDIR /build

RUN corepack enable && corepack prepare pnpm@9.15.4 --activate

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json tsconfig.json tsconfig.node.json tsconfig.web.json ./
COPY apps/api/package.json ./apps/api/package.json
COPY apps/mcp-server/package.json ./apps/mcp-server/package.json
COPY apps/web/package.json ./apps/web/package.json
COPY packages/domain/package.json ./packages/domain/package.json
COPY packages/schemas/package.json ./packages/schemas/package.json
COPY packages/shared/package.json ./packages/shared/package.json

RUN pnpm install --frozen-lockfile

COPY packages ./packages
COPY apps ./apps

RUN DATABASE_URL=postgresql://127.0.0.1:5432/prisma_generate_only?schema=public \
  pnpm run build && pnpm --filter @secureflow/web run build

# ------------------------------------------------------------------------------
# Stage: Pruned Production Dependencies for @secureflow/api
# ------------------------------------------------------------------------------
FROM base AS prod-api

WORKDIR /app

RUN corepack enable && corepack prepare pnpm@9.15.4 --activate

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps/api/package.json ./apps/api/package.json
COPY apps/mcp-server/package.json ./apps/mcp-server/package.json
COPY apps/web/package.json ./apps/web/package.json
COPY packages/domain/package.json ./packages/domain/package.json
COPY packages/schemas/package.json ./packages/schemas/package.json
COPY packages/shared/package.json ./packages/shared/package.json

RUN pnpm install --prod --frozen-lockfile --filter @secureflow/api... \
  && rm -rf apps/mcp-server apps/web

COPY --from=builder /build/packages/shared/dist ./packages/shared/dist
COPY --from=builder /build/packages/schemas/dist ./packages/schemas/dist
COPY --from=builder /build/packages/domain/dist ./packages/domain/dist
COPY --from=builder /build/apps/api/dist ./apps/api/dist

RUN rm -rf packages/domain/dist/testing \
  && find apps packages -type f \( -name '*.d.ts' -o -name '*.map' \) -delete

# ------------------------------------------------------------------------------
# Target: runtime-api
# ------------------------------------------------------------------------------
FROM runtime-base AS runtime-api

COPY --from=prod-api --chown=root:root /app /app

USER node
EXPOSE 3000

CMD ["node", "/app/apps/api/dist/server.js"]

# ------------------------------------------------------------------------------
# Stage: Pruned Production Dependencies for @secureflow/mcp-server
# ------------------------------------------------------------------------------
FROM base AS prod-mcp

WORKDIR /app

RUN corepack enable && corepack prepare pnpm@9.15.4 --activate

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps/api/package.json ./apps/api/package.json
COPY apps/mcp-server/package.json ./apps/mcp-server/package.json
COPY apps/web/package.json ./apps/web/package.json
COPY packages/domain/package.json ./packages/domain/package.json
COPY packages/schemas/package.json ./packages/schemas/package.json
COPY packages/shared/package.json ./packages/shared/package.json

RUN pnpm install --prod --frozen-lockfile --filter @secureflow/mcp-server... \
  && rm -rf apps/api apps/web

COPY --from=builder /build/packages/shared/dist ./packages/shared/dist
COPY --from=builder /build/packages/schemas/dist ./packages/schemas/dist
COPY --from=builder /build/packages/domain/dist ./packages/domain/dist
COPY --from=builder /build/apps/mcp-server/dist ./apps/mcp-server/dist

RUN rm -rf packages/domain/dist/testing \
  && find apps packages -type f \( -name '*.d.ts' -o -name '*.map' \) -delete

# ------------------------------------------------------------------------------
# Target: runtime-mcp
# ------------------------------------------------------------------------------
FROM runtime-base AS runtime-mcp

COPY --from=prod-mcp --chown=root:root /app /app

USER node
EXPOSE 3001

CMD ["node", "/app/apps/mcp-server/dist/server.js"]

# ------------------------------------------------------------------------------
# Target: runtime-web (zero third-party runtime node_modules)
# ------------------------------------------------------------------------------
FROM runtime-base AS runtime-web

COPY --from=builder --chown=root:root /build/apps/web/package.json /app/apps/web/package.json
COPY --from=builder --chown=root:root /build/apps/web/security /app/apps/web/security
COPY --from=builder --chown=root:root /build/apps/web/server /app/apps/web/server
COPY --from=builder --chown=root:root /build/apps/web/dist /app/apps/web/dist

USER node
EXPOSE 4173

CMD ["node", "/app/apps/web/server/serve-dist.mjs"]

# ------------------------------------------------------------------------------
# Stage: Isolated Privileged DB Migrator & `secureflow_app` Role Provisioner
# ------------------------------------------------------------------------------
FROM base AS prod-migrator

WORKDIR /app

RUN corepack enable && corepack prepare pnpm@9.15.4 --activate

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps/api/package.json ./apps/api/package.json
COPY apps/mcp-server/package.json ./apps/mcp-server/package.json
COPY apps/web/package.json ./apps/web/package.json
COPY packages/domain/package.json ./packages/domain/package.json
COPY packages/schemas/package.json ./packages/schemas/package.json
COPY packages/shared/package.json ./packages/shared/package.json

RUN pnpm install --frozen-lockfile --filter @secureflow/domain... \
  && rm -rf apps

COPY packages/domain/prisma.config.ts ./packages/domain/prisma.config.ts
COPY packages/domain/prisma ./packages/domain/prisma
COPY scripts/provision-app-db-role.mjs ./scripts/provision-app-db-role.mjs
COPY infra/demo/demo-db-safety.mjs ./infra/demo/demo-db-safety.mjs
COPY infra/demo/run-demo-db-init.mjs ./infra/demo/run-demo-db-init.mjs

# ------------------------------------------------------------------------------
# Target: runtime-migrator (one-shot init job; never exposed as a network server)
# ------------------------------------------------------------------------------
FROM runtime-base AS runtime-migrator

COPY --from=prod-migrator --chown=root:root /app /app

USER node

CMD ["node", "/app/infra/demo/run-demo-db-init.mjs"]
