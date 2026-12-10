# =============================================================================
# Stage 1: Builder (Node 22 Bookworm Slim + native addon build toolchain)
# =============================================================================
FROM node:22-bookworm-slim AS builder

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    make \
    g++ \
    ca-certificates \
  && rm -rf /var/lib/apt/lists/*

# Copy workspace manifests first for deterministic layer caching
COPY package.json package-lock.json tsconfig.base.json ./
COPY packages/core/package.json packages/core/tsconfig.json ./packages/core/
COPY server/package.json server/tsconfig.json ./server/
COPY sdk/node/package.json sdk/node/tsconfig.json ./sdk/node/
COPY admin-panel/package.json ./admin-panel/

RUN npm ci

# Copy application sources
COPY packages/core ./packages/core
COPY server ./server
COPY sdk/node ./sdk/node
COPY admin-panel ./admin-panel
COPY database ./database
COPY scripts ./scripts

# Build core + server workspaces, zero-dep Node SDK, and Admin Console SPA (pre-M4 & post-M4 safe)
RUN npm run build \
  && npx tsc -p sdk/node/tsconfig.json \
  && node -e "const fs=require('fs'),cp=require('child_process');const p=JSON.parse(fs.readFileSync('admin-panel/package.json','utf8'));if(p.scripts&&p.scripts.build){cp.execFileSync('npm',['run','build'],{cwd:'admin-panel',stdio:'inherit'});}else{fs.mkdirSync('admin-panel/dist',{recursive:true});}" \
  && npm prune --omit=dev

# =============================================================================
# Stage 2: Hardened Non-Root Runtime
# =============================================================================
FROM node:22-bookworm-slim AS runtime

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    openssl \
  && rm -rf /var/lib/apt/lists/*

ENV NODE_ENV=production \
    SERVER_MODE=combined \
    HTTP_HOST=0.0.0.0 \
    HTTP_PORT=3000 \
    TLS_ENABLED=true \
    TLS_HOST=0.0.0.0 \
    TLS_PORT=8443 \
    DB_DIALECT=sqlite \
    DB_PATH=/app/data/license.db \
    VAULT_DIR=/app/data/vault \
    STATIC_DIR=/app/admin-panel/dist \
    TLS_CERT_PATH=/app/certificates/server.crt \
    TLS_KEY_PATH=/app/certificates/server.key

COPY --from=builder --chown=node:node /app/package.json /app/package-lock.json ./
COPY --from=builder --chown=node:node /app/node_modules ./node_modules
COPY --from=builder --chown=node:node /app/packages/core/package.json ./packages/core/
COPY --from=builder --chown=node:node /app/packages/core/dist ./packages/core/dist
COPY --from=builder --chown=node:node /app/server/package.json ./server/
COPY --from=builder --chown=node:node /app/server/dist ./server/dist
COPY --from=builder --chown=node:node /app/sdk/node/package.json ./sdk/node/
COPY --from=builder --chown=node:node /app/sdk/node/dist ./sdk/node/dist
COPY --from=builder --chown=node:node /app/admin-panel/dist ./admin-panel/dist
COPY --from=builder --chown=node:node /app/scripts ./scripts
COPY --from=builder --chown=node:node /app/database ./database

RUN mkdir -p /app/data/vault /app/certificates /app/logs /app/backups \
  && chown -R node:node /app/data /app/certificates /app/logs /app/backups \
  && chmod 0750 /app/data /app/data/vault /app/certificates /app/logs /app/backups

USER node

EXPOSE 3000 8443

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.HTTP_PORT || '3000') + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "server/dist/index.js"]
