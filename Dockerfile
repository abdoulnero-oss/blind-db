# ==============================================================================
# blind-db — Multi-Stage Production Dockerfile (Node.js 22 + Neon PostgreSQL 16)
# Builds: @blind-db/crypto, @blind-db/pg, @blind-db/pg-proxy, @blind-db/server & @blind-db/web
# ==============================================================================

# ---------- Stage 1: Build ----------
FROM node:22-slim AS builder
WORKDIR /app

# Copy workspace manifests first for optimal Docker layer caching
COPY package.json tsconfig.base.json tsconfig.json ./
COPY packages/crypto/package.json packages/crypto/tsconfig.json ./packages/crypto/
COPY packages/pg-sdk/package.json packages/pg-sdk/tsconfig.json ./packages/pg-sdk/
COPY packages/pg-proxy/package.json packages/pg-proxy/tsconfig.json ./packages/pg-proxy/
COPY apps/server/package.json apps/server/tsconfig.json ./apps/server/
COPY apps/web/package.json ./apps/web/

RUN npm install --no-audit --no-fund

# Copy source code and build all 5 workspaces (crypto, pg, pg-proxy, server, web)
COPY packages ./packages
COPY apps ./apps
COPY scripts ./scripts

RUN npm run build

# ---------- Stage 2: Production Runtime ----------
FROM node:22-slim AS runner
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=4000
ENV HOST=0.0.0.0
ENV PROXY_HOST=0.0.0.0
ENV PROXY_PORT=5433
ENV ENABLE_EMBEDDED_PROXY=true

# Install production dependencies only
COPY package.json ./
COPY packages/crypto/package.json ./packages/crypto/
COPY packages/pg-sdk/package.json ./packages/pg-sdk/
COPY packages/pg-proxy/package.json ./packages/pg-proxy/
COPY apps/server/package.json ./apps/server/
COPY apps/web/package.json ./apps/web/

RUN npm install --omit=dev --no-audit --no-fund

# Copy compiled artifacts from builder
COPY --from=builder /app/packages/crypto/dist ./packages/crypto/dist
COPY --from=builder /app/packages/pg-sdk/dist ./packages/pg-sdk/dist
COPY --from=builder /app/packages/pg-proxy/dist ./packages/pg-proxy/dist
COPY --from=builder /app/apps/server/dist ./apps/server/dist
COPY --from=builder /app/apps/web/dist ./apps/web/dist

# Clean entrypoint script starting both the Blind Cloud Server (4000) and optional Wire Proxy (5433)
RUN printf '#!/bin/sh\nset -e\nif [ "${ENABLE_EMBEDDED_PROXY}" = "true" ]; then\n  node --no-warnings /app/packages/pg-proxy/dist/cli.js &\nfi\nexec node --no-warnings /app/apps/server/dist/index.js\n' > /app/docker-entrypoint.sh \
 && chmod +x /app/docker-entrypoint.sh \
 && mkdir -p /app/apps/server/data \
 && chown -R node:node /app

USER node

EXPOSE 4000 5433

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 4000) + '/api/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

ENTRYPOINT ["/app/docker-entrypoint.sh"]
