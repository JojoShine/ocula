# syntax=docker/dockerfile:1

# ==============================================================================
# Stage 1: Cross-compile static Ocula Agent binaries for 4 target platforms
# ==============================================================================
FROM --platform=$BUILDPLATFORM golang:1.22-alpine AS agent-builder

WORKDIR /src/agent
COPY agent/ ./

RUN mkdir -p /out/dist && \
    CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/dist/ocula-agent-linux-amd64 ./cmd/ocula-agent && \
    CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o /out/dist/ocula-agent-linux-arm64 ./cmd/ocula-agent && \
    CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o /out/dist/ocula-agent-darwin-arm64 ./cmd/ocula-agent && \
    CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/dist/ocula-agent-darwin-amd64 ./cmd/ocula-agent && \
    awk -F'"' '/^const agentVersion = / {print $2}' cmd/ocula-agent/main.go > /out/dist/version.txt && test -s /out/dist/version.txt && \
    cd /out/dist && sha256sum ocula-agent-* > checksums.sha256

FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS windows-builder
WORKDIR /src/windows-agent
RUN apk add --no-cache bash zip
COPY agent/go.mod /src/agent/go.mod
COPY agent/enroll/ /src/agent/enroll/
COPY agent/collector/ /src/agent/collector/
COPY agent/internal/ /src/agent/internal/
COPY windows-agent/ ./
RUN bash build.sh

# ==============================================================================
# Stage 2: Build Next.js production bundle & generate Prisma Client
# ==============================================================================
FROM node:22-alpine AS web-builder

RUN apk add --no-cache openssl ca-certificates && \
    corepack enable && corepack prepare pnpm@8.9.2 --activate

WORKDIR /app/web

COPY web/package.json web/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile

COPY web/ ./
COPY docs/ /app/docs/
ARG NEXT_PUBLIC_OCULA_BASE_PATH=""
ENV NEXT_TELEMETRY_DISABLED=1 \
    NEXT_PUBLIC_OCULA_BASE_PATH=${NEXT_PUBLIC_OCULA_BASE_PATH}
RUN npx prisma generate && pnpm build

# ==============================================================================
# Stage 3: Lightweight production runtime image
# ==============================================================================
FROM node:22-alpine AS runner

RUN apk add --no-cache openssl ca-certificates curl iputils-ping && \
    corepack enable && corepack prepare pnpm@8.9.2 --activate

WORKDIR /app/web

ARG NEXT_PUBLIC_OCULA_BASE_PATH=""
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    NEXT_PUBLIC_OCULA_BASE_PATH=${NEXT_PUBLIC_OCULA_BASE_PATH} \
    PORT=3200 \
    HOSTNAME=0.0.0.0 \
    OCULA_AGENT_DIST_DIR=/app/agent/dist

COPY --from=agent-builder /out/dist /app/agent/dist
COPY --from=windows-builder /src/windows-agent/dist /app/windows-agent/dist
COPY --from=web-builder /app/web/package.json ./package.json
COPY --from=web-builder /app/web/pnpm-lock.yaml ./pnpm-lock.yaml
COPY --from=web-builder /app/web/next.config.ts ./next.config.ts
COPY --from=web-builder /app/web/tsconfig.json ./tsconfig.json
COPY --from=web-builder /app/web/node_modules ./node_modules
COPY --from=web-builder /app/web/.next ./.next
COPY --from=web-builder /app/web/public ./public
COPY --from=web-builder /app/web/prisma ./prisma
COPY --from=web-builder /app/web/src/lib ./src/lib

COPY deploy/docker-entrypoint.sh /app/docker-entrypoint.sh
COPY --chmod=u=rwX,go=rX deploy/engines/ /app/deploy/engines/
COPY deploy/guard/sync.py deploy/guard/*.conf deploy/guard/*.nft deploy/guard/*.service deploy/guard/*.timer deploy/guard/*.socket deploy/guard/guard.conf.example deploy/guard/README.md /app/deploy/guard/
RUN chmod +x /app/docker-entrypoint.sh
RUN node <<'JS'
const fs = require('node:fs');
const catalog = require('./src/lib/engine-catalog.json');
const dir = '/app/deploy/engines/packages';
async function verify() {
  if (!fs.existsSync(dir)) return;
  for (const [key, meta] of Object.entries(catalog)) {
    const file = dir + '/' + key + '.tgz';
    const hash = require('node:crypto').createHash('sha256');
    for await (const chunk of fs.createReadStream(file)) hash.update(chunk);
    if (fs.statSync(file).size !== meta.size || hash.digest('hex') !== meta.sha256) throw Error('Invalid engine package ' + key);
  }
}
verify().catch(error => { console.error(error.message); process.exitCode = 1; });
JS

EXPOSE 3200

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:3200${NEXT_PUBLIC_OCULA_BASE_PATH}/api/v1/health" >/dev/null || exit 1

ENTRYPOINT ["/app/docker-entrypoint.sh"]

# Optional single-host edition. Keep the standard Web image as the default.
FROM postgres:16-alpine AS standalone

RUN apk add --no-cache ca-certificates curl iputils-ping libstdc++ openssl tini && \
    adduser -D ocula && adduser -D ocula-logs
COPY --from=runner /usr/local/bin/node /usr/local/bin/node
COPY --from=runner /app /app
WORKDIR /app/web
ARG NEXT_PUBLIC_OCULA_BASE_PATH=""
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 \
    NEXT_PUBLIC_OCULA_BASE_PATH=${NEXT_PUBLIC_OCULA_BASE_PATH} \
    OCULA_AGENT_DIST_DIR=/app/agent/dist PORT=3200
COPY deploy/standalone.sh deploy/standalone-agent.cjs /app/
EXPOSE 3200
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=10s --timeout=5s --start-period=120s --retries=3 \
    CMD test -f /run/ocula-ready && su-exec postgres pg_isready -q -d ocula && \
        curl -fsS "http://127.0.0.1:3200${NEXT_PUBLIC_OCULA_BASE_PATH}/api/v1/health" >/dev/null || exit 1
ENTRYPOINT ["/sbin/tini", "--", "/bin/bash", "/app/standalone.sh"]

FROM runner AS production
