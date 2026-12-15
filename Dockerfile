# Runtime image for the gateway.
#
# Node 24 executes the TypeScript sources directly (type stripping), so there is
# no build step and no compiler in the runtime image. Dev dependencies are not
# installed at all.
#
# The image holds no secrets and no agent registry. Mount
# config/agents.json (or set AGENT_REGISTRY_PATH) and pass configuration as
# environment variables or a mounted env file.

FROM node:24-bookworm-slim

ENV NODE_ENV=production \
    GATEWAY_HOST=0.0.0.0 \
    GATEWAY_PORT=4100

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force

COPY db ./db
COPY src ./src
COPY config ./config

RUN useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin aeg \
 && mkdir -p /app/.data \
 && chown -R aeg:aeg /app

USER aeg

EXPOSE 4100

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:'+(process.env.GATEWAY_PORT||4100)+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "src/server.ts"]
