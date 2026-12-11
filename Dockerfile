# VulnAgent — image V1 (Node 24 slim + Claude Code). La V2 optimisée viendra comparer la RAM et le CPU.
FROM node:24-slim

ARG CLAUDE_CODE_VERSION=2.1.341
ENV NODE_ENV=production \
    DATA_DIR=/data \
    PORT=8700 \
    DISABLE_AUTOUPDATER=1 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1

RUN npm install -g --no-fund --no-audit @anthropic-ai/claude-code@${CLAUDE_CODE_VERSION} \
 && npm cache clean --force \
 && mkdir -p /data && chown node:node /data

WORKDIR /app
COPY --chown=node:node package.json package-lock.json ./
RUN npm ci --omit=dev --no-fund --no-audit && npm cache clean --force
COPY --chown=node:node shared ./shared
COPY --chown=node:node mcp ./mcp
COPY --chown=node:node agent ./agent
COPY --chown=node:node web ./web

USER node
VOLUME ["/data"]
EXPOSE 8700
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD node -e "fetch('http://127.0.0.1:'+process.env.PORT+'/api/sante').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "web/server.mjs"]
