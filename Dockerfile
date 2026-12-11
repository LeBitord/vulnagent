# VulnAgent — image V2 (optimisée). La V1 (tag 1.0) partait de node:24-slim avec npm, Claude Code installé par npm
# et node_modules ; mesures comparées dans docs/benchmark.md.

# --- Construction : dépendances, regroupement du serveur en un seul fichier, binaire de Claude Code ---
FROM node:24-slim AS construction
ARG CLAUDE_CODE_VERSION=2.1.341
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --no-fund --no-audit
COPY shared ./shared
COPY mcp ./mcp
COPY web ./web
# Un seul fichier (serveur web + MCP + hooks + dépendances) : plus de node_modules dans l'image.
RUN npx esbuild web/server.mjs --bundle --minify --platform=node --format=esm --target=node24 --legal-comments=none \
      --banner:js="import { createRequire as __cr } from 'node:module'; const require = __cr(import.meta.url);" \
      --outfile=/app/web/server.mjs \
 && mkdir -p /app/web/public /app/node_modules/marked/lib /app/donnees \
 && cp web/public/* /app/web/public/ \
 && cp node_modules/marked/lib/marked.esm.js /app/node_modules/marked/lib/
# Claude Code est un binaire autonome : on ne garde que lui, sans npm.
RUN npm install -g --no-fund --no-audit @anthropic-ai/claude-code@${CLAUDE_CODE_VERSION} \
 && cp "$(npm root -g)/@anthropic-ai/claude-code/bin/claude.exe" /app/claude

# --- Exécution : distroless (Node seul, ni shell ni gestionnaire de paquets), utilisateur non root ---
FROM gcr.io/distroless/nodejs24-debian13:nonroot
# Même utilisateur que la V1 (1000) : un volume de données créé par la V1 reste utilisable.
USER 1000:1000
WORKDIR /app
COPY --from=construction --chown=1000:1000 /app /app
COPY --from=construction --chown=1000:1000 /app/donnees /data
COPY --chown=1000:1000 agent ./agent
ENV NODE_ENV=production \
    HOME=/home/node \
    DATA_DIR=/data \
    PORT=8700 \
    CLAUDE_BIN=/app/claude \
    DISABLE_AUTOUPDATER=1 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
VOLUME ["/data"]
EXPOSE 8700
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD ["/nodejs/bin/node", "-e", "fetch('http://127.0.0.1:8700/api/sante').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]
# Le point d'entrée de l'image est node ; tas JavaScript plafonné (le serveur n'a presque rien en mémoire).
CMD ["--max-old-space-size=48", "web/server.mjs"]
