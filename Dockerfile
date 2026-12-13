FROM node:22-alpine AS builder
WORKDIR /app
RUN apk add --no-cache git
COPY package.json package-lock.json tsconfig.base.json ./
COPY packages ./packages
COPY apps ./apps
COPY infra ./infra
RUN npm ci && npm run build && npm prune --omit=dev

FROM node:22-alpine
WORKDIR /app
RUN apk add --no-cache git && mkdir -p /data /reports /workspace && chown -R node:node /app /data /reports /workspace
ENV NODE_ENV=production
ENV CODEPULSE_HOST=0.0.0.0
ENV CODEPULSE_PORT=4310
ENV CODEPULSE_DATA_DIR=/data
ENV CODEPULSE_DB_PATH=/data/codepulse.db
ENV CODEPULSE_EXPORT_ROOT=/reports
ENV CODEPULSE_MODELS_DIR=/data/models
COPY --from=builder --chown=node:node /app/package.json ./package.json
COPY --from=builder --chown=node:node /app/node_modules ./node_modules
COPY --from=builder --chown=node:node /app/packages ./packages
COPY --from=builder --chown=node:node /app/apps ./apps
COPY --from=builder --chown=node:node /app/infra ./infra
USER node
VOLUME ["/data", "/reports", "/workspace"]
EXPOSE 4310
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD node -e "fetch('http://127.0.0.1:4310/api/health').then((r)=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "packages/cli/dist/index.js", "ui", "--host", "0.0.0.0", "--port", "4310"]
