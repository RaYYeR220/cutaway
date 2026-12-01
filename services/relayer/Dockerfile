# Build context: produced by services/relayer/pack.sh (root manifest, packages/sdk, services/relayer, deployments).
FROM node:22-slim
WORKDIR /app
COPY . .
RUN npm install --omit=dev --no-audit --no-fund
ENV PORT=8080 NODE_ENV=production CUTAWAY_DEPLOYMENTS=/app/deployments/diana.json
EXPOSE 8080
CMD ["node", "--import", "tsx", "services/relayer/src/server.ts"]
