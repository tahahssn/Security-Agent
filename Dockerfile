# syntax=docker/dockerfile:1
FROM node:22-alpine AS base
WORKDIR /app
RUN npm install -g pnpm@12.14.0

COPY package.json pnpm-workspace.yaml tsconfig.base.json tsconfig.json ./
COPY packages/ ./packages/
COPY apps/ ./apps/
COPY migrations/ ./migrations/
COPY policies/ ./policies/

RUN pnpm install --frozen-lockfile=false

FROM base AS demo-mcp-server
WORKDIR /app/apps/demo-mcp-server
EXPOSE 3001
CMD ["pnpm", "start"]

FROM base AS gateway
WORKDIR /app/apps/gateway
EXPOSE 3000
CMD ["pnpm", "start"]

FROM base AS control-api
WORKDIR /app/apps/control-api
EXPOSE 8080
CMD ["pnpm", "start"]

FROM base AS dashboard
WORKDIR /app/apps/dashboard
EXPOSE 5173
CMD ["pnpm", "start"]
