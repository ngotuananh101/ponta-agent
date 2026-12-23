FROM node:26-alpine AS deps
WORKDIR /app
RUN npm install -g pnpm@12.29.0
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml ./
COPY apps/web/package.json apps/web/package.json
COPY packages/claude-adapter/package.json packages/claude-adapter/package.json
COPY packages/pusher-transport/package.json packages/pusher-transport/package.json
RUN pnpm install --frozen-lockfile --filter @ponta/web...

FROM node:26-alpine AS builder
WORKDIR /app
RUN npm install -g pnpm@12.29.0
COPY --from=deps /app/node_modules ./node_modules
COPY --from=deps /app/apps/web/node_modules ./apps/web/node_modules
COPY --from=deps /app/packages/pusher-transport/node_modules ./packages/pusher-transport/node_modules
COPY package.json pnpm-workspace.yaml turbo.json ./
COPY apps/web ./apps/web
COPY packages/pusher-transport ./packages/pusher-transport
RUN pnpm --filter @ponta/pusher-transport build && pnpm --filter @ponta/web build

FROM node:26-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
RUN addgroup -S ponta && adduser -S ponta -G ponta
COPY --from=builder /app/apps/web/.next/standalone ./
COPY --from=builder /app/apps/web/.next/static ./apps/web/.next/static
USER ponta
EXPOSE 3000
CMD ["node", "apps/web/server.js"]
