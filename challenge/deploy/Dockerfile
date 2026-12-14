# The public challenge in a container. Build from the repository root:
#   docker compose -f challenge/deploy/compose.yml build
FROM node:24-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci --no-audit --no-fund
COPY tsconfig.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

FROM node:24-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8
ENV NODE_ENV=production
WORKDIR /app
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json ./
COPY dashboard ./dashboard
COPY challenge ./challenge
# The agent's key, rules, secrets and history live in /data, a volume only this container mounts.
RUN mkdir /data && chown node:node /data
USER node
WORKDIR /data
CMD ["node", "/app/challenge/server.mjs"]
