# Osmium main server + relay in one Railway service / one public port.
# Based on OsmiumRemote/OsmiumServer (Apache-2.0), see PATCHES.md.
FROM node:24-bookworm-slim AS deps
WORKDIR /app
COPY package.json ./
RUN --mount=type=cache,target=/root/.npm npm install --omit=dev --ignore-scripts

FROM node:24-bookworm-slim
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY package.json LICENSE README.md README-CN.md ./
COPY src ./src
COPY OsmiumRelay ./OsmiumRelay
COPY railway ./railway
ENV OSMIUM_RAILWAY_RELAY=1
ENV DATA_DIR=/app/data
ENV SQLITE_DB_PATH=/app/data/osmium.db
# Railway injects PORT and RAILWAY_PUBLIC_DOMAIN; PUBLIC_ORIGIN may be set
# explicitly instead. Mount a Railway volume at /app/data.
CMD ["node", "railway/start.mjs"]
