FROM --platform=$BUILDPLATFORM node:24-bookworm-slim AS dependencies
WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && mkdir -m 0700 data

FROM node:24-bookworm-slim
WORKDIR /app
COPY package.json package-lock.json ./
COPY --from=dependencies /build/node_modules ./node_modules
COPY --from=dependencies --chown=1000:1000 /build/data ./data
COPY src/node.mjs src/relay-updater.mjs src/relay-release.mjs ./src/
USER node
ENV RELAY_DATA_DIR=/app/data
VOLUME ["/app/data"]
CMD ["node", "src/node.mjs"]
