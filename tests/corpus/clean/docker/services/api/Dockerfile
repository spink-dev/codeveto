# syntax=docker/dockerfile:1.7
ARG NODE_IMAGE=node:22.11.0-bookworm-slim

FROM ${NODE_IMAGE} AS deps
WORKDIR /app
ARG NPM_TOKEN
COPY package.json package-lock.json .env.example ./
RUN --mount=type=secret,id=NPM_TOKEN,env=NPM_TOKEN \
    echo "//registry.npmjs.org/:_authToken=\${NPM_TOKEN}" > .npmrc \
    && npm ci --omit=dev \
    && rm -f .npmrc

FROM debian:stable-20241111-slim AS tools
ARG TOOL_VERSION=1.4.2
ARG TOOL_SHA256
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && curl -fsSLo /usr/local/bin/tool "https://downloads.example.org/tool/${TOOL_VERSION}/tool-linux-amd64" \
    && echo "${TOOL_SHA256}  /usr/local/bin/tool" | sha256sum -c - \
    && chmod 0755 /usr/local/bin/tool \
    && rm -rf /var/lib/apt/lists/*

FROM gcr.io/distroless/nodejs22-debian12:nonroot
ENV NODE_ENV=production \
    OAUTH_TOKEN_URL=https://auth.example.org/oauth/token \
    OAUTH_TOKEN_ENDPOINT=https://auth.example.org/oauth/token
COPY --from=deps /app/node_modules /app/node_modules
COPY --from=tools /usr/local/bin/tool /usr/local/bin/tool
COPY certs/ca.crt /etc/ssl/certs/internal-ca.crt
COPY dist/ /app/dist/
WORKDIR /app
CMD ["dist/server.js"]
