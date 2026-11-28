FROM node:22.11-bookworm-slim
ENV NODE_EXTRA_CA_CERTS=/etc/ssl/private-ca.pem
WORKDIR /app
COPY --chown=node:node . .
RUN npm ci --omit=dev \
 && chmod -R 750 /app \
 && curl -fsSL https://downloads.example.com/healthcheck -o /usr/local/bin/healthcheck
USER node
CMD ["node", "server.js"]
