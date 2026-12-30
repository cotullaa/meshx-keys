FROM node:22-alpine

ENV NODE_ENV=production
WORKDIR /app

COPY package.json ./
COPY server ./server
COPY public ./public

RUN mkdir -p /data && chown -R node:node /app /data
USER node

EXPOSE 4500
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:4500/api/health || exit 1
CMD ["node", "server/index.js"]
