FROM node:20-alpine

WORKDIR /app

RUN apk add --no-cache vips-dev gcc g++ make python3

COPY package*.json ./
RUN npm ci --only=production

COPY src/ ./src/
COPY .env.example .env

RUN mkdir -p /app/images /app/data/campaigns /app/data/facebook_ips

ENV NODE_ENV=production
ENV PORT=3000

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://localhost:3000/health || exit 1

CMD ["node", "src/server.js"]