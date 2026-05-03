FROM node:22-bookworm-slim

WORKDIR /app/backend

RUN apt-get update \
  && apt-get install -y --no-install-recommends openssl \
  && rm -rf /var/lib/apt/lists/*

COPY backend/package*.json ./
COPY backend/prisma ./prisma

RUN npm install

COPY backend ./
COPY frontend ../frontend

EXPOSE 5000

CMD ["sh", "-c", "npm run db:deploy && npm start"]
