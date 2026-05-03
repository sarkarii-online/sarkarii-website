# Sarkarii Secure API Portal

This stack now uses Prisma, PostgreSQL, and Docker while keeping the same secure auth and admin portal features.

## What it includes

- Prisma ORM with PostgreSQL
- Dockerized app and database
- Short-lived access tokens plus HttpOnly refresh-cookie sessions
- Refresh token rotation
- Password hashing with Node `crypto.scrypt`
- Strong password policy
- Role-based admin APIs
- Admin portal UI for users, locks, status, and role changes
- Audit logging
- Session management and revocation
- Login rate limiting and account lockout
- Security headers with `helmet`

## Run with Docker

1. From `D:\sarkarii\website`, run `docker compose up --build`
2. Open `http://localhost:5000`

## Run locally with Postgres in Docker

1. From `D:\sarkarii\website`, run `docker compose up -d postgres`
2. Open a terminal in `D:\sarkarii\website\backend`
3. Run `npm install`
4. Run `npm run db:deploy`
5. Run `npm start`

## Create future migrations

When you change the Prisma schema, run this from `D:\sarkarii\website\backend`:

`npm run db:migrate -- --name your_change_name`

## Create an admin

Run this from `D:\sarkarii\website\backend`:

`npm run seed:admin -- --email admin@example.com --password "Strong#Password123" --name "Site Admin"`

## Open psql

Run this from `D:\sarkarii\website`:

`docker compose exec postgres psql -U sarkarii -d sarkarii`

## Important files

- Prisma schema: `backend/prisma/schema.prisma`
- Local env template: `backend/.env.example`
- Docker services: `docker-compose.yml`

## Important env vars

- `DATABASE_URL`
- `AUTH_SECRET`
- `PASSWORD_PEPPER`
- `NODE_ENV=production`
- `TRUST_PROXY=true` when you are behind a reverse proxy

Before production use, replace the development secrets in `backend/.env`.
