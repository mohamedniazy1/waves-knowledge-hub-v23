# Waves Knowledge Hub — C++ API (migration starter)

This directory contains an isolated C++ API service. It is deliberately separate
from the current Node.js backend so the production deployment and PostgreSQL
data remain untouched while the migration is developed and tested.

## Current scope

- HTTP server using cpp-httplib
- PostgreSQL connectivity through libpq
- `GET /api/health` executes `SELECT 1` and returns the same basic health
  response shape as the existing API
- Reads `PORT` (defaults to `8080`) and `DATABASE_URL` from the environment

This is only the first migration slice. It does **not** yet implement login,
sessions, CSRF protection, roles, audit logging, or the application state APIs.
Do not route production traffic to this service until those features and all
required API endpoints have been migrated and tested.

## Build requirements

- CMake 3.20+
- A C++20 compiler
- PostgreSQL client development library (libpq)
- Git and network access during CMake configuration to fetch pinned dependencies

On Debian/Ubuntu, install the system build tools and PostgreSQL headers:

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake git libpq-dev
```

Build:

```bash
cmake -S cpp-backend -B cpp-backend/build -DCMAKE_BUILD_TYPE=Release
cmake --build cpp-backend/build --config Release
```

Run locally:

```bash
DATABASE_URL='postgresql://USER:PASSWORD@HOST:5432/DBNAME' PORT=8080 ./cpp-backend/build/waves-cpp-api
```

Then request `GET http://localhost:8080/api/health`.

## Production safety

- Keep the existing Node.js service as the active production service during migration.
- Supply secrets only through the service environment; never commit a real
  `DATABASE_URL`.
- This service performs a read-only `SELECT 1` health check. It does not create,
  alter, truncate, or delete database objects or records.
- Do not remove the current PostgreSQL service or its persistent volume.
