# Waves Knowledge Hub — C++ API migration

This is an isolated C++ implementation of the core API routes, developed beside
the existing Node.js service. Production must remain on Node.js until the
remaining administration routes, static frontend hosting, and full integration
tests have been completed.

## Implemented in this migration slice

- `GET /api/health` — PostgreSQL `SELECT 1`
- `POST /api/auth/login` — verifies existing Node.js scrypt password hashes,
  creates seven-day sessions and CSRF tokens
- `GET /api/auth/me`
- `POST /api/auth/logout`
- `POST /api/auth/change-password`
- `GET /api/state`
- `POST /api/state` — transactionally replaces only the submitted modules,
  preserving the existing JSONB schema and module names
- Existing role permissions, session-cookie names, CSRF header, and security
  response headers are retained for these routes

Password hashing uses OpenSSL scrypt with the same parameters and stored format
as Node.js crypto.scrypt (N=16384, r=8, p=1, 64-byte key), so existing account
password hashes are intended to remain compatible.

## Not yet migrated

The administration endpoints (`/api/users`, user reset/update, and
`/api/security-audit`), frontend static-file hosting, and complete end-to-end
compatibility tests remain to be implemented. Do not point production traffic
to this service yet.

## Build

Requirements: CMake 3.20+, C++20 compiler, Git, PostgreSQL client development
headers, and OpenSSL development headers. CMake fetches pinned versions of
cpp-httplib and nlohmann/json.

Debian/Ubuntu:

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake git libpq-dev libssl-dev
cmake -S cpp-backend -B cpp-backend/build -DCMAKE_BUILD_TYPE=Release
cmake --build cpp-backend/build --config Release
```

Run locally:

```bash
DATABASE_URL='postgresql://USER:PASSWORD@HOST:5432/DBNAME' PORT=8080 ./cpp-backend/build/waves-cpp-api
```

## Production safety

- Keep the current Node.js service active until migration and tests are complete.
- Configure secrets only in the runtime environment; never commit credentials.
- This code does not create, alter, truncate, or delete database tables.
- State writes use the existing `app_records` table and a transaction. Test
  against a disposable database before production rollout.
- Preserve the existing PostgreSQL service and persistent volume.
