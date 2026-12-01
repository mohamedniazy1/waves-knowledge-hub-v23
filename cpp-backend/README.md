# Waves Knowledge Hub — C++ API migration

This is an isolated C++ implementation developed beside the existing Node.js
service. The current Node.js deployment remains the production service until
the C++ build, route compatibility, and end-to-end behavior have been verified.

## Implemented routes

- `GET /api/health` — PostgreSQL `SELECT 1`
- `POST /api/auth/login` — verifies existing Node.js scrypt password hashes,
  creates seven-day sessions and CSRF tokens
- `GET /api/auth/me`
- `POST /api/auth/logout`
- `POST /api/auth/change-password`
- `GET /api/users` — administrator-only user listing
- `POST /api/users` — create an account
- `PATCH /api/users/:id` — update role or account activation
- `POST /api/users/:id/reset-password` — administrator password reset
- `GET /api/security-audit` — administrator-only audit feed
- `GET /api/state`
- `POST /api/state` — transactionally updates submitted modules using the
  existing JSONB table and module names

The server can also mount the existing frontend directory. Set
`FRONTEND_DIR` to its absolute path; the default is `frontend` relative to
the process working directory.

## Compatibility and security notes

- Password hashing uses OpenSSL scrypt with Node.js-compatible parameters and
  the existing stored salt format (N=16384, r=8, p=1, 64-byte key).
- Existing session cookie names, seven-day expiry, role permissions, CSRF
  header, and common security response headers are retained.
- No schema migration is required. The C++ service does not create, alter,
  truncate, or delete database tables.
- The implementation is a migration slice, not yet a production replacement.
  It still needs end-to-end tests against a disposable copy of the current
  database, plus a full browser/API regression test before traffic is switched.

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

Run from the repository root:

```bash
DATABASE_URL='postgresql://USER:PASSWORD@HOST:5432/DBNAME' \
FRONTEND_DIR=frontend PORT=8080 ./cpp-backend/build/waves-cpp-api
```

## Docker image

Build from the repository root:

```bash
docker build -f cpp-backend/Dockerfile -t waves-knowledge-hub-cpp .
```

The image includes the C++ API and the current frontend assets. It is separate
from the root Node.js Dockerfile and does not change the active Railway service.

## Production safety

- Keep the current Node.js service active until C++ tests are complete.
- Configure secrets only in the runtime environment; never commit credentials.
- Keep the existing PostgreSQL service and persistent volume.
- Test writes against a disposable database before production rollout.
