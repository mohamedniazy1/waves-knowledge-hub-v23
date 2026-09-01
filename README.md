# Waves Knowledge Hub V25 — Secure PostgreSQL Edition

V25 adds authenticated access control to the V23 full-stack application:

- Frontend: existing V25 UI
- Backend: Node.js + Express
- Database: PostgreSQL
- Persistence: all operational modules are stored as JSONB records in PostgreSQL
- API: `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, authenticated state endpoints, and `GET /api/health`
- Authentication: seven-day, `HttpOnly`, `SameSite=Lax` server sessions; only a token hash is stored in PostgreSQL
- Account security: every signed-in user can change their password; this invalidates the user’s other active sessions.
- Security controls: authenticated write requests require CSRF protection and administrative security activity is recorded in PostgreSQL.
- Request protection: all authenticated data-changing API requests require a per-session CSRF token, automatically handled by the V25 frontend.
- Roles: `admin` (all access), `editor` (read/write operations), `viewer` (read-only)
- Administration: an administrator can create accounts, change other users’ roles, or enable/disable their access from **Administration → Users & Access**. Changes revoke that user’s active sessions.
- Account recovery: administrators can issue a temporary password for another user from **Users & Access**; the target user’s existing sessions are immediately revoked.

## Fastest setup with Docker

1. Install Docker Desktop.
2. Open a terminal in this folder.
3. Run:

```bash
docker compose up -d
```

4. Create a `.env` file beside `docker-compose.yml` with `INITIAL_ADMIN_EMAIL`, a unique 12+ character `INITIAL_ADMIN_PASSWORD`, and optionally `INITIAL_ADMIN_NAME`; then open `http://localhost:3000`.

The first launch creates the PostgreSQL schema automatically. The frontend sends its initial demo state to PostgreSQL on first load.

When upgrading an existing local database, restart the app with `docker compose up -d --force-recreate app`. The app applies the non-destructive schema updates automatically.

## Without Docker

Create a PostgreSQL database, run `db/schema.sql`, then:

```bash
cd backend
npm install
copy .env.example .env
# edit .env: set DATABASE_URL and the initial administrator credentials
npm start
```

Then open `http://localhost:3000`.

## Important production note

Do not put PostgreSQL credentials inside the frontend. Credentials stay in the backend `.env` / server environment.

For production, serve over HTTPS and set `COOKIE_SECURE=true`; use a managed secret store for all credentials, backups, migrations, CSRF protection if cross-site flows are introduced, and per-record CRUD endpoints before exposing the system publicly. The initial-admin variables are used only when that email does not already exist; remove them after provisioning.
