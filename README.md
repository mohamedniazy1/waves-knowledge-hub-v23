# Kernivo — Operations & Knowledge Workspace

Kernivo is an operations and knowledge workspace built on the existing secure full-stack foundation. This release begins the product rebrand while preserving the established application architecture:

- Frontend: responsive bilingual interface with light/dark themes
- Operations workspace: overview, inbox, B2B CRM, disputes, knowledge, yachts, partners, refunds, analytics, notifications, audit and administration
- Task management: creates and tracks tasks using the existing `tasks` JSONB module; supports assignee, priority, due date, status, filters and retained cancellation history
- SLA watchlist: surfaces open B2B records using the currently stored `slaHours` field; it is a stored-value monitor, not yet a wall-clock SLA timer
- Backend: Node.js + Express
- Database: PostgreSQL
- Persistence: all operational modules are stored as JSONB records in PostgreSQL
- API: `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, authenticated state endpoints, and `GET /api/health`
- Authentication: password plus mandatory email OTP at every login; OTP codes are six digits, expire after five minutes, are single-use, rate-limited, and stored only as salted hashes. Seven-day `HttpOnly`, `SameSite=Lax` server sessions are created only after OTP verification; only a token hash is stored in PostgreSQL.
- Email delivery: Brevo transactional email API, configured with `BREVO_API_KEY`, `BREVO_SENDER_EMAIL`, and optional `BREVO_SENDER_NAME` environment variables. Keep credentials in Railway Variables; OTP login fails closed if email delivery is not configured.
- Account security: every signed-in user can change their password; this invalidates the user’s other active sessions.
- Security controls: authenticated write requests require CSRF protection and administrative security activity is recorded in PostgreSQL.
- Defense in depth: API-wide and login-specific rate limits, same-origin checks for mutating API requests, constant-time CSRF token comparison, session rotation at login, a restrictive browser Content Security Policy, HSTS in production, and additional cross-origin/security response headers.
- Rate-limit scope: the current limiter is process-local and appropriate for the current single-app-replica deployment. If the app is scaled to multiple replicas, move rate-limit counters to a shared store before relying on a global per-IP limit.
- Request protection: all authenticated data-changing API requests require a per-session CSRF token, automatically handled by the V25 frontend.
- Roles: `admin` (all access), `editor` (read/write operations), `viewer` (read-only)
- Administration: an administrator can create accounts, change other users’ roles, or enable/disable their access from **Administration → Users & Access**. Changes revoke that user’s active sessions.
- Account recovery: administrators can issue a temporary password for another user from **Users & Access**; the target user’s existing sessions are immediately revoked.

## Data and feature boundaries

- The V30 task workspace reuses the existing `state.tasks` collection; it does not add tables or require a database migration.
- The B2B SLA panel uses existing case fields and existing role checks. Accurate elapsed-time SLA timers, notification scheduling, and escalation automation require explicit due-time and event-history design before implementation.
- Demo seed records are illustrative. Do not treat seeded KPI values or sample records as verified business performance.
- New write controls check the existing `state:write` permission; viewer accounts remain read-only.

## Roadmap

1. Replace demo analytics with transparent calculations over real operational records.
2. Add auditable SLA due-time policies and scheduled notifications.
3. Expand task assignment, comments, attachments and activity history without weakening role enforcement.
4. Add marine maintenance and reservation workflows after confirming operational data requirements.
5. Improve knowledge search and retrieval before introducing any external AI service or sending company data outside the platform.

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

## Railway deployment — PostgreSQL connection

The API must receive a PostgreSQL connection URL from the Railway database service. The application deliberately refuses to fall back to `localhost:5432` in production.

1. In the Railway project, confirm that a PostgreSQL service exists and is running.
2. Open the **API application service** (the service running `node server.js`) → **Variables**.
3. Add a variable named `DATABASE_URL` with a Railway reference to the PostgreSQL service's `DATABASE_URL`, for example:

```text
${{Postgres.DATABASE_URL}}
```

Replace `Postgres` with the exact name of your PostgreSQL service if it is named differently. Use the internal service reference, not `localhost` and not a URL copied from the frontend.
4. Save the variable and redeploy the API service. Keep the existing PostgreSQL service and its volume; do not delete or recreate the database.

The startup log should report `Connecting to PostgreSQL host: <database-host>` and then `Kernivo running on port ...`. If `DATABASE_URL` is missing or invalid, startup now stops with an explicit configuration error instead of attempting localhost.

## Important production note

Do not put PostgreSQL credentials inside the frontend. Credentials stay in the backend `.env` / server environment.

For production, serve over HTTPS and set `COOKIE_SECURE=true`; use a managed secret store for all credentials, backups, migrations, CSRF protection if cross-site flows are introduced, and per-record CRUD endpoints before exposing the system publicly. The initial-admin variables are used only when that email does not already exist; remove them after provisioning.


## Product identity

- Product name: **Kernivo**
- Positioning: Operations & Knowledge Workspace
- The existing database, authentication, session security, roles and permissions remain in place during the rebrand.
- Existing storage keys and security cookie names are intentionally retained for backward compatibility; they are implementation identifiers, not user-facing branding.
- The Kernivo name is a product working name. Trademark and domain availability have not been legally cleared.
