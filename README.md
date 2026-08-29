# Waves Knowledge Hub V23 — PostgreSQL Edition

V23 converts the V22 standalone HTML into a small full-stack application:

- Frontend: existing V22 UI
- Backend: Node.js + Express
- Database: PostgreSQL
- Persistence: all operational modules are stored as JSONB records in PostgreSQL
- API: `GET /api/state`, `POST /api/state`, `GET /api/health`
- Local fallback: localStorage is used only when the API/database is unavailable

## Fastest setup with Docker

1. Install Docker Desktop.
2. Open a terminal in this folder.
3. Run:

```bash
docker compose up -d
```

4. Open `http://localhost:3000`.

The first launch creates the PostgreSQL schema automatically. The frontend sends its initial demo state to PostgreSQL on first load.

## Without Docker

Create a PostgreSQL database, run `db/schema.sql`, then:

```bash
cd backend
npm install
copy .env.example .env
# edit .env and set DATABASE_URL
npm start
```

Then open `http://localhost:3000`.

## Important production note

Do not put PostgreSQL credentials inside the frontend. Credentials stay in the backend `.env` / server environment.

For a production deployment, add authentication, role-based access control, HTTPS, backups, migrations, and per-record CRUD endpoints before exposing the system publicly.
