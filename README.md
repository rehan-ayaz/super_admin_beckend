# ContentFlow Super Admin API

The Fastify API lives in `contentflow-backend/`. The website provisioning adapter and Windows setup scripts share this repository. The separate Next.js dashboard runs on port 3002 and calls the API on port 4002.

## Local setup on Windows

Use Node.js 24+, npm and PostgreSQL. Run these commands from the backend checkout root. For the combined launcher and browser tests, clone the dashboard into the ignored sibling of the API package.

```powershell
git clone https://github.com/rehan-ayaz/super_admin_frontend.git contentflow-frontend
npm ci --prefix contentflow-backend
npm run build --prefix contentflow-backend
npm ci --prefix contentflow-frontend
npm run build --prefix contentflow-frontend
```

Set `CONTENTFLOW_PG_BIN` to the PostgreSQL binaries directory. For managed websites set `CF_MASTER_ROOT` to the separate template checkout containing `blog-cms-backend` and `blog-cms-frontend` with their dependencies installed. Set `MASTER_PG_BIN` and `MASTER_REDIS_EXE` for provisioning.

For a fresh local installation, run `.\initialize-local.ps1` once to initialize the registry and choose the first Super Admin. This creates a SQLite registry. To switch to PostgreSQL, follow the migration below before launching. For the optional demo sites, run `npm run demo:seed --prefix contentflow-backend` and then `.\initialize-demo-postgres.ps1` before migration.

Start the built services with `.\start-local.ps1`. Check http://127.0.0.1:4002/api/health and open http://127.0.0.1:3002. For API-only development, run `npm run dev` from `contentflow-backend` with the template or demo configuration set.

## PostgreSQL registry

The Super Admin registry uses `contentflow_super_admin` on local port 55434 after cutover. Each managed site has its own database. Keep the private `.local/` directory outside Git.

1. Stop the API and take a consistent backup using `npm run backup` from `contentflow-backend`.
2. Run `.\initialize-registry-postgres.ps1` from the checkout root to initialize a new cluster.
3. From `contentflow-backend`, run `node dist/scripts/import-registry.js <verified-sqlite-backup> rehearsal`. After successful verification, repeat with `cutover` using the final verified backup.
4. Only after a successful cutover, write `contentflow_super_admin` to `.local/registry-postgres/active` at the checkout root. Start the services and verify the health endpoint reports PostgreSQL.

For password recovery, configure `SUPER_ADMIN_SMTP_CONFIG` using a private SMTP configuration file. See `contentflow-backend/.env.example` for other settings.

## Checks

Run `npm test` from `contentflow-backend` and `node --test master-adapter/*.test.mjs` from the checkout root. Run integration checks only with isolated test databases.
