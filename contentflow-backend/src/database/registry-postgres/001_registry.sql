-- PostgreSQL registry baseline. The SQLite migration history is imported unchanged.
CREATE TABLE schema_migrations(name TEXT PRIMARY KEY, checksum TEXT NOT NULL, applied_at TEXT NOT NULL);
CREATE TABLE accounts(id TEXT PRIMARY KEY, email TEXT NOT NULL, password_hash TEXT, role TEXT NOT NULL CHECK(role IN ('super_admin','owner','viewer')), status TEXT NOT NULL CHECK(status IN ('active','invited','disabled')), created_at TEXT NOT NULL);
CREATE TABLE sessions(token_hash TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, expires_at BIGINT NOT NULL, csrf_hash TEXT NOT NULL);
CREATE INDEX sessions_expiry ON sessions(expires_at);
CREATE TABLE websites(id TEXT PRIMARY KEY, name TEXT NOT NULL, slug TEXT NOT NULL UNIQUE, status TEXT NOT NULL CHECK(status IN ('pending','active','inactive','failed')), owner_id TEXT NOT NULL REFERENCES accounts(id), created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE domains(id TEXT PRIMARY KEY, website_id TEXT NOT NULL REFERENCES websites(id), hostname TEXT, status TEXT NOT NULL CHECK(status IN ('not_configured','unverified','verified')), created_at TEXT NOT NULL);
CREATE TABLE databases(id TEXT PRIMARY KEY, website_id TEXT NOT NULL UNIQUE REFERENCES websites(id), provider TEXT NOT NULL, reference TEXT, status TEXT NOT NULL CHECK(status IN ('not_configured','pending','ready','failed')), created_at TEXT NOT NULL);
CREATE TABLE provisioning_jobs(id TEXT PRIMARY KEY, website_id TEXT NOT NULL UNIQUE REFERENCES websites(id), request_key TEXT NOT NULL UNIQUE, request_hash TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('queued','running','awaiting_infrastructure','failed','completed')), step TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, retryable INTEGER NOT NULL DEFAULT 0, error_code TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE website_config(website_id TEXT PRIMARY KEY REFERENCES websites(id), config_json TEXT NOT NULL, demo_json TEXT NOT NULL);
CREATE TABLE invitations(id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(id), digest TEXT NOT NULL UNIQUE, expires_at BIGINT NOT NULL, used_at TEXT);
CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE audit_logs(id TEXT PRIMARY KEY, actor_id TEXT REFERENCES accounts(id), action TEXT NOT NULL, target TEXT, outcome TEXT NOT NULL CHECK(outcome IN ('success','failure')), detail TEXT, created_at TEXT NOT NULL);
CREATE INDEX audit_created_idx ON audit_logs(created_at DESC);
CREATE TABLE errors(id TEXT PRIMARY KEY, request_id TEXT NOT NULL, code TEXT NOT NULL, route TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE INDEX errors_created_idx ON errors(created_at DESC);
CREATE TABLE rate_windows(key TEXT PRIMARY KEY, count INTEGER NOT NULL, reset_at BIGINT NOT NULL);
CREATE TABLE demo_sites(
 website_id TEXT PRIMARY KEY REFERENCES websites(id),
 fixture_key TEXT NOT NULL UNIQUE CHECK(fixture_key IN ('example-blog','tech-journal')),
 created_at TEXT NOT NULL
);
CREATE TABLE managed_sites (
 website_id TEXT PRIMARY KEY REFERENCES websites(id), site_id TEXT NOT NULL UNIQUE,
 port_base INTEGER UNIQUE, template_version TEXT, preview_url TEXT, owner_revealed_at TEXT,
 created_at TEXT NOT NULL
);
CREATE TABLE provisioning_steps (
 job_id TEXT NOT NULL REFERENCES provisioning_jobs(id), step TEXT NOT NULL, position INTEGER NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('pending','running','completed','failed')),
 started_at TEXT, finished_at TEXT, message TEXT, PRIMARY KEY(job_id,step)
);
CREATE INDEX provisioning_steps_job ON provisioning_steps(job_id,position);
-- Local operator account recovery. No plaintext recovery token or password is stored.
CREATE TABLE admin_password_recovery_tokens(
 token_hash TEXT PRIMARY KEY CHECK(length(token_hash)=64),
 account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 created_at BIGINT NOT NULL,
 expires_at BIGINT NOT NULL CHECK(expires_at>created_at),
 used_at BIGINT,
 revoked_at BIGINT,
 CHECK(used_at IS NULL OR revoked_at IS NULL)
);
CREATE INDEX admin_password_recovery_account_idx ON admin_password_recovery_tokens(account_id,expires_at);
-- Preserve the existing managed template checksum as the installed-code identity.
-- A semantic version is set only after successful verified deployment.
ALTER TABLE managed_sites ADD COLUMN installed_release_tag TEXT;
ALTER TABLE managed_sites ADD COLUMN installed_backend_commit TEXT;
ALTER TABLE managed_sites ADD COLUMN installed_frontend_commit TEXT;
ALTER TABLE managed_sites ADD COLUMN last_successful_update_at TEXT;

CREATE TABLE template_releases(
 tag TEXT PRIMARY KEY,
 name TEXT NOT NULL,
 backend_commit TEXT NOT NULL CHECK(length(backend_commit)=40),
 frontend_commit TEXT NOT NULL CHECK(length(frontend_commit)=40),
 published_at TEXT,
 notes_json TEXT NOT NULL,
 availability TEXT NOT NULL CHECK(availability IN ('available','stale','conflict')),
 approved INTEGER NOT NULL DEFAULT 0 CHECK(approved IN (0,1)),
 checked_at TEXT NOT NULL
);
CREATE TABLE version_deployments(
 id TEXT PRIMARY KEY,
 website_id TEXT NOT NULL REFERENCES websites(id),
 previous_release TEXT,
 target_release TEXT NOT NULL,
 backend_commit TEXT NOT NULL,
 frontend_commit TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('pending','in_progress','success','failed','rollback','blocked')),
 requested_by TEXT REFERENCES accounts(id),
 started_at TEXT NOT NULL,
 finished_at TEXT,
 backup_ref TEXT,
 migration_status TEXT NOT NULL DEFAULT 'not_run',
 verification_status TEXT NOT NULL DEFAULT 'not_run',
 rollback_status TEXT NOT NULL DEFAULT 'not_run',
 error_code TEXT,
 logs TEXT NOT NULL DEFAULT '[]',
 retry_of TEXT REFERENCES version_deployments(id) DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX version_deployments_website_time ON version_deployments(website_id,started_at DESC);
CREATE TABLE template_update_state(
 id INTEGER PRIMARY KEY CHECK(id=1),
 connection_json TEXT NOT NULL,
 current_master TEXT,
 checked_at TEXT NOT NULL
);
-- GitHub App device authorization credentials are sealed by Windows DPAPI CurrentUser.
-- Pending OAuth device codes are deliberately never persisted.
CREATE TABLE github_authorization(
 id INTEGER PRIMARY KEY CHECK(id=1),
 revision INTEGER NOT NULL DEFAULT 0,
 status TEXT NOT NULL CHECK(status IN ('disconnected','connected','expired','permission_error','connection_failed')),
 client_id TEXT,
 github_login TEXT,
 github_user_id TEXT,
 access_expires_at BIGINT,
 refresh_expires_at BIGINT,
 encrypted_tokens TEXT,
 error_code TEXT,
 updated_at BIGINT NOT NULL,
 CHECK(
  (status='connected' AND client_id IS NOT NULL AND github_login IS NOT NULL AND github_user_id IS NOT NULL
   AND access_expires_at IS NOT NULL AND refresh_expires_at IS NOT NULL AND encrypted_tokens IS NOT NULL)
  OR
  (status<>'connected' AND github_login IS NULL AND github_user_id IS NULL AND access_expires_at IS NULL
   AND refresh_expires_at IS NULL AND encrypted_tokens IS NULL)
 )
);
-- UI repository selection is metadata-only. Never modify the Master working tree,
-- change its git remotes, or alter existing website snapshot/database records.
CREATE TABLE master_repository_settings(
 id INTEGER PRIMARY KEY CHECK(id=1),
 mode TEXT NOT NULL CHECK(mode IN ('local','managed','disconnected')),
 revision INTEGER NOT NULL DEFAULT 0,
 updated_at TEXT NOT NULL
);
CREATE TABLE master_repository_slots(
 kind TEXT PRIMARY KEY CHECK(kind IN ('backend','frontend')),
 url TEXT NOT NULL,
 details_json TEXT NOT NULL,
 checked_at TEXT NOT NULL
);
-- A submitted administrator is scoped to one tenant. The salted master-compatible
-- verifier supports durable retry and idempotent same-request verification. It is
-- never returned by API, placed in the public manifest or stored as plaintext.
CREATE TABLE submitted_site_admins (
 website_id TEXT PRIMARY KEY REFERENCES websites(id) ON DELETE CASCADE,
 username TEXT NOT NULL,
 password_hash TEXT NOT NULL CHECK(length(password_hash)=171),
 verified_at TEXT,
 created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX accounts_owner_email ON accounts(lower(email)) WHERE role='owner';
CREATE UNIQUE INDEX accounts_platform_email ON accounts(lower(email)) WHERE role IN ('super_admin','viewer');
CREATE UNIQUE INDEX domains_hostname ON domains(lower(hostname));
