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
 retry_of TEXT REFERENCES version_deployments(id)
);
CREATE INDEX version_deployments_website_time ON version_deployments(website_id,started_at DESC);
CREATE TABLE template_update_state(
 id INTEGER PRIMARY KEY CHECK(id=1),
 connection_json TEXT NOT NULL,
 current_master TEXT,
 checked_at TEXT NOT NULL
);