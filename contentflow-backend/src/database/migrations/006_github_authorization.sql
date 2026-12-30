-- GitHub App device authorization credentials are sealed by Windows DPAPI CurrentUser.
-- Pending OAuth device codes are deliberately never persisted.
CREATE TABLE github_authorization(
 id INTEGER PRIMARY KEY CHECK(id=1),
 revision INTEGER NOT NULL DEFAULT 0,
 status TEXT NOT NULL CHECK(status IN ('disconnected','connected','expired','permission_error','connection_failed')),
 client_id TEXT,
 github_login TEXT,
 github_user_id TEXT,
 access_expires_at INTEGER,
 refresh_expires_at INTEGER,
 encrypted_tokens TEXT,
 error_code TEXT,
 updated_at INTEGER NOT NULL,
 CHECK(
  (status='connected' AND client_id IS NOT NULL AND github_login IS NOT NULL AND github_user_id IS NOT NULL
   AND access_expires_at IS NOT NULL AND refresh_expires_at IS NOT NULL AND encrypted_tokens IS NOT NULL)
  OR
  (status<>'connected' AND github_login IS NULL AND github_user_id IS NULL AND access_expires_at IS NULL
   AND refresh_expires_at IS NULL AND encrypted_tokens IS NULL)
 )
);
INSERT INTO github_authorization(id,status,updated_at) VALUES(1,'disconnected',0);
