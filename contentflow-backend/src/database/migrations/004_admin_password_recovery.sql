-- Local operator account recovery. No plaintext recovery token or password is stored.
CREATE TABLE admin_password_recovery_tokens(
 token_hash TEXT PRIMARY KEY CHECK(length(token_hash)=64),
 account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 created_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL CHECK(expires_at>created_at),
 used_at INTEGER,
 revoked_at INTEGER,
 CHECK(used_at IS NULL OR revoked_at IS NULL)
);
CREATE INDEX admin_password_recovery_account_idx ON admin_password_recovery_tokens(account_id,expires_at);
