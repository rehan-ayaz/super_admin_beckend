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
