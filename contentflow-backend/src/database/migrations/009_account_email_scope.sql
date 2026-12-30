-- A website owner can also have a separate platform login. Keep each namespace unique.
CREATE TABLE accounts_new(
 id TEXT PRIMARY KEY,
 email TEXT NOT NULL COLLATE NOCASE,
 password_hash TEXT,
 role TEXT NOT NULL CHECK(role IN ('super_admin','owner','viewer')),
 status TEXT NOT NULL CHECK(status IN ('active','invited','disabled')),
 created_at TEXT NOT NULL
);
INSERT INTO accounts_new SELECT id,email,password_hash,role,status,created_at FROM accounts;
DROP TABLE accounts;
ALTER TABLE accounts_new RENAME TO accounts;
CREATE UNIQUE INDEX accounts_owner_email ON accounts(email) WHERE role='owner';
CREATE UNIQUE INDEX accounts_platform_email ON accounts(email) WHERE role IN ('super_admin','viewer');
