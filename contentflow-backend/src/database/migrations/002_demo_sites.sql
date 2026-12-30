CREATE TABLE demo_sites(
 website_id TEXT PRIMARY KEY REFERENCES websites(id),
 fixture_key TEXT NOT NULL UNIQUE CHECK(fixture_key IN ('example-blog','tech-journal')),
 created_at TEXT NOT NULL
);
