CREATE TABLE fixture_identity(website_id TEXT PRIMARY KEY, slug TEXT NOT NULL UNIQUE);
CREATE TABLE site_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE posts(id INTEGER PRIMARY KEY, slug TEXT NOT NULL UNIQUE,title TEXT NOT NULL,summary TEXT NOT NULL,content TEXT NOT NULL,published_at TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN ('published','draft')));
CREATE INDEX posts_published ON posts(status,published_at);
