-- UI repository selection is metadata-only. Never modify the Master working tree,
-- change its git remotes, or alter existing website snapshot/database records.
CREATE TABLE master_repository_settings(
 id INTEGER PRIMARY KEY CHECK(id=1),
 mode TEXT NOT NULL CHECK(mode IN ('local','managed','disconnected')),
 revision INTEGER NOT NULL DEFAULT 0,
 updated_at TEXT NOT NULL
);
INSERT INTO master_repository_settings VALUES(1,'local',0,datetime('now'));
CREATE TABLE master_repository_slots(
 kind TEXT PRIMARY KEY CHECK(kind IN ('backend','frontend')),
 url TEXT NOT NULL,
 details_json TEXT NOT NULL,
 checked_at TEXT NOT NULL
);