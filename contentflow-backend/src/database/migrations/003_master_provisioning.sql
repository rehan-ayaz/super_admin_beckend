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
