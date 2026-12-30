CREATE TABLE IF NOT EXISTS master_site (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  site_id text NOT NULL CHECK (site_id ~ '^[a-z][a-z0-9_]{1,30}$'),
  primary_origin text NOT NULL,
  binding_hash text NOT NULL,
  version integer NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS master_domains (
  hostname text PRIMARY KEY,
  challenge text NOT NULL,
  verified_at timestamptz
);
