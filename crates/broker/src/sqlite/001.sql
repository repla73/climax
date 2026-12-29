CREATE TABLE identity (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  binding TEXT NOT NULL,
  container_id TEXT NOT NULL,
  mode TEXT NOT NULL CHECK(mode IN ('active','backup','restored'))
) STRICT;
CREATE TABLE history (
  revision INTEGER PRIMARY KEY CHECK(revision>=0),
  predecessor TEXT NOT NULL,
  digest TEXT NOT NULL UNIQUE,
  image BLOB NOT NULL CHECK(length(image)<=16777216)
) STRICT;
CREATE TABLE migrations (
  version INTEGER PRIMARY KEY,
  source_sha256 TEXT NOT NULL
) STRICT;
PRAGMA application_id=1129073972;
PRAGMA user_version=1;
