-- A distinct selected representation, never an in-place migration of M1/M2.
CREATE TABLE identity (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  binding TEXT NOT NULL,
  container_id TEXT NOT NULL,
  mode TEXT NOT NULL CHECK(mode IN ('active','backup','restored'))
) STRICT;
CREATE TABLE journal (
  revision INTEGER PRIMARY KEY CHECK(revision>=0),
  kind TEXT NOT NULL CHECK(kind IN ('checkpoint','delta')),
  predecessor TEXT NOT NULL,
  digest TEXT NOT NULL UNIQUE,
  result_bytes INTEGER NOT NULL CHECK(result_bytes>0 AND result_bytes<=16777216),
  payload BLOB NOT NULL CHECK(length(payload)<=16777216)
) STRICT;
CREATE TABLE high_water (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  revision INTEGER NOT NULL REFERENCES journal(revision),
  sequence INTEGER NOT NULL CHECK(sequence>=0),
  claims INTEGER NOT NULL CHECK(claims>=0),
  attempts INTEGER NOT NULL CHECK(attempts>=0),
  digest TEXT NOT NULL
) STRICT;
CREATE TABLE migrations (
  version INTEGER PRIMARY KEY CHECK(version=3),
  source_sha256 TEXT NOT NULL
) STRICT;
PRAGMA application_id=1129073972;
PRAGMA user_version=3;
