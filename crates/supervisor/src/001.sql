PRAGMA application_id=1129526577;
PRAGMA user_version=1;
CREATE TABLE identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1), image BLOB NOT NULL) STRICT;
CREATE TABLE journal(sequence INTEGER PRIMARY KEY CHECK(sequence>0), previous TEXT NOT NULL CHECK(length(previous)=64), payload BLOB NOT NULL, digest TEXT NOT NULL CHECK(length(digest)=64)) STRICT;
CREATE TABLE high_water(singleton INTEGER PRIMARY KEY CHECK(singleton=1), sequence INTEGER NOT NULL CHECK(sequence>=0), digest TEXT NOT NULL CHECK(length(digest)=64)) STRICT;
