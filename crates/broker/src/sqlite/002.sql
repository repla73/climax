CREATE TABLE high_water (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  revision INTEGER NOT NULL REFERENCES history(revision),
  sequence INTEGER NOT NULL CHECK(sequence>=0),
  claims INTEGER NOT NULL CHECK(claims>=0),
  attempts INTEGER NOT NULL CHECK(attempts>=0)
) STRICT;
CREATE VIEW current_image AS SELECT CAST(image AS TEXT) AS image FROM history
  WHERE revision=(SELECT revision FROM high_water WHERE singleton=1);
CREATE VIEW operations AS SELECT op.key AS operation_id, op.value AS facts
  FROM current_image, json_each(current_image.image,'$.operations') AS op;
CREATE VIEW retry_claims AS SELECT claim.key AS slot, json_extract(claim.value,'$[1]') AS record
  FROM current_image, json_each(current_image.image,'$.claims') AS claim;
CREATE VIEW authority AS SELECT operation_id,
  json_extract(json_extract(facts,'$.plan[1]'),'$.authority') AS snapshot FROM operations;
CREATE VIEW workspaces AS SELECT operation_id,
  json_extract(json_extract(facts,'$.plan[1]'),'$.identity') AS identity FROM operations;
PRAGMA user_version=2;
