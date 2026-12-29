-- Version 1 recorded the latest DNS attempt, even if it failed. Only
-- backfill timestamps that can be attributed to a successful lookup.
ALTER TABLE dns ADD COLUMN succeeded INT;
UPDATE dns SET succeeded=checked WHERE error='';
ALTER TABLE certificates ADD COLUMN missed INT NOT NULL DEFAULT 0;
ALTER TABLE certificates ADD COLUMN verified INT;
UPDATE certificates SET verified=seen WHERE error='';

CREATE TABLE refreshes(
  monitor_id INT REFERENCES monitors ON DELETE CASCADE,
  kind TEXT CHECK(kind IN ('dns','domain')),
  requested INT NOT NULL, pending INT NOT NULL,
  PRIMARY KEY(monitor_id,kind)
) WITHOUT ROWID;
