CREATE TABLE meta(k TEXT PRIMARY KEY, v BLOB) WITHOUT ROWID;

CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT NOT NULL, login TEXT UNIQUE COLLATE NOCASE, email TEXT,
  pw BLOB, admin INT NOT NULL DEFAULT 0, tz TEXT NOT NULL DEFAULT 'UTC', created INT NOT NULL);
CREATE TABLE identities(issuer TEXT, subject TEXT, user_id INT NOT NULL REFERENCES users ON DELETE CASCADE,
  PRIMARY KEY(issuer, subject)) WITHOUT ROWID;
CREATE TABLE sessions(hash BLOB PRIMARY KEY, user_id INT NOT NULL REFERENCES users ON DELETE CASCADE,
  created INT NOT NULL, seen INT NOT NULL, agent TEXT) WITHOUT ROWID;
CREATE TABLE oidc_flows(state BLOB PRIMARY KEY, nonce TEXT NOT NULL, verifier TEXT NOT NULL,
  invite TEXT, expires INT NOT NULL) WITHOUT ROWID;

CREATE TABLE workspaces(id INTEGER PRIMARY KEY, name TEXT NOT NULL, created INT NOT NULL);
-- role: 1 viewer, 2 editor, 3 owner
CREATE TABLE memberships(workspace_id INT REFERENCES workspaces ON DELETE CASCADE,
  user_id INT REFERENCES users ON DELETE CASCADE, role INT NOT NULL CHECK(role BETWEEN 1 AND 3),
  PRIMARY KEY(workspace_id, user_id)) WITHOUT ROWID;
CREATE TABLE invitations(hash BLOB PRIMARY KEY, workspace_id INT NOT NULL REFERENCES workspaces ON DELETE CASCADE,
  role INT NOT NULL CHECK(role BETWEEN 1 AND 3), email TEXT NOT NULL DEFAULT '', expires INT NOT NULL) WITHOUT ROWID;

-- AUTOINCREMENT: history refers to monitors, channels and outages, so IDs are never reused
CREATE TABLE monitors(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INT NOT NULL REFERENCES workspaces ON DELETE CASCADE,
  name TEXT NOT NULL, url TEXT NOT NULL, method TEXT NOT NULL, every INT NOT NULL, timeout INT NOT NULL,
  expect TEXT NOT NULL, keyword TEXT NOT NULL DEFAULT '', redirects INT NOT NULL, threshold INT NOT NULL,
  cert_days INT NOT NULL, domain TEXT, created INT NOT NULL, paused INT, deleted INT, UNIQUE(workspace_id, id));
CREATE TABLE monitor_headers(monitor_id INT REFERENCES monitors ON DELETE CASCADE, name TEXT COLLATE NOCASE,
  value BLOB NOT NULL, PRIMARY KEY(monitor_id, name)) WITHOUT ROWID;
-- kind: 1 Slack, 2 Telegram
CREATE TABLE channels(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INT NOT NULL REFERENCES workspaces ON DELETE CASCADE,
  kind INT NOT NULL, name TEXT NOT NULL, config BLOB, deleted INT, UNIQUE(workspace_id, id));
CREATE TABLE monitor_channels(workspace_id INT NOT NULL, monitor_id INT, channel_id INT,
  PRIMARY KEY(monitor_id, channel_id),
  FOREIGN KEY(workspace_id, monitor_id) REFERENCES monitors(workspace_id, id) ON DELETE CASCADE,
  FOREIGN KEY(workspace_id, channel_id) REFERENCES channels(workspace_id, id) ON DELETE CASCADE) WITHOUT ROWID;

-- checks: 16 or 28 bytes each, see package check
CREATE TABLE recent(monitor_id INT REFERENCES monitors ON DELETE CASCADE, hour INT, checks BLOB NOT NULL,
  PRIMARY KEY(monitor_id, hour)) WITHOUT ROWID;
CREATE TABLE trend(monitor_id INT REFERENCES monitors ON DELETE CASCADE, tier INT, at INT, n INT NOT NULL,
  failed INT NOT NULL, p95 BLOB, PRIMARY KEY(monitor_id, tier, at)) WITHOUT ROWID;

-- an outage with "opened" set is an incident
CREATE TABLE outages(id INTEGER PRIMARY KEY, monitor_id INT NOT NULL REFERENCES monitors ON DELETE CASCADE,
  started INT NOT NULL, ended INT, opened INT, fails INT NOT NULL, code INT NOT NULL,
  by_pause INT NOT NULL DEFAULT 0);
CREATE INDEX outages_by_monitor ON outages(monitor_id, started);
CREATE UNIQUE INDEX outages_current ON outages(monitor_id) WHERE ended IS NULL;

-- kind: 1 down, 2 recovered, 3 certificate; next_at is set while delivery is pending
CREATE TABLE alerts(id INTEGER PRIMARY KEY, monitor_id INT NOT NULL REFERENCES monitors ON DELETE CASCADE,
  channel_id INT NOT NULL REFERENCES channels ON DELETE CASCADE, outage_id INT REFERENCES outages ON DELETE CASCADE,
  kind INT NOT NULL, created INT NOT NULL, done INT, attempts INT NOT NULL DEFAULT 0, next_at INT,
  code INT NOT NULL DEFAULT 0, error TEXT, fingerprint BLOB, cert_end INT);
CREATE INDEX alerts_due ON alerts(next_at) WHERE next_at IS NOT NULL;
CREATE INDEX alerts_by_outage ON alerts(outage_id) WHERE outage_id IS NOT NULL;
CREATE UNIQUE INDEX alerts_cert ON alerts(monitor_id, channel_id, fingerprint) WHERE fingerprint IS NOT NULL;

CREATE TABLE certificates(monitor_id INTEGER PRIMARY KEY REFERENCES monitors ON DELETE CASCADE, seen INT NOT NULL,
  not_before INT, not_after INT, subject TEXT, issuer TEXT, sans TEXT, serial TEXT, protocol TEXT, cipher TEXT,
  fingerprint BLOB, error TEXT NOT NULL DEFAULT '');
CREATE TABLE dns(monitor_id INTEGER PRIMARY KEY REFERENCES monitors ON DELETE CASCADE, checked INT NOT NULL,
  changed INT NOT NULL, ms INT NOT NULL, resolver TEXT NOT NULL DEFAULT '', answer TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '');
CREATE TABLE domains(name TEXT PRIMARY KEY, registrar TEXT NOT NULL DEFAULT '', created INT, updated INT, expires INT,
  statuses TEXT NOT NULL DEFAULT '', nameservers TEXT NOT NULL DEFAULT '', checked INT, next_at INT NOT NULL,
  fails INT NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '') WITHOUT ROWID;
