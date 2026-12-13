-- Deployment history survives repository deletion and snapshot reconciliation.
-- timeout-guard:
--   lock_timeout = '5s'
--   statement_timeout = '60s'
CREATE TABLE IF NOT EXISTS deployment_evidence (
  repo_id TEXT NOT NULL CHECK (length(repo_id) = 36),
  environment TEXT NOT NULL CHECK (length(trim(environment)) > 0),
  revision INTEGER NOT NULL CHECK (revision > 0),
  event_json TEXT NOT NULL CHECK (json_valid(event_json)),
  PRIMARY KEY (repo_id, environment, revision)
);
