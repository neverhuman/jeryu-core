-- Earlier writers ignore this table. Retain evidence across binary rollback.
-- timeout-guard:
--   lock_timeout = '5s'
--   statement_timeout = '60s'
SELECT '0028 retains deployment_evidence for roll forward' AS rollback_notice;
