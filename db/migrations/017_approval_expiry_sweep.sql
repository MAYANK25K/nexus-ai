-- Scheduler (decision D-30): the approval expiry sweeper has to find PENDING approvals of every tenant. Runs as nexus_owner.
-- The listing role (nexus_job_claim, the same role the reconciler uses to list executions) may read four columns of
-- approval_requests: no action, no hash, no user ids. Every change is made as nexus_app under the row's own tenant.
DROP POLICY IF EXISTS claim_read ON app.approval_requests;
CREATE POLICY claim_read ON app.approval_requests FOR SELECT TO nexus_job_claim USING (true);
REVOKE ALL ON app.approval_requests FROM nexus_job_claim;
GRANT SELECT (id, tenant_id, status, expires_at) ON app.approval_requests TO nexus_job_claim;
