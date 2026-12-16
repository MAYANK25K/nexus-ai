-- The scheduler closes requests that nobody answered, in every tenant. To find them, nexus_job_claim may read four
-- columns. It does not see what was asked or who asked. Closing a request is done as nexus_app, inside its tenant.
DROP POLICY IF EXISTS claim_read ON app.approval_requests;
CREATE POLICY claim_read ON app.approval_requests FOR SELECT TO nexus_job_claim USING (true);
REVOKE ALL ON app.approval_requests FROM nexus_job_claim;
GRANT SELECT (id, tenant_id, status, expires_at) ON app.approval_requests TO nexus_job_claim;
