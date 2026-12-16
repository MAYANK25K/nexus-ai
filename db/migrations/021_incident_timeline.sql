-- Phase 6 portals (D-38): the incident page shows what happened and when, read from the audit chain of the tenant.
-- Row security is unchanged; this only makes "events about this incident" fast. Runs as nexus_owner.
CREATE INDEX IF NOT EXISTS audit_events_target ON app.audit_events (chain_id, target_id) WHERE target_id IS NOT NULL;
