-- The incident page lists what happened to one incident. This index finds those events without reading the whole chain.
CREATE INDEX IF NOT EXISTS audit_events_target ON app.audit_events (chain_id, target_id) WHERE target_id IS NOT NULL;
