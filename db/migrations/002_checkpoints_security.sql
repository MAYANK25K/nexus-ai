-- Protect the LangGraph tables, which db/setup.py has just created. They have no tenant column, but our thread ids
-- start with the tenant id and a colon, so the rule looks at that.
GRANT USAGE ON SCHEMA checkpoints TO nexus_checkpoint;

DO $$
DECLARE
    t text;
    cond text := $c$nullif(current_setting('app.tenant_id', true), '') IS NOT NULL
        AND starts_with(thread_id, current_setting('app.tenant_id', true) || ':')$c$;
BEGIN
    FOREACH t IN ARRAY ARRAY['checkpoints', 'checkpoint_blobs', 'checkpoint_writes'] LOOP
        EXECUTE format('ALTER TABLE checkpoints.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE checkpoints.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS ckpt_tenant ON checkpoints.%I', t);
        EXECUTE format(
            'CREATE POLICY ckpt_tenant ON checkpoints.%I TO nexus_checkpoint USING (%s) WITH CHECK (%s)',
            t, cond, cond);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON checkpoints.%I TO nexus_checkpoint', t);
    END LOOP;
END $$;

-- The app role has no rights here by default. This also removes any that were added by hand.
REVOKE ALL ON SCHEMA checkpoints FROM PUBLIC, nexus_app;
REVOKE ALL ON ALL TABLES IN SCHEMA checkpoints FROM PUBLIC, nexus_app;
-- The other way round too: this role must not read the app's tables.
REVOKE ALL ON SCHEMA app FROM nexus_checkpoint;
REVOKE ALL ON ALL TABLES IN SCHEMA app FROM nexus_checkpoint;
