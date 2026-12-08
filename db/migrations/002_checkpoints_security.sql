-- Step 4: lock down the checkpoint tables (decision D-01).
-- The tables are created by db/setup.py (using the saver's own migration) as nexus_owner.
-- This file runs afterwards, also as nexus_owner.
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

-- Nobody else gets in. (They have no rights by default; this makes it explicit and repeatable.)
REVOKE ALL ON SCHEMA checkpoints FROM PUBLIC, nexus_app;
REVOKE ALL ON ALL TABLES IN SCHEMA checkpoints FROM PUBLIC, nexus_app;
-- And the checkpoint role must not touch business tables.
REVOKE ALL ON SCHEMA app FROM nexus_checkpoint;
REVOKE ALL ON ALL TABLES IN SCHEMA app FROM nexus_checkpoint;
