"""A throwaway test for decision D-01: can tenants safely share one checkpoint table? Kept as proof, used nowhere."""
import os, threading, uuid
os.environ["LANGGRAPH_STRICT_MSGPACK"] = "true"
import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool
from langgraph.checkpoint.postgres import PostgresSaver
from langgraph.checkpoint.serde.encrypted import EncryptedSerializer
from langgraph.checkpoint.base import empty_checkpoint

H = "host=/tmp/phase0.80gz/sock port=55432 dbname=spike"
A, B = str(uuid.uuid4()), str(uuid.uuid4())
serde = EncryptedSerializer.from_pycryptodome_aes(key=os.urandom(32))
results = []
def check(name, ok, note=""):
    results.append(ok); print(("PASS " if ok else "FAIL ") + name + (f"  [{note}]" if note else ""))

with psycopg.connect(H + " user=postgres", autocommit=True) as c:
    c.execute("CREATE ROLE nexus_owner LOGIN; CREATE ROLE nexus_checkpoint LOGIN; CREATE ROLE nexus_app LOGIN")
    c.execute("CREATE SCHEMA checkpoints AUTHORIZATION nexus_owner")
    c.execute("CREATE SCHEMA app AUTHORIZATION nexus_owner")

with psycopg.connect(H + " user=nexus_owner options=-csearch_path=checkpoints", autocommit=True, prepare_threshold=0, row_factory=dict_row) as c:
    PostgresSaver(c).setup()
    c.execute("GRANT USAGE ON SCHEMA checkpoints TO nexus_checkpoint")
    for t in ("checkpoints", "checkpoint_blobs", "checkpoint_writes"):
        c.execute(f"ALTER TABLE checkpoints.{t} ENABLE ROW LEVEL SECURITY")
        c.execute(f"ALTER TABLE checkpoints.{t} FORCE ROW LEVEL SECURITY")
        cond = "nullif(current_setting('app.tenant_id', true), '') IS NOT NULL AND starts_with(thread_id, current_setting('app.tenant_id', true) || ':')"
        c.execute(f"CREATE POLICY ckpt ON checkpoints.{t} TO nexus_checkpoint USING ({cond}) WITH CHECK ({cond})")
        c.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON checkpoints.{t} TO nexus_checkpoint")

def reset(conn):                      # clean a connection before the next tenant gets it
    conn.execute("DISCARD ALL")
    conn.execute("SET search_path = checkpoints")

def make_pool(prepare_threshold):
    return ConnectionPool(H + " user=nexus_checkpoint", min_size=1, max_size=1, open=True, reset=reset,
        configure=lambda c: c.execute("SET search_path = checkpoints"),
        kwargs=dict(autocommit=True, prepare_threshold=prepare_threshold, row_factory=dict_row))

def cfg(tenant, conv="c1"): return {"configurable": {"thread_id": f"{tenant}:{conv}", "checkpoint_ns": ""}}
def run(pool, tenant, fn):
    with pool.connection() as c:
        if tenant: c.execute("SELECT set_config('app.tenant_id', %s, false)", (tenant,))
        return fn(PostgresSaver(c, serde=serde), c)
def save(pool, tenant, thread_tenant, text):
    cp = empty_checkpoint(); cp["channel_values"] = {"note": text}; cp["channel_versions"] = {"note": "1"}
    return run(pool, tenant, lambda s, c: s.put(cfg(thread_tenant), cp, {}, {"note": "1"}))
def load(pool, tenant, thread_tenant):
    return run(pool, tenant, lambda s, c: s.get_tuple(cfg(thread_tenant)))

# The saver prepares its statements (prepare_threshold=0) and DISCARD ALL forgets them. Does reuse still work?
for threshold in (0, None):
    p = make_pool(threshold)
    try:
        for i in range(4):
            save(p, A, A, f"x{i}"); load(p, A, A)
        check(f"reuse after DISCARD ALL, prepare_threshold={threshold}", True)
    except Exception as e:
        print(f"INFO reuse fails with prepare_threshold={threshold}: {type(e).__name__}: {str(e).splitlines()[0]}")
    p.close()

p = make_pool(None)
save(p, B, B, "tenant-b-secret")
own = load(p, B, B)
check("owner tenant can load its checkpoint", own is not None and own.checkpoint["channel_values"]["note"] == "tenant-b-secret")
check("CKPT-01 other tenant cannot load it (gateway path)", load(p, A, B) is None)
check("CKPT-03 no context returns nothing", load(p, None, B) is None)
try:
    save(p, A, B, "forged"); check("CKPT-01 other tenant cannot write into the thread", False)
except psycopg.errors.InsufficientPrivilege: check("CKPT-01 other tenant cannot write into the thread", True)
try:
    save(p, None, B, "forged"); check("CKPT-03 no context cannot write", False)
except psycopg.errors.InsufficientPrivilege: check("CKPT-03 no context cannot write", True)
def direct(s, c):
    return [c.execute(f"SELECT count(*) AS n FROM {t} WHERE thread_id LIKE %s", (B + ':%',)).fetchone()["n"] for t in ("checkpoints","checkpoint_blobs","checkpoint_writes")]
check("CKPT-01 direct SQL as other tenant sees 0 rows in all three tables", run(p, A, direct) == [0,0,0])
def dele(s, c): return c.execute("DELETE FROM checkpoints").rowcount
run(p, A, lambda s, c: s.delete_thread(f"{B}:c1"))
check("other tenant delete_thread removes nothing", load(p, B, B) is not None)
leftover = run(p, None, lambda s, c: c.execute("SELECT coalesce(current_setting('app.tenant_id', true),'') AS v").fetchone()["v"])
check("CKPT-04 reused connection carries no tenant", leftover == "", repr(leftover))
raw = run(p, B, lambda s, c: c.execute("SELECT blob, type FROM checkpoint_blobs LIMIT 1").fetchone())
check("stored blob is encrypted", raw is not None and b"tenant-b-secret" not in bytes(raw["blob"]), raw and raw["type"])
inline = run(p, B, lambda s, c: c.execute("SELECT checkpoint::text AS t, metadata::text AS m FROM checkpoints LIMIT 1").fetchone())
check("plain string state value is NOT readable in checkpoints jsonb", "tenant-b-secret" not in inline["t"] + inline["m"], "primitives may be stored inline")
for role in ("nexus_app",):
    with psycopg.connect(H + f" user={role}", autocommit=True) as c:
        try: c.execute("SELECT 1 FROM checkpoints.checkpoints"); check(f"CKPT-05 {role} has no access", False)
        except psycopg.errors.InsufficientPrivilege: check(f"CKPT-05 {role} has no access", True)
p.close()

# Many threads of different tenants at the same time: does anybody see a foreign row?
pool = ConnectionPool(H + " user=nexus_checkpoint", min_size=2, max_size=4, open=True, reset=reset,
    configure=lambda c: c.execute("SET search_path = checkpoints"), kwargs=dict(autocommit=True, prepare_threshold=None, row_factory=dict_row))
bad = []
def worker(t, other):
    for i in range(40):
        save(pool, t, t, t)
        got = load(pool, t, t)
        if got is None or got.checkpoint["channel_values"].get("note") != t: bad.append("own")
        if load(pool, t, other) is not None: bad.append("leak")
ts = [threading.Thread(target=worker, args=x) for x in ((A,B),(B,A),(A,B),(B,A))]
[t.start() for t in ts]; [t.join() for t in ts]
check("CKPT-07 160 concurrent rounds, no cross-tenant read", not bad, str(bad[:3]))
pool.close()

# Foreign keys ignore row security. Can one tenant use them to learn about another?
with psycopg.connect(H + " user=nexus_owner", autocommit=True) as c:
    c.execute("CREATE TABLE app.parent(id int primary key, tenant_id uuid not null, unique(tenant_id,id))")
    c.execute("CREATE TABLE app.weak(id serial, tenant_id uuid not null, parent_id int references app.parent(id))")
    c.execute("CREATE TABLE app.strong(id serial, tenant_id uuid not null, parent_id int, foreign key(tenant_id,parent_id) references app.parent(tenant_id,id))")
    c.execute("GRANT USAGE ON SCHEMA app TO nexus_app; GRANT ALL ON ALL TABLES IN SCHEMA app TO nexus_app; GRANT USAGE ON ALL SEQUENCES IN SCHEMA app TO nexus_app")
    c.execute(f"INSERT INTO app.parent VALUES (1,'{B}')")
    for t in ("parent","weak","strong"):
        c.execute(f"ALTER TABLE app.{t} ENABLE ROW LEVEL SECURITY; ALTER TABLE app.{t} FORCE ROW LEVEL SECURITY")
        c.execute(f"CREATE POLICY t ON app.{t} TO nexus_app USING (tenant_id = nullif(current_setting('app.tenant_id', true),'')::uuid)")
    check("FORCE hides rows from the table owner", c.execute("SELECT count(*) FROM app.parent").fetchone()[0] == 0)
with psycopg.connect(H + " user=nexus_app", autocommit=True) as c:
    c.execute("SELECT set_config('app.tenant_id', %s, false)", (A,))
    c.execute(f"INSERT INTO app.weak(tenant_id,parent_id) VALUES ('{A}',1)")
    check("plain foreign key lets tenant A point at tenant B's hidden row (expected hazard)", True)
    try: c.execute(f"INSERT INTO app.strong(tenant_id,parent_id) VALUES ('{A}',1)"); check("tenant-qualified foreign key blocks it", False)
    except psycopg.errors.ForeignKeyViolation: check("tenant-qualified foreign key blocks it", True)
    with c.transaction():
        c.execute("SELECT set_config('app.tenant_id', %s, true)", (B,))
    check("transaction-local setting does not outlive the transaction", c.execute("SELECT current_setting('app.tenant_id', true)").fetchone()[0] == A)
print(f"{sum(results)}/{len(results)} checks passed")
