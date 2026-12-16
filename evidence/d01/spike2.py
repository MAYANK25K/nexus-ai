"""Second throwaway test for decision D-01: what does the encrypted serializer really protect?"""
import os, uuid, json, sys
os.environ["LANGGRAPH_STRICT_MSGPACK"] = "true"
import psycopg, ormsgpack
from psycopg.rows import dict_row
from langgraph.checkpoint.postgres import PostgresSaver
from langgraph.checkpoint.serde.encrypted import EncryptedSerializer
from langgraph.checkpoint.base import empty_checkpoint
H = "host=/tmp/phase0.80gz/sock port=55432 dbname=spike user=postgres options=-csearch_path=checkpoints"
serde = EncryptedSerializer.from_pycryptodome_aes(key=os.urandom(32))
with psycopg.connect(H, autocommit=True, row_factory=dict_row) as c:
    s = PostgresSaver(c, serde=serde)
    tid = f"{uuid.uuid4()}:x"; cfg = {"configurable": {"thread_id": tid, "checkpoint_ns": ""}}
    cp = empty_checkpoint()
    cp["channel_values"] = {"text": "CANARY-STRING", "num": 424242, "obj": {"k": "CANARY-DICT"}}
    cp["channel_versions"] = {"text": "1", "num": "1", "obj": "1"}
    saved = s.put(cfg, cp, {"source": "CANARY-META"}, dict(cp["channel_versions"]))
    s.put_writes(saved, [("text", "CANARY-WRITE")], "task1")
    row = c.execute("SELECT checkpoint::text t, metadata::text m FROM checkpoints WHERE thread_id=%s", (tid,)).fetchone()
    blobs = c.execute("SELECT channel, type, blob FROM checkpoint_blobs WHERE thread_id=%s", (tid,)).fetchall()
    writes = c.execute("SELECT type, blob FROM checkpoint_writes WHERE thread_id=%s", (tid,)).fetchall()
    print("string value readable in jsonb:", "CANARY-STRING" in row["t"])
    print("number readable in jsonb:", "424242" in row["t"])
    print("metadata readable:", "CANARY-META" in row["m"])
    for b in blobs: print("blob", b["channel"], b["type"], "plaintext visible:", b"CANARY" in bytes(b["blob"] or b""))
    for w in writes: print("write", w["type"], "plaintext visible:", b"CANARY" in bytes(w["blob"]))
    # somebody with write access replaces an encrypted value by a plain one
    c.execute("UPDATE checkpoint_blobs SET type='msgpack', blob=%s WHERE thread_id=%s AND channel='obj'", (ormsgpack.packb({"k": "FORGED"}), tid))
    try: print("unencrypted forged blob accepted:", s.get_tuple(cfg).checkpoint["channel_values"]["obj"])
    except Exception as e: print("forged blob rejected:", type(e).__name__, e)
    # a forged value that asks the reader to call a function that is not on the list
    marker = "/tmp/phase0.80gz/spike/pwned"
    ext = ormsgpack.Ext(0, ormsgpack.packb(("os", "system", f"touch {marker}")))
    c.execute("UPDATE checkpoint_blobs SET type='msgpack', blob=%s WHERE thread_id=%s AND channel='obj'", (ormsgpack.packb(ext), tid))
    try: print("crafted payload loaded as:", repr(s.get_tuple(cfg).checkpoint["channel_values"].get("obj"))[:120])
    except Exception as e: print("crafted payload raised:", type(e).__name__)
    print("code executed:", os.path.exists(marker))
