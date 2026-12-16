"""Third throwaway test for decision D-01: can a small wrapper refuse values that are not encrypted?"""
import os, uuid, ormsgpack, psycopg
os.environ["LANGGRAPH_STRICT_MSGPACK"] = "true"
from psycopg.rows import dict_row
from langgraph.checkpoint.postgres import PostgresSaver
from langgraph.checkpoint.serde.encrypted import EncryptedSerializer
from langgraph.checkpoint.base import empty_checkpoint

class RequireEncryption(EncryptedSerializer):
    def loads_typed(self, data):
        if "+" not in data[0]:
            raise ValueError("unencrypted checkpoint data rejected")
        return super().loads_typed(data)

base = EncryptedSerializer.from_pycryptodome_aes(key=os.urandom(32))
serde = RequireEncryption(base.cipher, base.serde)
H = "host=/tmp/phase0.80gz/sock port=55432 dbname=spike user=postgres options=-csearch_path=checkpoints"
with psycopg.connect(H, autocommit=True, row_factory=dict_row) as c:
    s = PostgresSaver(c, serde=serde)
    tid = f"{uuid.uuid4()}:y"; cfg = {"configurable": {"thread_id": tid, "checkpoint_ns": ""}}
    cp = empty_checkpoint(); cp["channel_values"] = {"obj": {"k": 1}, "none": None, "b": b"zz", "s": "id-1"}
    cp["channel_versions"] = {k: "1" for k in cp["channel_values"]}
    saved = s.put(cfg, cp, {}, dict(cp["channel_versions"])); s.put_writes(saved, [("obj", {"k": 2}), ("none", None)], "t")
    try: print("normal round trip:", s.get_tuple(cfg).checkpoint["channel_values"])
    except Exception as e: print("normal round trip failed:", e)
    print(c.execute("select channel,type from checkpoint_blobs where thread_id=%s", (tid,)).fetchall())
    c.execute("UPDATE checkpoint_blobs SET type='msgpack', blob=%s WHERE thread_id=%s AND channel='obj'", (ormsgpack.packb({"k": "FORGED"}), tid))
    try: s.get_tuple(cfg); print("forged blob ACCEPTED")
    except ValueError as e: print("forged blob rejected:", e)
