"""A fake LangSmith server for tests. It records every byte the SDK sends, so tests can search for canaries.

This is layer 7 of docs/LANGSMITH_INTEGRATION.md: we do not trust settings, we inspect the bytes.
"""
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import zstandard

INFO = (b'{"version":"fake","batch_ingest_config":{"use_multipart_endpoint":true,"scale_up_qsize_trigger":1000,'
        b'"scale_up_nthreads_limit":16,"scale_down_nempty_trigger":4,"size_limit":100,"size_limit_bytes":20971520},'
        b'"instance_flags":{"zstd_compression_enabled":true}}')


class FakeLangSmith:
    def __init__(self, runs_status: int = 200):
        self.requests = []  # (method, path, headers, body)
        self.runs_status = runs_status
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _handle(self):
                n = int(self.headers.get("content-length", 0))
                body = self.rfile.read(n) if n else b""
                outer.requests.append((self.command, self.path, dict(self.headers), body))
                if self.path.startswith("/info"):
                    status, out = 200, INFO
                elif self.path.startswith("/runs"):
                    status, out = outer.runs_status, b"{}"
                else:
                    status, out = 200, b"{}"
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.end_headers()
                self.wfile.write(out)

            do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = _handle

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_port}"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()

    def run_requests(self):
        return [r for r in self.requests if r[1].startswith("/runs")]

    def wait_for_runs(self, timeout=6.0):
        end = time.time() + timeout
        while time.time() < end:
            if self.run_requests():
                time.sleep(0.4)  # let any second batch arrive
                return
            time.sleep(0.1)

    def all_bytes(self) -> bytes:
        """Everything that left the application: URL, headers and body, raw and decompressed."""
        chunks = []
        for method, path, headers, body in self.requests:
            chunks += [path.encode(), repr(headers).encode(), body]
            try:
                chunks.append(zstandard.ZstdDecompressor().decompressobj().decompress(body))
            except Exception:
                pass
        return b"\n".join(chunks)
