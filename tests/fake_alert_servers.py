"""Tiny fake GitHub API and fake SMTP server, so alert tests need no internet and no real accounts."""
import json
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer


class FakeGitHub:
    def __init__(self, status=201):
        self.issues, self.status, outer = [], status, self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.issues.append({"path": self.path, "auth": self.headers.get("Authorization"), **body})
                self.send_response(outer.status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"number": len(outer.issues)}).encode())

            def log_message(self, *a):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class FakeSMTP:
    """Understands just enough SMTP (EHLO, MAIL, RCPT, DATA, QUIT) to receive one message."""

    def __init__(self):
        self.messages, outer = [], self

        class H(socketserver.StreamRequestHandler):
            def handle(self):
                w = lambda s: self.wfile.write((s + "\r\n").encode())
                w("220 fake")
                data, in_data = [], False
                for raw in self.rfile:
                    line = raw.decode().rstrip("\r\n")
                    if in_data:
                        if line == ".":
                            in_data = False
                            outer.messages.append("\n".join(data))
                            w("250 ok")
                        else:
                            data.append(line)
                        continue
                    cmd = line.split(" ")[0].upper()
                    if cmd == "EHLO":
                        w("250 fake")
                    elif cmd == "DATA":
                        in_data = True
                        w("354 go")
                    elif cmd == "QUIT":
                        w("221 bye")
                        return
                    else:
                        w("250 ok")

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
