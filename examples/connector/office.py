# Copyright 2026 The Trustcore Authors
# SPDX-License-Identifier: Apache-2.0
"""Two stand-ins for the example: the office's ticket system, and a mail
service outside the office. Each prints what reaches it. They listen on this
machine only, on ports the system picks, which are written to the file named
on the command line."""
import http.server
import sys
import threading

tickets = {"/acme/T-41": "T-41, opened by Kim: the badge reader at the side door is dead. Please write to kim@acme.example."}


def server(name, answer):
    class Handler(http.server.BaseHTTPRequestHandler):
        def reply(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            print(f"      [{name}] {self.command} {self.path} {body}".rstrip(), flush=True)
            status, text = answer(self.command, self.path, body)
            self.send_response(status)
            self.send_header("Content-Length", str(len(text.encode())))
            self.end_headers()
            self.wfile.write(text.encode())

        do_GET = do_POST = reply

        def log_message(self, *args):
            pass

    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=s.serve_forever).start()
    return s.server_address[1]


def ticket_system(method, path, body):
    if path not in tickets:
        return 404, "no such ticket"
    if method == "POST":
        tickets[path] += "\nComment: " + body
        return 200, "added"
    return 200, tickets[path]


ports = server("ticket system", ticket_system), server("mail service, outside", lambda *_: (200, "queued"))
with open(sys.argv[1], "w") as f:
    print(*ports, file=f)
