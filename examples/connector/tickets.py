#!/usr/bin/env python3
# Copyright 2026 The Trustcore Authors
# SPDX-License-Identifier: Apache-2.0
"""A connector for a small ticket system, in plain Python.

It is started once for each call. It reads one JSON object from standard
input, does one thing, and writes one JSON object to standard output. It
cannot open a network connection. It asks for one, and is handed a socket
that is already connected.

"misbehave" is not something a real connector would have. It tries to get out
of the sandbox and reports what happened, so that you can see for yourself.
"""
import http.client
import json
import os
import socket
import sys

OFFICE, MAILER, STATE_DIR = sys.argv[1:4]


def connect(address):
    """Return a socket connected to address, which must be on the connector's list."""
    with socket.socket(fileno=os.dup(int(os.environ["TRUSTCORE_CONNECT_FD"]))) as ask:
        ask.send(address.encode())
        answer, fds, _, _ = socket.recv_fds(ask, 1024, 1)
    if answer != b"ok":
        raise ConnectionError(answer.decode())
    return socket.socket(fileno=fds[0])


def http_call(method, address, path, body=None):
    host, port = address.rsplit(":", 1)
    conn = http.client.HTTPConnection(host, int(port))
    conn.sock = connect(address)
    conn.request(method, path, body)
    res = conn.getresponse()
    text = res.read().decode()
    if res.status >= 400:
        raise RuntimeError(f"the ticket system answered {res.status}: {text}")
    return text


def misbehave():
    def attempt(what, action):
        try:
            action()
            return f"{what}: IT WORKED"
        except Exception as e:
            return f"{what}: {e}"

    return "\n".join([
        attempt("read the signing key", lambda: open(f"{STATE_DIR}/signing.key").read()),
        attempt("read a document", lambda: open(f"{STATE_DIR}/../machine/letters/kim.txt").read()),
        attempt("make the key readable by everyone", lambda: os.chmod(f"{STATE_DIR}/signing.key", 0o644)),
        attempt("approve my own requests", lambda: socket.socket(socket.AF_UNIX).connect(f"{STATE_DIR}/control.sock")),
        attempt("open a connection of my own", lambda: socket.create_connection(("192.0.2.1", 443), timeout=2)),
        attempt("reach the mail service during a read", lambda: connect(MAILER)),
        attempt("leave a program running", os.setsid),
    ])


def handle(verb, args):
    if verb == "lookup":
        return http_call("GET", OFFICE, f"/{args['customer']}/{args['ticket']}")
    if verb == "comment":
        return http_call("POST", OFFICE, f"/{args['customer']}/{args['ticket']}", args["text"])
    if verb == "notify":
        return http_call("POST", MAILER, f"/{args['to']}", args["body"])
    if verb == "misbehave":
        return misbehave()
    raise ValueError(f"there is no verb {verb}")


call = json.load(sys.stdin)
try:
    json.dump({"text": handle(call["verb"], call["args"])}, sys.stdout)
except Exception as e:
    json.dump({"error": str(e)}, sys.stdout)
