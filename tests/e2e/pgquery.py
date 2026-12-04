#!/usr/bin/env python3
"""`pgquery.py <url> <sql>`: the first row of a query, its columns separated
by spaces, over a connection without TLS or password, which is what a URL of
`pgate run` leads to. For cli-run.sh, which has no PostgreSQL client on the
host to count on."""
import socket
import struct
import sys
from urllib.parse import unquote, urlsplit


def message(sock):
    header = b""
    while len(header) < 5:
        chunk = sock.recv(5 - len(header))
        if not chunk:
            sys.exit("connection closed")
        header += chunk
    kind, length = header[:1], struct.unpack("!I", header[1:])[0] - 4
    body = b""
    while len(body) < length:
        body += sock.recv(length - len(body))
    return kind, body


def until_ready(sock):
    row = None
    while True:
        kind, body = message(sock)
        if kind == b"E":
            fields = [f[1:].decode() for f in body.split(b"\0") if f[:1] in (b"C", b"M")]
            sys.exit("error: " + " ".join(fields))
        if kind == b"D" and row is None:
            row, at = [], 2
            for _ in range(struct.unpack("!H", body[:2])[0]):
                size = struct.unpack("!i", body[at : at + 4])[0]
                at += 4
                row.append("" if size < 0 else body[at : at + size].decode())
                at += max(size, 0)
        if kind == b"Z":
            return row


url = urlsplit(sys.argv[1])
sock = socket.create_connection((url.hostname, url.port), timeout=20)
startup = struct.pack("!I", 196608)
for name, value in (("user", unquote(url.username)), ("database", unquote(url.path[1:]))):
    startup += name.encode() + b"\0" + value.encode() + b"\0"
startup += b"\0"
sock.sendall(struct.pack("!I", len(startup) + 4) + startup)
until_ready(sock)
query = sys.argv[2].encode() + b"\0"
sock.sendall(b"Q" + struct.pack("!I", len(query) + 4) + query)
print(" ".join(until_ready(sock) or []))
