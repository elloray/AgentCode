"""An HTTPS CONNECT allowlist for the isolated Chrome run.

No DNS override, certificate substitution, canned pages or response editing.
Default to a direct connection. A local system HTTPS proxy may be specified
as the upstream transport on hosts where direct egress is unavailable.
"""
from contextlib import contextmanager
import json
import select
import socket
import socketserver
from threading import Thread

ORIGIN = "docs.rs"
TARGET = ORIGIN + ":443"


def header(sock):
    data = bytearray()
    while len(data) < 16384:
        chunk = sock.recv(1)
        if not chunk:
            raise ConnectionError("Premature EOF")
        data.extend(chunk)
        if data.endswith(b"\r\n\r\n"):
            return data.split(b"\r\n", 1)[0].split()
    raise ValueError("Oversized CONNECT header")


def connect(port):
    if not port:
        return socket.create_connection((ORIGIN, 443), timeout=12)
    sock = socket.create_connection(("127.0.0.1", port), timeout=12)
    try:
        sock.sendall(f"CONNECT {TARGET} HTTP/1.1\r\nHost: {TARGET}\r\n\r\n".encode("ascii"))
        if header(sock)[1:2] != [b"200"]:
            raise ConnectionError("Upstream refused the documentation origin")
        return sock
    except BaseException:
        sock.close()
        raise


class DocsOnly(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        client.settimeout(15)
        try:
            request = header(client)
            if (len(request) != 3 or request[:2] != [b"CONNECT", TARGET.encode()]
                    or request[2] not in (b"HTTP/1.0", b"HTTP/1.1")):
                self.server.record("rejected")
                client.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                return
            with connect(self.server.upstream) as site:
                self.server.record("connected")
                client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                while True:
                    readable, _, _ = select.select([client, site], [], [], 40)
                    if not readable:
                        return
                    for incoming in readable:
                        data = incoming.recv(65536)
                        if not data:
                            return
                        (site if incoming is client else client).sendall(data)
        except (OSError, ValueError):
            return


@contextmanager
def documentation_tunnel(directory, local_port):
    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True
        upstream = local_port

        def record(self, action):
            with (directory / "connections.jsonl").open("a") as log:
                print(json.dumps({"action": action, "origin": TARGET if action == "connected" else None}), file=log)

    with Server(("127.0.0.1", 0), DocsOnly) as server:
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        worker.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            worker.join()
