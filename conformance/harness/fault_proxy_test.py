#!/usr/bin/env python3
"""The fault proxy's own tests (spec/09-conformance.md CF-061): fault_proxy.py in front of a stand-in node, without
our binaries or Core's tests. What the M1-faults lab cannot show by passing:

- the launcher's socket is not there before the node's is, as with the node itself;
- the node ending an idle connection ends the client's too;
- every `--503-every`-th request of each client process is answered with the 503, not of all clients together, and
  the log line names the client and the method.

    python3 conformance/harness/fault_proxy_test.py

Runs ONLY inside a throwaway VM (kata-run), as every test of this repository. Standard library only.
`RBW_FAULT_PROXY=<path>` tries another copy of the proxy.
"""

import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

PROXY = Path(os.environ.get("RBW_FAULT_PROXY", Path(__file__).resolve().parent / "fault_proxy.py"))

# The stand-in node: reads `rpc_socket` from its conf, waits `FAKE_NODE_DELAY` seconds, then serves HTTP/1.1 with one
# JSON-RPC result per request, and ends a connection idle for `FAKE_NODE_IDLE_CLOSE` seconds (0: never), as the node's
# header deadline does. SIGTERM ends it.
FAKE_NODE = """
import os, socket, sys, threading, time
conf = sys.argv[sys.argv.index("--conf") + 1]
path = [l.split("=", 1)[1].strip() for l in open(conf) if l.startswith("rpc_socket=")][-1]
idle = float(os.environ.get("FAKE_NODE_IDLE_CLOSE", "0")) or None
time.sleep(float(os.environ.get("FAKE_NODE_DELAY", "0")))
listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
listener.bind(path)
listener.listen(16)

def serve(conn):
    buf = b""
    conn.settimeout(idle)
    try:
        while True:
            while b"\\r\\n\\r\\n" not in buf:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                buf += chunk
            head, _, buf = buf.partition(b"\\r\\n\\r\\n")
            length = 0
            for line in head.split(b"\\r\\n")[1:]:
                name, _, value = line.partition(b":")
                if name.strip().lower() == b"content-length":
                    length = int(value)
            while len(buf) < length:
                buf += conn.recv(65536)
            buf = buf[length:]
            body = b'{"result":7,"error":null,"id":1}\\n'
            conn.sendall(b"HTTP/1.1 200 OK\\r\\ncontent-length: %d\\r\\n\\r\\n" % len(body) + body)
    except OSError:
        pass
    finally:
        conn.close()

def accept():
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=serve, args=(conn,), daemon=True).start()

threading.Thread(target=accept, daemon=True).start()
while True:
    time.sleep(3600)
"""

# One request from another process, for a second client: prints the reply's status code.
OTHER_CLIENT = """
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall(sys.argv[2].encode())
data = b""
while b"\\r\\n\\r\\n" not in data:
    chunk = s.recv(65536)
    if not chunk:
        break
    data += chunk
print(data.split(b" ", 2)[1].decode())
"""

CALL = b'{"method":"getblockcount","params":[],"id":1}'
REQUEST = (b"POST / HTTP/1.1\r\nHost: node\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s"
           % (len(CALL), CALL))


def read_reply(sock):
    """One reply on `sock`: (status, body), or None when the connection ends first."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(65536)
        if not chunk:
            return None
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    length = 0
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            length = int(value)
    while len(body) < length:
        chunk = sock.recv(65536)
        if not chunk:
            return None
        body += chunk
    return int(head.split(b" ", 2)[1]), body


def connects(path):
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.connect(str(path))
        return True
    except OSError:
        return False
    finally:
        probe.close()


class Lab:
    """The proxy started as the launcher starts the node, in a directory of its own, with the stand-in node."""

    def __init__(self, delay=0.0, idle_close=0.0, every=0):
        self.dir = Path(tempfile.mkdtemp(prefix="rbw-fp-", dir="/tmp"))
        node = self.dir / "node"
        node.write_text(f"#!{sys.executable}\n{FAKE_NODE}", encoding="utf-8")
        node.chmod(0o755)
        conf = self.dir / "rbw-node.conf"
        conf.write_text(f"datadir={self.dir}\n", encoding="utf-8")
        self.socket = self.dir / "rpc.sock"
        self.log = self.dir / "fault-proxy.log"
        env = dict(os.environ, FAKE_NODE_DELAY=str(delay), FAKE_NODE_IDLE_CLOSE=str(idle_close))
        self.started = time.monotonic()
        self.proxy = subprocess.Popen(
            [sys.executable, str(PROXY), "--node", str(node), "--503-every", str(every), "--log", str(self.log),
             "--", "--conf", str(conf)],
            env=env,
        )

    def wait_serving(self, within=20.0):
        deadline = time.monotonic() + within
        while not connects(self.socket):
            if time.monotonic() > deadline or self.proxy.poll() is not None:
                raise AssertionError(f"the proxy never served: exit {self.proxy.poll()}")
            time.sleep(0.01)

    def client(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(10)
        sock.connect(str(self.socket))
        return sock

    def close(self):
        """Ends the proxy and its node, keeps the proxy's log lines in `log_lines`, and removes the directory."""
        if self.proxy.poll() is None:
            self.proxy.send_signal(signal.SIGTERM)
            try:
                self.proxy.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proxy.kill()
                self.proxy.wait()
        try:
            self.log_lines = self.log.read_text(encoding="utf-8").splitlines()
        except OSError:
            self.log_lines = []
        for path in sorted(self.dir.rglob("*"), reverse=True):
            if path.is_dir():
                path.rmdir()
            else:
                path.unlink()
        self.dir.rmdir()


class FaultProxyTest(unittest.TestCase):
    def test_no_socket_before_the_node_serves(self):
        # The node is up a second after it starts: until then the launcher's socket is not there, as with the node,
        # which the edge's link reads as a node not serving yet (spec/01 TR-104), not as a call that hangs.
        lab = Lab(delay=1.0)
        try:
            while time.monotonic() - lab.started < 0.6:
                self.assertFalse(connects(lab.socket), "the proxy listens before the node does")
                time.sleep(0.02)
            lab.wait_serving()
            sock = lab.client()
            sock.sendall(REQUEST)
            self.assertEqual(read_reply(sock)[0], 200)
            sock.close()
        finally:
            lab.close()

    def test_the_node_ending_an_idle_connection_ends_the_clients(self):
        lab = Lab(idle_close=0.3)
        try:
            lab.wait_serving()
            sock = lab.client()
            sock.sendall(REQUEST)
            self.assertEqual(read_reply(sock)[0], 200)
            sock.settimeout(3)
            try:
                ended = sock.recv(1) == b""
            except socket.timeout:
                ended = False
            self.assertTrue(ended, "the node closed its side and the client's connection stays open")
            sock.close()
        finally:
            lab.close()

    def test_every_nth_request_of_each_client(self):
        lab = Lab(every=2)
        try:
            lab.wait_serving()
            sock = lab.client()
            sock.sendall(REQUEST)
            self.assertEqual(read_reply(sock)[0], 200)
            # Another process's first request is its own first, not the second of all.
            other = subprocess.run(
                [sys.executable, "-c", OTHER_CLIENT, str(lab.socket), REQUEST.decode()],
                capture_output=True, text=True, timeout=20, check=True,
            )
            self.assertEqual(other.stdout.strip(), "200")
            sock.sendall(REQUEST)
            status, body = read_reply(sock)
            self.assertEqual((status, body), (503, b"Work queue depth exceeded\n"))
            sock.close()
        finally:
            lab.close()
        injected = [line for line in lab.log_lines if "503 injected" in line]
        self.assertEqual(len(injected), 1, injected)
        self.assertIn(f"[{os.getpid()}]", injected[0])
        self.assertIn("method=getblockcount", injected[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
