#!/usr/bin/env python3
"""The fault proxy between our edge and the node (spec/09-conformance.md CF-061, oracle 6).

The lab installs this script beside the conformance launcher through a small `rbitcoin-node` wrapper, with the
real node as `rbitcoin-node.real`:

    fault_proxy.py --node REAL [--latency-ms N] [--503-every N] [--log PATH] -- [node arguments...]

`--version` (and any invocation without `--conf`) is passed straight to the real node. For `--conf PATH` the
proxy reads the launcher's conf, takes the socket path the launcher expects (`rpc_socket`, or
`<datadir>/rpc.sock`), copies the conf with `rpc_socket=<short sibling>` appended for the real node, starts the
real node with the copied conf, binds the expected socket itself once the real node's socket accepts, and forwards
HTTP between the two sockets. Before that there is no socket where the launcher expects one, as with the node
itself (spec/01 TR-104: a node not serving yet).

Each request waits `--latency-ms`, then is forwarded or answered with the injected 503. Every `--503-every`-th
request of each client process (0 disables it) is not forwarded: the proxy answers it with the node's 503
(`Work queue depth exceeded\\n`) and keeps the connection, as the node does. A client is the process at the other
end of the connection (SO_PEERCRED), so each process that calls the node (the edge, its probe included, and
rbw-chain) gets every N-th of its own requests refused, however many the others make. The node's own replies,
including its 503s, pass through unchanged, and when the node ends a connection between two requests (its idle
deadline), the client's ends too.

stdout and stderr stay the node's log (LA-066): nothing is printed there unless the proxy cannot start. `--log`
writes one line per start, listening socket, injected 503 (with the client and the JSON-RPC method) and exit, for
the lab's own record. Standard library only. `fault_proxy_test.py` tries it against a stand-in node.
"""

import argparse
import ctypes
import json
import os
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from email.utils import formatdate
from pathlib import Path

# PR_SET_PDEATHSIG (LA-070), resolved before any fork: the real node gets SIGTERM when the proxy dies.
_PR_SET_PDEATHSIG = 1
_LIBC = ctypes.CDLL(None, use_errno=True)

# The node's work-queue refusal (`rbitcoin:crates/rbitcoin-rpc/src/server.rs:1044-1053`).
QUEUE_FULL = b"Work queue depth exceeded\n"
# How often the proxy tries the real node's socket until it accepts.
UPSTREAM_POLL = 0.005
# Bounds for one HTTP message, the node's own JSON-RPC limits are far below these.
MAX_HEADER = 64 * 1024
MAX_BODY = 256 * 1024 * 1024
# How often a blocking accept, or a connection between two requests, wakes to look at the stop flag.
ACCEPT_POLL = 0.25


class FramingError(Exception):
    """A peer sent something that is not one HTTP/1.x message."""


class Log:
    """Optional line log, shared by the proxy's threads and appended across node processes."""

    def __init__(self, path):
        self._lock = threading.Lock()
        self._file = None
        if path is not None:
            try:
                self._file = open(path, "a", encoding="utf-8")
            except OSError:
                self._file = None

    def write(self, text):
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with self._lock:
            if self._file is None:
                return
            try:
                self._file.write(f"{stamp} pid={os.getpid()} {text}\n")
                self._file.flush()
            except (OSError, ValueError):
                pass

    def close(self):
        with self._lock:
            if self._file is not None:
                try:
                    self._file.close()
                except OSError:
                    pass
                self._file = None


class Buffered:
    """A socket with the bytes already read of its next message."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = bytearray()
        self.eof = False

    def fill(self):
        if self.eof:
            return False
        while True:
            try:
                chunk = self.sock.recv(65536)
            except InterruptedError:
                continue
            except OSError:
                self.eof = True
                return False
            break
        if not chunk:
            self.eof = True
            return False
        self.buf.extend(chunk)
        return True

    def take_until(self, mark, limit):
        while True:
            at = self.buf.find(mark)
            if at >= 0:
                end = at + len(mark)
                out = bytes(self.buf[:end])
                del self.buf[:end]
                return out
            if len(self.buf) > limit:
                raise FramingError
            if not self.fill():
                return None

    def take_exact(self, count, limit):
        if count < 0 or count > limit:
            raise FramingError
        while len(self.buf) < count:
            if not self.fill():
                return None
        out = bytes(self.buf[:count])
        del self.buf[:count]
        return out

    def take_to_eof(self, limit):
        out = bytearray()
        if len(self.buf) > limit:
            raise FramingError
        out.extend(self.buf)
        self.buf.clear()
        while not self.eof:
            if not self.fill():
                break
            if len(out) + len(self.buf) > limit:
                raise FramingError
            out.extend(self.buf)
            self.buf.clear()
        return bytes(out)


def parse_headers(lines):
    headers = []
    for line in lines:
        if not line:
            continue
        name, sep, value = line.partition(b":")
        if not sep:
            raise FramingError
        headers.append((name.strip().lower(), value.strip()))
    return headers


def header_values(headers, name):
    return [value for key, value in headers if key == name]


def connection_tokens(headers):
    tokens = set()
    for value in header_values(headers, b"connection"):
        for token in value.split(b","):
            token = token.strip().lower()
            if token:
                tokens.add(token)
    return tokens


def is_chunked(headers):
    return b"chunked" in b",".join(header_values(headers, b"transfer-encoding")).lower()


def content_length(headers):
    values = header_values(headers, b"content-length")
    if not values:
        return None
    lengths = set()
    for value in values:
        for part in value.split(b","):
            part = part.strip()
            if not part.isdigit():
                raise FramingError
            lengths.add(int(part))
    if len(lengths) != 1:
        raise FramingError
    return lengths.pop()


def read_chunked(reader):
    raw = bytearray()
    while True:
        line = reader.take_until(b"\r\n", 4096)
        if line is None:
            raise FramingError
        raw.extend(line)
        size_text = line[:-2].split(b";", 1)[0].strip()
        if not size_text:
            raise FramingError
        try:
            size = int(size_text, 16)
        except ValueError as exc:
            raise FramingError from exc
        if size < 0 or len(raw) + size > MAX_BODY:
            raise FramingError
        if size == 0:
            while True:
                trailer = reader.take_until(b"\r\n", MAX_HEADER)
                if trailer is None:
                    raise FramingError
                raw.extend(trailer)
                if trailer == b"\r\n":
                    return bytes(raw)
        data = reader.take_exact(size + 2, MAX_BODY)
        if data is None or not data.endswith(b"\r\n"):
            raise FramingError
        raw.extend(data)


def read_request(reader):
    """One whole request, or None at a clean end: (raw bytes, method, whether the connection closes, body)."""
    head = reader.take_until(b"\r\n\r\n", MAX_HEADER)
    if head is None:
        return None
    lines = head[:-4].split(b"\r\n")
    if not lines or not lines[0]:
        raise FramingError
    parts = lines[0].split(b" ")
    if len(parts) != 3:
        raise FramingError
    method = parts[0].upper()
    version = parts[2].upper()
    headers = parse_headers(lines[1:])
    if is_chunked(headers):
        body = read_chunked(reader)
    else:
        length = content_length(headers)
        if length is None:
            length = 0
        if length > MAX_BODY:
            raise FramingError
        body = reader.take_exact(length, MAX_BODY) if length else b""
        if body is None:
            raise FramingError
    tokens = connection_tokens(headers)
    if version == b"HTTP/1.0":
        close = b"keep-alive" not in tokens or b"close" in tokens
    else:
        close = b"close" in tokens
    return head + body, method, close, body


def read_response(reader, method):
    """One whole response, or None at EOF: (raw bytes, whether the connection stays open)."""
    prefix = bytearray()
    while True:
        head = reader.take_until(b"\r\n\r\n", MAX_HEADER)
        if head is None:
            return None
        lines = head[:-4].split(b"\r\n")
        if not lines:
            raise FramingError
        status = lines[0].split(b" ", 2)
        if len(status) < 2:
            raise FramingError
        version = status[0].upper()
        try:
            code = int(status[1])
        except ValueError as exc:
            raise FramingError from exc
        headers = parse_headers(lines[1:])
        if 100 <= code < 200 and code != 101:
            prefix.extend(head)
            continue
        break
    if method == b"HEAD" or 100 <= code < 200 or code in (204, 304):
        body = b""
        eof_body = False
    elif is_chunked(headers):
        body = read_chunked(reader)
        eof_body = False
    else:
        length = content_length(headers)
        if length is None:
            body = reader.take_to_eof(MAX_BODY)
            eof_body = True
        else:
            if length > MAX_BODY:
                raise FramingError
            body = reader.take_exact(length, MAX_BODY) if length else b""
            if body is None:
                raise FramingError
            eof_body = False
    tokens = connection_tokens(headers)
    if version == b"HTTP/1.0":
        keep = b"keep-alive" in tokens and b"close" not in tokens
    else:
        keep = b"close" not in tokens
    if eof_body:
        keep = False
    return bytes(prefix) + head + body, keep


def injected_503(request_close):
    date = formatdate(usegmt=True).encode("ascii")
    lines = [
        b"HTTP/1.1 503 Service Unavailable",
        b"content-type: text/plain; charset=utf-8",
        b"content-length: " + str(len(QUEUE_FULL)).encode("ascii"),
    ]
    if request_close:
        lines.append(b"connection: close")
    lines.append(b"date: " + date)
    return b"\r\n".join(lines) + b"\r\n\r\n" + QUEUE_FULL


def rpc_method(body):
    """The JSON-RPC method a request body names, for the log: `batch(<n>)` for a batch, `?` when it names none."""
    try:
        call = json.loads(body)
    except ValueError:
        return "?"
    if isinstance(call, list):
        return f"batch({len(call)})"
    method = call.get("method") if isinstance(call, dict) else None
    if not isinstance(method, str):
        return "?"
    return "".join(c if c.isprintable() and not c.isspace() else "?" for c in method[:64])


def peer_of(sock):
    """The process at the other end of a unix socket: (pid, `<name>[<pid>]`), or (None, `?`)."""
    try:
        creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        pid = struct.unpack("3i", creds)[0]
    except (OSError, struct.error):
        return None, "?"
    try:
        name = Path(f"/proc/{pid}/comm").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        name = "?"
    return pid, f"{name}[{pid}]"


def node_accepts(path):
    """Whether a connection to the real node's socket is accepted now."""
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.connect(str(path))
        return True
    except OSError:
        return False
    finally:
        probe.close()


def send_all(sock, data):
    try:
        sock.sendall(data)
        return True
    except OSError:
        return False


class Proxy:
    """The fault policy of one node process, shared by every client connection; each connection is handled by a thread
    of its own (`handle`)."""

    def __init__(self, real_socket, latency_ms, every, log, stop):
        self.real_socket = real_socket
        self.latency_seconds = max(0.0, latency_ms) / 1000.0
        self.every = max(0, every)
        self.log = log
        self.stop = stop
        self._lock = threading.Lock()
        self._requests = 0
        self._injected = 0
        # pid -> [label, requests, injected], one per client process.
        self._clients = {}
        self._real_identity = None

    @property
    def real_identity(self):
        with self._lock:
            return self._real_identity

    def note_real_socket(self):
        with self._lock:
            if self._real_identity is None:
                self._real_identity = socket_identity(self.real_socket)

    @property
    def requests(self):
        with self._lock:
            return self._requests

    @property
    def injected(self):
        with self._lock:
            return self._injected

    def clients(self):
        """`<label>:<requests>/<injected>` for each client process, in the order they came."""
        with self._lock:
            return ",".join(f"{label}:{requests}/{injected}" for label, requests, injected in self._clients.values())

    def next_request(self, client):
        """The request's number among those of `client` (pid, label), and whether this one is answered with our 503."""
        pid, label = client
        with self._lock:
            self._requests += 1
            counts = self._clients.setdefault(pid if pid is not None else label, [label, 0, 0])
            counts[1] += 1
            number = counts[1]
            if self.every > 0 and number % self.every == 0:
                counts[2] += 1
                self._injected += 1
                return number, True
            return number, False

    def connect_upstream(self):
        """A connection to the real node, which accepted before the proxy listened; None when it no longer does."""
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            upstream.connect(str(self.real_socket))
            return upstream
        except OSError:
            upstream.close()
            return None

    def wait_for_request(self, client, upstream):
        """Between two requests: True once the client sends again or closes. False when the proxy stops, or when the
        node ends the idle connection first (or sends what nobody asked): the client's connection then ends too, as
        the node's own would."""
        poller = select.poll()
        poller.register(client, select.POLLIN)
        poller.register(upstream, select.POLLIN)
        while not self.stop.is_set():
            try:
                ready = dict(poller.poll(int(ACCEPT_POLL * 1000)))
            except InterruptedError:
                continue
            if upstream.fileno() in ready:
                return False
            if client.fileno() in ready:
                return True
        return False

    def handle(self, client):
        upstream = None
        try:
            upstream = self.connect_upstream()
            if upstream is None:
                return
            caller = peer_of(client)
            client_reader = Buffered(client)
            upstream_reader = Buffered(upstream)
            while not self.stop.is_set():
                if not client_reader.buf and not self.wait_for_request(client, upstream):
                    return
                try:
                    request = read_request(client_reader)
                except FramingError:
                    return
                if request is None:
                    return
                raw, method, request_close, body = request
                if self.latency_seconds > 0:
                    self.stop.wait(self.latency_seconds)
                if self.stop.is_set():
                    return
                number, inject = self.next_request(caller)
                if inject:
                    self.log.write(f"503 injected at request {number} of {caller[1]} method={rpc_method(body)}")
                    if not send_all(client, injected_503(request_close)):
                        return
                    if request_close:
                        return
                    continue
                try:
                    upstream.sendall(raw)
                    response = read_response(upstream_reader, method)
                except (OSError, FramingError):
                    return
                if response is None:
                    return
                response_raw, upstream_keep = response
                if not send_all(client, response_raw):
                    return
                if request_close or not upstream_keep:
                    return
        except OSError:
            pass
        except Exception as exc:
            self.log.write(f"proxy error: {exc!r}")
        finally:
            for sock in (client, upstream):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass


def socket_identity(path):
    """The (device, inode) of the socket at `path`, or None when there is no socket there."""
    try:
        info = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISSOCK(info.st_mode):
        return None
    return (info.st_dev, info.st_ino)


def unlink_socket(path, identity=None, only_identity=False):
    """Remove the socket at `path`. With `identity`, only if it is that socket; with `only_identity`, skip an
    unknown identity rather than removing what is there (a successor's socket may already have taken the path)."""
    if only_identity and identity is None:
        return
    try:
        info = os.lstat(path)
        if not stat.S_ISSOCK(info.st_mode):
            return
        if identity is not None and (info.st_dev, info.st_ino) != identity:
            return
        os.unlink(path)
    except OSError:
        pass


def parse_conf(conf_path):
    """The launcher's conf text and the socket the launcher expects, and the short sibling for the node."""
    try:
        text = conf_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuntimeError(f"read conf {conf_path}: {exc}") from exc
    datadir = None
    socket_override = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().lower().replace("-", "_")
        value = value.strip()
        if key == "datadir":
            datadir = value
        elif key == "rpc_socket":
            socket_override = value
    if socket_override:
        expected = Path(socket_override)
    elif datadir:
        expected = Path(datadir) / "rpc.sock"
    else:
        raise RuntimeError("conf names neither datadir nor rpc_socket")
    name = "n" if expected.name != "n" else "p"
    real = expected.with_name(name)
    if len(os.fsencode(real)) > 107:
        raise RuntimeError(f"real node socket path is too long: {real}")
    return text, expected, real


def split_node_arguments(argv):
    """Our options, then `--`, then the node's own arguments."""
    if "--" in argv:
        at = argv.index("--")
        own, node_args = argv[:at], argv[at + 1:]
    else:
        own, node_args = argv, []
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--node", required=True, type=Path, help="the real rbitcoin-node")
    ap.add_argument("--latency-ms", type=float, default=0.0, help="delay before forwarding each request")
    ap.add_argument("--503-every", dest="every", type=int, default=0,
                    help="answer every Nth request with 503 (0: never)")
    ap.add_argument("--log", type=Path, help="append one line per start, injected 503 and exit")
    return ap.parse_args(own), node_args


def child_pdeathsig():
    """Set the real node's parent-death signal to SIGTERM (PR_SET_PDEATHSIG) before it execs."""
    _LIBC.prctl(_PR_SET_PDEATHSIG, int(signal.SIGTERM))


def main(argv=None):
    args, node_args = split_node_arguments(sys.argv[1:] if argv is None else argv)
    node = args.node.resolve()
    if not node.is_file():
        sys.stderr.write(f"fault_proxy: no node at {node}\n")
        return 1
    # Everything that is not a node start (--version, --help, ...) is the real node's.
    conf = None
    other_args = []
    index = 0
    while index < len(node_args):
        word = node_args[index]
        if word == "--conf" and index + 1 < len(node_args):
            conf = Path(node_args[index + 1])
            index += 2
        elif word.startswith("--conf="):
            conf = Path(word.split("=", 1)[1])
            index += 1
        else:
            other_args.append(word)
            index += 1
    if conf is None:
        try:
            os.execv(str(node), [str(node), *node_args])
        except OSError as exc:
            sys.stderr.write(f"fault_proxy: exec {node}: {exc}\n")
            return 1

    log = Log(args.log)
    try:
        _text, expected, real_socket = parse_conf(conf)
    except RuntimeError as exc:
        log.write(f"fatal: {exc}")
        sys.stderr.write(f"fault_proxy: {exc}\n")
        log.close()
        return 1
    if args.latency_ms < 0 or args.every < 0:
        log.write("fatal: negative latency or interval")
        log.close()
        return 1

    child_ref = [None]
    pending_signals = []

    def forward_signal(signum, _frame):
        child = child_ref[0]
        if child is None:
            pending_signals.append(signum)
            return
        try:
            os.kill(child.pid, signum)
        except OSError:
            pass

    for received in (signal.SIGTERM, signal.SIGINT):
        signal.signal(received, forward_signal)

    # Unique per proxy: a predecessor cleaning up after a killed launcher must not remove a successor's copy.
    proxy_conf = Path(f"{conf}.proxy.{os.getpid()}")
    try:
        content = _text
        if content and not content.endswith("\n"):
            content += "\n"
        content += f"rpc_socket={real_socket}\n"
        with open(proxy_conf, "w", encoding="utf-8") as conf_file:
            conf_file.write(content)
        os.chmod(proxy_conf, 0o600)
    except OSError as exc:
        log.write(f"fatal: write {proxy_conf}: {exc}")
        sys.stderr.write(f"fault_proxy: write {proxy_conf}: {exc}\n")
        try:
            proxy_conf.unlink()
        except OSError:
            pass
        log.close()
        return 1

    log.write(
        f"start node={node} conf={conf} socket={expected} real_socket={real_socket} "
        f"latency_ms={args.latency_ms} 503_every={args.every}"
    )
    try:
        child = subprocess.Popen(
            [str(node), "--conf", str(proxy_conf), *other_args],
            preexec_fn=child_pdeathsig,
        )
    except OSError as exc:
        log.write(f"fatal: start node: {exc}")
        sys.stderr.write(f"fault_proxy: start node: {exc}\n")
        try:
            proxy_conf.unlink()
        except OSError:
            pass
        log.close()
        return 1
    child_ref[0] = child
    for received in pending_signals:
        try:
            os.kill(child.pid, received)
        except OSError:
            pass
    pending_signals.clear()

    stop = threading.Event()
    proxy = Proxy(real_socket, args.latency_ms, args.every, log, stop)
    # The listener and its socket's identity, made by `serve` once the node accepts; under the lock, so that the
    # cleanup below never misses one made as the node ends.
    listening = threading.Lock()
    held = {"listener": None, "identity": None}

    def serve():
        while not node_accepts(real_socket):
            if stop.wait(UPSTREAM_POLL):
                return
        proxy.note_real_socket()
        with listening:
            if stop.is_set():
                return
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                unlink_socket(expected)
                listener.bind(str(expected))
                held["identity"] = socket_identity(expected)
                os.chmod(str(expected), 0o600)
                listener.listen(128)
                listener.settimeout(ACCEPT_POLL)
            except OSError as exc:
                log.write(f"fatal: listen at {expected}: {exc}")
                listener.close()
                # A node nobody can reach: end it, so that the launcher sees its start fail.
                try:
                    os.kill(child.pid, signal.SIGTERM)
                except OSError:
                    pass
                return
            held["listener"] = listener
        log.write(f"listening socket={expected}")
        while not stop.is_set():
            try:
                client, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            if stop.is_set():
                client.close()
                return
            threading.Thread(target=proxy.handle, args=(client,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    status = child.wait()
    child_ref[0] = None

    stop.set()
    with listening:
        if held["listener"] is not None:
            try:
                held["listener"].close()
            except OSError:
                pass
        unlink_socket(expected, held["identity"], only_identity=True)
    unlink_socket(real_socket, proxy.real_identity, only_identity=True)
    try:
        proxy_conf.unlink()
    except OSError:
        pass
    log.write(
        f"exit status={status} requests={proxy.requests} injected={proxy.injected} clients={proxy.clients()}"
    )
    log.close()
    if status < 0:
        received = -status
        try:
            signal.signal(received, signal.SIG_DFL)
        except (OSError, ValueError):
            pass
        try:
            signal.pthread_sigmask(signal.SIG_UNBLOCK, {received})
        except (AttributeError, OSError, ValueError):
            pass
        try:
            os.kill(os.getpid(), received)
        except OSError:
            pass
        return 128 + received
    return status


if __name__ == "__main__":
    sys.exit(main())
