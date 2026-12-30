"""P7 network proxy in the trusted guard: the sandbox's only way out of its network namespace.

The sandbox has no route; the testbox forwarder relays 127.0.0.1:3128 to this UNIX socket. Each
connection must start with `CONNECT host:port HTTP/1.x` (HTTPS, git, pip) or an absolute-URI HTTP
request (`GET http://host[:port]/...`). The target is allowed only if it is in the set the broker
decided for this run (policy allow list or operator grant). Every connection, allowed or refused,
is observed into the signed evidence. DNS is resolved here, never in the sandbox.
"""
import os
import re
import socket
import threading
import time

HEAD_LIMIT = 16384
MAX_HANDLERS = 32  # concurrent connections per command; more are refused (and recorded)
TARGET = re.compile(r'^[A-Za-z0-9.-]{1,253}:\d{1,5}$')


def normalize(target):
    """'Host:443' -> 'host:443'; raises ValueError for anything else."""
    if type(target) is not str or not TARGET.match(target):
        raise ValueError('network target must be host:port')
    host, port = target.rsplit(':', 1)
    if not 1 <= int(port) <= 65535 or host.startswith('-') or '..' in host:
        raise ValueError('network target must be host:port')
    return f'{host.lower().rstrip(".")}:{int(port)}'


def parse_head(head):
    """(method, target host:port, rewritten request bytes or None for CONNECT)."""
    first, _, rest = head.partition(b'\r\n')
    parts = first.decode('latin-1').split(' ')
    if len(parts) != 3 or not parts[2].startswith('HTTP/1.'):
        raise ValueError('not an HTTP proxy request')
    method, uri, version = parts
    if method == 'CONNECT':
        return method, normalize(uri), None
    match = re.match(r'^http://([^/:]+)(?::(\d+))?(/.*)?$', uri)
    if not match:
        raise ValueError('only CONNECT or absolute http:// requests')
    host, port, path = match.group(1), match.group(2) or '80', match.group(3) or '/'
    request = f'{method} {path} {version}\r\n'.encode('latin-1') + rest
    return method, normalize(f'{host}:{port}'), request


class Proxy:
    def __init__(self, path, allowed, observe, connect_timeout=15):
        self.path, self.allowed, self.observe = str(path), set(allowed), observe
        self.connect_timeout, self.threads, self.closed = connect_timeout, [], False
        self.sockets, self.lock = set(), threading.Lock()
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(self.path)
        os.chmod(self.path, 0o600)
        self.server.listen(64)
        self.loop = threading.Thread(target=self._accept, daemon=True)
        self.loop.start()

    def _accept(self):
        while not self.closed:
            try:
                client, _ = self.server.accept()
            except OSError:
                return
            self.threads = [t for t in self.threads if t.is_alive()]
            if len(self.threads) >= MAX_HANDLERS:
                try:
                    self.observe('network_decision', target=None, decision='DENY',
                                 reason=f'more than {MAX_HANDLERS} concurrent connections')
                    client.sendall(b'HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n')
                except Exception:
                    pass
                client.close()
                continue
            thread = threading.Thread(target=self._handle, args=(client,), daemon=True)
            thread.start()
            self.threads.append(thread)

    def _track(self, sock):
        with self.lock:
            self.sockets.add(sock)
        return sock

    def _handle(self, client):
        target, decision, reason, upstream, started = None, 'DENY', '', None, time.monotonic()
        self._track(client)
        try:
            client.settimeout(30)
            head = b''
            while b'\r\n\r\n' not in head:
                block = client.recv(4096)
                if not block:
                    raise ValueError('connection closed before request')
                head += block
                if len(head) > HEAD_LIMIT:
                    raise ValueError('request head too large')
            head, body = head.split(b'\r\n\r\n', 1)
            head += b'\r\n\r\n'
            method, target, request = parse_head(head)
            if target not in self.allowed:
                reason = 'target not allowed for this run (policy or operator grant)'
                self.observe('network_decision', target=target, decision='DENY', reason=reason)
                client.sendall(b'HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n'
                               b'AEGIS P7: network target not allowed: ' + target.encode() + b'\n')
                return
            host, port = target.rsplit(':', 1)
            # The decision is recorded before any byte leaves the host, independent of how long the tunnel lives.
            self.observe('network_decision', target=target, decision='ALLOW', reason='allowed target')
            upstream = socket.create_connection((host, int(port)), timeout=self.connect_timeout)
            with self.lock:
                if self.closed:
                    # The command ended while this connection was being opened: send nothing.
                    upstream.close()
                    upstream = None
                    reason = 'run ended before the connection was established'
                    raise ConnectionAbortedError(reason)
                self.sockets.add(upstream)
            upstream.settimeout(None)
            client.settimeout(None)
            decision, reason = 'ALLOW', 'allowed target'
            if request is None:
                client.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
                if body:
                    upstream.sendall(body)
            else:
                upstream.sendall(request + body)
            self._pipe(client, upstream)
        except Exception as exc:
            if decision != 'ALLOW':
                reason = reason or f'{type(exc).__name__}: {str(exc)[:120]}'
                try:
                    client.sendall(b'HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\nAEGIS P7: ' +
                                   reason.encode('utf-8', 'replace') + b'\n')
                except OSError:
                    pass
        finally:
            for sock in (client, upstream):
                if sock is not None:
                    with self.lock:
                        self.sockets.discard(sock)
                    try:
                        sock.close()
                    except OSError:
                        pass
            try:
                self.observe('network_connection', target=target, decision=decision, reason=reason,
                             seconds=round(time.monotonic() - started, 3))
            except Exception:
                pass  # the decision itself was recorded before any byte left; cleanup above is done

    @staticmethod
    def _pipe(a, b):
        def copy(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
        other = threading.Thread(target=copy, args=(b, a), daemon=True)
        other.start()
        copy(a, b)
        # The sandbox side is done: end the tunnel instead of waiting for a keep-alive upstream.
        for sock in (a, b):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        other.join(timeout=5)

    def close(self):
        """Stop accepting, end every open tunnel and wait for the handlers. True only if all ended."""
        with self.lock:
            self.closed = True
            sockets = list(self.sockets)
        # close() from another thread does not wake a blocked accept() on Linux; shutdown() does
        # (accept then fails with EINVAL and the loop ends).
        try:
            self.server.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.server.close()
        except OSError:
            pass
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        deadline = time.monotonic() + self.connect_timeout + 10
        self.loop.join(timeout=2)
        for thread in list(self.threads):
            thread.join(timeout=max(0, deadline - time.monotonic()))
        return not self.loop.is_alive() and not any(t.is_alive() for t in self.threads)
