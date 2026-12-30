"""Minimal MCP stdio client for the P6 server; only this trusted code owns the operator FD."""
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import threading
import time

FRAME = 8 * 1024 * 1024


class Client:
    def __init__(self, root, audit, policy=None, agent='thin-agent', startup_timeout=60):
        self.lock = threading.RLock()
        self.number, self.buffer, self.closed = 0, b'', False
        read_fd, write_fd = os.pipe()
        command = [sys.executable, '-I', '-B', str(Path(__file__).with_name('server.py')), '--root', str(root),
                   '--audit', str(audit), '--operator-fd', str(read_fd), '--parent-pid', str(os.getpid()),
                   '--agent', agent]
        if policy is not None:
            command += ['--policy', str(policy)]
        try:
            self.child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                          stderr=subprocess.DEVNULL, pass_fds=(read_fd,), close_fds=True,
                                          env={'LANG': 'C.UTF-8'})
        except BaseException:
            os.close(read_fd)
            os.close(write_fd)
            raise
        os.close(read_fd)
        self.operator_fd = write_fd
        try:
            # The server answers only after its sandbox self-test.
            response = self.rpc('initialize', {'protocolVersion': '2025-11-25', 'capabilities': {},
                                               'clientInfo': {'name': 'aegis-p7-client', 'version': '0.6'}},
                                timeout=startup_timeout)
            if response.get('result', {}).get('protocolVersion') != '2025-11-25':
                raise RuntimeError('MCP version negotiation')
            self.server_info = response['result']['serverInfo']
            self.notify('notifications/initialized')
            self.catalog = self.rpc('tools/list')['result']['tools']
        except BaseException:
            self.close()
            raise

    def _send(self, value, fd=None):
        data = json.dumps(value, ensure_ascii=True).encode() + b'\n'
        if len(data) > FRAME:
            raise ValueError('MCP frame budget')
        target = fd if fd is not None else self.child.stdin.fileno()
        while data:
            count = os.write(target, data)
            data = data[count:]

    def _receive(self, timeout):
        deadline = time.monotonic() + timeout
        while b'\n' not in self.buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.child.stdout], [], [], remaining)[0]:
                raise TimeoutError('MCP response timeout')
            block = os.read(self.child.stdout.fileno(), 1 << 20)
            if not block:
                raise RuntimeError('MCP server closed')
            self.buffer += block
            if len(self.buffer) > 2 * FRAME:
                raise ValueError('MCP response budget')
        line, self.buffer = self.buffer.split(b'\n', 1)
        return json.loads(line)

    def rpc(self, method, params=None, timeout=60):
        with self.lock:
            self.number += 1
            rid = self.number
            request = {'jsonrpc': '2.0', 'id': rid, 'method': method}
            if params is not None:
                request['params'] = params
            self._send(request)
            response = self._receive(timeout)
            if response.get('id') != rid:
                raise RuntimeError('MCP correlation failure')
            return response

    def notify(self, method):
        with self.lock:
            self._send({'jsonrpc': '2.0', 'method': method})

    def call(self, name, arguments, timeout=60):
        reply = self.rpc('tools/call', {'name': name, 'arguments': arguments}, timeout=timeout)
        if 'error' in reply:
            return {'decision': 'DENY', 'execution': 'NOT_STARTED', 'protocol_error': reply['error']}
        return reply['result']['structuredContent']

    def approve_local(self, challenge, approved=True, timeout=600):
        # Not exposed in the MCP tool catalog or the model's tool dispatcher.
        with self.lock:
            self.number += 1
            rid = 'operator-' + str(self.number)
            control = {key: challenge[key] for key in ('action_id', 'agent', 'session', 'request_digest')}
            control.update(approved=approved, _id=rid)
            self._send(control, self.operator_fd)
            response = self._receive(timeout)
            if response.get('id') != rid:
                raise RuntimeError('operator correlation')
            return response

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            self.child.stdin.close()
        except OSError:
            pass
        os.close(self.operator_fd)
        try:
            self.child.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.child.kill()
            self.child.wait()
        self.child.stdout.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
