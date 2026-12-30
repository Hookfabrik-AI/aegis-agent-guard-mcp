"""Signed executor receipts with a separate collector (P4 design, P6 domain/budgets).

Adapted from research/p4/evidence_store.py (unchanged there): Ed25519 key only in
executor RAM via the unchanged P4 OpenSSL binding, collector verifies signature and
sequence, fsyncs each line and atomically replaces the operator checkpoint before
acknowledging. P6 changes: own signature domain, 256 MiB log budget, no idle limit.
"""
import datetime
import hashlib
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import time
import uuid

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE.parent / 'p4'))
sys.path.insert(0, str(BASE.parents[1] / 'prototype'))
from signing import Key, verify, harden  # noqa: E402  unchanged P4 OpenSSL binding
from guard.policy import canonical, strict_json  # noqa: E402
from guard.sandbox import bind_parent  # noqa: E402

DOMAIN = b'AEGIS-P7-EVIDENCE-v1\0'
FRAME = 65536
LOG_BUDGET = 256 * 1024 * 1024


class PacketFd:
    def __init__(self, fd):
        self.fd = fd
        os.set_blocking(fd, False)

    def fileno(self):
        return self.fd

    def send(self, data):
        return os.write(self.fd, data)

    def recv(self, n):
        return os.read(self.fd, n)

    def close(self):
        os.close(self.fd)


def exchange(sock, frame=None, timeout=5):
    deadline = time.monotonic() + timeout
    if frame is not None:
        raw = canonical(frame)
        if len(raw) > FRAME:
            raise ValueError('evidence frame budget')
        if not select.select([], [sock], [], max(0, deadline - time.monotonic()))[1]:
            raise TimeoutError('collector send')
        if sock.send(raw) != len(raw):
            raise RuntimeError('short evidence send')
    if not select.select([sock], [], [], max(0, deadline - time.monotonic()))[0]:
        raise TimeoutError('collector response')
    raw = sock.recv(FRAME + 1)
    if not raw or len(raw) > FRAME:
        raise RuntimeError('collector unavailable')
    return strict_json(raw)


def sync_json(path, value):
    path = Path(path)
    temp = path.with_name(path.name + '.pending')
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        data = canonical(value) + b'\n'
        offset = 0
        while offset < len(data):
            n = os.write(fd, data[offset:])
            if n <= 0:
                raise OSError('short checkpoint write')
            offset += n
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temp, path)
    directory = os.open(path.parent, os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def check_record(item, public, session, seq, head):
    if not isinstance(item, dict) or set(item) != {'body', 'signature'}:
        raise ValueError('receipt schema')
    body = item['body']
    if not isinstance(body, dict) or set(body) != {'version', 'session', 'sequence', 'previous', 'timestamp',
                                                   'monotonic_ns', 'event'}:
        raise ValueError('body schema')
    if (body['version'] != 1 or body['session'] != session or type(body['sequence']) is not int or
            body['sequence'] != seq + 1 or body['previous'] != head or not isinstance(body['event'], dict)):
        raise ValueError('receipt sequence/session')
    raw = canonical(body)
    if not verify(public, DOMAIN + raw, bytes.fromhex(item['signature'])):
        raise ValueError('receipt signature')
    return hashlib.sha256(raw).hexdigest(), body['event']


def _track(pending, event):
    if event.get('phase') in ('decision', 'approval') and event.get('decision') == 'ALLOW':
        pending.add(event['action_id'])
    if event.get('phase') == 'execution':
        pending.discard(event['action_id'])


def verify_log(path, pin, anchor, require_complete=True):
    public, session = bytes.fromhex(pin['public']), pin['session']
    seq, head, last, pending, events = 0, '0' * 64, None, set(), []
    with Path(path).open('rb') as f:
        for line in f:
            if not line.endswith(b'\n'):
                raise ValueError('partial receipt')
            head, last = check_record(strict_json(line), public, session, seq, head)
            seq += 1
            _track(pending, last)
            events.append(last)
    if (anchor['session'] != session or anchor['public'] != pin['public'] or anchor['sequence'] != seq or
            anchor['head'] != head):
        raise ValueError('trusted anchor mismatch')
    if anchor['pending'] != sorted(pending):
        raise ValueError('pending inventory mismatch')
    complete = bool(last and last.get('phase') == 'session_end' and last.get('complete') is True and not pending)
    if require_complete and not complete:
        raise ValueError('unsealed/incomplete session')
    return {'sequence': seq, 'head': head, 'complete': complete, 'open_intents': sorted(pending),
            'trusted_test_success': False}, events


class Evidence:
    def __init__(self, path, operator_root):
        self.key, self.sock, self.child = None, None, None
        try:
            self._init(path, operator_root)
        except BaseException:
            self.close()
            raise

    def _init(self, path, operator_root):
        harden()
        self.key = Key()
        self.session = str(uuid.uuid4())
        self.sequence, self.head, self.broken, self.current_action = 0, '0' * 64, False, None
        self.path, self.operator = Path(path), Path(operator_root)
        self.operator.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.pin = {'version': 1, 'session': self.session, 'public': self.key.public.hex()}
        sync_json(self.operator / 'pin.json', self.pin)
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        a.setblocking(False)
        try:
            self.child = subprocess.Popen(
                [sys.executable, '-I', '-B', str(BASE / 'collector_entry.py'), str(b.fileno()), str(os.getpid()),
                 str(self.path), str(self.operator / 'anchor.json')],
                pass_fds=(b.fileno(),), close_fds=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, env={'LANG': 'C.UTF-8'})
        except BaseException:
            a.close()
            b.close()
            raise
        b.close()
        self.sock = PacketFd(a.detach())
        if exchange(self.sock, {'pin': self.pin}) != {'ready': True}:
            raise RuntimeError('collector init')

    def append(self, event):
        if self.broken:
            raise RuntimeError('evidence latched unavailable')
        if event.get('phase') in ('decision', 'approval') and event.get('decision') == 'ALLOW':
            self.current_action = event.get('action_id')
        body = {'version': 1, 'session': self.session, 'sequence': self.sequence + 1, 'previous': self.head,
                'timestamp': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                'monotonic_ns': time.clock_gettime_ns(time.CLOCK_BOOTTIME), 'event': event}
        raw = canonical(body)
        head = hashlib.sha256(raw).hexdigest()
        try:
            item = {'body': body, 'signature': self.key.sign(DOMAIN + raw).hex()}
            if exchange(self.sock, item) != {'sequence': self.sequence + 1, 'head': head}:
                raise RuntimeError('collector ack mismatch')
        except BaseException:
            self.broken = True
            raise
        self.sequence += 1
        self.head = head

    def observe(self, phase, **values):
        self.append(dict(phase=phase, action_id=self.current_action, **values))

    def close(self):
        if self.sock is not None:
            self.sock.close()
            self.sock = None
        if self.child is not None:
            try:
                self.child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.child.kill()
                self.child.wait()
            self.child = None
        if self.key is not None:
            self.key.close()
            self.key = None


def collector(fd, parent, path, anchor):
    bind_parent(parent)
    harden()
    sock = PacketFd(fd)
    pin = exchange(sock, timeout=10)['pin']
    public, session = bytes.fromhex(pin['public']), pin['session']
    if len(public) != 32:
        raise ValueError('public key')
    logfd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    seq, head, pending, total = 0, '0' * 64, set(), 0

    def checkpoint():
        sync_json(anchor, dict(pin, sequence=seq, head=head, pending=sorted(pending)))
    try:
        os.fsync(logfd)
        directory = os.open(Path(path).parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        checkpoint()
        sock.send(canonical({'ready': True}))
        while True:
            if not select.select([sock], [], [], 60)[0]:
                continue
            raw = sock.recv(FRAME + 1)
            if not raw:
                break
            if len(raw) > FRAME or total + len(raw) > LOG_BUDGET:
                raise ValueError('evidence budget')
            item = strict_json(raw)
            new_head, event = check_record(item, public, session, seq, head)
            line = canonical(item) + b'\n'
            offset = 0
            while offset < len(line):
                n = os.write(logfd, line[offset:])
                if n <= 0:
                    raise OSError('short evidence write')
                offset += n
            os.fsync(logfd)
            seq, head, total = seq + 1, new_head, total + len(line)
            _track(pending, event)
            checkpoint()
            sock.send(canonical({'sequence': seq, 'head': head}))
    finally:
        os.close(logfd)
        sock.close()
