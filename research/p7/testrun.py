"""Trusted parent for project test runs: bubblewrap namespaces + native testbox.

Visible inside: /usr (+ /bin,/lib links), /etc, the pinned project read-only at its
own path, configured extra read-only paths, private /proc, minimal /dev, fresh
tmpfs /tmp. No home directory, no network namespace access, no capabilities.
Untrusted code starts only after the parent has read the testbox's kernel state
from /proc. Exit code and output are produced by untrusted code: UNTRUSTED.
"""
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import time

BASE = Path(__file__).resolve().parent
TESTBOX = BASE / 'native/testbox'
BWRAP = '/usr/bin/bwrap'
OUTPUT_KEEP = 65536
OUTPUT_TOTAL = 16 * 1024 * 1024
MODE = 'p7-testbox-v1'


class SandboxError(RuntimeError):
    pass


def kernel_status(pid):
    lines = Path(f'/proc/{pid}/status').read_text().splitlines()
    return {k: v.strip() for k, v in (line.split(':', 1) for line in lines if ':' in line)}


# Runtime configuration programs need from /etc (loader, users for uid lookups, TLS trust, crypto policy,
# time zone, alternatives). P7 binds only these, not the whole host /etc (which the policy denies).
ETC_RUNTIME = ('ld.so.cache', 'ld.so.conf', 'ld.so.conf.d', 'passwd', 'group', 'nsswitch.conf', 'hosts',
               'localtime', 'alternatives', 'ssl', 'pki/tls', 'pki/ca-trust', 'ca-certificates', 'crypto-policies',
               'os-release', 'mime.types', 'protocols', 'services', 'gai.conf', 'host.conf')


def _system_mounts():
    args = ['--ro-bind', '/usr', '/usr']
    for name in ('bin', 'sbin', 'lib', 'lib64'):
        path = Path('/' + name)
        if path.is_symlink():
            args += ['--symlink', os.readlink(path), '/' + name]
        elif path.is_dir():
            args += ['--ro-bind', str(path), '/' + name]
    args += ['--dir', '/etc']
    for name in ETC_RUNTIME:
        path = Path('/etc') / name
        if path.is_symlink():
            args += ['--symlink', os.readlink(path), str(path)]
        elif path.exists():
            args += ['--ro-bind', str(path), str(path)]
    return args


def command_line(root_fd, root, argv, cwd, extra_ro, status_fd, info_fd, cpu, nproc, masks=(), mask_base=None):
    args = [BWRAP, '--unshare-all', '--die-with-parent', '--new-session', '--as-pid-1', '--cap-drop', 'ALL',
            '--clearenv', '--setenv', 'PATH', '/usr/local/bin:/usr/bin:/bin', '--setenv', 'HOME', '/tmp/home',
            '--setenv', 'TMPDIR', '/tmp', '--setenv', 'LANG', 'C.UTF-8', '--setenv', 'PYTHONDONTWRITEBYTECODE', '1',
            '--setenv', 'AEGIS_P7_SANDBOX', '1', '--info-fd', str(info_fd)]
    args += _system_mounts()
    args += ['--proc', '/proc', '--dev', '/dev', '--size', str(256 << 20), '--tmpfs', '/tmp', '--dir', '/tmp/home']
    for path in extra_ro:
        args += ['--ro-bind', path, path]
    args += ['--ro-bind-fd', str(root_fd), root]
    if masks:
        # The same view as terminal_run: denied paths, secrets, hard links and special files hidden.
        import terminal
        args += terminal.mask_args(mask_base, masks)
    args += ['--ro-bind', str(TESTBOX), '/run/aegis-testbox', '--chdir', cwd]
    return args + ['--', '/run/aegis-testbox', str(status_fd), str(cpu), str(nproc), '--', *argv]


def _read_json_line(sock, deadline, limit=4096):
    buffer = b''
    while b'\n' not in buffer:
        remain = deadline - time.monotonic()
        if remain <= 0 or not select.select([sock], [], [], remain)[0]:
            raise TimeoutError('sandbox startup timeout')
        block = sock.recv(limit)
        if not block:
            raise SandboxError('sandbox exited before ready')
        buffer += block
        if len(buffer) > limit:
            raise SandboxError('sandbox ready frame budget')
    return json.loads(buffer.split(b'\n', 1)[0])


def _verify(pid, ready):
    profile = ready.get('ready') if isinstance(ready, dict) else None
    if not isinstance(profile, dict) or profile.get('mode') != MODE or profile.get('landlock_abi', 0) < 4:
        raise SandboxError('testbox ready profile')
    status = kernel_status(pid)
    if status['NoNewPrivs'] != '1' or status['Seccomp'] != '2' or int(status['Seccomp_filters']) < 1:
        raise SandboxError('seccomp/no_new_privs not active in sandbox')
    if any(int(status[k], 16) for k in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb', 'CapBnd')):
        raise SandboxError('sandbox holds capabilities')
    nspid = status.get('NSpid', '').split()
    if len(nspid) < 2 or nspid[-1] != '1':
        raise SandboxError('sandbox not in its own PID namespace')
    for kind in ('user', 'net', 'mnt', 'pid', 'ipc'):
        if os.readlink(f'/proc/{pid}/ns/{kind}') == os.readlink(f'/proc/self/ns/{kind}'):
            raise SandboxError(f'sandbox shares the {kind} namespace')
    return dict(profile, kernel_verified=True, seccomp_filters=int(status['Seccomp_filters']),
                namespaces=['user', 'net', 'mnt', 'pid', 'ipc', 'uts', 'cgroup'], network='DENIED_ALL',
                filesystem='project read-only, /tmp private tmpfs', source='/proc/<pid>/status + ns links')


def run(root_fd, root, argv, *, cwd=None, extra_ro=(), timeout=300, observe=lambda phase, **v: None, masks=(),
        mask_base=None):
    """Run argv in the sandbox. Returns an UNTRUSTED report plus parent observations."""
    if not TESTBOX.is_file() or not os.access(BWRAP, os.X_OK):
        raise SandboxError('testbox or bubblewrap missing (run research/p7/build_native.py)')
    started = time.monotonic()
    parent, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    info_r, info_w = os.pipe()
    process, profile, killed = None, None, False
    observe('execution_plan', argv_sha256=hashlib.sha256(json.dumps(argv).encode()).hexdigest(), argv=argv[:64],
            cwd=cwd or root, timeout_seconds=timeout)
    try:
        nproc = 512
        command = command_line(root_fd, root, argv, cwd or root, list(extra_ro), child_sock.fileno(), info_w,
                               timeout + 5, nproc, masks, mask_base)
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, pass_fds=(root_fd, child_sock.fileno(), info_w),
                                   close_fds=True, start_new_session=True, env={'LANG': 'C.UTF-8'})
        child_sock.close()
        os.close(info_w)
        info_w = None
        deadline = time.monotonic() + 15
        info = b''
        while b'}' not in info:
            remain = deadline - time.monotonic()
            if remain <= 0 or not select.select([info_r], [], [], remain)[0]:
                raise TimeoutError('bubblewrap info timeout')
            block = os.read(info_r, 4096)
            if not block:
                raise SandboxError('bubblewrap failed: ' + process.stdout.read(2000).decode(errors='replace'))
            info += block
        pid = int(json.loads(info[:info.index(b'}') + 1])['child-pid'])
        ready = _read_json_line(parent, deadline)
        profile = _verify(pid, ready)
        observe('process_ready', worker_pid=pid, profile=profile)
        parent.sendall(b'g')
        output, total, timed_out = bytearray(), 0, False
        end = started + timeout
        os.set_blocking(process.stdout.fileno(), False)
        while True:
            remain = end - time.monotonic()
            if remain <= 0:
                timed_out = True
                break
            if select.select([process.stdout], [], [], min(remain, 1))[0]:
                block = process.stdout.read(65536)
                if not block:
                    break
                total += len(block)
                output += block
                if len(output) > 2 * OUTPUT_KEEP:
                    del output[OUTPUT_KEEP // 4:len(output) - OUTPUT_KEEP]
                if total > OUTPUT_TOTAL:
                    timed_out = True
                    break
        if timed_out:
            killed = True
            os.killpg(process.pid, signal.SIGKILL)
        code = process.wait(timeout=10)
        text = bytes(output).decode('utf-8', errors='replace')
        if len(text) > OUTPUT_KEEP:
            text = text[:OUTPUT_KEEP // 4] + '\n… [output shortened by guard] …\n' + text[-OUTPUT_KEEP // 2:]
        observe('process_exit', worker_pid=pid, exit_code=code, killed=killed, output_bytes=total,
                output_sha256=hashlib.sha256(bytes(output)).hexdigest(), evidence_source='waitpid')
        return {'ok': code == 0 and not killed, 'exit_code': code, 'timed_out': killed, 'output': text,
                'output_bytes': total, 'sandbox': profile, 'duration_ms': round((time.monotonic() - started) * 1000),
                'report_is_untrusted': True}
    finally:
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        if process is not None:
            process.stdout.close()
        parent.close()
        child_sock.close()
        os.close(info_r)
        if info_w is not None:
            os.close(info_w)
