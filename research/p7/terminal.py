"""P7 terminal execution: any command, enforced by the P7 sandbox, effects decided by the guard.

The command runs in bubblewrap + testbox (namespaces, Landlock, seccomp, rlimits, kernel state
checked from /proc before it starts). Every writable tree (the project and operator-approved extra
paths) is mounted as an overlay: the process sees it writable, but each effect lands in a private
upper layer owned by the guard. After the process tree has ended, the guard reads that layer and
turns it into a list of changes (write/create/delete/mkdir); the broker decides each one with the
policy and only then applies it to the real tree through the pinned-FD adapter. A subprocess cannot
bypass this: the kernel routes all writes into the upper layer, whatever program makes them.

Paths the policy denies (e.g. .git) are hidden behind an empty read-only tmpfs; approval_read
files that are not granted read as empty. Of the host only the system runtime is visible: /usr, the
loader directories and a fixed allowlist of /etc entries (testrun.ETC_RUNTIME, a non-overridable
runtime exception to the policy's /etc deny). Network: an own
network namespace with loopback only; with granted targets the testbox forwarder relays port 3128
to the guard proxy (netproxy.py), which allows exactly those targets.
"""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import select
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import threading
import time

import testrun
from netproxy import Proxy

OUTPUT_KEEP = testrun.OUTPUT_KEEP
WHITEOUT_XATTRS = ('user.overlay.whiteout', 'trusted.overlay.whiteout')
OPAQUE_XATTRS = ('user.overlay.opaque', 'trusted.overlay.opaque')
REDIRECT_XATTRS = ('user.overlay.redirect', 'trusted.overlay.redirect')


class TerminalError(RuntimeError):
    pass


def _xattr(path, names):
    for name in names:
        try:
            return os.getxattr(path, name, follow_symlinks=False)
        except OSError:
            continue
    return None


def _matches(rel, patterns, directory=False):
    path = PurePosixPath(rel)
    return any(path.full_match(p) or (directory and PurePosixPath(rel + '/x').full_match(p)) for p in patterns)


def scan(root, deny_patterns=(), secret_patterns=(), limit=200000):
    """One pass over an exposed tree: what must be masked, and the pre-run state of every entry.

    Returns (masks, state): masks is a list of (relative path, 'dir'|'file', reason) for paths the
    sandbox must not see: deny matches, secret matches, multiply-linked files (they could alias a
    protected inode), and sockets, FIFOs and devices (a live host socket would be a channel past the
    guard). state maps every visible relative path to (kind, inode, size, mtime_ns, ctime_ns, mode)
    and lets the broker notice host changes made while the command ran."""
    masks, state = [], {}

    def unlistable(error):
        # A directory the guard cannot list could hide anything: mask it entirely (fail closed).
        rel = os.path.relpath(error.filename, root)
        if rel == '.':
            raise TerminalError(f'cannot list {root}: {error}')
        masks.append((rel, 'dir', 'unlistable directory'))
        state.pop(rel, None)

    for directory, dirs, files in os.walk(root, onerror=unlistable):
        rel_dir = os.path.relpath(directory, root)
        rel_dir = '' if rel_dir == '.' else rel_dir
        keep = []
        for name in sorted(dirs):
            rel = f'{rel_dir}/{name}' if rel_dir else name
            full = os.path.join(directory, name)
            if _matches(rel, deny_patterns, True) or _matches(rel, secret_patterns, True):
                masks.append((rel, 'dir', 'policy'))
                continue
            info = os.lstat(full)
            state[rel] = ('dir' if stat.S_ISDIR(info.st_mode) else 'link', info.st_ino, 0, info.st_mtime_ns,
                          info.st_ctime_ns, info.st_mode)
            if stat.S_ISDIR(info.st_mode):
                keep.append(name)
        dirs[:] = keep
        for name in files:
            rel = f'{rel_dir}/{name}' if rel_dir else name
            full = os.path.join(directory, name)
            if _matches(rel, deny_patterns) or _matches(rel, secret_patterns):
                masks.append((rel, 'file', 'policy'))
                continue
            info = os.lstat(full)
            if stat.S_ISREG(info.st_mode):
                if info.st_nlink > 1:
                    masks.append((rel, 'file', 'hard link'))
                    continue
                kind = 'file'
            elif stat.S_ISLNK(info.st_mode):
                kind = 'link'
            else:
                masks.append((rel, 'file', 'special file'))
                continue
            state[rel] = (kind, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_mode)
        if len(state) + len(masks) > limit:
            raise TerminalError('tree too large to prepare the terminal view')
    return masks, state


def entry_state(root, rel):
    """Current state tuple of one entry (same form as scan), or None if absent."""
    try:
        info = os.lstat(os.path.join(root, rel))
    except FileNotFoundError:
        return None
    kind = 'file' if stat.S_ISREG(info.st_mode) else 'dir' if stat.S_ISDIR(info.st_mode) else 'link' \
        if stat.S_ISLNK(info.st_mode) else 'other'
    return (kind, info.st_ino, info.st_size if kind == 'file' else 0, info.st_mtime_ns, info.st_ctime_ns,
            info.st_mode)


def _hash_file(path, limit):
    digest, total = hashlib.sha256(), 0
    with open(path, 'rb') as stream:
        while True:
            block = stream.read(1 << 20)
            if not block:
                return digest.hexdigest(), total
            total += len(block)
            if total > limit:
                raise TerminalError('file exceeds the per-command collection budget')
            digest.update(block)


def collect_changes(upper, lower, max_entries=20000, max_bytes=1 << 31):
    """Changes recorded in an overlay upper layer, relative to the tree root.

    Returns a list of dicts: op (write|create|delete|mkdir|refuse), path, and for files the upper
    file path, size, sha256 and executable bit. Deletions of directories expand to their contents
    (deepest first). Unsupported entries (symlinks, devices, renamed directories, metadata-only
    changes) become 'refuse' and are never applied; their subtrees are not walked. The walk stops
    with TerminalError beyond max_entries upper entries or max_bytes of file content."""
    changes, budget = [], {'entries': 0, 'bytes': 0}

    def spend(entries=0, size=0):
        budget['entries'] += entries
        budget['bytes'] += size
        if budget['entries'] > max_entries or budget['bytes'] > max_bytes:
            raise TerminalError('change collection budget exceeded')

    def lower_entries(rel):
        # Every entry is charged while it is read (_walk), not after: the budget bounds the work itself.
        base = os.path.join(lower, rel)
        out = []
        for directory, dirs, files in _walk(base, spend):
            for name in files + [d for d in dirs if os.path.islink(os.path.join(directory, d))]:
                out.append(os.path.relpath(os.path.join(directory, name), lower))
            for name in dirs:
                if not os.path.islink(os.path.join(directory, name)):
                    out.append(os.path.relpath(os.path.join(directory, name), lower) + '/')
        return out

    def deleted(rel):
        target = os.path.join(lower, rel)
        if os.path.isdir(target) and not os.path.islink(target):
            entries = lower_entries(rel)
            for item in sorted(entries, key=lambda p: -p.count('/')):
                changes.append({'op': 'delete_dir' if item.endswith('/') else 'delete', 'path': item.rstrip('/')})
            changes.append({'op': 'delete_dir', 'path': rel})
        elif os.path.lexists(target):
            changes.append({'op': 'delete', 'path': rel})

    for directory, dirs, files in _walk(upper, spend):
        rel_dir = os.path.relpath(directory, upper)
        rel_dir = '' if rel_dir == '.' else rel_dir
        walk = []
        for name in sorted(dirs):
            full, rel = os.path.join(directory, name), f'{rel_dir}/{name}' if rel_dir else name
            info = os.lstat(full)
            if stat.S_ISLNK(info.st_mode):
                changes.append({'op': 'refuse', 'path': rel, 'reason': 'symbolic links are not applied'})
                continue
            if _xattr(full, REDIRECT_XATTRS) is not None:
                changes.append({'op': 'refuse', 'path': rel, 'reason': 'renamed directory (overlay redirect)'})
                continue
            walk.append(name)
            lower_path = os.path.join(lower, rel)
            if _xattr(full, OPAQUE_XATTRS) == b'y' and os.path.isdir(lower_path):
                # Directory replaced: everything below it in the lower tree that is not re-created goes.
                present = set()
                for d2, ds2, fs2 in _walk(full, spend):  # counted again by the main walk: conservative
                    for item in fs2 + ds2:
                        present.add(os.path.relpath(os.path.join(d2, item), upper))
                entries = lower_entries(rel)
                for item in sorted(entries, key=lambda p: -p.count('/')):
                    if item.rstrip('/') not in present:
                        changes.append({'op': 'delete_dir' if item.endswith('/') else 'delete',
                                        'path': item.rstrip('/')})
            if not os.path.isdir(lower_path):
                changes.append({'op': 'mkdir', 'path': rel, 'mode': stat.S_IMODE(info.st_mode) & 0o777})
                if _user_xattrs(full):
                    changes.append({'op': 'refuse', 'path': rel,
                                    'reason': 'extended attributes of a new directory are not applied'})
            else:
                if stat.S_IMODE(os.lstat(lower_path).st_mode) != stat.S_IMODE(info.st_mode):
                    changes.append({'op': 'refuse', 'path': rel,
                                    'reason': 'directory permission change is not applied'})
                if _user_xattrs(full) != _user_xattrs(lower_path):
                    changes.append({'op': 'refuse', 'path': rel,
                                    'reason': 'directory extended attribute change is not applied'})
        dirs[:] = walk  # refused directories are not walked: nothing below them is applied
        for name in sorted(files):
            full, rel = os.path.join(directory, name), f'{rel_dir}/{name}' if rel_dir else name
            info = os.lstat(full)
            if stat.S_ISCHR(info.st_mode) and info.st_rdev == 0:
                deleted(rel)
                continue
            if stat.S_ISREG(info.st_mode) and info.st_size == 0 and _xattr(full, WHITEOUT_XATTRS) is not None:
                deleted(rel)
                continue
            if not stat.S_ISREG(info.st_mode):
                kind = 'symbolic link' if stat.S_ISLNK(info.st_mode) else 'special file'
                changes.append({'op': 'refuse', 'path': rel, 'reason': f'{kind} is not applied'})
                continue
            lower_path = os.path.join(lower, rel)
            spend(size=info.st_size)
            data_hash, _ = _hash_file(full, max_bytes)
            exists = os.path.isfile(lower_path) and not os.path.islink(lower_path)
            new_mode = stat.S_IMODE(info.st_mode) & 0o777
            if exists:
                same = _hash_file(lower_path, max_bytes)[0] == data_hash
                old_mode = stat.S_IMODE(os.lstat(lower_path).st_mode)
                xattrs_changed = _user_xattrs(full) != _user_xattrs(lower_path)
                if same:
                    if old_mode != new_mode or xattrs_changed:
                        changes.append({'op': 'refuse', 'path': rel, 'reason': 'metadata-only change (permissions or '
                                        'extended attributes) is not applied'})
                    continue  # copy-up without content change
                if xattrs_changed:
                    changes.append({'op': 'refuse', 'path': rel, 'reason': 'extended attribute change is not applied '
                                    '(the content change is decided separately; existing attributes are kept)'})
                # A content write keeps the existing permissions and only follows the executable bit
                # (project.TreeProject.write): any other requested permission change is refused explicitly.
                readable = (old_mode & 0o444) >> 2
                kept = (old_mode | readable) if info.st_mode & 0o100 else (old_mode & ~0o111)
                if (kept & 0o777) != new_mode:
                    changes.append({'op': 'refuse', 'path': rel, 'reason': f'permission change to {new_mode:o} is not '
                                    f'applied (the content change is decided separately; the file keeps {kept & 0o777:o})'})
            elif _user_xattrs(full):
                changes.append({'op': 'refuse', 'path': rel, 'reason': 'extended attributes of a new file are not applied'})
            changes.append({'op': 'write' if exists else 'create', 'path': rel, 'upper': full, 'mode': new_mode,
                            'bytes': info.st_size, 'sha256': data_hash, 'executable': bool(info.st_mode & 0o100)})
    order = {'mkdir': 0, 'create': 1, 'write': 1, 'refuse': 2, 'delete': 3, 'delete_dir': 4}
    return sorted(changes, key=lambda c: (order[c['op']], -c['path'].count('/') if c['op'] == 'delete_dir'
                                          else c['path'].count('/'), c['path']))


def _walk(top, spend):
    """Top-down walk like os.walk (symlinks listed, never followed; unreadable directories skipped;
    callers may prune dirs in place), but spend(1) is charged for each entry as it is read, so one
    very wide directory cannot be listed completely before the budget stops the collection."""
    stack = [top]
    while stack:
        directory = stack.pop()
        dirs, files = [], []
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    spend(1)
                    try:
                        is_dir = entry.is_dir()
                    except OSError:
                        is_dir = False
                    (dirs if is_dir else files).append(entry.name)
        except OSError:
            continue
        yield directory, dirs, files
        for name in reversed(dirs):
            path = os.path.join(directory, name)
            if not os.path.islink(path):
                stack.append(path)


def _user_xattrs(path):
    try:
        names = [n for n in os.listxattr(path, follow_symlinks=False) if n.startswith('user.') and
                 not n.startswith('user.overlay.')]
        return {n: os.getxattr(path, n, follow_symlinks=False) for n in sorted(names)}
    except OSError:
        return {}


class Run:
    """One terminal command; keeps its upper layers until the broker has committed or discarded them."""

    def __init__(self, state_dir):
        self.base = Path(tempfile.mkdtemp(prefix='p7-run-', dir=state_dir))
        os.chmod(self.base, 0o700)
        self.trees = []  # (root path, upper, work)

    def layer(self, root):
        index = len(self.trees)
        upper, work = self.base / f'upper{index}', self.base / f'work{index}'
        upper.mkdir()
        work.mkdir()
        self.trees.append((str(root), str(upper), str(work)))
        return str(upper), str(work)

    def discard(self):
        """Remove all retained layers; returns True only if nothing is left behind."""
        # overlayfs leaves work/work with mode 000 and a command can leave unreadable upper
        # directories: make every directory traversable first (top-down, links are not followed).
        for directory, dirs, _ in os.walk(self.base, topdown=True, onerror=lambda error: None):
            for name in dirs:
                path = os.path.join(directory, name)
                try:
                    if not os.path.islink(path):
                        os.chmod(path, 0o700)
                except OSError:
                    pass
        shutil.rmtree(self.base, ignore_errors=True)
        return not self.base.exists()


def command_line(run, root, cwd, command, ro_paths, rw_paths, masks, proxy_socket, status_fd,
                 info_fd, cpu, nproc, tmp_bytes):
    args = [testrun.BWRAP, '--unshare-all', '--die-with-parent', '--new-session', '--as-pid-1', '--cap-drop', 'ALL',
            '--clearenv', '--setenv', 'PATH', '/usr/local/bin:/usr/bin:/bin', '--setenv', 'HOME', '/tmp/home',
            '--setenv', 'TMPDIR', '/tmp', '--setenv', 'LANG', 'C.UTF-8', '--setenv', 'TERM', 'dumb', '--setenv', 'PYTHONDONTWRITEBYTECODE', '1',
            '--setenv', 'AEGIS_P7_SANDBOX', '1', '--info-fd', str(info_fd)]
    if proxy_socket:
        for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy'):
            args += ['--setenv', name, 'http://127.0.0.1:3128']
        args += ['--setenv', 'NO_PROXY', '', '--setenv', 'no_proxy', '']
    args += testrun._system_mounts()
    args += ['--proc', '/proc', '--dev', '/dev', '--size', str(tmp_bytes), '--tmpfs', '/tmp', '--dir', '/tmp/home']
    for path in ro_paths:
        args += ['--ro-bind', path, path]
    writable = []
    for path in [root] + list(rw_paths):
        upper, work = run.layer(path)
        args += ['--overlay-src', path, '--overlay', upper, work, path]
        writable.append(path)
    args += mask_args(run.base, masks)
    if proxy_socket:
        args += ['--bind', proxy_socket, '/run/aegis-proxy.sock']
    args += ['--ro-bind', str(testrun.TESTBOX), '/run/aegis-testbox', '--chdir', cwd]
    box = ['/run/aegis-testbox', str(status_fd), str(cpu), str(nproc)]
    for path in writable:
        box += ['-w', path]
    if proxy_socket:
        box += ['-p', '/run/aegis-proxy.sock']
    return args + ['--', *box, '--', '/bin/sh', '-c', command]


def mask_args(base, masks):
    """bwrap arguments hiding masked entries: directories become empty read-only tmpfs, files and special
    files an empty read-only file (a read sees nothing, a write fails visibly instead of vanishing)."""
    empty = Path(base) / 'empty'
    if not empty.exists():
        empty.write_bytes(b'')
        os.chmod(empty, 0o444)
    args = []
    for target, kind in masks:
        if kind == 'dir':
            args += ['--tmpfs', target, '--remount-ro', target]
        else:
            args += ['--ro-bind', str(empty), target]
    return args


def execute(root, command, *, cwd=None, ro_paths=(), rw_paths=(), deny_patterns=(), secret_patterns=(),
            network=(), timeout=120, state_dir, observe=lambda phase, **values: None, max_entries=20000,
            max_bytes=1 << 31):
    """Run command; return (report, run). The caller commits or discards run after deciding."""
    if not testrun.TESTBOX.is_file() or not os.access(testrun.BWRAP, os.X_OK):
        raise testrun.SandboxError('testbox or bubblewrap missing (run research/p7/build_native.py)')
    run = Run(state_dir)
    started = time.monotonic()
    masks, before = [], {}
    try:
        for base in [root] + list(rw_paths) + list(ro_paths):
            found, state = scan(base, deny_patterns, secret_patterns)
            masks += [(os.path.join(base, rel), kind) for rel, kind, _ in found]
            before[base] = state
    except BaseException:
        run.discard()
        raise
    connections, lock = [], threading.Lock()
    audit_lock = threading.Lock()

    def signed(phase, **values):
        # One writer at a time: the proxy threads record their decisions before any byte leaves.
        with audit_lock:
            observe(phase, **values)

    def record(phase, **values):
        signed(phase, **values)  # raises if the evidence is unavailable: the proxy then refuses
        with lock:
            connections.append(dict(values, kind=phase))

    proxy, proxy_dir = None, None
    parent = child_sock = info_r = info_w = None
    process, killed, profile = None, False, None
    try:
        # Inside the protected block: an allocation failure (EMFILE, ENFILE) leaves no run directory.
        parent, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        info_r, info_w = os.pipe()
        if network:
            # AF_UNIX paths are limited to 107 bytes: a short private directory, removed after the run.
            runtime = os.environ.get('XDG_RUNTIME_DIR') or '/tmp'
            proxy_dir = tempfile.mkdtemp(prefix='p7px-', dir=runtime if os.path.isdir(runtime) else '/tmp')
            os.chmod(proxy_dir, 0o700)
            proxy = Proxy(os.path.join(proxy_dir, 'proxy.sock'), network, record)
    except BaseException:
        run.discard()
        if proxy_dir:
            shutil.rmtree(proxy_dir, ignore_errors=True)
        for sock in (parent, child_sock):
            if sock is not None:
                sock.close()
        for fd in (info_r, info_w):
            if fd is not None:
                os.close(fd)
        raise
    try:
        signed('terminal_plan', command_sha256=hashlib.sha256(command.encode()).hexdigest(), command=command[:2000],
               cwd=cwd or root, timeout_seconds=timeout, ro_paths=list(ro_paths), rw_paths=list(rw_paths),
               network=sorted(network), masked=len(masks))
        argv = command_line(run, root, cwd or root, command, ro_paths, rw_paths, masks,
                            str(proxy.path) if proxy else None, child_sock.fileno(), info_w, timeout + 5, 512,
                            1 << 30)
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   pass_fds=(child_sock.fileno(), info_w), close_fds=True, start_new_session=True,
                                   env={'LANG': 'C.UTF-8'})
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
                raise testrun.SandboxError('bubblewrap failed: ' + process.stdout.read(2000).decode(errors='replace'))
            info += block
        pid = int(json.loads(info[:info.index(b'}') + 1])['child-pid'])
        ready = testrun._read_json_line(parent, deadline)
        profile = testrun._verify(pid, ready)
        if ready['ready'].get('writable') != 1 + len(rw_paths) or bool(ready['ready'].get('proxy')) != bool(network):
            raise testrun.SandboxError('terminal profile does not match the plan')
        profile.update(network='PROXY_ALLOWLIST' if network else 'DENIED_ALL',
                       filesystem='project and rw paths as guard-decided overlays; ro paths read-only; '
                                  'denied paths hidden')
        signed('process_ready', worker_pid=pid, profile=profile)
        parent.sendall(b'g')
        output, total, end = bytearray(), 0, started + timeout
        os.set_blocking(process.stdout.fileno(), False)
        while True:
            remain = end - time.monotonic()
            if remain <= 0:
                killed = True
                break
            if select.select([process.stdout], [], [], min(remain, 1))[0]:
                block = process.stdout.read(65536)
                if not block:
                    break
                total += len(block)
                output += block
                if len(output) > 2 * OUTPUT_KEEP:
                    del output[OUTPUT_KEEP // 4:len(output) - OUTPUT_KEEP]
                if total > testrun.OUTPUT_TOTAL:
                    killed = True
                    break
        if killed:
            os.killpg(process.pid, signal.SIGKILL)
        code = process.wait(timeout=10)
        text = bytes(output).decode('utf-8', errors='replace')
        if len(text) > OUTPUT_KEEP:
            text = text[:OUTPUT_KEEP // 4] + '\n… [output shortened by guard] …\n' + text[-OUTPUT_KEEP // 2:]
        if proxy is not None and not proxy.close():
            # A handler that cannot be stopped could still cause an effect: the run is not complete.
            raise testrun.SandboxError('network handler did not stop')
        signed('process_exit', worker_pid=pid, exit_code=code, killed=killed, output_bytes=total,
               output_sha256=hashlib.sha256(bytes(output)).hexdigest(),
               returned_output_sha256=hashlib.sha256(text.encode('utf-8')).hexdigest(), evidence_source='waitpid')
        changes = []
        for tree_root, upper, _ in run.trees:
            for change in collect_changes(upper, tree_root, max_entries, max_bytes):
                change = dict(change, root=tree_root)
                change['before'] = before.get(tree_root, {}).get(change['path'])
                changes.append(change)
        report = {'exit_code': code, 'timed_out': killed, 'output': text, 'output_bytes': total, 'sandbox': profile,
                  'duration_ms': round((time.monotonic() - started) * 1000), 'report_is_untrusted': True,
                  'changes': changes}
        return report, run
    except BaseException:
        run.discard()
        raise
    finally:
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        if process is not None:
            process.stdout.close()
        if proxy is not None:
            proxy.close()
            shutil.rmtree(proxy_dir, ignore_errors=True)
        parent.close()
        child_sock.close()
        os.close(info_r)
        if info_w is not None:
            os.close(info_w)
        execute.last_connections = list(connections)


execute.last_connections = []
