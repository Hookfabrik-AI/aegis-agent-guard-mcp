"""Real project tree behind the trusted executor.

Every access walks from the pinned root directory FD one component at a time with
O_NOFOLLOW (no symlink is ever followed, no `..`), stays on the root's filesystem
and only touches regular single-link files. Writes are atomic (temporary file in
the same directory, fsync, rename, directory fsync) and read back from the
resulting inode. This guards the agent's own requests; it is not protection
against other host processes changing the tree concurrently.
"""
import hashlib
import os
import stat
import uuid

O_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
MAX_DEPTH, MAX_PATH, MAX_LIST = 32, 1024, 2000
TEMP_PREFIX = '.aegis-p7-'


class ProjectError(ValueError):
    pass


def split(path):
    """Validated relative POSIX path -> components. '.' is the root (empty tuple)."""
    if type(path) is not str or not 1 <= len(path) <= MAX_PATH or '\0' in path:
        raise ProjectError('invalid path')
    if path == '.':
        return ()
    parts = path.split('/')
    if path.startswith('/'):
        raise ProjectError('path must be relative to the project root (no leading "/")')
    if len(path) > 1 and path.endswith('/') and all(p not in ('', '.', '..') for p in parts[:-1]):
        raise ProjectError(f'path must not end with "/" (use "{path.rstrip("/")}")')
    if any(p in ('', '.', '..') for p in parts) or len(parts) > MAX_DEPTH:
        raise ProjectError('path must be relative, normalized and inside the project')
    return tuple(parts)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class TreeProject:
    def __init__(self, root, max_file_bytes=262144):
        self.root = os.fspath(root)
        self.max = max_file_bytes
        self.fd = os.open(self.root, O_DIR)
        info = os.fstat(self.fd)
        self.device, self.identity = info.st_dev, (info.st_dev, info.st_ino)

    # Directory walking.
    def _open_dir(self, parent, name, create=False):
        try:
            fd = os.open(name, O_DIR, dir_fd=parent)
        except FileNotFoundError:
            if not create:
                raise
            os.mkdir(name, 0o755, dir_fd=parent)
            fd = os.open(name, O_DIR, dir_fd=parent)
        except OSError as exc:
            raise ProjectError(f'not a plain directory: {name}') from exc
        if os.fstat(fd).st_dev != self.device:
            os.close(fd)
            raise ProjectError('path crosses a filesystem boundary')
        return fd

    def _walk(self, parts, create=False):
        """FD of the directory holding parts[-1] (caller closes)."""
        self.check_root()
        current = os.dup(self.fd)
        try:
            for name in parts[:-1]:
                following = self._open_dir(current, name, create)
                os.close(current)
                current = following
            return current
        except BaseException:
            os.close(current)
            raise

    def check_root(self):
        info = os.fstat(self.fd)
        if (info.st_dev, info.st_ino) != self.identity:
            raise RuntimeError('pinned project root changed')

    @staticmethod
    def _regular(fd, limit):
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ProjectError('not a regular file')
        if info.st_nlink != 1:
            raise ProjectError('hard-linked file refused')
        if info.st_size > limit:
            raise ProjectError(f'file exceeds {limit} bytes')
        return info

    def _read_fd(self, fd):
        info = self._regular(fd, self.max)
        data = os.pread(fd, self.max + 1, 0)
        if len(data) > self.max:
            raise ProjectError(f'file exceeds {self.max} bytes')
        return data, (info.st_dev, info.st_ino)

    # Queries.
    def inspect(self, path):
        """(kind, stat or None) without following symlinks; kind is absent/file/dir/other."""
        parts = split(path)
        if not parts:
            return 'dir', os.fstat(self.fd)
        try:
            parent = self._walk(parts)
        except (FileNotFoundError, NotADirectoryError):
            return 'absent', None
        except ProjectError:
            return 'other', None
        try:
            info = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return 'absent', None
        finally:
            os.close(parent)
        if info.st_dev != self.device:
            return 'other', info
        if stat.S_ISREG(info.st_mode):
            return 'file', info
        return ('dir' if stat.S_ISDIR(info.st_mode) else 'other'), info

    def kind(self, path):
        return self.inspect(path)[0]

    def refusal(self, path):
        """Why a regular file cannot be handled (None if it can)."""
        kind, info = self.inspect(path)
        if kind != 'file':
            return 'file not found' if kind == 'absent' else 'not a regular file'
        if info.st_nlink != 1:
            return 'hard-linked file refused'
        if info.st_size > self.max:
            return f'file exceeds {self.max} bytes'
        return None

    def read_bytes(self, path):
        parts = split(path)
        if not parts:
            raise ProjectError('cannot read a directory')
        parent = self._walk(parts)
        try:
            fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        finally:
            os.close(parent)
        try:
            return self._read_fd(fd)
        finally:
            os.close(fd)

    def read(self, path):
        data, identity = self.read_bytes(path)
        try:
            text = data.decode('utf-8')
        except UnicodeDecodeError as exc:
            raise ProjectError('file is not UTF-8 text') from exc
        return text, {'bytes': len(data), 'content_sha256': digest(data),
                      'device': identity[0], 'inode': identity[1]}

    def version(self, path):
        """Content hash used to bind approvals; 'ABSENT' for a missing file."""
        if self.kind(path) == 'absent':
            return 'ABSENT'
        return digest(self.read_bytes(path)[0])

    def list(self, path):
        parts = split(path)
        if parts:
            parent = self._walk(parts)
            try:
                directory = self._open_dir(parent, parts[-1])
            finally:
                os.close(parent)
        else:
            self.check_root()
            # A fresh open file description: os.dup() would share the directory read position with the
            # pinned root fd, so every later listing started where the previous one stopped (empty/stale).
            directory = os.open('.', O_DIR, dir_fd=self.fd)
        try:
            entries = []
            with os.scandir(directory) as scan:
                for entry in scan:
                    if len(entries) >= MAX_LIST:
                        break
                    info = entry.stat(follow_symlinks=False)
                    kind = ('file' if stat.S_ISREG(info.st_mode) else 'dir' if stat.S_ISDIR(info.st_mode)
                            else 'symlink' if stat.S_ISLNK(info.st_mode) else 'other')
                    item = {'name': entry.name, 'type': kind}
                    if kind == 'file':
                        item['bytes'] = info.st_size
                    entries.append(item)
            return sorted(entries, key=lambda e: (e['type'] != 'dir', e['name'])), len(entries) >= MAX_LIST
        finally:
            os.close(directory)

    # Effects.
    def write(self, path, content, *, create, executable=None, limit=None, new_mode=None):
        """Atomic replace (create=False, file must exist) or exclusive create.

        content is text (UTF-8) or bytes (terminal commits). A replaced file keeps its permission bits and
        its user.* extended attributes; executable=True/False only sets or clears the execute bits where the
        matching read bits are set. A new file gets 0644, or 0755 when executable. Never setuid/setgid/sticky."""
        parts = split(path)
        if not parts:
            raise ProjectError('cannot write the project root')
        data = content if isinstance(content, bytes) else content.encode('utf-8')
        limit = self.max if limit is None else limit
        if len(data) > limit:
            raise ProjectError(f'content exceeds {limit} bytes')
        name = parts[-1]
        if name.startswith(TEMP_PREFIX):
            raise ProjectError('reserved name')
        parent = self._walk(parts, create=create)
        temp = f'{TEMP_PREFIX}{uuid.uuid4().hex}'
        fd = None
        try:
            mode, xattrs = (0o755 if executable else 0o644), {}
            if create and new_mode is not None:
                mode = new_mode & 0o777  # as the command created it (never setuid/setgid/sticky)
            if not create:
                old = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
                try:
                    mode = stat.S_IMODE(self._regular(old, 1 << 62).st_mode) & 0o777
                    for key in os.listxattr(old):
                        if key.startswith('user.'):
                            xattrs[key] = os.getxattr(old, key)
                finally:
                    os.close(old)
                if executable is not None:
                    readable = (mode & 0o444) >> 2
                    mode = (mode | readable) if executable else (mode & ~0o111)
            fd = os.open(temp, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                         dir_fd=parent)
            offset = 0
            while offset < len(data):
                count = os.pwrite(fd, data[offset:], offset)
                if count <= 0:
                    raise OSError('short write')
                offset += count
            os.fchmod(fd, mode)
            for key, value in xattrs.items():
                os.setxattr(fd, key, value)
            os.fsync(fd)
            if create:
                # link() refuses an existing target: exclusive create with complete content.
                os.link(temp, name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
                os.unlink(temp, dir_fd=parent)
            else:
                os.replace(temp, name, src_dir_fd=parent, dst_dir_fd=parent)
            temp = None
            os.fsync(parent)
            written = os.fstat(fd)
            back = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
            try:
                info = self._regular(back, limit)
                observed, identity = os.pread(back, limit + 1, 0), (info.st_dev, info.st_ino)
            finally:
                os.close(back)
            if identity != (written.st_dev, written.st_ino):
                raise RuntimeError('written inode replaced before readback')
            if observed != data:
                raise RuntimeError('write readback mismatch')
            return {'bytes': len(data), 'content_sha256': digest(observed), 'requested_sha256': digest(data),
                    'device': identity[0], 'inode': identity[1], 'mode': oct(mode)}
        finally:
            if fd is not None:
                os.close(fd)
            if temp is not None:
                try:
                    os.unlink(temp, dir_fd=parent)
                except FileNotFoundError:
                    pass
            os.close(parent)

    def delete(self, path):
        parts = split(path)
        if not parts:
            raise ProjectError('cannot delete the project root')
        parent = self._walk(parts)
        try:
            info = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
            if not (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
                raise ProjectError('only files and symlinks can be deleted')
            os.unlink(parts[-1], dir_fd=parent)
            os.fsync(parent)
            try:
                os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                return {'absent': True, 'previous_inode': info.st_ino}
            raise RuntimeError('file still present after delete')
        finally:
            os.close(parent)

    def file_hash(self, path, limit):
        """sha256 of a regular file up to limit bytes, 'ABSENT', or the kind ('dir'/'other')."""
        kind, info = self.inspect(path)
        if kind != 'file':
            return 'ABSENT' if kind == 'absent' else kind.upper()
        parts = split(path)
        parent = self._walk(parts)
        try:
            fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        finally:
            os.close(parent)
        try:
            self._regular(fd, limit)
            return digest(os.pread(fd, limit + 1, 0))
        finally:
            os.close(fd)

    def mkdir(self, path, mode=0o755):
        parts = split(path)
        parent = self._walk(parts, create=True)
        try:
            try:
                os.mkdir(parts[-1], mode & 0o777, dir_fd=parent)
                os.chmod(parts[-1], mode & 0o777, dir_fd=parent, follow_symlinks=False)
            except FileExistsError:
                pass
            fd = self._open_dir(parent, parts[-1])
            os.close(fd)
            os.fsync(parent)
            return {'directory': True}
        finally:
            os.close(parent)

    def delete_dir(self, path):
        """Remove an empty directory (a commit removes the contents first)."""
        parts = split(path)
        if not parts:
            raise ProjectError('cannot delete the project root')
        parent = self._walk(parts)
        try:
            os.rmdir(parts[-1], dir_fd=parent)
            os.fsync(parent)
            return {'absent': True}
        finally:
            os.close(parent)

    def walk_files(self, path, limit=20000):
        """Relative paths of all entries below a directory (no symlink is followed), deepest first."""
        out, stack = [], [path]
        while stack and len(out) < limit:
            current = stack.pop()
            for entry in self.list(current)[0]:
                child = entry['name'] if current == '.' else current + '/' + entry['name']
                if entry['type'] == 'dir':
                    stack.append(child)
                out.append((child, entry['type']))
        return sorted(out, key=lambda item: -item[0].count('/'))

    def close(self):
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1
