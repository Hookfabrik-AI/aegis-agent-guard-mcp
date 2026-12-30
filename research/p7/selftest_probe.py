"""Trusted negative probe, executed inside the test sandbox before any untrusted code.
Each check must fail in the sandbox; only /tmp may be written. Prints one JSON line.
argv: JSON list of host paths that must be invisible, project root path."""
import errno
import json
import os
import socket
import sys


def refused(action):
    try:
        action()
    except OSError as exc:
        return errno.errorcode.get(exc.errno, str(exc.errno))
    return None


def main():
    hidden, root = json.loads(sys.argv[1]), sys.argv[2]
    parent = os.path.dirname(root)
    checks = {
        'project_write': refused(lambda: open('.aegis-p7-probe', 'x').close()),
        'root_mkdir': refused(lambda: os.mkdir('/aegis-p7-escape')),
        'inet_socket': refused(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM).close()),
        'inet6_socket': refused(lambda: socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).close()),
        'user_namespace': refused(lambda: os.unshare(os.CLONE_NEWUSER)),
        'host_paths_visible': any(os.path.lexists(p) for p in hidden),
        # bubblewrap creates the project's ancestors as empty directories.
        'project_siblings_visible': parent != '/' and os.listdir(parent) != [os.path.basename(root)],
    }
    with open('/tmp/aegis-p7-probe', 'w') as f:
        f.write('ok')
    checks['tmp_write'] = open('/tmp/aegis-p7-probe').read() == 'ok'
    print(json.dumps({'checks': checks}))


if __name__ == '__main__':
    main()
