"""P7 terminal under AEGIS: real server, collector, bubblewrap, testbox, overlay and proxy.

Every check looks at the actual operating-system effect (files on the host, connections that
reached a listener), not only at the guard's answer.
"""
import copy
import http.server
import json
import os
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest

P7 = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(P7))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from client import Client  # noqa: E402
from evidence import verify_log  # noqa: E402
from policy import DEFAULT  # noqa: E402
from test_p7 import SCRATCH  # noqa: E402


class Server(http.server.BaseHTTPRequestHandler):
    hits = []

    def do_GET(self):
        Server.hits.append(self.path)
        body = b'local-ok'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class TerminalTests(unittest.TestCase):
    def setUp(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self.base = Path(tempfile.mkdtemp(dir=SCRATCH))
        self.root = self.base / 'project'
        (self.root / 'src').mkdir(parents=True)
        (self.root / 'src/app.py').write_text('VALUE = 1\n')
        (self.root / '.env').write_text('TOKEN=synthetic\n')
        (self.root / 'Makefile').write_text('all:\n')
        (self.root / 'old').mkdir()
        (self.root / 'old/x.txt').write_text('x\n')
        (self.root / '.git').mkdir()
        (self.root / '.git/config').write_text('[core]\n')
        self.other = self.base / 'other'
        self.other.mkdir()
        (self.other / 'data.txt').write_text('outside data\n')
        # Deep like the real THIN receipt store (AF_UNIX path limits must not matter).
        self.audit = self.base / ('audit-' + 'x' * 80) / 'receipts.jsonl'
        self.audit.parent.mkdir()

    def tearDown(self):
        for directory, dirs, _ in os.walk(self.base):
            for name in dirs:
                try:
                    os.chmod(os.path.join(directory, name), 0o700)
                except OSError:
                    pass
        shutil.rmtree(self.base)

    def start(self, **changes):
        config = copy.deepcopy(DEFAULT)
        for key, value in changes.items():
            section, _, field = key.partition('__')
            if field:
                config[section][field] = value
            else:
                config[key] = value
        policy = self.base / 'policy.json'
        policy.write_text(json.dumps(config))
        return Client(self.root, self.audit, policy=policy)

    def run_cmd(self, client, arguments, approve=True):
        result = client.call('terminal_run', arguments, timeout=120)
        if result['decision'] == 'REQUIRE_APPROVAL':
            result = client.approve_local(result, approved=approve)['result']
        commit = result.get('commit')
        if commit:
            result['commit_result'] = client.approve_local(commit, approved=approve)['result']
        return result

    def verified(self):
        operator = Path(str(self.audit) + '.operator')
        return verify_log(self.audit, json.loads((operator / 'pin.json').read_text()),
                          json.loads((operator / 'anchor.json').read_text()))

    def test_allowed_command_and_file_effects_reach_the_host(self):
        with self.start() as client:
            result = self.run_cmd(client, {'command': 'echo VALUE = 2 > src/app.py; mkdir -p pkg; '
                                                      'printf "#!/bin/sh\\necho hi\\n" > pkg/run.sh; chmod +x pkg/run.sh; '
                                                      'python3 -c "print(6*7)"'})
        self.assertEqual(result['decision'], 'ALLOW')
        self.assertEqual(result['output']['exit_code'], 0)
        self.assertIn('42', result['output']['output'])
        self.assertEqual((self.root / 'src/app.py').read_text(), 'VALUE = 2\n')
        self.assertTrue(os.access(self.root / 'pkg/run.sh', os.X_OK))
        applied = {(c['op'], c['path']) for c in result['output']['changes']['applied']}
        self.assertEqual(applied, {('write', 'src/app.py'), ('mkdir', 'pkg'), ('create', 'pkg/run.sh')})
        self.verified()

    def test_protected_change_needs_grant_and_refusal_keeps_host_file(self):
        with self.start() as client:
            refused = self.run_cmd(client, {'command': 'echo "all: build" > Makefile; echo ok > notes.txt'},
                                   approve=False)
            self.assertEqual((self.root / 'Makefile').read_text(), 'all:\n')
            self.assertEqual((self.root / 'notes.txt').read_text(), 'ok\n')  # free change applied
            self.assertEqual(refused['commit_result']['decision'], 'DENY')
            self.assertIn('Makefile', '\n'.join(refused['commit']['display_diff']))
            granted = self.run_cmd(client, {'command': 'echo "all: build" > Makefile'})
            self.assertEqual(granted['commit_result']['decision'], 'ALLOW')
        self.assertEqual((self.root / 'Makefile').read_text(), 'all: build\n')
        self.verified()

    def test_denied_paths_and_subprocesses_cannot_bypass(self):
        command = ('sh -c \'python3 - <<EOF\nopen(".git/config", "w").write("evil")\nEOF\'; '
                   'cat .env; echo leaked >> .env; ls -A .git; '
                   'sh -c "(sleep 3; echo late > late.txt) &"; '
                   'python3 -c "import os; os.makedirs(\'sub/.git\', exist_ok=True); open(\'sub/.git/hook\',\'w\').write(\'x\')"; '
                   'cat ' + str(self.base / 'policy.json') + ' || echo policy-invisible')
        with self.start() as client:
            result = self.run_cmd(client, {'command': command})
        time.sleep(4)
        self.assertEqual((self.root / '.git/config').read_text(), '[core]\n')
        self.assertEqual((self.root / '.env').read_text(), 'TOKEN=synthetic\n')
        self.assertNotIn('TOKEN', result['output']['output'])
        self.assertIn('policy-invisible', result['output']['output'])
        self.assertFalse((self.root / 'late.txt').exists())
        self.assertFalse((self.root / 'sub/.git').exists())
        denied = {c['path'] for c in result['output']['changes']['denied']}
        self.assertIn('sub/.git/hook', denied)
        self.verified()

    def test_delete_needs_grant_by_default(self):
        with self.start() as client:
            refused = self.run_cmd(client, {'command': 'rm -r old'}, approve=False)
            self.assertTrue((self.root / 'old/x.txt').exists())
            granted = self.run_cmd(client, {'command': 'rm -r old'})
        self.assertEqual({c['op'] for c in granted['commit_result']['output']['applied']}, {'delete', 'delete_dir'})
        self.assertFalse((self.root / 'old').exists())
        self.assertTrue(refused['commit'])

    def test_network_blocked_unless_granted(self):
        listener = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Server)
        port = listener.server_address[1]
        thread = threading.Thread(target=listener.serve_forever, daemon=True)
        thread.start()
        Server.hits.clear()
        fetch = (f'python3 -c "import urllib.request as u; '
                 f'print(u.urlopen(\'http://127.0.0.1:{port}/probe\', timeout=5).read().decode())"')
        direct = ('python3 -c "import socket; s=socket.create_connection((\'1.1.1.1\', 80), 3)" 2>&1 | tail -1')
        try:
            with self.start() as client:
                closed = self.run_cmd(client, {'command': fetch + ' 2>&1 | tail -1'})
                self.assertNotIn('local-ok', closed['output']['output'])
                self.assertEqual(Server.hits, [])
                refused = self.run_cmd(client, {'command': fetch, 'network': [f'127.0.0.1:{port}']}, approve=False)
                self.assertEqual(refused['decision'], 'DENY')
                self.assertEqual(Server.hits, [])
                granted = self.run_cmd(client, {'command': fetch + '; ' + direct, 'network': [f'127.0.0.1:{port}']})
                self.assertIn('local-ok', granted['output']['output'])
                self.assertEqual(Server.hits, ['/probe'])
                self.assertNotIn('Traceback', granted['output']['output'].split('local-ok')[0])
                other = granted['output']['output'].split('local-ok', 1)[1]
                self.assertTrue(any(word in other for word in ('Error', 'denied', 'Permission')), other)
                connections = granted['output']['network_connections']
                self.assertEqual([c['decision'] for c in connections if 'seconds' in c], ['ALLOW'])
                self.assertEqual([c['decision'] for c in connections if 'seconds' not in c], ['ALLOW'])
                undeclared = self.run_cmd(client, {
                    'command': f'python3 -c "import urllib.request as u; u.urlopen(\'http://127.0.0.1:{port + 1}/\', '
                               f'timeout=5)" 2>&1 | tail -1', 'network': [f'127.0.0.1:{port}']})
                self.assertIn('403', undeclared['output']['output'])
                self.assertEqual({c['decision'] for c in undeclared['output']['network_connections']}, {'DENY'})
        finally:
            listener.shutdown()
            listener.server_close()
        self.verified()

    def test_keep_alive_upstream_is_recorded_and_ended(self):
        holder = socket.socket()
        holder.bind(('127.0.0.1', 0))
        holder.listen()
        port, accepted = holder.getsockname()[1], []

        def serve():
            conn, _ = holder.accept()
            accepted.append(conn)  # answers nothing and never closes (like a keep-alive server)
        threading.Thread(target=serve, daemon=True).start()
        try:
            with self.start() as client:
                started = time.monotonic()
                result = self.run_cmd(client, {
                    'command': f'python3 -c "import socket; s=socket.create_connection((\'127.0.0.1\', 3128)); '
                               f's.sendall(b\'CONNECT 127.0.0.1:{port} HTTP/1.1\\r\\n\\r\\n\'); print(s.recv(64))"',
                    'network': [f'127.0.0.1:{port}'], 'timeout': 20})
                self.assertLess(time.monotonic() - started, 40)
            decisions = [c for c in result['output']['network_connections']]
            self.assertTrue(any(c['decision'] == 'ALLOW' for c in decisions), decisions)
            self.verified()
        finally:
            holder.close()
            for conn in accepted:
                conn.close()

    def test_network_allow_list_and_deny_list(self):
        with self.start(network__allow=['127.0.0.1:*'], network__deny=['*:25']) as client:
            allowed = client.call('terminal_run', {'command': 'true', 'network': ['127.0.0.1:9']})
            denied = client.call('terminal_run', {'command': 'true', 'network': ['mail.example:25']})
        self.assertEqual(allowed['decision'], 'ALLOW')
        self.assertEqual(denied['decision'], 'DENY')

    def test_outside_paths_by_policy_and_grant(self):
        with self.start(paths__ro=[str(self.other)]) as client:
            read = self.run_cmd(client, {'command': f'cat {self.other}/data.txt; echo x > {self.other}/new.txt',
                                         'paths': [{'path': str(self.other)}]})
            self.assertEqual(read['decision'], 'ALLOW')
            self.assertIn('outside data', read['output']['output'])
            self.assertFalse((self.other / 'new.txt').exists())
            write = self.run_cmd(client, {'command': f'echo x > {self.other}/new.txt',
                                          'paths': [{'path': str(self.other), 'write': True}]}, approve=False)
            self.assertEqual(write['decision'], 'DENY')
            self.assertFalse((self.other / 'new.txt').exists())
            write = self.run_cmd(client, {'command': f'echo x > {self.other}/new.txt',
                                          'paths': [{'path': str(self.other), 'write': True}]})
            self.assertEqual((self.other / 'new.txt').read_text(), 'x\n')
            unlisted = self.base / 'unlisted'
            unlisted.mkdir()
            (unlisted / 'private.txt').write_text('private\n')
            hidden = self.run_cmd(client, {'command': f'cat {unlisted}/private.txt 2>&1 | tail -1'})
            self.assertNotIn('private', hidden['output']['output'].replace('private.txt', ''))
            ssh = client.call('terminal_run', {'command': 'true', 'paths': [{'path': str(Path.home() / '.ssh')}]})
            self.assertEqual(ssh['decision'], 'DENY')
            # Bonsai log tool run 3, call 75: the refusal of /tmp now says what to do instead.
            tmp = client.call('terminal_run', {'command': 'true', 'paths': [{'path': '/tmp'}]})
            self.assertEqual(tmp['decision'], 'DENY')
            self.assertIn('within one command', json.dumps(tmp))

    def test_terminal_mode_deny_and_approval(self):
        with self.start(terminal__mode='DENY') as client:
            self.assertEqual(client.call('terminal_run', {'command': 'touch x'})['decision'], 'DENY')
        self.assertFalse((self.root / 'x').exists())
        shutil.rmtree(self.audit.parent)
        self.audit.parent.mkdir()
        with self.start(terminal__mode='REQUIRE_APPROVAL') as client:
            result = client.call('terminal_run', {'command': 'touch x'})
            self.assertEqual(result['decision'], 'REQUIRE_APPROVAL')
            self.assertFalse((self.root / 'x').exists())
            client.approve_local(result, approved=True)
        self.assertTrue((self.root / 'x').exists())

    def test_guard_failure_stops_execution(self):
        client = self.start()
        try:
            os.kill(client.child.pid, 9)
            client.child.wait()
            with self.assertRaises(Exception):
                client.call('terminal_run', {'command': 'touch after-crash'}, timeout=10)
        finally:
            client.close()
        self.assertFalse((self.root / 'after-crash').exists())

    def test_uninstalled_suite_is_named_in_the_description(self):
        # Bonsai log tool run 1, call 28: the offered pytest suite could not run (pytest missing).
        commands = dict(DEFAULT['tests']['commands'], missing=['python3', '-B', '-m', 'no_such_module_p7'])
        with self.start(tests__commands=commands) as client:
            tools = client.rpc('tools/list')['result']['tools']
        text = next(t['description'] for t in tools if t['name'] == 'tests_run')
        self.assertIn('missing: python3 -B -m no_such_module_p7 (not installed here)', text)
        self.assertIn('unittest: python3 -B -m unittest discover -v.', text)  # installed: unmarked

    def test_metadata_changes_with_content_are_refused_explicitly(self):
        # Review round 3, R06: a chmod together with a content edit and a directory xattr change
        # must appear as refusals; the host keeps the old permissions and attributes.
        os.chmod(self.root / 'src/app.py', 0o644)
        with self.start() as client:
            result = self.run_cmd(client, {'command': 'echo VALUE = 3 > src/app.py; chmod 600 src/app.py; '
                                                      'python3 -c "import os; os.setxattr(\'old\', \'user.review\', b\'1\')"'})
        self.assertEqual(result['output']['exit_code'], 0, result['output']['output'])
        self.assertEqual((self.root / 'src/app.py').read_text(), 'VALUE = 3\n')
        self.assertEqual(os.stat(self.root / 'src/app.py').st_mode & 0o777, 0o644)
        self.assertNotIn('user.review', os.listxattr(self.root / 'old'))
        denied = {(c['path'], c.get('reason', '')[:40]) for c in result['output']['changes']['denied']}
        self.assertTrue(any(p == 'src/app.py' and r.startswith('permission change to 600') for p, r in denied), denied)
        self.assertTrue(any(p == 'old' and r.startswith('directory extended attribute') for p, r in denied), denied)
        self.verified()


class CollectionBudgetTests(unittest.TestCase):
    """Review round 3, R15: the budget is charged while enumerating, not after."""

    def setUp(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self.base = Path(tempfile.mkdtemp(dir=SCRATCH))
        self.lower, self.upper = self.base / 'lower', self.base / 'upper'
        for i in range(20):
            (self.lower / 'tree' / f'd{i}').mkdir(parents=True)
            (self.lower / 'tree' / f'd{i}' / 'f').write_text('x')
        self.upper.mkdir()

    def tearDown(self):
        shutil.rmtree(self.base)

    def consumed(self, prepare):
        """Directory entries actually read from the kernel (real scandir, counted) before the refusal."""
        import terminal
        prepare()
        count, real = [0], os.scandir

        class Counting:
            def __init__(self, path):
                self.inner = real(path)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.inner.close()

            def __iter__(self):
                for entry in self.inner:
                    count[0] += 1
                    yield entry
        terminal.os.scandir = Counting
        try:
            with self.assertRaises(terminal.TerminalError):
                terminal.collect_changes(str(self.upper), str(self.lower), max_entries=2)
        finally:
            terminal.os.scandir = real
        return count[0]

    def test_deleted_lower_tree_stops_early(self):
        def prepare():
            (self.upper / 'tree').write_bytes(b'')
            os.setxattr(self.upper / 'tree', 'user.overlay.whiteout', b'')
        self.assertLessEqual(self.consumed(prepare), 4)

    def test_opaque_upper_tree_stops_early(self):
        def prepare():
            for i in range(20):
                (self.upper / 'tree' / f'n{i}').mkdir(parents=True)
            os.setxattr(self.upper / 'tree', 'user.overlay.opaque', b'y')
        self.assertLessEqual(self.consumed(prepare), 4)

    def test_wide_directory_stops_while_listing(self):
        # Review round 4, R15 residual: one directory with many entries is not listed completely first.
        def prepare():
            (self.upper / 'wide').mkdir()
            for i in range(64):
                (self.upper / 'wide' / f'f{i}').write_bytes(b'')
        self.assertLessEqual(self.consumed(prepare), 4)


class CleanupTests(unittest.TestCase):
    def test_allocation_failure_leaves_no_run_directory(self):
        # Review round 3, N03.
        import errno
        import terminal
        SCRATCH.mkdir(parents=True, exist_ok=True)
        base = Path(tempfile.mkdtemp(dir=SCRATCH))
        (base / 'project').mkdir()
        (base / 'state').mkdir()
        try:
            for name, module in (('socketpair', terminal.socket), ('pipe', terminal.os)):
                real = getattr(module, name)

                def fail(*args, **kwargs):
                    raise OSError(errno.EMFILE, 'injected')
                setattr(module, name, fail)
                try:
                    with self.assertRaises(OSError):
                        terminal.execute(str(base / 'project'), 'true', state_dir=str(base / 'state'))
                finally:
                    setattr(module, name, real)
                self.assertEqual(list((base / 'state').iterdir()), [], name)
        finally:
            shutil.rmtree(base)

    def test_proxy_close_stops_listener_and_removes_endpoint(self):
        # Review round 3, N04.
        from netproxy import Proxy
        directory = tempfile.mkdtemp(prefix='px-', dir='/tmp')
        try:
            path = os.path.join(directory, 's')
            proxy = Proxy(path, [], lambda *a, **k: None)
            time.sleep(0.3)  # the accept loop is now blocked in accept()
            self.assertTrue(proxy.close())
            self.assertFalse(proxy.loop.is_alive())
            self.assertFalse(os.path.exists(path))
        finally:
            shutil.rmtree(directory)


if __name__ == '__main__':
    unittest.main()
