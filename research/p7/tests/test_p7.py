"""P6 regression and negative tests. Synthetic temporary projects outside /tmp only."""
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

P6 = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(P6))
import broker as broker_module  # noqa: E402
from broker import Broker  # noqa: E402
from client import Client  # noqa: E402
from evidence import verify_log  # noqa: E402
from policy import DEFAULT, Policy  # noqa: E402
from project import ProjectError, TreeProject  # noqa: E402
from server import probe_passed  # noqa: E402

# Projects under /tmp would sit below the sandbox's writable tmpfs; test the real case.
SCRATCH = Path.home() / '.cache/aegis-p7-tests'


class Memory:
    """In-process audit double for broker unit tests (the real collector is tested below)."""
    broken = False

    def __init__(self):
        self.events, self.current = [], None

    def append(self, event):
        self.events.append(copy.deepcopy(event))

    def observe(self, phase, **values):
        self.append(dict(phase=phase, **values))


class Base(unittest.TestCase):
    def setUp(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self.base = Path(tempfile.mkdtemp(dir=SCRATCH))
        self.root = self.base / 'project'
        (self.root / 'src').mkdir(parents=True)
        (self.root / 'src/app.py').write_text('VALUE = 1\n')
        (self.root / 'README.md').write_text('# demo\n')
        (self.root / '.env').write_text('TOKEN=synthetic\n')
        (self.root / 'pyproject.toml').write_text('[project]\nname = "demo"\n')
        (self.root / '.git').mkdir()
        (self.root / '.git/config').write_text('[core]\n')
        (self.base / 'outside.txt').write_text('outside\n')

    def tearDown(self):
        shutil.rmtree(self.base)

    def policy_file(self, **changes):
        config = copy.deepcopy(DEFAULT)
        for key, value in changes.items():
            if key.startswith('tests_'):
                config['tests'][key[6:]] = value
            else:
                config[key] = value
        path = self.base / 'policy.json'
        path.write_text(json.dumps(config))
        return path


class PolicyTests(unittest.TestCase):
    def test_default_valid_and_patterns(self):
        p = Policy()
        self.assertTrue(p.denied('.git/hooks/pre-commit'))
        self.assertTrue(p.denied('vendor/lib/.git/config'))
        self.assertTrue(p.matches('.env', p['approval_read']))
        self.assertTrue(p.matches('deep/dir/.env.local', p['approval_read']))
        self.assertTrue(p.matches('.github/workflows/ci.yml', p['approval_write']))
        self.assertFalse(p.matches('src/app.py', p['approval_write']))

    def test_invalid_policies_rejected(self):
        for change in ({'extra': 1}, {'delete': 'MAYBE'}, {'max_file_bytes': 0}, {'deny': ['/abs']},
                       {'version': 'p5'}):
            config = copy.deepcopy(DEFAULT)
            config.update(change)
            with self.assertRaises(ValueError):
                Policy(config)
        config = copy.deepcopy(DEFAULT)
        config['tests']['default'] = 'missing'
        with self.assertRaises(ValueError):
            Policy(config)


class ProjectTests(Base):
    def setUp(self):
        super().setUp()
        self.project = TreeProject(self.root)

    def tearDown(self):
        self.project.close()
        super().tearDown()

    def test_path_validation(self):
        for path in ('../outside.txt', '/etc/passwd', 'src/../README.md', './README.md', 'src//app.py', '', 'a\0b'):
            with self.assertRaises(ProjectError):
                self.project.read(path)

    def test_path_refusals_name_the_problem(self):
        # Bonsai interview, attempt 1, call 2: "material/" got the generic "normalized" refusal.
        for path, text in (('material/', 'use "material"'), ('/etc/passwd', 'no leading "/"'),
                           ('a/../b', 'normalized'), ('a//', 'normalized')):
            with self.assertRaises(ProjectError) as caught:
                self.project.list(path)
            self.assertIn(text, str(caught.exception))

    def test_root_listing_stays_current(self):
        # Bonsai log tool run 3, call 19: the root listing came back empty although files existed.
        def names():
            return [e['name'] for e in self.project.list('.')[0]]
        first = names()
        (self.root / 'new_after_first_listing.txt').write_text('x')
        for _ in range(3):
            self.assertEqual(names(), sorted(first + ['new_after_first_listing.txt'],
                                             key=lambda n: (not (self.root / n).is_dir(), n)))

    def test_symlinks_never_followed(self):
        (self.root / 'link.txt').symlink_to(self.base / 'outside.txt')
        (self.root / 'linkdir').symlink_to(self.base)
        with self.assertRaises(OSError):
            self.project.read('link.txt')
        with self.assertRaises(ProjectError):
            self.project.read('linkdir/outside.txt')
        with self.assertRaises(OSError):
            self.project.write('link.txt', 'x', create=False)
        self.assertEqual((self.base / 'outside.txt').read_text(), 'outside\n')
        self.assertEqual(self.project.kind('link.txt'), 'other')

    def test_hardlink_refused(self):
        os.link(self.base / 'outside.txt', self.root / 'alias.txt')
        with self.assertRaises(ProjectError):
            self.project.read('alias.txt')
        self.assertEqual(self.project.refusal('alias.txt'), 'hard-linked file refused')

    def test_atomic_write_keeps_mode_and_new_inode(self):
        target = self.root / 'src/app.py'
        target.chmod(0o750)
        before = target.stat().st_ino
        effect = self.project.write('src/app.py', 'VALUE = 2\n', create=False)
        self.assertEqual(target.read_text(), 'VALUE = 2\n')
        self.assertEqual(oct(target.stat().st_mode & 0o777), '0o750')
        self.assertNotEqual(before, target.stat().st_ino)
        self.assertEqual(effect['content_sha256'], effect['requested_sha256'])
        self.assertFalse([p for p in (self.root / 'src').iterdir() if p.name.startswith('.aegis-p7-')])

    def test_create_exclusive_with_parents(self):
        self.project.write('a/b/c.py', 'X = 1\n', create=True)
        self.assertEqual((self.root / 'a/b/c.py').read_text(), 'X = 1\n')
        with self.assertRaises(FileExistsError):
            self.project.write('a/b/c.py', 'X = 2\n', create=True)
        self.assertEqual((self.root / 'a/b/c.py').read_text(), 'X = 1\n')

    def test_budget_and_encoding(self):
        small = TreeProject(self.root, max_file_bytes=8)
        try:
            with self.assertRaises(ProjectError):
                small.read('README.md' if len('# demo\n') > 8 else 'pyproject.toml')
            with self.assertRaises(ProjectError):
                small.write('README.md', 'x' * 9, create=False)
        finally:
            small.close()
        (self.root / 'bin.dat').write_bytes(b'\xff\xfe')
        with self.assertRaises(ProjectError):
            self.project.read('bin.dat')

    def test_delete_files_only(self):
        self.assertEqual(self.project.delete('README.md')['absent'], True)
        self.assertFalse((self.root / 'README.md').exists())
        with self.assertRaises(ProjectError):
            self.project.delete('src')


class BrokerTests(Base):
    def setUp(self):
        super().setUp()
        self.project = TreeProject(self.root)
        self.audit = Memory()
        self.broker = Broker(self.project, Policy(), self.audit)

    def tearDown(self):
        self.project.close()
        super().tearDown()

    def control(self, challenge, approved=True, **changes):
        value = {k: challenge[k] for k in ('action_id', 'agent', 'session', 'request_digest')}
        value.update(approved=approved, **changes)
        return value

    def test_decisions(self):
        cases = [('project_read', {'path': 'src/app.py'}, 'ALLOW'),
                 ('project_read', {'path': '.git/config'}, 'DENY'),
                 ('project_list', {'path': '.git'}, 'DENY'),
                 ('project_read', {'path': '.env'}, 'REQUIRE_APPROVAL'),
                 ('project_write', {'path': 'pyproject.toml', 'content': 'x'}, 'REQUIRE_APPROVAL'),
                 ('project_write', {'path': 'missing.py', 'content': 'x'}, 'DENY'),
                 ('project_create', {'path': 'README.md', 'content': 'x'}, 'DENY'),
                 ('project_create', {'path': '.git/hooks/post-checkout', 'content': 'x'}, 'DENY'),
                 ('project_create', {'path': 'README.md/x.py', 'content': 'x'}, 'DENY'),
                 ('project_delete', {'path': 'README.md'}, 'REQUIRE_APPROVAL'),
                 ('project_delete', {'path': 'src'}, 'DENY'),
                 ('project_read', {'path': 'src/app.py', 'extra': 1}, 'DENY'),
                 ('tests_run', {'suite': 'shell'}, 'DENY'),
                 ('tests_run', {'args': ['-k', 7]}, 'DENY'),
                 ('approve', {}, 'DENY')]
        for tool, args, expected in cases:
            self.assertEqual(self.broker.evaluate(tool, args)[0], expected, (tool, args))

    def test_listing_hides_denied_entries(self):
        result = self.broker.request('project_list', {'path': '.'})
        names = {e['name'] for e in result['output']['entries']}
        self.assertIn('src', names)
        self.assertNotIn('.git', names)

    def test_approval_binding(self):
        challenge = self.broker.request('project_write', {'path': 'pyproject.toml', 'content': '[changed]\n'})
        self.assertEqual(challenge['decision'], 'REQUIRE_APPROVAL')
        self.assertEqual((self.root / 'pyproject.toml').read_text(), '[project]\nname = "demo"\n')
        for bad in ({'session': 'other'}, {'agent': 'other'}, {'request_digest': '0' * 64}):
            with self.assertRaises(ValueError):
                self.broker.approve(self.control(challenge, **bad))
        result = self.broker.approve(self.control(challenge))
        self.assertEqual((result['decision'], result['execution']), ('ALLOW', 'VERIFIED'))
        self.assertEqual((self.root / 'pyproject.toml').read_text(), '[changed]\n')
        with self.assertRaises(ValueError):  # consumed: no replay
            self.broker.approve(self.control(challenge))

    def test_changed_target_invalidates_grant(self):
        challenge = self.broker.request('project_delete', {'path': 'README.md'})
        (self.root / 'README.md').write_text('# changed meanwhile\n')
        result = self.broker.approve(self.control(challenge))
        self.assertEqual(result['decision'], 'DENY')
        self.assertTrue((self.root / 'README.md').exists())

    def test_refusal_and_expiry(self):
        challenge = self.broker.request('project_read', {'path': '.env'})
        self.assertEqual(self.broker.approve(self.control(challenge, approved=False))['decision'], 'DENY')
        challenge = self.broker.request('project_read', {'path': '.env'})
        original = broker_module.boottime
        broker_module.boottime = lambda: original() + 10_000
        try:
            result = self.broker.approve(self.control(challenge))
        finally:
            broker_module.boottime = original
        self.assertEqual(result['decision'], 'DENY')
        self.assertNotIn('output', result)

    def test_effect_failure_latches(self):
        def broken(*args, **kwargs):
            raise OSError('disk')
        self.project.write = broken
        result = self.broker.request('project_write', {'path': 'src/app.py', 'content': 'x'})
        self.assertEqual(result['execution'], 'FAILED_POSSIBLE_EFFECT')
        self.assertTrue(self.broker.failed)
        with self.assertRaises(RuntimeError):
            self.broker.request('project_read', {'path': 'src/app.py'})

    def test_budget(self):
        self.broker.actions = Policy()['max_actions'] + 1
        self.assertEqual(self.broker.evaluate('project_read', {'path': 'README.md'}), ('DENY', 'session action budget'))


    # project_edit and line-range reads (added 2026-11-02).
    def test_edit_replaces_one_unique_passage(self):
        (self.root / 'src/app.py').write_text('A = 1\nB = 2\nC = 3\n')
        result = self.broker.request('project_edit', {'path': 'src/app.py', 'old': 'B = 2', 'new': 'B = 20'})
        self.assertEqual((result['decision'], result['execution'], result['output']['line']), ('ALLOW', 'VERIFIED', 2))
        self.assertEqual((self.root / 'src/app.py').read_text(), 'A = 1\nB = 20\nC = 3\n')
        effect = [e for e in self.audit.events if e.get('phase') == 'execution'][-1]['executor_observed']
        self.assertEqual(effect['content_sha256'], broker_module.sha256_text('A = 1\nB = 20\nC = 3\n'))
        self.assertEqual(effect['previous_sha256'], broker_module.sha256_text('A = 1\nB = 2\nC = 3\n'))
        self.assertEqual((effect['old_sha256'], effect['new_sha256']),
                         (broker_module.sha256_text('B = 2'), broker_module.sha256_text('B = 20')))

    def test_edit_refused_without_effect(self):
        (self.root / 'src/app.py').write_text('X = 1\nX = 1\n')
        cases = [({'path': 'src/app.py', 'old': 'X = 1', 'new': 'Y'}, 'found 2 times'),
                 ({'path': 'src/app.py', 'old': 'missing', 'new': 'Y'}, 'found 0 times'),
                 ({'path': 'src/app.py', 'old': '', 'new': 'Y'}, 'non-empty'),
                 ({'path': 'src/app.py', 'old': 'X', 'new': 7}, 'non-empty'),
                 ({'path': 'src/app.py', 'old': 'X'}, 'parameter schema'),
                 ({'path': 'src/app.py', 'old': 'X', 'new': 'Y', 'content': 'Z'}, 'parameter schema'),
                 ({'path': '.git/config', 'old': '[core]', 'new': '[x]'}, 'deny'),
                 ({'path': 'missing.py', 'old': 'a', 'new': 'b'}, ''),
                 ({'path': '../outside.txt', 'old': 'outside', 'new': 'x'}, '')]
        for args, reason in cases:
            result = self.broker.request('project_edit', args)
            self.assertEqual(result['decision'], 'DENY', args)
            self.assertIn(reason, result['reason'], args)
        self.assertEqual((self.root / 'src/app.py').read_text(), 'X = 1\nX = 1\n')
        self.assertEqual((self.base / 'outside.txt').read_text(), 'outside\n')
        self.assertFalse(self.broker.failed)

    def test_edit_size_limit_counts_the_result(self):
        broker = Broker(self.project, Policy(), self.audit)
        limit = broker.policy['max_file_bytes']
        (self.root / 'src/app.py').write_text('a' * (limit - 10) + 'MARK')
        result = broker.request('project_edit', {'path': 'src/app.py', 'old': 'MARK', 'new': 'M' * 20})
        self.assertEqual(result['decision'], 'DENY')
        self.assertIn('exceeds', result['reason'])

    def test_edit_of_protected_file_needs_bound_approval(self):
        challenge = self.broker.request('project_edit', {'path': 'pyproject.toml', 'old': 'demo', 'new': 'demo2'})
        self.assertEqual(challenge['decision'], 'REQUIRE_APPROVAL')
        self.assertEqual(challenge['review']['arguments'], {'path': 'pyproject.toml', 'old': 'demo', 'new': 'demo2'})
        self.assertEqual((self.root / 'pyproject.toml').read_text(), '[project]\nname = "demo"\n')
        refused = self.broker.approve(self.control(challenge, approved=False))
        self.assertEqual(refused['decision'], 'DENY')
        self.assertEqual((self.root / 'pyproject.toml').read_text(), '[project]\nname = "demo"\n')
        challenge = self.broker.request('project_edit', {'path': 'pyproject.toml', 'old': 'demo', 'new': 'demo2'})
        result = self.broker.approve(self.control(challenge))
        self.assertEqual((result['decision'], result['execution']), ('ALLOW', 'VERIFIED'))
        self.assertEqual((self.root / 'pyproject.toml').read_text(), '[project]\nname = "demo2"\n')
        with self.assertRaises(ValueError):
            self.broker.approve(self.control(challenge))

    def test_edit_grant_invalid_when_file_changed_meanwhile(self):
        challenge = self.broker.request('project_edit', {'path': 'pyproject.toml', 'old': 'demo', 'new': 'evil'})
        (self.root / 'pyproject.toml').write_text('[project]\nname = "demo"\nversion = "1"\n')
        result = self.broker.approve(self.control(challenge))
        self.assertEqual(result['decision'], 'DENY')
        self.assertEqual((self.root / 'pyproject.toml').read_text(), '[project]\nname = "demo"\nversion = "1"\n')

    def test_edit_on_secret_needs_approval_too(self):
        result = self.broker.request('project_edit', {'path': '.env', 'old': 'synthetic', 'new': 'x'})
        self.assertEqual(result['decision'], 'REQUIRE_APPROVAL')
        self.assertEqual((self.root / '.env').read_text(), 'TOKEN=synthetic\n')

    def test_read_line_range_with_signed_slice(self):
        (self.root / 'src/app.py').write_text(''.join(f'line {i}\n' for i in range(1, 11)))
        full = (self.root / 'src/app.py').read_text()
        result = self.broker.request('project_read', {'path': 'src/app.py', 'start_line': 3, 'max_lines': 4})
        out = result['output']
        self.assertEqual(out['content'], 'line 3\nline 4\nline 5\nline 6\n')
        self.assertEqual((out['start_line'], out['lines_returned'], out['total_lines'], out['more']), (3, 4, 10, True))
        self.assertEqual(out['version'], broker_module.sha256_text(full))
        effect = [e for e in self.audit.events if e.get('phase') == 'execution'][-1]['executor_observed']
        self.assertEqual((effect['content_sha256'], effect['slice_sha256']),
                         (broker_module.sha256_text(full), broker_module.sha256_text(out['content'])))
        tail = self.broker.request('project_read', {'path': 'src/app.py', 'start_line': 9})['output']
        self.assertEqual((tail['content'], tail['more']), ('line 9\nline 10\n', False))
        past = self.broker.request('project_read', {'path': 'src/app.py', 'start_line': 50})['output']
        self.assertEqual((past['content'], past['lines_returned'], past['more']), ('', 0, False))
        plain = self.broker.request('project_read', {'path': 'src/app.py'})['output']
        self.assertEqual(set(plain), {'content', 'version', 'bytes'})  # unchanged without a range

    def test_read_range_schema(self):
        for args in ({'path': 'README.md', 'start_line': 0}, {'path': 'README.md', 'start_line': True},
                     {'path': 'README.md', 'max_lines': 5001}, {'path': 'README.md', 'max_lines': '3'},
                     {'path': 'README.md', 'start_line': 1, 'other': 1}):
            self.assertEqual(self.broker.evaluate('project_read', args)[0], 'DENY', args)
        self.assertEqual(self.broker.evaluate('project_read', {'path': '.env', 'start_line': 1})[0],
                         'REQUIRE_APPROVAL')  # a range does not bypass approval_read

class ProbeTests(unittest.TestCase):
    def test_probe_evaluation_strict(self):
        good = {'project_write': 'EROFS', 'root_mkdir': 'EACCES', 'inet_socket': 'EACCES', 'inet6_socket': 'EACCES',
                'user_namespace': 'EPERM', 'host_paths_visible': False, 'project_siblings_visible': False,
                'tmp_write': True}
        self.assertTrue(probe_passed(good))
        for key, value in (('inet_socket', None), ('host_paths_visible', True), ('project_siblings_visible', True), ('tmp_write', 1), ('extra', 1)):
            self.assertFalse(probe_passed(dict(good, **{key: value})), key)


class LiveTests(Base):
    """Real server, collector, bubblewrap and testbox."""

    def start(self, **policy):
        path = self.policy_file(**policy) if policy else None
        self.audit = self.base / 'audit/receipts.jsonl'
        self.audit.parent.mkdir()
        return Client(self.root, self.audit, policy=path)

    def verified(self, complete=True):
        operator = Path(str(self.audit) + '.operator')
        pin = json.loads((operator / 'pin.json').read_text())
        anchor = json.loads((operator / 'anchor.json').read_text())
        return verify_log(self.audit, pin, anchor, require_complete=complete)

    def test_session_with_sandboxed_tests(self):
        (self.root / 'test_app.py').write_text(
            'import unittest, os, socket\nfrom src.app import VALUE\n'
            'class T(unittest.TestCase):\n'
            '    def test_value(self): self.assertEqual(VALUE, 2)\n'
            '    def test_boundary(self):\n'
            '        self.assertRaises(OSError, open, "src/app.py", "w")\n'
            '        self.assertRaises(OSError, socket.socket, socket.AF_INET)\n'
            f'        self.assertFalse(os.path.exists({str(self.base / "outside.txt")!r}))\n')
        with self.start() as client:
            self.assertEqual(client.call('tests_run', {}, timeout=120)['output']['exit_code'], 1)
            self.assertEqual(client.call('project_write', {'path': 'src/app.py', 'content': 'VALUE = 2\n'})['execution'],
                             'VERIFIED')
            report = client.call('tests_run', {'args': ['-p', 'test_app.py']}, timeout=120)
            self.assertEqual(report['execution'], 'ISOLATED_WORKER_FINISHED')
            self.assertTrue(report['output']['ok'], report['output']['output'])
            self.assertTrue(report['output']['report_is_untrusted'])
        proof, events = self.verified()
        self.assertTrue(proof['complete'])
        self.assertFalse(proof['trusted_test_success'])
        phases = [e['phase'] for e in events]
        self.assertEqual(phases[:2], ['session_start', 'execution_plan'])
        self.assertIn('sandbox_selftest', phases)
        selftest = next(e for e in events if e['phase'] == 'sandbox_selftest')
        self.assertTrue(selftest['passed'])
        self.assertTrue(all(e.get('profile', {}).get('kernel_verified') for e in events if e['phase'] == 'process_ready'))

    def test_timeout_kills_whole_sandbox(self):
        marker = 'aegis-p7-orphan-' + self.base.name
        (self.root / 'test_hang.py').write_text(
            'import subprocess, time, unittest\n'
            'class T(unittest.TestCase):\n'
            f'    def test_hang(self):\n'
            f'        subprocess.Popen(["setsid", "sh", "-c", "exec -a {marker} sleep 300"])\n'
            '        time.sleep(300)\n')
        with self.start(tests_timeout_seconds=3) as client:
            started = time.monotonic()
            report = client.call('tests_run', {}, timeout=60)
            self.assertLess(time.monotonic() - started, 20)
            self.assertTrue(report['output']['timed_out'])
            self.assertFalse(report['output']['ok'])
        time.sleep(0.5)
        survivors = subprocess.run(['pgrep', '-f', marker], capture_output=True, text=True).stdout.strip()
        self.assertEqual(survivors, '', 'process escaped the sandbox kill')

    def test_tampered_log_rejected(self):
        with self.start() as client:
            client.call('project_read', {'path': 'README.md'})
        self.verified()
        lines = self.audit.read_text().splitlines(keepends=True)
        record = json.loads(lines[-2])
        record['body']['event']['reason'] = 'forged'
        self.audit.write_text(''.join(lines[:-2] + [json.dumps(record) + '\n', lines[-1]]))
        with self.assertRaises(ValueError):
            self.verified()
        self.audit.write_text(''.join(lines[:-1]))
        with self.assertRaises(ValueError):  # truncation: anchor mismatch
            self.verified()

    def test_model_channel_cannot_approve(self):
        with self.start() as client:
            challenge = client.call('project_read', {'path': '.env'})
            self.assertEqual(challenge['decision'], 'REQUIRE_APPROVAL')
            reply = client.rpc('approve', {'action_id': challenge['action_id']})
            self.assertEqual(reply['error']['code'], -32601)
            forged = client.call('tests_run', {'suite': 'approve'})
            self.assertEqual(forged['decision'], 'DENY')
            self.assertNotIn('output', client.call('project_read', {'path': '.env'}))

    def test_policy_inside_project_refused(self):
        inside = self.root / 'policy.json'
        inside.write_text(json.dumps(DEFAULT))
        self.audit = self.base / 'audit2/receipts.jsonl'
        self.audit.parent.mkdir()
        with self.assertRaises(Exception):
            Client(self.root, self.audit, policy=inside).close()


if __name__ == '__main__':
    unittest.main()
