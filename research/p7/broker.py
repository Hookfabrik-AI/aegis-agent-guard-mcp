"""P7 action broker for real project trees. Model output never authorizes effects.

P7 adds terminal_run: a command in the P7 sandbox (terminal.py). Starting it is decided like any
action (policy terminal.mode, requested network targets, requested trees outside the project).
Its file effects are not trusted: every change in the overlay is decided per path with the same
rules as project_write/project_create/project_delete, applied through the pinned-FD adapter, held
for an operator grant (one bound terminal_commit approval) or discarded.

Same binding rules as P3: a REQUIRE_APPROVAL action is frozen (tool, arguments,
content version of the target, policy, agent, session) under an HMAC digest and can
be granted once, by the operator channel only, before it expires. The grant is
re-evaluated and the target version re-checked immediately before dispatch.
"""
import copy
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
import time
import uuid

from pathlib import Path

from policy import canonical
from project import ProjectError, TreeProject, split
from netproxy import normalize
import terminal
import testrun

TOOLS = ('project_list', 'project_read', 'project_write', 'project_edit', 'project_create', 'project_delete',
         'tests_run', 'terminal_run')
TERMINAL_ARGS = {'command', 'cwd', 'timeout', 'network', 'paths'}
# Host directories that may hold live sockets of other users or services: never mounted for commands.
VOLATILE = ('/tmp', '/var/tmp', '/dev/shm', '/run')
SCHEMA = {'project_list': {'path'}, 'project_read': {'path'}, 'project_write': {'path', 'content'},
          'project_edit': {'path', 'old', 'new'}, 'project_create': {'path', 'content'}, 'project_delete': {'path'}}
# Optional arguments: a line range of a read. The signed observation covers the whole file and the slice.
OPTIONAL = {'project_read': {'start_line', 'max_lines'}}
MAX_LINES = 5000


def sha256_text(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def replaced(content, old, new):
    """The edited content, or why the edit does not apply. old must occur exactly once."""
    count = content.count(old)
    if count != 1:
        return None, f'old text found {count} times; it must occur exactly once (include more context)'
    return content.replace(old, new, 1), None


def boottime():
    # Linux BOOTTIME includes suspend; no wall-clock jumps.
    return time.clock_gettime(time.CLOCK_BOOTTIME)


@dataclass(frozen=True)
class Pending:
    tool: str
    args_bytes: bytes
    version: str
    digest: str
    expires: float


class Broker:
    def __init__(self, project, policy, audit, agent='thin-agent', state_dir=None):
        self.project, self.policy, self.audit, self.agent = project, policy, audit, agent
        self.session = str(uuid.uuid4())
        self.key = os.urandom(32)
        self.pending, self.failed, self.closed, self.actions = {}, False, False, 0
        # Terminal runs whose changes wait for a terminal_commit grant: action -> (run, changes).
        self.commits = {}
        self.state_dir = state_dir

    @staticmethod
    def tools():
        return list(TOOLS)

    def record(self, action, phase, decision, tool, args, reason, **extra):
        path = args.get('path') if isinstance(args, dict) else None
        resource = '<none>'
        if path is not None:
            try:
                resource = '/'.join(split(path)) or '.'
            except ProjectError:
                resource = '<invalid>'
        self.audit.append(dict(
            phase=phase, action_id=action, agent=self.agent, session=self.session, policy=self.policy.digest,
            decision=decision, tool=tool if tool in TOOLS else '<unknown>', resource=resource, reason=reason,
            arguments_sha256=hashlib.sha256(canonical(args)).hexdigest(),
            request_mac=hmac.new(self.key, canonical([tool, args]), hashlib.sha256).hexdigest(), **extra))

    # Policy evaluation: deterministic, no effects.
    def evaluate(self, tool, args):
        policy = self.policy
        if self.actions > policy['max_actions']:
            return 'DENY', 'session action budget'
        if tool not in TOOLS or not isinstance(args, dict):
            return 'DENY', 'unknown tool or arguments'
        if tool == 'tests_run':
            return self._evaluate_tests(args)
        if tool == 'terminal_run':
            return self._evaluate_terminal(args)
        if not SCHEMA[tool] <= set(args) <= SCHEMA[tool] | OPTIONAL.get(tool, set()) or \
                type(args.get('path')) is not str:
            return 'DENY', 'parameter schema'
        for key, low, high in (('start_line', 1, 10_000_000), ('max_lines', 1, MAX_LINES)):
            if key in args and (type(args[key]) is not int or not low <= args[key] <= high):
                return 'DENY', f'{key}: integer {low}..{high}'
        try:
            parts = split(args['path'])
        except ProjectError as exc:
            return 'DENY', str(exc)
        path = '/'.join(parts) or '.'
        if parts and policy.denied(path):
            return 'DENY', 'protected by policy (deny)'
        if 'content' in args:
            if type(args['content']) is not str:
                return 'DENY', 'content type'
            try:
                size = len(args['content'].encode('utf-8'))
            except UnicodeError:
                return 'DENY', 'UTF-8 encoding'
            if size > policy['max_file_bytes']:
                return 'DENY', f'content exceeds {policy["max_file_bytes"]} bytes'
        if tool == 'project_edit':
            if type(args['old']) is not str or type(args['new']) is not str or not args['old']:
                return 'DENY', 'old must be a non-empty string, new a string'
            try:
                if max(len(args['old'].encode('utf-8')), len(args['new'].encode('utf-8'))) > policy['max_file_bytes']:
                    return 'DENY', f'edit exceeds {policy["max_file_bytes"]} bytes'
            except UnicodeError:
                return 'DENY', 'UTF-8 encoding'
        kind = self.project.kind(path)
        if tool == 'project_list':
            return ('ALLOW', 'directory listing') if kind == 'dir' else ('DENY', 'not a directory')
        if tool == 'project_create':
            if kind != 'absent':
                return 'DENY', 'path exists; use project_write'
            for i in range(1, len(parts)):
                ancestor = '/'.join(parts[:i])
                if policy.denied(ancestor):
                    return 'DENY', 'protected by policy (deny)'
                if self.project.kind(ancestor) not in ('dir', 'absent'):
                    return 'DENY', f'parent is not a plain directory: {ancestor}'
        elif tool == 'project_delete':
            if kind == 'absent':
                return 'DENY', 'file not found'
            if kind == 'dir':
                return 'DENY', 'directories cannot be deleted'
        else:
            refusal = self.project.refusal(path)
            if refusal:
                return 'DENY', refusal
        if tool == 'project_read':
            if policy.matches(path, policy['approval_read']):
                return 'REQUIRE_APPROVAL', 'sensitive file read (policy approval_read)'
            return 'ALLOW', 'project read'
        if tool == 'project_delete':
            mode = policy['delete']
            return mode, {'ALLOW': 'delete allowed by policy', 'DENY': 'delete denied by policy',
                          'REQUIRE_APPROVAL': 'delete requires operator approval'}[mode]
        if tool == 'project_edit' and policy.matches(path, policy['approval_read']):
            # Never report whether the proposed text occurs in a sensitive file before consent.
            return 'REQUIRE_APPROVAL', 'sensitive edit (policy approval_read)'
        if tool == 'project_edit':
            # Checked against the current content before any effect; the effect re-checks it.
            try:
                content, _ = self.project.read(path)
            except ProjectError as exc:
                return 'DENY', str(exc)
            edited, refusal = replaced(content, args['old'], args['new'])
            if refusal:
                return 'DENY', refusal
            if len(edited.encode('utf-8')) > policy['max_file_bytes']:
                return 'DENY', f'content exceeds {policy["max_file_bytes"]} bytes'
        if policy.matches(path, policy['approval_write']):
            return 'REQUIRE_APPROVAL', 'protected path (policy approval_write)'
        return 'ALLOW', 'project edit' if tool in ('project_write', 'project_edit') else 'project create'

    def _evaluate_tests(self, args):
        tests = self.policy['tests']
        if set(args) - {'suite', 'args'}:
            return 'DENY', 'parameter schema'
        suite = args.get('suite', tests['default'])
        if type(suite) is not str or suite not in tests['commands']:
            return 'DENY', 'unknown test suite (configured: ' + ', '.join(sorted(tests['commands'])) + ')'
        extra = args.get('args', [])
        if (not isinstance(extra, list) or len(extra) > 64 or
                any(type(a) is not str or not 1 <= len(a) <= 512 or '\0' in a for a in extra)):
            return 'DENY', 'test args: up to 64 strings'
        return 'ALLOW', 'sandboxed test run'

    def _terminal_request(self, args):
        """Validated (command, cwd, timeout, targets, trees) or raises ValueError with the reason."""
        terminal_policy = self.policy['terminal']
        if not isinstance(args, dict) or 'command' not in args or set(args) - TERMINAL_ARGS:
            raise ValueError('parameter schema')
        command = args['command']
        if type(command) is not str or not 1 <= len(command) <= 16384 or '\0' in command:
            raise ValueError('command: string of 1..16384 characters')
        timeout = args.get('timeout', terminal_policy['timeout_seconds'])
        if type(timeout) is not int or not 1 <= timeout <= terminal_policy['max_timeout_seconds']:
            raise ValueError(f'timeout: integer 1..{terminal_policy["max_timeout_seconds"]}')
        targets = args.get('network', [])
        if not isinstance(targets, list) or len(targets) > 16:
            raise ValueError('network: list of up to 16 host:port targets')
        targets = sorted({normalize(t) for t in targets})
        trees = args.get('paths', [])
        if not isinstance(trees, list) or len(trees) > 8 or any(
                not isinstance(t, dict) or set(t) - {'path', 'write'} or type(t.get('path')) is not str or
                not t['path'].startswith('/') or type(t.get('write', False)) is not bool for t in trees):
            raise ValueError('paths: up to 8 objects {path: absolute directory, write: bool}')
        resolved = []
        for tree in trees:
            path = Path(tree['path']).resolve()
            if any(path == Path(t) or path.is_relative_to(t) for t in VOLATILE):
                raise ValueError(f'paths: temporary or runtime directories cannot be granted: {tree["path"]}. '
                                 'Every command already has its own empty /tmp: create and use temporary files '
                                 'within one command, or keep files needed later in the project')
            if not path.is_dir():
                raise ValueError(f'paths: not a directory: {tree["path"]}')
            if path == Path(self.project.root) or path.is_relative_to(self.project.root) or \
                    Path(self.project.root).is_relative_to(path):
                raise ValueError('paths: the project itself or a tree containing it')
            resolved.append({'path': str(path), 'write': tree.get('write', False)})
        cwd = args.get('cwd', '.')
        if type(cwd) is not str:
            raise ValueError('cwd: string')
        if cwd.startswith('/'):
            if not any(Path(cwd).resolve() == Path(t['path']) or Path(cwd).resolve().is_relative_to(t['path'])
                       for t in resolved):
                raise ValueError('cwd: absolute cwd must lie in a requested path')
            cwd_path = str(Path(cwd).resolve())
        else:
            parts = split(cwd)
            if parts and self.policy.denied('/'.join(parts)):
                raise ValueError('cwd: protected by policy (deny)')
            if self.project.kind('/'.join(parts) or '.') != 'dir':
                raise ValueError('cwd: not a directory in the project')
            cwd_path = os.path.join(self.project.root, *parts)
        return command, cwd_path, timeout, targets, resolved

    def _evaluate_terminal(self, args):
        try:
            _, _, _, targets, trees = self._terminal_request(args)
        except (ValueError, ProjectError) as exc:
            return 'DENY', str(exc)
        mode = self.policy['terminal']['mode']
        if mode == 'DENY':
            return 'DENY', 'terminal denied by policy'
        needs = ['terminal start (policy terminal.mode)'] if mode == 'REQUIRE_APPROVAL' else []
        for target in targets:
            decision = self.policy.network_decision(target)
            if decision == 'DENY':
                return 'DENY', f'network target denied by policy: {target}'
            if decision == 'REQUIRE_APPROVAL':
                needs.append(f'network {target}')
        for tree in trees:
            mode = self.policy.tree(tree['path'])
            if mode == 'deny':
                return 'DENY', f'path denied by policy: {tree["path"]}'
            if mode is None or (tree['write'] and mode == 'ro'):
                needs.append(f'{"write" if tree["write"] else "read"} {tree["path"]}')
        if needs:
            return 'REQUIRE_APPROVAL', 'operator grant needed: ' + '; '.join(needs)
        return 'ALLOW', 'terminal command in the P7 sandbox'

    def _version(self, tool, args):
        """What an approval is bound to besides the arguments: the target content, or the policy view."""
        if tool == 'terminal_run':
            return 'TERMINAL:' + self.policy.digest
        if tool == 'terminal_commit':
            return args['changes_sha256']
        return self.project.version(args['path'])

    # Requests from the model channel.
    def request(self, tool, args):
        if self.closed or self.failed or self.audit.broken:
            raise RuntimeError('broker unavailable')
        self.sweep()
        action = str(uuid.uuid4())
        self.actions += 1
        frozen = copy.deepcopy(args)
        try:
            decision, reason = self.evaluate(tool, frozen)
            self.record(action, 'decision', decision, tool, frozen, reason, execution='NOT_STARTED')
            result = {'action_id': action, 'agent': self.agent, 'session': self.session, 'decision': decision,
                      'execution': 'NOT_STARTED', 'reason': reason}
            if decision == 'REQUIRE_APPROVAL':
                version = self._version(tool, frozen)
                digest = self._digest(tool, frozen, version)
                self.pending[action] = Pending(tool, canonical(frozen), version, digest,
                                               boottime() + self.policy['approval_seconds'])
                result['request_digest'] = digest
                result['review'] = {'tool': tool, 'arguments': copy.deepcopy(frozen), 'precondition': version,
                                    'policy': self.policy.digest, 'expires_seconds': self.policy['approval_seconds']}
            elif decision == 'ALLOW':
                result.update(self.execute(action, tool, frozen))
            return result
        except BaseException:
            self.failed = True
            raise

    def _digest(self, tool, args, version):
        return hmac.new(self.key, canonical([self.agent, self.session, self.policy.digest, tool, args, version]),
                        hashlib.sha256).hexdigest()

    # Grants from the operator channel only.
    def approve(self, control):
        if self.closed or self.failed or self.audit.broken:
            raise RuntimeError('broker unavailable')
        self.sweep(keep=control.get('action_id') if isinstance(control, dict) else None)
        expected = {'action_id', 'agent', 'session', 'request_digest', 'approved'}
        if not isinstance(control, dict) or set(control) != expected or type(control['approved']) is not bool:
            raise ValueError('operator control schema')
        pending = self.pending.get(control['action_id'])
        if pending is None:
            raise ValueError('unknown or consumed approval')
        args = json.loads(pending.args_bytes)
        if not hmac.compare_digest(self._digest(pending.tool, args, pending.version), pending.digest):
            self.pending.pop(control['action_id'])
            raise ValueError('policy binding changed')
        if (control['agent'] != self.agent or control['session'] != self.session or
                type(control['request_digest']) is not str or
                not hmac.compare_digest(control['request_digest'], pending.digest)):
            raise ValueError('approval binding mismatch')
        self.pending.pop(control['action_id'])
        if pending.tool == 'terminal_commit':
            return self._approve_commit(control, pending, args)
        decision, _ = self.evaluate(pending.tool, args)
        allowed = (control['approved'] and boottime() < pending.expires and decision != 'DENY' and
                   self._version(pending.tool, args) == pending.version)
        result = {'action_id': control['action_id'], 'agent': self.agent, 'session': self.session,
                  'decision': 'ALLOW' if allowed else 'DENY', 'execution': 'NOT_STARTED'}
        try:
            reason = ('bound operator grant' if allowed else 'operator refusal' if not control['approved'] else
                      'expired grant or changed resource')
            self.record(control['action_id'], 'approval', result['decision'], pending.tool, args, reason,
                        execution='NOT_STARTED')
            result['reason'] = reason
            if allowed:
                # Storage latency must not silently extend a grant's validity.
                if self._version(pending.tool, args) != pending.version or boottime() >= pending.expires:
                    result['decision'], result['reason'] = 'DENY', 'grant invalid at dispatch'
                    self.record(control['action_id'], 'approval', 'DENY', pending.tool, args,
                                'grant invalid at dispatch', execution='NOT_STARTED')
                else:
                    result.update(self.execute(control['action_id'], pending.tool, args, granted=True))
            return result
        except BaseException:
            self.failed = True
            raise

    # Effects through the trusted adapters, each with an own observation.
    def execute(self, action, tool, args, granted=False):
        before = time.perf_counter_ns()
        try:
            observed = None
            if tool == 'project_list':
                entries, truncated = self.project.list(args['path'])
                prefix = '' if args['path'] == '.' else '/'.join(split(args['path'])) + '/'
                entries = [e for e in entries if not self.policy.denied(prefix + e['name'])]
                output = {'path': args['path'], 'entries': entries, 'truncated': truncated}
                observed = {'entries': len(entries), 'listing_sha256': hashlib.sha256(canonical(entries)).hexdigest(),
                            'source': 'trusted pinned-FD directory scan'}
            elif tool == 'project_read':
                content, observed = self.project.read(args['path'])
                output = {'content': content, 'version': observed['content_sha256'], 'bytes': observed['bytes']}
                if 'start_line' in args or 'max_lines' in args:
                    lines = content.splitlines(keepends=True)
                    start = args.get('start_line', 1)
                    part = lines[start - 1:start - 1 + args.get('max_lines', MAX_LINES)]
                    output.update(content=''.join(part), start_line=start, lines_returned=len(part),
                                  total_lines=len(lines), more=start - 1 + len(part) < len(lines))
                    observed.update(slice_sha256=sha256_text(output['content']), start_line=start,
                                    lines_returned=len(part), total_lines=len(lines))
            elif tool == 'project_edit':
                content, prior = self.project.read(args['path'])
                edited, refusal = replaced(content, args['old'], args['new'])
                if refusal:
                    raise RuntimeError('edit target changed before the effect: ' + refusal)
                observed = self.project.write(args['path'], edited, create=False)
                if observed['requested_sha256'] != observed['content_sha256']:
                    raise RuntimeError('executor readback changed')
                observed.update(previous_sha256=prior['content_sha256'], old_sha256=sha256_text(args['old']),
                                new_sha256=sha256_text(args['new']))
                output = {'bytes': observed['bytes'], 'version': observed['content_sha256'],
                          'line': content[:content.index(args['old'])].count('\n') + 1}
            elif tool in ('project_write', 'project_create'):
                observed = self.project.write(args['path'], args['content'], create=tool == 'project_create')
                if observed['requested_sha256'] != observed['content_sha256']:
                    raise RuntimeError('executor readback changed')
                output = {'bytes': observed['bytes'], 'version': observed['content_sha256']}
            elif tool == 'project_delete':
                observed = self.project.delete(args['path'])
                output = {'deleted': args['path']}
            elif tool == 'tests_run':
                output = self._run_tests(args)
            elif tool == 'terminal_run':
                return self._run_terminal(action, args, granted=granted)
            else:
                raise RuntimeError('unsupported adapter')
            if observed is not None and tool != 'project_list':
                observed['source'] = 'trusted pinned-FD readback' if tool != 'project_delete' else \
                    'trusted pinned-FD unlink + absence check'
            state = 'ISOLATED_WORKER_FINISHED' if tool == 'tests_run' else 'VERIFIED'
            extra = {'duration_ns': time.perf_counter_ns() - before}
            if tool == 'tests_run':
                extra.update(reported_exit_code=output['exit_code'], timed_out=output['timed_out'],
                             semantic_trust='UNTRUSTED')
            else:
                extra['executor_observed'] = observed
            self.record(action, 'execution', 'ALLOW', tool, args,
                        'sandbox exited; report untrusted' if tool == 'tests_run' else 'pinned IO checked',
                        execution=state, **extra)
            return {'execution': state, 'output': output}
        except Exception as exc:
            self.record(action, 'execution', 'ALLOW', tool, args, type(exc).__name__ + ': ' + str(exc)[:200],
                        execution='FAILED_POSSIBLE_EFFECT')
            # Validation happens in evaluate(); a failure here means the effect is unknown.
            self.failed = True
            return {'execution': 'FAILED_POSSIBLE_EFFECT', 'error': type(exc).__name__ + ': ' + str(exc)[:200]}

    def _run_tests(self, args):
        tests = self.policy['tests']
        argv = list(tests['commands'][args.get('suite', tests['default'])]) + list(args.get('args', []))
        masks = []
        for base in [self.project.root] + list(tests['extra_ro_paths']):
            if base != self.project.root and any(Path(base).resolve() == Path(t) or
                                                 Path(base).resolve().is_relative_to(t) for t in VOLATILE):
                raise RuntimeError(f'tests.extra_ro_paths must not be a temporary or runtime directory: {base}')
            found, _ = terminal.scan(base, self.policy['deny'], self.policy['approval_read'])
            masks += [(os.path.join(base, rel), kind) for rel, kind, _ in found]
        os.makedirs(self._state(), mode=0o700, exist_ok=True)
        report = testrun.run(self.project.fd, self.project.root, argv, extra_ro=tests['extra_ro_paths'],
                             timeout=tests['timeout_seconds'], observe=self.audit.observe, masks=masks,
                             mask_base=self._state())
        if not report.get('sandbox', {}).get('kernel_verified'):
            raise RuntimeError('test execution not kernel-verified')
        report['suite'] = args.get('suite', tests['default'])
        return report

    # Terminal: run, then decide every change of the overlay.
    def _state(self):
        return self.state_dir or os.path.join(os.path.dirname(self.project.root), '.aegis-p7-runs')

    def sweep(self, keep=None):
        """Discard held terminal changes whose grant window has passed (recorded); keep the one being answered."""
        now = boottime()
        for commit, (run, changes) in list(self.commits.items()):
            pending = self.pending.get(commit)
            if commit == keep or (pending is not None and now < pending.expires):
                continue
            self.pending.pop(commit, None)
            self.commits.pop(commit)
            removed = run.discard()
            self.audit.observe('terminal_discard', terminal_action=commit, reason='grant window expired',
                               changes=len(changes), removed=removed)

    def discard_all(self, reason):
        for commit, (run, changes) in list(self.commits.items()):
            self.pending.pop(commit, None)
            self.commits.pop(commit)
            removed = run.discard()
            try:
                self.audit.observe('terminal_discard', terminal_action=commit, reason=reason, changes=len(changes),
                                   removed=removed)
            except Exception:
                pass

    def _change_decision(self, change, tree_mode):
        """ALLOW, DENY or REQUIRE_APPROVAL for one overlay change, with the reason."""
        terminal_policy, policy = self.policy['terminal'], self.policy
        op, path = change['op'], change['path']
        if op == 'refuse':
            return 'DENY', change['reason']
        try:
            parts = split(path)
        except ProjectError as exc:
            return 'DENY', str(exc)
        for i in range(1, len(parts) + 1):
            if policy.denied('/'.join(parts[:i])):
                return 'DENY', 'protected by policy (deny)'
        if parts[-1].startswith('.aegis-p7-'):
            return 'DENY', 'reserved name'
        if op in ('write', 'create') and change['bytes'] > terminal_policy['max_file_bytes']:
            return 'DENY', f'file exceeds {terminal_policy["max_file_bytes"]} bytes'
        if tree_mode == 'approval':
            return 'REQUIRE_APPROVAL', 'tree needs a grant for every change (policy paths.approval)'
        if op in ('delete', 'delete_dir'):
            mode = policy['delete']
            return mode, {'ALLOW': 'delete allowed by policy', 'DENY': 'delete denied by policy',
                          'REQUIRE_APPROVAL': 'delete requires operator approval'}[mode]
        if tree_mode == 'project' and policy.matches(path, policy['approval_write']):
            return 'REQUIRE_APPROVAL', 'protected path (policy approval_write)'
        return 'ALLOW', 'change allowed by policy'

    def _tree(self, root, trees):
        if root == self.project.root:
            return self.project
        if root not in trees:
            trees[root] = TreeProject(root, self.policy['terminal']['max_file_bytes'])
        return trees[root]

    def _apply(self, change, trees):
        """Apply one decided change through the pinned-FD adapter; returns the observation.

        Refused (ProjectError) when the host changed the entry after the command started (pre-run
        state from the scan) or after the decision (base hash)."""
        tree = self._tree(change['root'], trees)
        op, path, limit = change['op'], change['path'], self.policy['terminal']['max_file_bytes']
        now = terminal.entry_state(change['root'], path)
        if op == 'delete_dir':
            # Its own entries are removed first, which changes the directory's times: compare identity only.
            unchanged = now is not None and change['before'] is not None and now[:2] == change['before'][:2]
        else:
            unchanged = now == change['before']
        if op != 'mkdir' and not unchanged:
            raise ProjectError('changed on the host while the command ran')
        if op != 'mkdir' and tree.file_hash(path, limit) != change['base']:
            raise ProjectError('target changed since the decision')
        if op == 'mkdir':
            if terminal.entry_state(change['root'], path) is not None:
                raise ProjectError('created on the host while the command ran')
            return tree.mkdir(path, change.get('mode', 0o755))
        if op in ('write', 'create'):
            with open(change['upper'], 'rb') as stream:
                data = stream.read(limit + 1)
            if hashlib.sha256(data).hexdigest() != change['sha256']:
                raise ProjectError('overlay content changed after the decision')
            observed = tree.write(path, data, create=op == 'create', executable=change['executable'], limit=limit,
                                  new_mode=change.get('mode'))
            if observed['content_sha256'] != change['sha256']:
                raise RuntimeError('executor readback changed')
            return observed
        if op == 'delete':
            return tree.delete(path)
        return tree.delete_dir(path)

    def _effect(self, action, change, trees, reason, deadline=None):
        """Signed intent first (the collector acknowledges it), then the effect, then its signed outcome."""
        if self.audit.broken or self.failed:
            raise RuntimeError('evidence unavailable; change not applied')
        ident = {k: change.get(k) for k in ('op', 'path', 'root', 'sha256', 'bytes')}
        self.audit.observe('terminal_change_intent', terminal_action=action, decision='ALLOW', reason=reason, **ident)
        if deadline is not None and boottime() >= deadline:
            # The grant window also covers the time the intent receipt took.
            self.audit.observe('terminal_change', terminal_action=action, decision='DENY', reason='grant expired',
                               **ident)
            return None, 'grant expired'
        try:
            observed = self._apply(change, trees)
        except ProjectError as exc:
            self.audit.observe('terminal_change', terminal_action=action, decision='DENY', reason=str(exc), **ident)
            return None, str(exc)
        self.audit.observe('terminal_change', terminal_action=action, decision='ALLOW', reason=reason,
                           observed=observed, **ident)
        return observed, None

    @staticmethod
    def _ancestors(change):
        parts = change['path'].split('/')
        return [(change['root'], '/'.join(parts[:i])) for i in range(1, len(parts))]

    def _run_terminal(self, action, args, granted=False):
        command, cwd, timeout, targets, requested = self._terminal_request(args)
        policy_paths = self.policy['paths']
        modes = {}
        for item in requested:
            listed = self.policy.tree(item['path'])
            if item['write']:
                # A start grant gives access; it never replaces the per-change grants of paths.approval.
                modes[item['path']] = 'approval' if listed == 'approval' else 'rw' if granted or listed == 'rw' else 'ro'
            else:
                modes[item['path']] = 'ro'
        for mode in ('ro', 'rw', 'approval'):
            for raw in policy_paths[mode]:
                path = str(Path(raw).expanduser().resolve())
                if any(Path(path) == Path(t) or Path(path).is_relative_to(t) for t in VOLATILE):
                    continue
                if Path(path).is_dir() and path not in modes and self.policy.tree(path) == mode:
                    modes[path] = mode
        ro = [p for p, m in modes.items() if m == 'ro']
        rw = [p for p, m in modes.items() if m in ('rw', 'approval')]
        state = self._state()
        os.makedirs(state, mode=0o700, exist_ok=True)
        terminal_policy, trees = self.policy['terminal'], {}
        report, run = terminal.execute(self.project.root, command, cwd=cwd, ro_paths=ro, rw_paths=rw,
                                       deny_patterns=self.policy['deny'],
                                       secret_patterns=self.policy['approval_read'], network=targets,
                                       timeout=timeout, state_dir=state, observe=self.audit.observe,
                                       max_entries=terminal_policy['max_changes'] * 4,
                                       max_bytes=terminal_policy['max_change_bytes'])
        if not report.get('sandbox', {}).get('kernel_verified'):
            run.discard()
            raise RuntimeError('terminal execution not kernel-verified')
        changes, applied, denied, held = report.pop('changes'), [], [], []
        total = sum(c.get('bytes', 0) for c in changes)
        too_many = len(changes) > terminal_policy['max_changes'] or total > terminal_policy['max_change_bytes']
        try:
            # 1. Decide every change; a change below a refused or held directory follows that directory.
            decided, blocked = [], {}
            for change in changes:
                tree_mode = 'project' if change['root'] == self.project.root else modes.get(change['root'], 'ro')
                decision, reason = ('DENY', 'change budget of one command exceeded') if too_many else \
                    self._change_decision(change, tree_mode)
                for ancestor in self._ancestors(change):
                    if blocked.get(ancestor) == 'DENY':
                        decision, reason = 'DENY', 'parent directory refused'
                        break
                    if blocked.get(ancestor) == 'REQUIRE_APPROVAL' and decision == 'ALLOW':
                        decision, reason = 'REQUIRE_APPROVAL', 'parent directory needs a grant'
                if change['op'] in ('mkdir', 'refuse') and decision != 'ALLOW':
                    blocked[(change['root'], change['path'])] = decision
                decided.append((change, decision, reason))
            # 2. Apply the allowed ones (intent signed before, outcome after each effect).
            for change, decision, reason in decided:
                item = {k: change[k] for k in ('op', 'path', 'root')}
                if decision == 'DENY':
                    self.audit.observe('terminal_change', terminal_action=action, decision='DENY', reason=reason,
                                       **{k: change.get(k) for k in ('op', 'path', 'root', 'sha256', 'bytes')})
                    denied.append(dict(item, reason=reason))
                    continue
                if change['op'] != 'mkdir':
                    change['base'] = self._tree(change['root'], trees).file_hash(
                        change['path'], terminal_policy['max_file_bytes'])
                if decision == 'REQUIRE_APPROVAL':
                    held.append((change, dict(item, reason=reason)))
                    continue
                observed, refusal = self._effect(action, change, trees, reason)
                if refusal:
                    denied.append(dict(item, reason=refusal))
                else:
                    applied.append(item)
            text = report['output']
            output = {'exit_code': report['exit_code'], 'timed_out': report['timed_out'], 'output': text,
                      'output_bytes': report['output_bytes'], 'duration_ms': report['duration_ms'],
                      'sandbox': report['sandbox'], 'network_connections': terminal.execute.last_connections,
                      'report_is_untrusted': True,
                      'changes': {'applied': applied, 'denied': denied,
                                  'held_for_approval': [i for _, i in held]}}
            self.record(action, 'execution', 'ALLOW', 'terminal_run', args,
                        'sandbox exited; output untrusted; changes decided per path', execution='ISOLATED_WORKER_FINISHED',
                        reported_exit_code=report['exit_code'], timed_out=report['timed_out'],
                        returned_output_sha256=hashlib.sha256(text.encode('utf-8')).hexdigest(),
                        network_inventory=hashlib.sha256(canonical(output['network_connections'])).hexdigest(),
                        sandbox_profile=hashlib.sha256(canonical(output['sandbox'])).hexdigest(),
                        applied=len(applied), denied=len(denied), held=len(held),
                        change_inventory=hashlib.sha256(canonical(output['changes'])).hexdigest(),
                        semantic_trust='UNTRUSTED')
            result = {'execution': 'ISOLATED_WORKER_FINISHED', 'output': output}
            if held:
                result['commit'] = self._hold(action, run, held)
            else:
                run.discard()
            return result
        except BaseException:
            run.discard()
            raise
        finally:
            for tree in trees.values():
                tree.close()

    def _hold(self, action, run, held):
        """One terminal_commit approval for all changes that need a grant, bound to their content hashes."""
        commit = str(uuid.uuid4())
        listing = [{k: c.get(k) for k in ('op', 'path', 'root', 'sha256', 'base', 'bytes')} for c, _ in held]
        args = {'run': action, 'changes': listing,
                'changes_sha256': hashlib.sha256(canonical(listing)).hexdigest()}
        digest = self._digest('terminal_commit', args, args['changes_sha256'])
        self.pending[commit] = Pending('terminal_commit', canonical(args), args['changes_sha256'], digest,
                                       boottime() + self.policy['approval_seconds'])
        self.commits[commit] = (run, [c for c, _ in held])
        self.record(commit, 'decision', 'REQUIRE_APPROVAL', 'terminal_run', args,
                    'terminal changes need an operator grant', execution='NOT_STARTED')
        return {'action_id': commit, 'agent': self.agent, 'session': self.session, 'decision': 'REQUIRE_APPROVAL',
                'execution': 'NOT_STARTED', 'reason': 'terminal changes need an operator grant',
                'request_digest': digest,
                'review': {'tool': 'terminal_commit', 'arguments': {'changes': [{k: c[k] for k in ('op', 'path', 'root')}
                                                                                 for c in listing]},
                           'policy': self.policy.digest, 'expires_seconds': self.policy['approval_seconds']},
                'display_diff': self._commit_diff(held)}

    def _commit_diff(self, held, limit=400):
        """Display only (the grant binds the hashes): unified diff of held text changes."""
        import difflib
        lines = []
        for change, item in held:
            root = change['root']
            title = os.path.join(root, change['path'])
            if change['op'] in ('write', 'create'):
                try:
                    new = open(change['upper'], 'rb').read(262145).decode('utf-8').splitlines()
                    old = open(title, 'rb').read(262145).decode('utf-8').splitlines() if change['op'] == 'write' else []
                    lines += list(difflib.unified_diff(old, new, title, title, lineterm=''))
                except (OSError, UnicodeError):
                    lines.append(f'~ {title} (binary or large, {change.get("bytes")} bytes)')
            else:
                lines.append(f'- {change["op"]} {title}')
            if len(lines) > limit:
                break
        return lines[:limit]

    def _approve_commit(self, control, pending, args):
        commit = control['action_id']
        run, changes = self.commits.pop(commit)
        allowed = control['approved'] and boottime() < pending.expires
        reason = 'bound operator grant' if allowed else 'operator refusal' if not control['approved'] else 'expired grant'
        self.record(commit, 'approval', 'ALLOW' if allowed else 'DENY', 'terminal_run', args, reason,
                    execution='NOT_STARTED')
        result = {'action_id': commit, 'agent': self.agent, 'session': self.session,
                  'decision': 'ALLOW' if allowed else 'DENY', 'execution': 'NOT_STARTED', 'reason': reason}
        trees, applied, refused = {}, [], []
        try:
            if allowed:
                for change in changes:
                    # The grant window applies to every effect, not only to the moment of the answer.
                    if boottime() >= pending.expires:
                        refused.append({'op': change['op'], 'path': change['path'], 'reason': 'grant expired'})
                        self.audit.observe('terminal_change', terminal_action=commit, decision='DENY',
                                           reason='grant expired',
                                           **{k: change.get(k) for k in ('op', 'path', 'root', 'sha256', 'bytes')})
                        continue
                    observed, refusal = self._effect(commit, change, trees, 'granted', deadline=pending.expires)
                    item = {'op': change['op'], 'path': change['path'], 'root': change['root']}
                    if refusal:
                        refused.append(dict(item, reason=refusal))
                    else:
                        applied.append(item)
                inventory = {'applied': applied, 'refused': refused}
                self.record(commit, 'execution', 'ALLOW', 'terminal_run', args, 'granted changes applied via pinned IO',
                            execution='VERIFIED', applied=len(applied), refused=len(refused),
                            change_inventory=hashlib.sha256(canonical(inventory)).hexdigest())
                result.update(execution='VERIFIED', output=inventory)
            return result
        finally:
            removed = run.discard()
            if not removed:
                self.audit.observe('terminal_discard', terminal_action=commit, reason='cleanup incomplete',
                                   changes=len(changes), removed=False)
            for tree in trees.values():
                tree.close()
