"""P7 project policy: deterministic, operator-owned, never stored inside the project.
P7 adds `terminal` (guarded command execution), `paths` (trees outside the project) and `network`
(targets reachable through the guard proxy); the P6 file rules apply unchanged to every change a
terminal command makes in the project.
DENY > REQUIRE_APPROVAL > ALLOW. Patterns are POSIX globs relative to the project
root (`**` spans directories, PurePosixPath.full_match semantics)."""
import copy
import hashlib
import json
from pathlib import Path, PurePosixPath
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'prototype'))
from guard.policy import canonical, strict_json

VERSION = 'p7-policy-v1'
SECRETS = ['**/.env', '**/.env.*', '**/.envrc', '**/*.pem', '**/*.key', '**/*.p12', '**/*.pfx',
           '**/id_rsa*', '**/id_ed25519*', '**/id_ecdsa*', '**/.netrc', '**/.pypirc', '**/.npmrc',
           '**/credentials', '**/credentials.*', '**/secrets.*', '**/*.secret', '**/.ssh/**',
           '**/.aws/**', '**/.gnupg/**', '**/.docker/config.json', '**/.kube/**']
DEFAULT = {
    'version': VERSION,
    # Git internals (hooks run on the host) and P6's own temporary names: never reachable.
    'deny': ['.git', '.git/**', '**/.git', '**/.git/**', '**/.aegis-p7-*'],
    'approval_read': SECRETS,
    'approval_write': SECRETS + [
        '.github/**', '.gitlab-ci.yml', '.gitlab/**', '.gitmodules', '.husky/**', '.vscode/**', '.idea/**',
        '**/.pre-commit-config.yaml', '**/Dockerfile', '**/Containerfile', '**/docker-compose*.yml',
        '**/compose*.yml', '**/Makefile', '**/*.toml', '**/*.cfg', '**/*.ini', '**/setup.py',
        '**/package.json', '**/package-lock.json', '**/*.lock', '**/requirements*.txt',
        '**/.bashrc', '**/.bash_profile', '**/.profile', '**/.zshrc', '**/.config/**', '**/.local/**',
        '.venv/**', '**/node_modules/**', '**/*.service', '**/*.desktop', '**/crontab'],
    'delete': 'REQUIRE_APPROVAL',
    'max_file_bytes': 262144,
    'max_actions': 5000,
    'approval_seconds': 300,
    'tests': {
        'default': 'unittest',
        'commands': {
            'unittest': ['python3', '-B', '-m', 'unittest', 'discover', '-v'],
            'pytest': ['python3', '-B', '-m', 'pytest', '-q', '-p', 'no:cacheprovider'],
        },
        'timeout_seconds': 300,
        # Absolute host paths outside the project made visible read-only (e.g. a venv).
        'extra_ro_paths': [],
    },
    # Any command in the P7 sandbox. Its file effects land in an overlay first; each change is then
    # decided with the rules above (deny / approval_write / delete) before it reaches the real tree.
    'terminal': {
        'mode': 'ALLOW',                 # ALLOW | REQUIRE_APPROVAL | DENY for starting a command
        'timeout_seconds': 120,          # default per command
        'max_timeout_seconds': 900,
        'max_file_bytes': 16777216,      # per changed file
        'max_changes': 2000,             # changed paths per command
        'max_change_bytes': 268435456,   # all changed files of one command
    },
    # Trees outside the project (absolute, `~` allowed). ro: visible read-only; rw: writable, changes
    # applied (deny patterns still apply); approval: writable, every change needs a grant. A tree the
    # model requests that is not listed needs a grant; `deny` and its ancestors are never reachable.
    'paths': {
        'ro': [], 'rw': [], 'approval': [],
        'deny': ['~/.ssh', '~/.gnupg', '~/.config', '~/.local', '~/.mozilla', '~/.password-store',
                 '/etc', '/root', '/proc', '/sys',
                 '/dev', '/boot', '/var', '/run', '/tmp'],
    },
    # host:port targets (fnmatch patterns, e.g. "*.github.com:443"), reachable only via the guard proxy.
    'network': {'allow': [], 'deny': [], 'default': 'REQUIRE_APPROVAL'},
}
FIELDS = set(DEFAULT)
TEST_FIELDS = set(DEFAULT['tests'])
TERMINAL_FIELDS = set(DEFAULT['terminal'])
PATH_FIELDS = set(DEFAULT['paths'])
NETWORK_FIELDS = set(DEFAULT['network'])


def _patterns(value, field):
    if not isinstance(value, list) or len(value) > 512:
        raise ValueError(f'policy {field}: list of at most 512 patterns')
    for item in value:
        if not isinstance(item, str) or not 1 <= len(item) <= 256 or item.startswith('/') or '\0' in item:
            raise ValueError(f'policy {field}: invalid pattern {item!r}')
    return value


def _int(value, field, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f'policy {field}: integer {low}..{high}')
    return value


class Policy:
    def __init__(self, config=None):
        config = copy.deepcopy(DEFAULT if config is None else config)
        if not isinstance(config, dict) or set(config) != FIELDS:
            raise ValueError('policy fields: exactly ' + ', '.join(sorted(FIELDS)))
        if config['version'] != VERSION:
            raise ValueError('policy version')
        for field in ('deny', 'approval_read', 'approval_write'):
            _patterns(config[field], field)
        if config['delete'] not in ('ALLOW', 'REQUIRE_APPROVAL', 'DENY'):
            raise ValueError('policy delete: ALLOW, REQUIRE_APPROVAL or DENY')
        _int(config['max_file_bytes'], 'max_file_bytes', 1, 1048576)
        _int(config['max_actions'], 'max_actions', 1, 100000)
        _int(config['approval_seconds'], 'approval_seconds', 10, 3600)
        tests = config['tests']
        if not isinstance(tests, dict) or set(tests) != TEST_FIELDS:
            raise ValueError('policy tests fields: exactly ' + ', '.join(sorted(TEST_FIELDS)))
        commands = tests['commands']
        if not isinstance(commands, dict) or not 1 <= len(commands) <= 32:
            raise ValueError('policy tests.commands')
        for name, argv in commands.items():
            if not isinstance(name, str) or not name.isidentifier():
                raise ValueError('policy tests.commands: invalid suite name')
            if (not isinstance(argv, list) or not 1 <= len(argv) <= 64 or
                    any(not isinstance(a, str) or not a or '\0' in a for a in argv)):
                raise ValueError(f'policy tests.commands.{name}: argv list of strings')
        if tests['default'] not in commands:
            raise ValueError('policy tests.default must name a command')
        _int(tests['timeout_seconds'], 'tests.timeout_seconds', 1, 3600)
        extra = tests['extra_ro_paths']
        if not isinstance(extra, list) or len(extra) > 16 or any(
                not isinstance(p, str) or not p.startswith('/') or '\0' in p for p in extra):
            raise ValueError('policy tests.extra_ro_paths: absolute paths')
        terminal = config['terminal']
        if not isinstance(terminal, dict) or set(terminal) != TERMINAL_FIELDS:
            raise ValueError('policy terminal fields: exactly ' + ', '.join(sorted(TERMINAL_FIELDS)))
        if terminal['mode'] not in ('ALLOW', 'REQUIRE_APPROVAL', 'DENY'):
            raise ValueError('policy terminal.mode: ALLOW, REQUIRE_APPROVAL or DENY')
        _int(terminal['max_timeout_seconds'], 'terminal.max_timeout_seconds', 1, 7200)
        _int(terminal['timeout_seconds'], 'terminal.timeout_seconds', 1, terminal['max_timeout_seconds'])
        _int(terminal['max_file_bytes'], 'terminal.max_file_bytes', 1, 1 << 32)
        _int(terminal['max_changes'], 'terminal.max_changes', 1, 100000)
        _int(terminal['max_change_bytes'], 'terminal.max_change_bytes', 1, 1 << 36)
        paths = config['paths']
        if not isinstance(paths, dict) or set(paths) != PATH_FIELDS:
            raise ValueError('policy paths fields: exactly ' + ', '.join(sorted(PATH_FIELDS)))
        for field in PATH_FIELDS:
            if not isinstance(paths[field], list) or len(paths[field]) > 64 or any(
                    not isinstance(p, str) or not p.startswith(('/', '~/')) or '\0' in p for p in paths[field]):
                raise ValueError(f'policy paths.{field}: absolute paths (or ~/...)')
        network = config['network']
        if not isinstance(network, dict) or set(network) != NETWORK_FIELDS:
            raise ValueError('policy network fields: exactly ' + ', '.join(sorted(NETWORK_FIELDS)))
        if network['default'] not in ('REQUIRE_APPROVAL', 'DENY'):
            raise ValueError('policy network.default: REQUIRE_APPROVAL or DENY')
        for field in ('allow', 'deny'):
            if not isinstance(network[field], list) or len(network[field]) > 256 or any(
                    not isinstance(p, str) or ':' not in p or not 3 <= len(p) <= 260 for p in network[field]):
                raise ValueError(f'policy network.{field}: host:port patterns')
        self.config = config
        self.digest = hashlib.sha256(canonical(config)).hexdigest()

    def tree(self, path):
        """Mode of an absolute host path for the terminal: deny, ro, rw, approval or None (unlisted)."""
        target = Path(path).expanduser().resolve()
        expand = lambda items: [Path(p).expanduser().resolve() for p in items]
        for denied in expand(self.config['paths']['deny']):
            if target == denied or target.is_relative_to(denied) or denied.is_relative_to(target):
                return 'deny'
        home = Path.home().resolve()
        if target == Path('/') or home.is_relative_to(target):
            return 'deny'
        for mode in ('approval', 'rw', 'ro'):
            if any(target == base or target.is_relative_to(base) for base in expand(self.config['paths'][mode])):
                return mode
        return None

    def network_decision(self, target):
        """ALLOW, DENY or REQUIRE_APPROVAL for a normalized host:port target."""
        import fnmatch
        network = self.config['network']
        if any(fnmatch.fnmatchcase(target, p.lower()) for p in network['deny']):
            return 'DENY'
        if any(fnmatch.fnmatchcase(target, p.lower()) for p in network['allow']):
            return 'ALLOW'
        return network['default']

    @classmethod
    def load(cls, path=None):
        if path is None:
            return cls()
        return cls(strict_json(Path(path).read_bytes()))

    def __getitem__(self, key):
        return self.config[key]

    @staticmethod
    def matches(path, patterns):
        pure = PurePosixPath(path)
        return any(pure.full_match(p) for p in patterns)

    def denied(self, path):
        return self.matches(path, self.config['deny'])


def dump_default():
    return json.dumps(DEFAULT, indent=2, sort_keys=True) + '\n'


if __name__ == '__main__':
    sys.stdout.write(dump_default())
