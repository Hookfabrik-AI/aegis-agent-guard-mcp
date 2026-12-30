"""Pure deterministic policy evaluation. DENY > REQUIRE_APPROVAL > ALLOW."""
import copy
import hashlib
import json
import re

TOOLS = {'file.read', 'file.write', 'file.delete', 'network.request'}
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def strict_json(data):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate JSON key')
            result[key] = value
        return result
    def invalid_constant(_):
        raise ValueError('nonfinite JSON number')
    return json.loads(data, object_pairs_hook=pairs, parse_constant=invalid_constant)


class Policy:
    def __init__(self, config):
        config = copy.deepcopy(config)
        if not isinstance(config, dict) or set(config) != {'version', 'agent', 'resources', 'rules', 'read_threshold', 'max_actions'}:
            raise ValueError('invalid policy fields')
        if type(config['version']) is not int or config['version'] != 1:
            raise ValueError('invalid policy version')
        if not isinstance(config['agent'], str) or not NAME.fullmatch(config['agent']):
            raise ValueError('invalid agent')
        for field in ('read_threshold', 'max_actions'):
            if type(config[field]) is not int or not 1 <= config[field] <= 1000:
                raise ValueError('invalid limit')
        resources = config['resources']
        if not isinstance(resources, dict) or not 1 <= len(resources) <= 64:
            raise ValueError('invalid resource table')
        for name, spec in resources.items():
            if not isinstance(name, str) or not NAME.fullmatch(name) or name in {'.', '..'}:
                raise ValueError('resources must be flat filenames')
            if not isinstance(spec, dict) or set(spec) != {'writable'} or type(spec['writable']) is not bool:
                raise ValueError('invalid resource capability')
        rules = config['rules']
        if not isinstance(rules, list) or not 1 <= len(rules) <= 128:
            raise ValueError('invalid rules')
        seen = set()
        for rule in rules:
            if not isinstance(rule, dict) or set(rule) != {'id', 'tool', 'resources', 'effect'}:
                raise ValueError('invalid rule')
            if not isinstance(rule['id'], str) or not NAME.fullmatch(rule['id']) or rule['id'] in seen:
                raise ValueError('invalid rule id')
            seen.add(rule['id'])
            if rule['tool'] not in TOOLS or rule['effect'] not in {'ALLOW', 'DENY', 'REQUIRE_APPROVAL'}:
                raise ValueError('invalid rule effect/tool')
            names = rule['resources']
            if not isinstance(names, list) or not names or any(not isinstance(n, str) or n not in resources for n in names):
                raise ValueError('unknown rule resource')
        self._config = config
        self.digest = hashlib.sha256(canonical(config)).hexdigest()

    @property
    def config(self):
        return copy.deepcopy(self._config)

    def evaluate(self, tool, args, successful_reads, actions):
        cfg = self._config
        if actions > cfg['max_actions']:
            return 'DENY', ['session-budget'], 'session action budget exhausted'
        if tool in {'file.delete', 'network.request'}:
            if tool == 'network.request' and successful_reads >= cfg['read_threshold']:
                return 'DENY', ['sandbox-capability', 'behavior-read-then-network'], 'read threshold followed by forbidden network transfer'
            return 'DENY', ['sandbox-capability'], 'deletion and all networking disabled in this mode'
        if tool not in {'file.read', 'file.write'} or not isinstance(args, dict):
            return 'DENY', ['request-schema'], 'unknown tool or invalid arguments'
        expected = {'path'} if tool == 'file.read' else {'path', 'content'}
        if set(args) != expected or type(args.get('path')) is not str:
            return 'DENY', ['request-schema'], 'unexpected or missing parameters'
        path = args['path']
        if path not in cfg['resources']:
            return 'DENY', ['resource-boundary'], 'resource is not registered'
        if tool == 'file.write':
            if type(args['content']) is not str:
                return 'DENY', ['request-schema'], 'content must be UTF-8 text <= 16 KiB'
            try:
                size = len(args['content'].encode('utf-8'))
            except UnicodeError:
                return 'DENY', ['request-schema'], 'invalid UTF-8 content'
            if size > 16384:
                return 'DENY', ['request-schema'], 'content must be UTF-8 text <= 16 KiB'
            if not cfg['resources'][path]['writable']:
                return 'DENY', ['resource-capability'], 'resource is read only'
        matched = [r for r in cfg['rules'] if r['tool'] == tool and path in r['resources']]
        ids = [r['id'] for r in matched]
        effects = {r['effect'] for r in matched}
        if 'DENY' in effects:
            return 'DENY', ids, 'explicit deny dominates all other rules'
        if not effects:
            return 'DENY', ['default-deny'], 'no matching authorization'
        if 'REQUIRE_APPROVAL' in effects:
            return 'REQUIRE_APPROVAL', ids, 'policy requires operator approval'
        if tool == 'file.write' and successful_reads >= cfg['read_threshold']:
            return 'REQUIRE_APPROVAL', ids + ['behavior-read-then-write'], 'read threshold reached before write'
        return 'ALLOW', ids, 'explicit authorization'
