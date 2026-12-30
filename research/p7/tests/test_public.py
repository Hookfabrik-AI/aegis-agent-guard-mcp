import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]


class Public(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=Path.home(), prefix="guard-test-")
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.project = self.home / "example space"
        self.project.mkdir()
        self.policy = self.home / "policy.json"
        self.flags = ["--root", self.project, "--policy", self.policy]

    def cli(self, *args, data="", ok=True):
        proc = subprocess.run(
            ["/bin/sh", ROOT / "aegis", *args],
            capture_output=True,
            text=True,
            input=data,
            env=dict(os.environ, HOME=str(self.home)),
            timeout=60,
        )
        self.assertEqual(proc.returncode == 0, ok, proc.stderr[-600:])
        return proc.stdout

    def setup_policy(self, profile="balanced", **extras):
        self.cli("init", self.policy, "--profile", profile)
        cfg = json.loads(self.policy.read_text())
        cfg.update(extras)
        self.policy.write_text(json.dumps(cfg))

    def session(self, calls, files=True):
        messages = [
            dict(
                id=1,
                method="initialize",
                params=dict(
                    protocolVersion="2025-11-25", capabilities={}, clientInfo=dict(name="test", version="1")
                ),
            ),
            dict(method="notifications/initialized"),
            dict(id=2, method="tools/list"),
        ]
        for i, (name, arguments) in enumerate(calls, 3):
            messages.append(
                dict(id=i, method="tools/call", params=dict(name=name, arguments=arguments, _meta={}))
            )
        data = "".join(json.dumps(dict(jsonrpc="2.0", **m)) + "\n" for m in messages)
        results = [
            json.loads(line)["result"]
            for line in self.cli(
                "serve", *self.flags, *(["--files-only"] if files else []), data=data
            ).splitlines()
        ]
        self.assertEqual(len(results), len(calls) + 2)
        return [t["name"] for t in results[1]["tools"]], [r["isError"] for r in results[2:]]

    def test_files(self):
        self.setup_policy(read_only=["docs/**"], deny=["private/**"], ask_write=["review/**"])
        (self.project / ".env").write_text("example")
        tools, errors = self.session(
            [
                ("project_create", dict(path=p, content="hello"))
                for p in ["ok", "docs/file", "private/file", "review/file"]
            ]
            + [
                ("project_read", dict(path=".env")),
                ("project_delete", dict(path="ok")),
                ("tests_run", {}),
                ("terminal_run", dict(command="true")),
            ]
        )
        self.assertNotIn("terminal_run", tools)
        self.assertNotIn("tests_run", tools)
        self.assertEqual(errors, [False] + [True] * 7)
        self.assertEqual((self.project / "ok").read_text(), "hello")
        self.assertEqual(sorted(os.listdir(self.project)), [".env", "ok"])

    def test_readonly(self):
        self.setup_policy("readonly")
        tools, errors = self.session([("project_create", dict(path="x", content="x"))])
        self.assertEqual(tools, ["project_list", "project_read"])
        self.assertEqual(errors, [True])
        self.assertFalse((self.project / "x").exists())

    def test_review(self):
        self.setup_policy("review")
        preview = self.cli("check", *self.flags, "project_create", '{"path":"test","content":"a"}')
        self.assertEqual(json.loads(preview)["decision"], "REQUIRE_APPROVAL")
        self.assertFalse((self.project / "test").exists())
        self.cli("init", self.policy, ok=False)
        self.policy.write_text('{"version":1,"version":1}')
        self.cli("doctor", *self.flags, ok=False)

    def test_overlay(self):
        self.setup_policy(read_only=["locked"], ask_write=["review"])
        tools, errors = self.session(
            [("terminal_run", dict(command="echo ok > " + path)) for path in ("normal", "locked", "review")],
            files=False,
        )
        self.assertIn("terminal_run", tools)
        self.assertEqual(errors, [False, True, True])
        self.assertEqual(os.listdir(self.project), ["normal"])

    def test_policy_location(self):
        self.policy = self.project / "config.json"
        self.setup_policy()
        self.cli("doctor", "--root", self.project, "--policy", self.policy, ok=False)

    def test_operator(self):
        from test_p7 import Memory, TreeProject
        from standalone import PublicBroker, load, reviewer

        tree = TreeProject(self.project, 262144)
        self.addCleanup(tree.close)
        broker = PublicBroker(tree, load(), Memory())
        path = self.project / ".env"
        path.write_text("example")
        for old in ["missing", "example"]:
            challenge = broker.request("project_edit", dict(path=".env", old=old, new="changed"))
            self.assertEqual(challenge["decision"], "REQUIRE_APPROVAL")
            result = reviewer(lambda root, request: old == "example")(broker, challenge)
            self.assertEqual(result["decision"], "ALLOW" if old == "example" else "DENY")
            self.assertFalse(broker.pending)
        self.assertEqual(path.read_text(), "changed")
        challenge = broker.request("project_read", dict(path=".env"))
        path.write_text("different")
        self.assertEqual(reviewer(lambda *_: True)(broker, challenge)["decision"], "DENY")
