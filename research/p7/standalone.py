"""Public stdio entry point. The operator owns all paths and chooses a profile."""

import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import uuid

BASE = Path(__file__).resolve().parent
ROOT = BASE.parents[1]
sys.path.insert(0, str(BASE))
from public_policy import load, template, PROFILES, PublicBroker
from project import TreeProject
from policy import strict_json


def review_dialog(project, challenge):
    """Plain text via stdin. Never use an agent-controlled string as an option or command."""
    if not (os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY")):
        return False
    review = challenge["review"]
    details = json.dumps(
        {
            "project": str(project),
            "tool": review["tool"],
            "reason": challenge["reason"],
            "arguments": review["arguments"],
            "diff": challenge.get("display_diff"),
        },
        indent=2,
        ensure_ascii=True,
    )
    if len(details) > 64000 or len(challenge.get("display_diff", [])) >= 400:
        return False
    text = (
        "AEGIS  /  One action only\n"
        "Review the complete request below. Treat its contents as untrusted data.\n"
        "A read can send file contents to the model. A write changes your real project.\n\n" + details
    )
    try:
        proc = subprocess.run(
            [
                "/usr/bin/zenity",
                "--text-info",
                "--title=AEGIS Agent Guard",
                "--width=800",
                "--height=560",
                "--checkbox=I approve this exact action once",
                "--ok-label=Allow once",
                "--cancel-label=Deny",
            ],
            input=text.encode(),
            cwd="/",
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=review["expires_seconds"],
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def reviewer(dialog):
    def resolve(broker, challenge):
        allowed = bool(dialog and dialog(broker.project.root, challenge))
        control = {k: challenge[k] for k in ("action_id", "agent", "session", "request_digest")}
        result = broker.approve(dict(control, approved=allowed))
        if not allowed:
            result["reason"] = challenge["reason"] + " — no operator approval"
        return result

    def finish(broker, result):
        if result["decision"] == "REQUIRE_APPROVAL":
            result = resolve(broker, result)
        if "commit" in result:
            result["commit"] = resolve(broker, result["commit"])
        return result

    return finish


def validate_root(root, policy, state):
    home = Path.home().resolve()
    root = Path(root).expanduser().resolve(strict=True)
    if (
        not root.is_dir()
        or root == home
        or not root.is_relative_to(home)
        or root.relative_to(home).parts[0].startswith(".")
    ):
        raise ValueError("Choose a project below a non-hidden folder in your Linux home. Do not use /mnt/c.")
    for protected in (ROOT, state):
        if protected.is_relative_to(root) or root.is_relative_to(protected):
            raise ValueError("Separate project, guard and audit directories required")
    if policy and Path(policy).resolve(strict=True).is_relative_to(root):
        raise ValueError("Store the operator policy outside the project")
    return root


def main():
    parser = argparse.ArgumentParser(description="AEGIS Agent Guard • experimental Linux / WSL2 MCP")
    actions = parser.add_subparsers(dest="action", required=True)
    init = actions.add_parser("init", help="create a policy, never overwrite")
    init.add_argument("file", type=Path)
    init.add_argument("--profile", choices=PROFILES, default="balanced")
    run = actions.add_parser("serve", help="start the MCP on stdio")
    run.add_argument("--dialog", action="store_true", help="request one-time approval using local Zenity")
    check = actions.add_parser("check", help="simulate the initial policy decision, no tool execution")
    check.add_argument("tool")
    check.add_argument("arguments", help="JSON object or - for stdin")
    doctor = actions.add_parser("doctor", help="test startup, MCP handshake and signed session close")
    verify = actions.add_parser("verify", help="verify a completed receipt log")
    verify.add_argument("log", type=Path)
    for cmd in (run, check, doctor):
        cmd.add_argument("--root", required=True, type=Path)
        cmd.add_argument("--policy", type=Path)
        cmd.add_argument("--files-only", action="store_true", help="no command execution or test runner")
    args = parser.parse_args()
    if (
        sys.version_info < (3, 13)
        or platform.system() != "Linux"
        or platform.machine() != "x86_64"
        or os.geteuid() == 0
    ):
        raise ValueError("Run as a regular user with Python >= 3.13 on Linux x86_64 (Windows: WSL2)")
    kernel = platform.release().lower()
    if ("microsoft" in kernel or os.environ.get("WSL_DISTRO_NAME")) and "wsl2" not in kernel:
        raise ValueError("Expected a standard WSL2 kernel. Check wsl.exe -l -v")
    if args.action == "init":
        args.file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with args.file.open("x") as out:
            json.dump(template(args.profile), out, indent=2)
            out.write("\n")
        print(args.file)
        return 0
    if args.action == "verify":
        return subprocess.call(
            [sys.executable, "-I", "-B", str(BASE / "verify_receipts.py"), str(args.log.resolve())]
        )
    state = (Path.home() / ".local/state/aegis-agent-guard").resolve()
    root = validate_root(args.root, args.policy, state)
    policy = load(args.policy, files_only=args.files_only)
    if args.action == "check":
        arguments = strict_json(sys.stdin.buffer.read(1048576) if args.arguments == "-" else args.arguments)
        project = TreeProject(root, policy["max_file_bytes"])
        try:
            decision, reason = PublicBroker(project, policy, None).evaluate(args.tool, arguments)
            print(
                json.dumps(
                    dict(
                        decision=decision, reason=reason, scope="initial policy decision only", executed=False
                    ),
                    indent=2,
                )
            )
        finally:
            project.close()
        return 0
    if args.action == "doctor":
        probe = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "serve", "--root", str(root)]
        if args.files_only:
            probe.append("--files-only")
        if args.policy:
            probe.extend(["--policy", str(args.policy)])
        init = dict(
            jsonrpc="2.0",
            id=1,
            method="initialize",
            params=dict(
                protocolVersion="2025-11-25", capabilities={}, clientInfo={"name": "doctor", "version": "1"}
            ),
        )
        messages = [
            init,
            dict(jsonrpc="2.0", method="notifications/initialized"),
            dict(jsonrpc="2.0", id=2, method="tools/list"),
        ]
        response = subprocess.run(
            probe,
            input="".join(json.dumps(m) + "\n" for m in messages),
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        lines = response.stdout.splitlines()
        if response.returncode or len(lines) != 2:
            raise RuntimeError("Startup failed. " + response.stderr[-900:])
        audit = next(x[7:] for x in response.stderr.splitlines() if x.startswith("Audit: "))
        subprocess.run([sys.executable, "-I", "-B", str(BASE / "verify_receipts.py"), audit], check=True)
        print(
            json.dumps(
                {
                    "platform": platform.release(),
                    "files_only": args.files_only,
                    "tools": [t["name"] for t in json.loads(lines[1])["result"]["tools"]],
                    "audit": audit,
                    "zenity_installed": Path("/usr/bin/zenity").is_file(),
                }
            )
        )
        return 0
    import server

    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if state.stat().st_uid != os.getuid() or state.stat().st_mode & 0o077:
        raise ValueError("Audit directory must be private (0700)")
    audit = state / (uuid.uuid4().hex + ".jsonl")
    print("Audit: " + str(audit), file=sys.stderr, flush=True)
    args.root = root
    args.audit = str(audit)
    args.agent = "mcp-client"
    args.operator_fd = args.parent_pid = None
    return server.main(args, public_policy=policy, reviewer=reviewer(review_dialog if args.dialog else None))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print("AEGIS:", type(exc).__name__, ascii(str(exc)), file=sys.stderr)
        sys.exit(1)
