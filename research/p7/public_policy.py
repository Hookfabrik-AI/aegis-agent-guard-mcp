"""Small operator configuration compiled into the P7 policy used by the broker."""

from copy import deepcopy
from pathlib import Path
from broker import Broker
from policy import DEFAULT, Policy, strict_json
from project import split

MODES = {"allow": "ALLOW", "ask": "REQUIRE_APPROVAL", "deny": "DENY"}
PROFILES = ("balanced", "readonly", "review")
BASE = {
    "version": 1,
    "profile": "balanced",
    "deny": [],
    "read_only": [],
    "ask_read": [],
    "ask_write": [],
    "delete": "ask",
    "terminal": "allow",
    "tests": True,
    "network": {"default": "deny", "allow": [], "deny": []},
    "approval_seconds": 60,
}


def template(profile):
    cfg = deepcopy(BASE)
    cfg["profile"] = profile
    if profile == "readonly":
        cfg.update(delete="deny", terminal="deny", tests=False)
    if profile == "review":
        cfg.update(terminal="ask", tests=False)
    return cfg


def load(path=None, *, files_only=False):
    cfg = template("balanced") if path is None else strict_json(Path(path).read_bytes())
    if not isinstance(cfg, dict) or set(cfg) != set(BASE):
        raise ValueError("Expected exactly: " + ", ".join(BASE))
    if type(cfg["version"]) is not int or cfg["version"] != 1 or cfg["profile"] not in PROFILES:
        raise ValueError("Unsupported version or profile")
    if type(cfg["tests"]) is not bool:
        raise ValueError("tests must be true or false")
    for field in ("deny", "read_only", "ask_read", "ask_write"):
        patterns = cfg[field]
        if not isinstance(patterns, list) or len(patterns) > 160:
            raise ValueError(f"{field}: expected at most 160 patterns")
        for pattern in patterns:
            if (
                not isinstance(pattern, str)
                or not 1 <= len(pattern) <= 256
                or any(p in ("", ".", "..") for p in pattern.split("/"))
                or "\\" in pattern
                or "\0" in pattern
                or any("**" in p and p != "**" for p in pattern.split("/"))
            ):
                raise ValueError(f"{field}: invalid relative POSIX pattern")
    net = cfg["network"]
    if not isinstance(net, dict) or set(net) != set(BASE["network"]) or net["default"] not in ("ask", "deny"):
        raise ValueError("network: default ask or deny, allow and deny lists")
    p = deepcopy(DEFAULT)
    for field in ("terminal", "delete"):
        if not isinstance(cfg[field], str) or cfg[field] not in MODES:
            raise ValueError(f"{field}: allow, ask or deny")
    p["network"] = dict(net, default=MODES[net["default"]])
    p["approval_seconds"] = cfg["approval_seconds"]
    p["terminal"]["mode"] = MODES[cfg["terminal"]]
    p["delete"] = MODES[cfg["delete"]]
    p["deny"] += cfg["deny"]
    p["approval_read"] += cfg["ask_read"]
    p["approval_write"] += cfg["ask_read"] + cfg["ask_write"]
    if cfg["profile"] == "readonly":
        p["terminal"]["mode"] = p["delete"] = "DENY"
    if cfg["profile"] == "review":
        p["approval_write"].append("**")
        if p["delete"] == "ALLOW":
            p["delete"] = "REQUIRE_APPROVAL"
        if p["terminal"]["mode"] == "ALLOW":
            p["terminal"]["mode"] = "REQUIRE_APPROVAL"
    if files_only:
        cfg["tests"] = False
        p["terminal"]["mode"] = "DENY"
    cfg["files_only"] = files_only
    policy = Policy(p)
    # Include the additional checks in the signed configuration and policy binding.
    import hashlib
    from policy import canonical

    policy.config["operator"] = cfg
    policy.digest = hashlib.sha256(canonical(policy.config)).hexdigest()
    return policy


class PublicBroker(Broker):
    """Same decision path for the live MCP and the offline rule preview."""

    def tools(self):
        cfg = self.policy["operator"]
        if cfg["profile"] == "readonly":
            return ["project_list", "project_read"]
        names = super().tools()
        if self.policy["terminal"]["mode"] == "DENY":
            names.remove("terminal_run")
        if not cfg["tests"]:
            names.remove("tests_run")
        return names

    def protected(self, path, patterns):
        parts = split(path)
        return any(self.policy.matches("/".join(parts[:i]), patterns) for i in range(1, len(parts) + 1))

    def evaluate(self, tool, args):
        if tool not in self.tools() or not isinstance(args, dict):
            return "DENY", "disabled tool or invalid arguments"
        if tool == "terminal_run" and args.get("paths"):
            return "DENY", "external directories disabled"
        if tool.startswith("project_") and isinstance(args.get("path"), str):
            path = args["path"]
            try:
                if self.protected(path, self.policy["deny"]):
                    return "DENY", "protected by policy (deny)"
                if tool not in ("project_list", "project_read") and self.protected(
                    path, self.policy["operator"]["read_only"]
                ):
                    return "DENY", "read_only"
            except ValueError as exc:
                return "DENY", str(exc)
        decision, reason = super().evaluate(tool, args)
        if (
            decision == "ALLOW"
            and tool == "project_delete"
            and self.policy.matches(args["path"], self.policy["approval_write"])
        ):
            return "REQUIRE_APPROVAL", "protected path (approval_write)"
        return decision, reason

    def _change_decision(self, change, tree_mode):
        decision, reason = super()._change_decision(change, tree_mode)
        if decision == "DENY":
            return decision, reason
        if tree_mode != "project" or self.protected(change["path"], self.policy["operator"]["read_only"]):
            return "DENY", "read_only or external"
        if self.policy.matches(change["path"], self.policy["approval_write"]):
            return "REQUIRE_APPROVAL", "protected path (approval_write)"
        return decision, reason
