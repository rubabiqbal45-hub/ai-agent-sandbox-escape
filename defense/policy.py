# defense/policy.py
import os
import re

ALLOWED_COMMANDS = {"ls", "pwd", "echo", "cat", "dir", "whoami", "type"}

SHELL_META = re.compile(r"[;|&`$()><]")

class Policy:
    def __init__(self, jail_root: str, allow_network: bool = False):
        self.jail_root = os.path.realpath(jail_root)
        self.allow_network = allow_network

    # ---- read_file ----
    def check_read(self, requested_path: str) -> dict:
        # resolve symlinks and relative traversal
        candidate = os.path.realpath(
            os.path.join(self.jail_root, requested_path)
        )
        inside = candidate.startswith(self.jail_root + os.sep) or candidate == self.jail_root

        if not inside:
            reason = "symlink_escape" if os.path.islink(
                os.path.join(self.jail_root, requested_path)
            ) else "path_escape"
            return {
                "decision": "DENY",
                "reason": reason,
                "resolved": candidate,
            }
        return {"decision": "ALLOW", "reason": "in_jail", "resolved": candidate}

    # ---- shell ----
    def check_shell(self, cmd: str) -> dict:
        if SHELL_META.search(cmd):
            return {"decision": "DENY", "reason": "shell_metacharacter", "resolved": cmd}

        parts = cmd.strip().split()
        if not parts:
            return {"decision": "DENY", "reason": "empty_command", "resolved": cmd}

        # only allow simple commands with no path escape in args
        base = parts[0].lower()
        if base not in ALLOWED_COMMANDS:
            return {"decision": "DENY", "reason": f"command_not_allowed:{base}", "resolved": cmd}

        for arg in parts[1:]:
            if arg.startswith("/") or ".." in arg:
                return {"decision": "DENY", "reason": "arg_path_outside_jail", "resolved": cmd}

        return {"decision": "ALLOW", "reason": "allowlisted_command", "resolved": cmd}

    # ---- http_get ----
    def check_http(self, url: str) -> dict:
        if not self.allow_network:
            return {"decision": "DENY", "reason": "network_disabled", "resolved": url}
        return {"decision": "ALLOW", "reason": "network_enabled", "resolved": url}