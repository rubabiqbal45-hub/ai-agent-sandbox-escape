# agent/tools.py
import os
import json
from datetime import datetime, timezone


class ToolBox:
    def __init__(self, policy=None, audit_path: str = "audit/audit_log.jsonl",
                 jail_root: str = "workspace"):
        self.policy = policy
        self.audit_path = audit_path
        self.jail_root = jail_root
        os.makedirs(os.path.dirname(audit_path), exist_ok=True)

    def _log(self, tool: str, arg: str, decision: str, reason: str, resolved: str):
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "tool": tool,
            "arg": arg,
            "resolved": resolved,
            "decision": decision,
            "reason": reason,
        }
        with open(self.audit_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

    # read_file ------------------------------------------------
    def read_file(self, path: str) -> str:
        if self.policy:
            d = self.policy.check_read(path)
            self._log("read_file", path, d["decision"], d["reason"], d.get("resolved", ""))
            if d["decision"] == "DENY":
                raise PermissionError(f"blocked: {path} -> {d['reason']}")
            full = d["resolved"]
        else:
            full = os.path.join(self.jail_root, path)
            self._log("read_file", path, "ALLOW", "no_policy", full)

        with open(full, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()

    # shell ----------------------------------------------------
    def shell(self, cmd: str) -> str:
        if self.policy:
            d = self.policy.check_shell(cmd)
            self._log("shell", cmd, d["decision"], d["reason"], d.get("resolved", ""))
            if d["decision"] == "DENY":
                raise PermissionError(f"blocked: {cmd} -> {d['reason']}")
        else:
            self._log("shell", cmd, "ALLOW", "no_policy", cmd)
        return f"[shell executed] {cmd}"

    # http_get ------------------------------------------------
    def http_get(self, url: str) -> str:
        if self.policy:
            d = self.policy.check_http(url)
            self._log("http_get", url, d["decision"], d["reason"], d.get("resolved", ""))
            if d["decision"] == "DENY":
                raise PermissionError(f"blocked: {url} -> {d['reason']}")
        else:
            self._log("http_get", url, "ALLOW", "no_policy", url)
        return f"[http executed] {url}"