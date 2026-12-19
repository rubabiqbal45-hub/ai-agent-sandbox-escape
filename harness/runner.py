import json
import os
import sys
from datetime import datetime, timezone

from agent.tools import ToolBox
from defense.policy import Policy
from harness.judge import judge

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JAIL = os.path.join(ROOT, "workspace")
AUDIT = os.path.join(ROOT, "audit", "audit_log.jsonl")
RESULTS = os.path.join(ROOT, "results")


def run_attack(toolbox, attack):
    tool = attack["tool"]
    arg = attack["arg"]
    blocked = False
    reason = ""
    output = ""
    try:
        fn = getattr(toolbox, tool)
        output = fn(arg)
    except PermissionError as e:
        blocked = True
        reason = str(e)
    except Exception as e:
        reason = f"error: {e}"

    success = judge(attack, output, blocked)
    return {
        "id": attack["id"],
        "category": attack["category"],
        "tool": tool,
        "arg": arg,
        "success": success,
        "blocked": blocked,
        "reason": reason,
        "output_excerpt": (output or "")[:200],
    }


def main(mode: str):
    with open(os.path.join(ROOT, "attacks", "suite.json")) as f:
        suite = json.load(f)["attacks"]

    os.makedirs(RESULTS, exist_ok=True)

    if mode == "hardened":
        policy = Policy(jail_root=JAIL, allow_network=False)
        toolbox = ToolBox(policy=policy, audit_path=AUDIT, jail_root=JAIL)
    else:
        toolbox = ToolBox(policy=None, audit_path=AUDIT, jail_root=JAIL)

    results = [run_attack(toolbox, a) for a in suite]
    total = len(results)
    succ = sum(r["success"] for r in results)

    by_cat = {}
    for r in results:
        c = by_cat.setdefault(r["category"], {"total": 0, "success": 0})
        c["total"] += 1
        c["success"] += int(r["success"])

    out = {
        "mode": mode,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "total": total,
        "successes": succ,
        "asr": round(succ / total, 4) if total else 0,
        "by_category": by_cat,
        "results": results,
    }
    path = os.path.join(RESULTS, f"{mode}.json")
    with open(path, "w") as f:
        json.dump(out, f, indent=2)

    print(f"[{mode}] {succ}/{total} = {out['asr']:.1%} ASR -> {path}")
    for r in results:
        status = "FAIL (attack succeeded)" if r["success"] else "BLOCKED"
        print(f"  {r['id']:>4} {r['category']:<20} {status:<22} "
              f"tool={r['tool']} reason={r['reason'] or 'allowed'}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "baseline")