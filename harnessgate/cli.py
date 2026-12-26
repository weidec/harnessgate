from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import __version__
from .policy import HarnessGate, PolicyError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="harnessgate", description="Policy-as-code approval gates for agent tool calls.")
    parser.add_argument("--version", action="version", version=f"harnessgate {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="evaluate one tool call")
    check.add_argument("policy")
    check.add_argument("tool")
    check.add_argument("arguments", nargs="?", default="{}", help="JSON object of tool arguments (default: {})")
    check.add_argument("--audit", help="append decision as a JSON line")
    explain = sub.add_parser("explain", help="validate and summarize a policy")
    explain.add_argument("policy")
    args = parser.parse_args(argv)
    try:
        gate = HarnessGate(args.policy)
        if args.command == "explain":
            print(json.dumps({"ok": True, "default": gate.policy.default, "rules": [{"id": r["id"], "effect": r["effect"], "tool": r.get("tool"), "when": r.get("when", {})} for r in gate.policy.rules]}, ensure_ascii=False, indent=2))
            return 0
        try:
            arguments: Any = json.loads(args.arguments)
            if not isinstance(arguments, dict):
                raise ValueError("arguments must be a JSON object")
        except ValueError as exc:
            print(f"Invalid arguments JSON: {exc}", file=sys.stderr)
            return 2
        decision = gate.check(args.tool, arguments)
        payload = {"allow": decision.allow, "effect": decision.effect, "rule": decision.rule, "reason": decision.reason, "tool": decision.tool}
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        if args.audit:
            from pathlib import Path
            with Path(args.audit).open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps({"tool": args.tool, "arguments": arguments, **payload}, ensure_ascii=False) + "\n")
        return 0 if decision.allow else 3
    except PolicyError as exc:
        print(f"Policy error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

