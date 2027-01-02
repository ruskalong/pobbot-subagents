---
name: ui-parity-gate
description: "Zero-dependency stdlib --json CLI enforcing declarative UI parity contracts: forbidden theme hides, required prop propagation, and Web/iOS capability pairs."
---

# ui-parity-gate

Zero-dependency Python 3.10+ stdlib CLI (`scripts/ui_parity_gate.py`) that validates a repository against a declarative JSON parity contract (`parity-contract.json`) to prevent theme-gated hiding regressions, dropped prop/environment propagations, and Web/iOS capability drift.

## CLI Invocation

```bash
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/ui-parity-gate/scripts/ui_parity_gate.py" \
  check --contract <parity-contract.json> --root <repo-root> --json
```

## Contract Schema

```json
{
  "schema_version": 1,
  "forbidden_theme_hides": [
    {
      "id": "qr-button-visible",
      "files": ["web/theme.css", "ios/Toolbar.swift"],
      "selectors": [".share-qr-btn"],
      "symbols": ["ShareQRButton"],
      "hint": "Keep parity controls visible across all themes."
    }
  ],
  "required_prop_propagations": [
    {
      "id": "message-row-props",
      "files": ["ios/Views/MessageRow.swift"],
      "required_symbols": ["usesPrecisionSelection", "@Environment(\\.appTheme)"],
      "match_mode": "all",
      "hint": "Propagate required selection and theme bindings."
    }
  ],
  "cross_platform_pairs": [
    {
      "id": "pin-session-endpoint",
      "web": { "files": ["web/**/*.js"], "symbols": ["/api/sessions/pin", "pinSession"] },
      "ios": { "files": ["ios/**/*.swift"], "symbols": ["/api/sessions/pin", "pinSession"] },
      "hint": "Wire paired capability keys on both Web and iOS."
    }
  ]
}
```

- Symbols may be literal substrings or `re:<pattern>` regular expressions; comments are stripped before evaluation so commented-out code never satisfies a check.
- `match_mode` supports `"all"` (default) or `"any"`.

## JSON Output & Exit Codes

Emits structured JSON: `ok`, `status`, `schema_version`, `command`, `contract`, `root`, `checks_total`, `passed`, `failed`, `violations[]`, `warnings[]`.

- `0`: All contract checks passed (`failed == 0`).
- `1`: Fail-closed invalid arguments, malformed JSON/schema, path traversal (`..`), absolute contract file path, or symlink target (`os.lstat` / `O_NOFOLLOW`).
- `2`: One or more parity violations detected (`failed > 0`).
