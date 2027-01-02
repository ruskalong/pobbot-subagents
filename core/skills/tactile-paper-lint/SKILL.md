---
name: tactile-paper-lint
description: "Zero-dep stdlib --json CLI and ast-grep rules for Web CSS/JS and SwiftUI Tactile Paper discipline, dark-mode contrast, CSP, and sheet theme safety."
---

# tactile-paper-lint

Deterministic Python 3.10+ stdlib-only CLI (`scripts/tactile_paper_lint.py`) paired with reusable [`ast-grep`](https://ast-grep.github.io/) YAML rules enforcing Tactile Paper UI boundaries (*Calm Paper, Machined Controls*), dark-mode contrast discipline, animation-preserving DOM patching, table layout clamps, CSP safety, and SwiftUI modal interface-style propagation.

## CLI Invocation (`--json`)

```bash
# Scan Web CSS/JS/HTML and SwiftUI sources for Tactile Paper regressions
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/tactile-paper-lint/scripts/tactile_paper_lint.py" \
  scan --root <repo-or-src-dir> [--allow-qr-selector .custom-qr] --json
```

### Stdlib CLI Rules (All P1 Blocking)

- `web-dark-hardcoded-white`: flags hardcoded `#fff`, `#ffffff`, `rgb(255,255,255)`, or opaque `rgba(255,255,255,1)` backgrounds inside dark-theme CSS blocks (`@media (prefers-color-scheme: dark)`, `[data-theme="dark"]`, `.dark`, `.theme-dark`). Explicit QR frame selectors (`.pob-qr-frame`, `.qr-frame`, `.qr-code`, `.qr-box`, `[data-qr-frame]`) are allowlisted. Suppress with `/* tactile-paper-lint: allow-dark-white */`.
- `web-innerhtml-animation-wipe`: flags `.innerHTML =` inside session/list/sidebar renderers touching animated badge/spinner/loading containers without in-place DOM patching (detached `document.createElement` construction is allowed). Suppress with `// tactile-paper-lint: allow-innerhtml-wipe`.
- `web-table-nowrap-unclamped`: flags `white-space: nowrap` on `td`/`th` selectors missing `max-width` or `overflow`/`overflow-x` clamps. Suppress with `/* tactile-paper-lint: allow-table-nowrap */`.
- `swift-sheet-missing-interface-style`: flags `.preferredColorScheme(nil)` and `.sheet`/`.fullScreenCover` overlays missing theme or interface-style propagation (`.preferredColorScheme(...)`, `.environment(\.colorScheme, ...)`, `.environment(\.<theme>, ...)`, or `overrideUserInterfaceStyle`). Suppress with `// tactile-paper-lint: allow-sheet-interface-style`.

### JSON Output & Exit Codes

JSON output includes `ok`, `status` (`"pass"` / `"fail"` / `"error"`), `schema_version`, `command`, `root`, `files_scanned`, `symlinks_skipped`, `summary` (`total`, `p1_count`, `p2_count`, `by_rule`), `findings[]` (`rule_id`, `severity`, `blocking`, `file`, `line`, `message`, `hint`), and `warnings[]`.

- `0`: Zero P1 findings.
- `1`: Fail-closed invalid CLI args, unsafe path (`..`, null byte, symlink root), or I/O error.
- `2`: Policy violation (`p1_count > 0`).

## Optional `ast-grep` Rule Pack

```bash
# Read-only AST scan (requires ast-grep 0.51+)
ast-grep scan -c "${POBBOT_ATOMS_DIR:-.}/core/skills/tactile-paper-lint/sgconfig.yml" ./path/to/src
```

- `.swift` — `rules/swift-tactile-paper.yml`
- `.js` / `.html` / `.css` — `rules/web-tactile-paper.yml`

See [README.md](README.md) for `ast-grep` usage notes.
