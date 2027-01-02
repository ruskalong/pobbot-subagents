---
name: bundle-size-audit
description: "Zero-dependency stdlib --json CLI for bundle size audits, Cargo bans, size ratchets, and static iOS memory-hazard linting."
---

# bundle-size-audit

Deterministic Python 3.10+ stdlib-only CLI (`scripts/bundle_size_audit.py`) for auditing mobile, desktop, web, and static-library bundle footprints, forbidding heavy Cargo crates, enforcing size-regression ratchets, and linting production Swift sources for static iOS memory hazards.

## CLI Invocation

```bash
# 1. Inspect .ipa/.apk/.aab archives, .app/dist directories, or .a static libraries
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/bundle-size-audit/scripts/bundle_size_audit.py" \
  inspect --path <bundle_or_dir_or_ipa_or_apk> [--top 15] --json

# 2. Audit Cargo dependency graph for forbidden heavy crates
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/bundle-size-audit/scripts/bundle_size_audit.py" \
  cargo-deps --manifest <Cargo.toml> --package <pkg> [--target <triple>] \
  [--forbid reqwest,rustls,ring,toml_edit,regex-automata,tokio,icu_properties] --json

# 3. Compare current inspect JSON against a saved baseline JSON
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/bundle-size-audit/scripts/bundle_size_audit.py" \
  ratchet --baseline <baseline.json> --current <current.json> \
  [--max-delta-mb 1.0] [--max-delta-pct 5.0] --json

# 4. Scan production Swift sources for static iOS memory hazards
python3 "${POBBOT_ATOMS_DIR:-.}/core/skills/bundle-size-audit/scripts/bundle_size_audit.py" \
  ios-mem-lint --root <swift-repo-dir> [--max-image-cache-mb 40] --json
```

## Categories & Metrics

- Categories: `binaries`, `fonts`, `assets`, `extensions_watch`, `symbols`, `other`.
- Archive mode (`.ipa`, `.apk`, `.aab`): reads zip metadata in-memory without extraction; separates `symbols_overhead_bytes` (`Symbols/`, `BCSymbolMaps/`, `.dSYM`) from `payload_bytes`.
- Directory mode (`.app`, web `dist/`): streams gzip byte sizes for `.js`, `.mjs`, `.cjs`, and `.css` assets.
- Static lib mode (`.a`): parses `ar -tv` object sizes when `ar` is available, gracefully degrading to file size otherwise.

## `ios-mem-lint` Rules

Skips `.build`, `DerivedData`, `.derivedData`, `Tests`, `*Tests`, `node_modules`, `.git`, and `target`, ignores macOS/AppKit-only `#if` blocks, and checks:

- `IMAGE_CACHE_CEILING_EXCEEDED` (**P1**, blocking): sums image `NSCache` `totalCostLimit` bytes across the repo (safe AST arithmetic + constant resolution) and fails if total exceeds `--max-image-cache-mb` (default `40`).
- `MISSING_MEMORY_WARNING_PURGE` (P2): custom image cache classes/actors holding `UIImage`/`NSCache` without observing `didReceiveMemoryWarningNotification`.
- `FULLRES_UIIMAGE_DECODE` (P2): `UIImage(data:` outside `CGImageSourceCreateThumbnailAtIndex` downsampling (excludes icon/symbol helpers and `// ios-mem-lint: allow-uiimage-data`).
- `UNBOUNDED_VSTACK_MESSAGES` (P2): eager `VStack` iterating `ForEach` over `messages` without `maxRenderedTailLimit`, `ChatTailWindowPolicy`, or `.suffix(`/`.prefix(`.
- `ios-eager-vstack-uitextview-burst` (**P1**, blocking): eager `VStack` + `ForEach` mounting `UITextView`/`UIViewRepresentable` rows (suppress with `// ios-mem-lint: allow-eager-uitextview`), or synchronous `layoutIfNeeded()` inside history/prepend functions (suppress with `// ios-mem-lint: allow-sync-layout`).
- `ios-mainactor-sync-io` (**P1**, blocking): synchronous `Data(contentsOf:)` inside `@MainActor` history/message/merge paths not marked `nonisolated` or wrapped in `Task.detached`/`DispatchQueue.global` (suppress with `// ios-mem-lint: allow-sync-io`).
- `ios-spinner-reset-hazard` (**P1**, blocking): SwiftUI `.repeatForever` spinner resetting animation state inside `.onDisappear` without `CABasicAnimation`/`CAAnimation`/`TimelineView` (suppress with `// ios-mem-lint: allow-spinner-reset`).
- `ios-scroll-gesture-hijack` (**P1**, blocking): SwiftUI `DragGesture(minimumDistance: 0)` inside views/files containing `ScrollView`/`List`/`BubbleRow`/`Conversation` that hijacks `UIScrollView.panGestureRecognizer` (suppress with `// ios-mem-lint: allow-scroll-gesture-hijack`).
- `ios-disappear-trim-self-hazard` (**P1**, blocking): `.onDisappear` blocks passing the exiting session ID directly to `trimKeepingOnly(activeSessionId:)` instead of the store's active session or `nil` (suppress with `// ios-mem-lint: allow-disappear-trim-self`).
- `ios-dual-attributed-cache-hazard` (**P1**, blocking): passive cache structs/entries storing both `NSAttributedString` and `AttributedString` simultaneously (suppress with `// ios-mem-lint: allow-dual-attributed-cache`).
- `ios-observable-body-keystroke-leak` (**P1**, blocking): direct reads of high-frequency keystroke properties (`composerState.runs`, `composerState.draftText`, `composerState.savedSelectedRange`) inside `var body`, `isComposerPopoverVisible`, or view-body helpers in `*ConversationDetailView*.swift` or `struct ...DetailView: View` files (suppress with `// ios-mem-lint: allow-observable-body-keystroke-leak`).
- Every finding includes `rule_id`, `file`, `line`, `severity`, and `hint`.

## Safety Boundaries

- Zero external Python dependencies; never invokes `shell=True`; bounded subprocess timeouts.
- Rejects `..` path traversal, null bytes, symlink targets (`os.lstat`), escaping directory symlinks, and zip-slip archive entries.
- Uses `O_NOFOLLOW` when reading web assets, ratchet JSON inputs, and Swift source files; skips symlink entries inside `ios-mem-lint` roots.

## Exit Codes

- `0`: Healthy / within budget / zero forbidden crates / zero P1 blocking memory findings.
- `1`: Fail-closed invalid input, unsafe path, malformed JSON/archive, or runtime error.
- `2`: Size regression beyond thresholds, forbidden Cargo crate detected, or P1 `ios-mem-lint` finding triggered.
