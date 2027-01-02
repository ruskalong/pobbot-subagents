---
name: colab-gpu-ops
description: "Colab GPU FinOps & artifact CLI (--json): zero-traffic network gate, notebook check, auto-unassign, safe tar/SHA-256 verify, and session ledger."
---

# colab-gpu-ops

Zero-dependency Python 3 stdlib CLI (`scripts/colab_gpu_ops.py`) enforcing pre-flight network gating, notebook hygiene, automatic GPU runtime release, safe artifact verification, and fail-closed FinOps session accounting. All paths are supplied via CLI flags with `os.lstat` symlink and `..` traversal guards.

## Full Lifecycle SOP

1. **`check-network`**: Run the zero-traffic local OS probe before any upload or download over 50 MB. If exit code is `2` (`requires_user_approval: true` on metered/hotspot link), **stop and obtain explicit approval** before moving data.
2. **`validate-nb`**: Parse the target `.ipynb`, `ast.parse` Python cells (skipping IPython `%`/`!` magic lines cleanly), and scan for hardcoded home paths, non-example emails, secrets/tokens, private LAN IPs, and whether `runtime.unassign()` is guarded. Never prints raw leaked values.
3. **`inject-unassign`**: Idempotently append a guarded final cell (`AUTO_UNASSIGN=1`, `try/except ImportError`) that releases the Colab GPU runtime immediately after outputs are persisted. Uses atomic `.part` + `os.replace` writes and leaves notebooks untouched when already guarded.
4. **Background Upload & Colab GPU Execution (`cua-driver`)**: Upload the validated notebook and execute on the approved GPU tier in the background without stealing focus. **Hard Stop**: on ANY password prompt, 2FA/re-auth challenge, or CAPTCHA, stop immediately, capture a screenshot, and escalate to the operator. Never attempt to bypass or solve auth/anti-bot gates.
5. **`verify-artifact`**: Stream SHA-256 of downloaded output and inspect archive members read-only (rejecting absolute paths, `..` traversal, symlinks, hardlinks, FIFOs/devices, size/count bombs, and missing expected members).
6. **Mandatory Zero-Session Proof**: Open Colab **Manage Sessions**, confirm **`0 active / 0/hr`** (capture screenshot proof before closing the run).
7. **`log-finops`**: Append the verified run record to the JSONL FinOps ledger. Refuses `status="completed"` unless `--active-sessions-after 0` is explicitly passed (exit `2`).
8. **Handoff to `data-ab`**: Pass the verified artifact path, SHA-256 digest, and FinOps ledger entry to `data-ab` for offline evaluation and regression gating.

## CLI Recipes

Set `GPU_OPS="${POBBOT_ATOMS_DIR:-.}/core/skills/colab-gpu-ops/scripts/colab_gpu_ops.py"`.

```bash
# 1. Zero-traffic hotspot / metered gate (default threshold: 50.0 MB)
python3 "$GPU_OPS" check-network --transfer-mb 120 --threshold-mb 50 --json

# 2. Validate notebook AST, PII/secret hygiene, and unassign guard presence
python3 "$GPU_OPS" validate-nb --notebook <run.ipynb> --require-unassign --json

# 3. Idempotently inject guarded auto-unassign final cell
python3 "$GPU_OPS" inject-unassign --notebook <run.ipynb> --env-var AUTO_UNASSIGN --json

# 4. Verify downloaded artifact SHA-256 and safe tar members (no extraction)
python3 "$GPU_OPS" verify-artifact --path <artifact.tar.gz> --sha256 <64-hex> \
  --expected-member metrics.json --min-bytes 64 --json

# 5. Append fail-closed FinOps ledger entry (requires --active-sessions-after 0 for completed)
python3 "$GPU_OPS" log-finops --ledger <finops.jsonl> --run-id <run_id> \
  --provider colab --gpu L4 --duration-sec 600 --ccu-before 100.0 --ccu-after 98.5 \
  --active-sessions-after 0 --artifact-sha256 <64-hex> --status completed --json
```

## Exit Codes

- `0`: `status: "pass"` (`ok: true`, gate cleared or action succeeded).
- `1`: `status: "error"` (`ok: false`, invalid input, symlink/`..` traversal, or malformed JSON).
- `2`: `status: "fail"` (`ok: false`, policy violation: metered/hotspot > threshold, notebook leak/syntax/guard miss, unsafe/corrupt/mismatched artifact, or non-zero active sessions on completion).
