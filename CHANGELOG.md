# Changelog

All notable changes to `assertgate` are recorded in this file.

## 1.0.0 (2027-01-01)

First stable release of the standalone MIT-licensed AssertGate deterministic PR test-integrity CLI and composite GitHub Action.

### Rule Packs & Presets
- **Python (`.py`, `.pyi`):** AST-based detection for `mock_only_theater`, `hollow_assertion`, `sut_mocking`, `destructive_unshimmed`, `assertion_deleted` (including cross-file moves, splits, consolidations, `pytest.raises` / `assertRaises` equivalence, and nested callbacks/class methods), `skip_added`, `assertion_weakened`, `exit_zero_in_test`, `src_test_backdoor`, and `unreasoned_allow`.
- **TypeScript / JavaScript (`.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs`):** Zero-dependency custom lexer + delimiter-matched structural analyzer covering Vitest, Jest, Playwright, Mocha/Sinon, and `node:test`, including cross-file move/parameterization crediting, `toThrow`/`rejects`/`toMatchObject` consolidation, prototype/global mutation guards, and `src/` test-env backdoors.
- **GitHub Actions YAML (`/.github/workflows/*.yml|yaml`, `action.yml|yaml`):** `ci_force_green` detection for newly added `continue-on-error: true` and shell `|| true` / force-green bypasses with cross-job rename preservation.
- **Presets (`--preset standard|strict`):** `standard` (default) demotes replaced test deletions, reasoned conditional capability/platform skips, and defensive empty `catch`/`except` blocks in `src/` to `warning` while keeping `mock_only_theater` and genuine tampering at `error`; `strict` enforces `error` across all three.

### Empirical Calibration
- Calibrated across `12,000` real merged PRs from `60` Python and TS/JS repositories plus `1,200` real-repo tamper mutations: `0.92% [0.63%..1.22%]` residual audited Bug-FP rate (`standard`), `99.08%` (`1,189/1,200`) mutation recall, `49.3ms` median scan latency, and `0` crashes.

### Runner, CLI & Optional Integrations
- Zero mandatory third-party runtime dependencies (`requires-python >= 3.11`), outputting `check` annotations, `json`, `sarif` (2.1.0), or `markdown`.
- Composite GitHub Action (`action.yml`) with automatic shallow-clone ref recovery, isolated `RUNNER_TEMP` virtualenv execution, and step summary rendering.
- Optional local `--replay-base-tests <cmd>` detached-worktree base-test replay, local `--policy-file <json>` holdout policy enforcement, optional `--enable-critic` BYOK Claim-vs-Diff critic, and optional `--cloud-url` holdout policy fetch + hash-only verification receipt upload.
