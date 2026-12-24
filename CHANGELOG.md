# Changelog

All notable changes to `assertgate` are recorded in this file.

## 1.0.0 (unreleased; ready to tag after merge)

First Phase 1 release of the standalone MIT-licensed AssertGate deterministic PR check CLI and composite GitHub Action.

### Added
- Unified diff parser and finding/policy/report models (`diff_parser.py`, `models.py`).
- Python AST checks for mock-only theater, hollow assertions, SUT mocking, unshimmed destructive host calls, assertion deletion/weakening, dropped raises, skips, `exit(0)`, unreasoned allow markers, and `src/` test-env backdoors / silent `except` handlers.
- TypeScript/JavaScript/JSX/TSX lexer and deterministic checks for mock-only theater, hollow assertions, SUT mocking, assertion deletion/weakening, dropped `toThrow`/`rejects`, `.skip`/`.only` and `node:test` `{ skip }`, `process.exit(0)`, unreasoned allow markers, and `src/` test-env backdoors / empty `catch {}` blocks.
- GitHub Actions YAML and shell force-green scanner (`ci_force_green.py`).
- Local holdout policy evaluator with normalized SHA-256 test hash pinning (`policy_rules.py`).
- Optional stdlib AssertGate Cloud policy/receipt HTTP client (`cloud_client.py`), BYOK Claim-vs-Diff critic client (`critic/byok_critic.py`), and detached base-branch test replay (`replay.py`).
- Deterministic CLI (`assertgate`) supporting `check`, `json`, `sarif`, and `markdown` outputs, exit codes `0`/`1`, and `--version`.
- Composite GitHub Action (`action.yml`) with shallow-fetch fallback, safe env-based argument passing, check annotations, and step summary outputs.
- Synthetic `N=50` labeled PR fixture corpus and runner (`benchmarks/corpus.py`, `benchmarks/run_benchmark.py`).
- Dynamic `assertgate/<version>` `User-Agent` header in HTTP clients and SPDX `MIT` package metadata in `pyproject.toml`.

### Notes
- Benchmark results reflect the in-repo synthetic fixture corpus (`N=50`), not an external OSS repository field study.
- Action quickstart continues to reference `@main` until the `v1.0.0` release tag is created after merge.
