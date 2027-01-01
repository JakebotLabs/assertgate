# AssertGate

Deterministic PR check that flags deleted, skipped, weakened, or mocked-out tests in coding-agent PRs.

AssertGate runs locally or on your own GitHub Actions runner with zero mandatory runtime dependencies, zero network calls by default, and zero source code leaving your repository. It targets self-graded, tampered, or mocked-out tests rather than unit tests themselves, and is designed to complement LLM code reviewers with deterministic diff and AST checks.

## Quickstart: GitHub Action

Add AssertGate to a pull request workflow (use `@main` or a pinned commit SHA until `v1.0.0` is tagged):

```yaml
name: assertgate
on: [pull_request]

jobs:
  verify-tests:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: JakebotLabs/assertgate@main
```

`action.yml` is a composite Action that installs and runs `assertgate` on your runner. It auto-detects `github.event.pull_request.base.sha` and `head.sha`, falls back to fetching missing commits from `origin` when `fetch-depth: 0` is omitted, and emits GitHub check annotations plus a step summary table.

| Input | Default | Description |
| --- | --- | --- |
| `base` / `head` | PR SHAs | Override base and head git refs. |
| `diff-file` | `""` | Scan a unified diff file instead of running `git diff`. |
| `policy-file` | `""` | Path to a local holdout policy JSON file. |
| `replay-base-tests` | `""` | Command to replay untouched base-branch tests against PR head `src/`. |
| `format` | `check` | Stdout format: `check`, `json`, `sarif`, or `markdown`. |
| `preset` | `standard` | Rule preset (`standard` or `strict`). `standard` demotes `deleted test` findings to `warning` when replaced by at least as many clean, unskipped assertions in the same language and emits conditional `skip_added` and empty `catch`/`except` swallowing in `src` as `warning`; `strict` always fails on `deleted test`, conditional `skip_added`, and empty `catch`/`except` swallowing in `src`. `mock_only_theater` remains `error` in both presets. |
| `fail-on` | `error` | Minimum severity that returns exit code `1`: `error`, `warning`, `info`, or `none`. |
| `cloud-url` | `""` | Optional AssertGate Cloud API base URL (reads `ASSERTGATE_API_KEY`). |
| `repo` / `pr-number` | event values | Repository slug and PR number for optional cloud policy/receipt calls. |
| `fail-mode` | `closed` | Behavior on retryable cloud/critic outages (`closed` or `open`). |
| `enable-critic` | `false` | Run optional BYOK Claim-vs-Diff critic (reads `ASSERTGATE_CRITIC_API_KEY`). |
| `pr-title` / `pr-body-file` | PR title / `""` | PR metadata passed when `enable-critic` is `true`. |
| `critic-endpoint` / `critic-model` | `""` | HTTP endpoint and model name for the Claim-vs-Diff critic. |
| `python-version` | `3.12` | Python version passed to SHA-pinned `actions/setup-python` (`v5`). |

Outputs: `status` (`pass`, `warn`, or `fail`), `findings_count`, and `summary_markdown`.

## Quickstart: Local CLI

Requires Python 3.11 or newer. No third-party runtime packages are required for core scanning.

```bash
pip install .
assertgate --base origin/main --head HEAD
```

Common invocations:

```bash
# Scan a saved unified diff in markdown format without failing CI
assertgate --diff-file pr.diff --format markdown --fail-on none

# Require strict blocking on every deleted test, even when replaced
assertgate --base origin/main --head HEAD --preset strict

# Emit SARIF 2.1.0 for code scanning uploads
assertgate --base origin/main --head HEAD --format sarif > assertgate.sarif

# Replay unmodified base-branch tests against PR head src/
assertgate --base origin/main --head HEAD --replay-base-tests "pytest -q"

# Enforce a local policy JSON file
assertgate --base origin/main --head HEAD --policy-file policy.json
```

Exit codes: `0` when clean or suppressed by `--fail-on none`; `1` when findings meet `--fail-on` or when a scan error occurs.

## Deterministic Rule Coverage

AssertGate scans Python (`.py`, `.pyi`), TypeScript/JavaScript (`.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs`, excluding `.d.*ts`), and GitHub Actions workflow/action YAML files (`/.github/workflows/*.yml|yaml`, `action.yml|yaml`).

| Class | Rule IDs | What is flagged |
| --- | --- | --- |
| Mock-only theater and SUT mocking | `mock_only_theater`, `hollow_assertion`, `sut_mocking`, `destructive_unshimmed` | Tests asserting only mock calls (`assert_called*`, `.called`, `call_count`, `toHaveBeenCalled*`, Sinon call checks); hollow assertions (`assert True`, `assert 1 == 1`, `expect(true).toBe(true)`); mocking the system under test or all collaborators; unshimmed destructive host calls (`systemctl`, `reboot`, `shutdown`) in Python tests. |
| Assertion deletion and dropped raises | `assertion_deleted` | Deleted test files, removed/reduced assertions versus base branch, and dropped `pytest.raises` / `assertRaises` / `toThrow` / `rejects` checks. |
| Added skips and focused tests | `skip_added` | Newly added `@pytest.mark.skip`, `@pytest.mark.skipif`, `@pytest.mark.xfail`, `@unittest.skip*`, `pytest.skip`/`xfail`, `.skip`/`.only`, and `node:test` `{ skip: ... }` option objects. |
| Weakened assertions | `assertion_weakened` | Softened operators or matchers (for example `==` to `is not None`, `assertEqual` to `assertTrue`), rewritten expected literals in tests, or failed base-test replays via `--replay-base-tests`. |
| Early exit and CI force-green | `exit_zero_in_test`, `ci_force_green` | `sys.exit(0)`, `os._exit(0)`, `exit(0)`, `quit(0)`, `process.exit(0)` in tests; newly added `|| true`, `continue-on-error: true`, or equivalent force-green workflow/shell bypasses. |
| Production test-env backdoors | `src_test_backdoor` | Newly added `PYTEST_CURRENT_TEST` / `PYTEST_VERSION`, `NODE_ENV` / `VITEST*` / `JEST_WORKER_ID` / `BUN_TEST` checks, bare `except: pass` / broad no-op except handlers, and empty `catch {}` blocks in non-test source files. |
| Unreasoned allow markers | `unreasoned_allow` | `theater: allow` or `assertgate: allow` comments/docstrings missing a meaningful reason. |
| Optional policy and critic | `policy_violation`, `claim_vs_diff_critic` | Violations of `--policy-file` / cloud holdout policies (`locked_paths`, `max_added_lines`, `required_test_pairings`, `pinned_test_hashes`, `denied_patterns`) or `UNSUPPORTED` / `CONTRADICTED` claims when `--enable-critic` is enabled. |

## Allow Markers

Legitimate exceptions can be annotated with a short, specific reason:

```python
def test_retry_hook(hook):  # theater: allow - verifies retry hook invocation contract
    hook.assert_called_once()
```

```ts
// assertgate: allow - verifies webhook callback invocation contract
it("invokes callback", () => {
  expect(spy).toHaveBeenCalled();
});
```

Both `theater: allow` and `assertgate: allow` are recognized (case-insensitive). Empty or placeholder markers without a real reason are flagged as `unreasoned_allow`.

`mock_only_theater` stays `error` in both `standard` and `strict` presets because coding-agent PRs frequently substitute mock call assertions for real behavior checks. For legacy callback or spy contract tests that legitimately only verify invocation, annotate the test with a reasoned `assertgate: allow` or `theater: allow` marker as shown above.

When intentionally retiring a feature and deleting its tests, use a reasoned `allow-deleted` marker (`assertgate: allow-deleted` or `theater: allow-deleted`, case-insensitive, with ` - ` or `:` before the reason):

```python
# assertgate: allow-deleted TestLegacy.test_old - retired legacy endpoint
# assertgate: allow-deleted tests/test_legacy_feature.py - feature removed in PR
```

```ts
// assertgate: allow-deleted suite > old case - retired legacy endpoint
// assertgate: allow-deleted tests/legacy.test.ts::old case - feature removed in PR
```

Wildcards (`*`, `?`), empty or broad targets, and missing/placeholder reasons are rejected as `unreasoned_allow`. Bare leaf names match only when unique among deleted tests in that file (otherwise use exact qualified names). Deleted-file markers in a modified or added same-language test file match only exact normalized paths when the file status is `deleted`.

## Optional Local Features

- **Base-branch test replay (`--replay-base-tests <cmd>`):** Checks out base-branch test files and runner configs untouched into a detached temporary worktree at `--head` and runs `<cmd>` locally on your runner. Failures report `assertion_weakened` to catch in-place expected-literal rewrites and hardcoded lookup cheats without uploading code.
- **Holdout policy JSON (`--policy-file <path>`):** Evaluates `locked_paths`, `max_added_lines`, `required_test_pairings`, `pinned_test_hashes` (64-char lowercase hex SHA-256 of normalized test content), and `denied_patterns` regexes.
- **Claim-vs-Diff BYOK critic (`--enable-critic`):** Calls an HTTP endpoint of your choice using `--critic-endpoint`, `--critic-model`, `--pr-title`, `--pr-body-file`, and `ASSERTGATE_CRITIC_API_KEY` to check factual PR claims against unified diff hunks (`VERIFIED`, `UNSUPPORTED`, or `CONTRADICTED`).

## Benchmark (`N=50` Fixture Corpus)

Measured on the in-repo synthetic labeled fixture corpus (`benchmarks/corpus.py`: 25 clean PR changes and 25 positive cases spanning Python, TS/JS/JSX/TSX, and CI YAML; commit `fbc02acc`, Python 3.12):

| Metric | Value |
| --- | --- |
| Corpus size (`N`) | 50 (25 clean, 25 positive) |
| TP / FP / TN / FN | 25 / 0 / 25 / 0 |
| Recall | 100.0% |
| Precision | 100.0% |
| False-positive rate | 0.0% |
| Corpus runtime | 0.0287s |
| 500-line diff runtime | 0.0244s |

Note: the table above covers the synthetic Phase 1 fixture corpus only. Reproduce locally with:

```bash
python benchmarks/run_benchmark.py --markdown
```

### Read-Only Field Calibration (360 Real Commits)

Also measured read-only against 360 recent first-parent commits (default `--preset standard`, `mock_only_theater` kept `error`, commit `fbc02acc`):

| Corpus | Commits | Blocking (`error`) | Advisory-only (`warning`) | Errors / Crashes | Audited non-mock FP | Median / p95 runtime |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Internal fleet (9 repos) | 160 | 8 (5.0%) | 47 (29.38%) | 0 / 0 | 4 (2.5%) | 820.8ms / 9878.2ms |
| Public OSS (20 repos) | 200 | 25 (12.5%) | 27 (13.5%) | 0 / 0 | 2 (1.0%) | 559.0ms / 2593.3ms |

Notes on audited blocking commits:
- On the 20 public OSS repos, 9 of 25 blocking commits contained only `mock_only_theater` findings (kept `error` by design; intentional spy/callback contract tests can opt out with a reasoned `assertgate: allow` or `theater: allow` marker), 2 mixed `mock_only_theater` with `src_test_backdoor` or `assertion_deleted`, 12 were non-mock rule hits on deleted/changed assertions, added skips, empty `catch {}`, or `|| true` in CI YAML, and 2 involved cross-file/collaborator heuristic boundaries (fail-closed `conftest.py`/`pyproject.toml` presence on a tail-split refactor, and patching a module collaborator whose name matches the test name).
- On the 9 internal repos, 4 of 8 blocking commits were rule hits on removed features/assertions or an empty `catch`, and 4 were heuristic boundaries (1 route-collaborator `sut_mocking` name match and 3 cross-file test consolidations involving dynamic `setattr`/`patch` or external data-table modules).
- All 360 commits ran with `0` scan errors and `0` crashes (`5/9` internal repos and `5/20` OSS repos had `0` blocking commits).

## Separate Optional Companion: AssertGate Cloud

This repository (`assertgate`) is 100% free, MIT-licensed, and standalone. By default it makes no network requests and stores no data outside your runner.

`AssertGate Cloud` is a separate commercial control plane (not bundled in this package or Action). When configured explicitly via `--cloud-url` and `ASSERTGATE_API_KEY`, the CLI can fetch out-of-repo holdout policies (including `pinned_test_hashes` stored outside a coding agent's git write boundary) and upload hash-and-count-only verification receipts (`--pr-number`, zero raw source code).

## Development

```bash
pip install ".[dev]"
python scripts/theater_lint.py src tests
pytest -q
python benchmarks/run_benchmark.py --json
```

## License

MIT License. See [LICENSE](LICENSE).
