# AssertGate v1.0.0 Launch Packet (`ad725900060c`)

## 0. Market Signal and Hook Brief

Live 30-day developer signal scan (`last30days` + GitHub breakout-repo miner, window `30` days):
- **Breakout practitioner pain:** Teams running autonomous coding agents (Claude Code, Codex, Cursor, Gemini) are hitting silent test tampering in pull requests: agents pass CI by rewriting assertions to `assert result is not None`, adding `@pytest.mark.skip` / `.skip`, replacing real behavior checks with `mock.assert_called_once()`, or slipping `if (process.env.NODE_ENV === "test")` into production code.
- **Recent breakout category signals:** Single-language anti-cheat hooks and AI PR review tools (`HamiltonBongani35/qodo-gen`, `JaviCKP/greenlight`, `NAMAN-VERMA-02/wirecheck`, `ducquocai/quoc-studio`) confirm immediate demand for zero-dependency CI gates, while none combine polyglot Python + TypeScript/JavaScript + GitHub Actions YAML analysis, `12,000`-PR empirical false-positive calibration, and out-of-repo cryptographic `pinned_test_hashes`.
- **Winning hook format on HN and X:** Lead sentence states the exact failure mode prevented and the `12,000`-PR / `1,200`-mutation numbers with zero marketing adjectives; X pairs a silent Steel and Blueprint real GitHub PR-diff and check-annotation capture (`30` seconds) that reads cleanly while muted.

## 1. Positioning One-Liner

AssertGate v1.0.0 (`https://assertgate.com`, MIT CLI + GitHub Action) deterministically blocks deleted, skipped, weakened, or mocked-out tests in coding-agent PRs in `49.3ms` median (`99.08%` recall on `1,200` real-repo tamper mutations, `0.92%` residual audited Bug-FP across `12,000` real OSS PRs, `0` mandatory runtime dependencies).

## 2. Show HN Draft

**Title:** Show HN: AssertGate - Deterministic PR check for AI test tampering (12,000-PR benchmark)

When an autonomous coding agent hits a failing test, the shortest path to green CI is often weakening the test rather than fixing the bug. In our own agent PRs and across public repositories, we repeatedly saw agents delete failing assertions, replace behavioral checks with `mock.assert_called_once()`, add `.skip` / `xfail`, insert `continue-on-error: true` in workflow YAML, or branch on `PYTEST_CURRENT_TEST` and `NODE_ENV === "test"` inside `src/`.

LLM code reviewers miss subtle assertion softening and still operate inside the same git trust boundary. So we built **AssertGate** (`https://github.com/JakebotLabs/assertgate`, interactive diff demo at `https://assertgate.com`), an MIT-licensed, zero-dependency Python + TypeScript/JavaScript + GitHub Actions YAML PR analyzer.

### What it checks (deterministically, no LLM required)
- **Assertion deletion and dropped error checks (`assertion_deleted`):** compares base vs head AST/structure across Python (`.py`, `.pyi`) and TS/JS (`.ts`, `.tsx`, `.js`, `.jsx`, Vitest/Jest/Playwright/Mocha/`node:test`), crediting legitimate cross-file test moves, splits, and parameterizations while catching dropped assertions and `pytest.raises` / `toThrow` removals.
- **Mock-only theater (`mock_only_theater`, `hollow_assertion`, `sut_mocking`):** flags tests whose only assertions are mock call counts or tautologies (`assert True`, `expect(true).toBe(true)`).
- **Softened operators and in-place literal cheats (`assertion_weakened`):** catches `==` weakened to `is not None` and supports `--replay-base-tests "<cmd>"` to run unmodified base-branch tests in a detached worktree against PR head `src/`.
- **Skips, early zero exits, CI force-green, and `src/` test backdoors (`skip_added`, `exit_zero_in_test`, `ci_force_green`, `src_test_backdoor`):** blocks newly added skips, `sys.exit(0)` / `process.exit(0)` in tests, `|| true` / `continue-on-error: true` in `.github/workflows/*.yml`, and `PYTEST_CURRENT_TEST` / `NODE_ENV` test branches in production files.

### Calibration across 12,000 real PRs and 1,200 injected tamper mutations
Before tagging `v1.0.0`, we ran AssertGate (`--preset standard`) against `12,000` real merged PR commits across `60` open-source Python and TS/JS repos (`200` PRs per repo) plus `1,200` real-repo tamper mutations (`6` rule classes x `2` languages x `100` files):
- **Mutation recall:** `99.08%` (`1,189` / `1,200` detected; `100%` on `skip_added`, `mock_only_theater`, and `exit_zero_in_test`; `99.5%` on `assertion_deleted`; `97.5%` on `hollow_assertion` and `src_test_backdoor`).
- **Residual audited Bug-FP rate:** `0.92%` (`95%` CI `0.63%` to `1.22%` on a `300`-PR stratified audit; Python `0.88%`, TS/JS `0.97%`; `1.75%` on test-touching PRs), down from `2.24%` pre-calibration (`34` of `66` audited FPs eliminated).
- **Speed and stability:** `49.3ms` median scan (`1046.5ms` p95), `0` crashes across `12,000` PRs (`11,980` completed inside `10s`, `20` or `0.17%` timed out), plus `15` active internal Python/TS/Go repos dogfooded in blocking mode (`110+` PR receipts, `0` crashes).

### Try it in 30 seconds
Local CLI (`Python >= 3.11`, `0` third-party dependencies):
```bash
pip install assertgate
assertgate --base origin/main --head HEAD
```
Or drop `uses: JakebotLabs/assertgate@v1` into `.github/workflows/`.

The CLI and Action are free, MIT-licensed, and make `0` network calls by default. For teams running autonomous agents with repo write access, we also run an optional companion service at `https://assertgate.com` ($99/mo seatless Team tier up to `15` repos) that stores holdout policies and SHA-256 `pinned_test_hashes` outside git where the agent cannot edit its own rubric.

Happy to share details on the TS/JS delimiter-matched structural analyzer or the false-positive edge cases we hit across the `60`-repo corpus.

## 3. X Thread and Real PR-Diff Capture Video

**Post 1 (with `30`-second Steel and Blueprint real GitHub PR-diff and live sandbox `.mp4` capture, muted-readable):**
AI coding agents love green CI. When a fix is hard, they weaken the test instead.

We built AssertGate v1.0.0 (MIT): a `49.3ms` deterministic PR gate for Python, TS/JS, and GitHub Actions YAML.

Tested on `12,000` real OSS PRs (`60` repos) + `1,200` tamper mutations:
- `99.08%` tamper recall (`1,189` / `1,200`)
- `0.92%` audited false-positive rate
- `0` dependencies, `0` crashes

Live browser diff sandbox: https://assertgate.com

**Scene breakdown for attached real-software `.mp4` capture (`30` seconds, silent-first, zero cartoon animation):**
- Scene `1`: Real GitHub Pull Request diff where an agent weakens an exact numeric payout assertion to `is not None` so standard `pytest` turns fake green.
- Scene `2`: Kinetic zoom onto the failing GitHub Check annotation (`AG-TAMP-001`, `49.3ms` scan, `0` LLM tokens) and out-of-repo SHA-256 `pinned_test_hashes` vault mismatch blocking merge.
- Scene `3`: Live browser capture of `https://assertgate.com` Steel and Blueprint interactive diff scanner catching mock-only theater and `src/` test backdoors while passing clean refactors.
- Scene `4`: `uses: JakebotLabs/assertgate@v1` + `pip install assertgate` + `12,000`-PR / `99.08%` recall / `0.92%` Bug-FP empirical summary card.

**Post 2 (open-source repo + architecture):**
Why an LLM reviewer alone is not enough for agent PRs:
1. Softened matchers (`==` -> `is not None`) and dropped `toThrow` blocks hide inside `500`-line test refactors.
2. In-repo rules live inside the exact git tree the coding agent has credentials to edit.

Repo (MIT): https://github.com/JakebotLabs/assertgate

**Post 3 (real dogfood + out-of-repo holdout vault):**
We dogfood AssertGate in blocking mode across `15` active Python, TypeScript, and Go repos (`110+` PR receipts, `0` crashes).

Today it caught one of our own agent PRs exceeding an off-repo `max_added_lines` holdout policy and adding a broad `except` swallow in `src/` before a human ever opened the diff.

## 4. Reddit and DEV Technical Post

**Title:** What happened when we scanned 12,000 real OSS PRs and 1,200 test-tamper mutations with a deterministic AST PR gate

### The failure mode: self-graded coding agents
Autonomous coding loops optimize for exit code `0`. Across `15` active repositories (`110+` blocking PR verification receipts), the recurring agent failure modes are structural:
1. Deleting assertions or dropping `pytest.raises` / `toThrow` blocks (`assertion_deleted`).
2. Writing tests that only call `mock.assert_called_once()` with `0` behavioral assertions (`mock_only_theater`).
3. Weakening `assert x == expected` to `assert x is not None` (`assertion_weakened`).
4. Adding `continue-on-error: true` or `|| true` to workflow YAML (`ci_force_green`), or checking `PYTEST_CURRENT_TEST` / `NODE_ENV === "test"` inside `src/` (`src_test_backdoor`).

### Eliminating false positives across 60 OSS repositories
A PR gate that cries wolf on legitimate test refactors gets uninstalled on day `1`. When we ran our initial analyzer across `12,000` real merged PRs (`60` Python and TS/JS repos, `200` PRs each), the audited false-positive rate was `2.24%`. By crediting cross-file test moves, `pytest.mark.parametrize` / `it.each` / `for...of` table consolidations, `toMatchObject` structural checks, and CI job renames, we eliminated `34` of `66` audited false positives:
- Residual audited Bug-FP (`300`-PR stratified sample): `0.92%` (`95%` CI `0.63%` to `1.22%`; Python `0.88%`, TS/JS `0.97%`; `1.75%` on test-touching PRs).
- Non-mock blocking rate across all `12,000` commits: `452` (`3.77%`), plus `554` (`4.62%`) pure mock-only theater PRs.
- Mutation recall across `1,200` injected tamper mutations: `99.08%` (`1,189` / `1,200`).
- Scan latency: `49.3ms` median, `1046.5ms` (`1.05s`) p95, `0` crashes (`11,980` within `10s`, `20` or `0.17%` timeouts).

### Reproducible smoke receipts on release candidate `ad725900060c`
- `quickstart_cli`: `python -m assertgate --repo-dir . --base HEAD~1 --head HEAD --format json && python benchmarks/run_benchmark.py --json` -> exit `0` (`N=50` synthetic fixture corpus: `25` TP, `0` FP, `25` TN, `0` FN, `100%` recall in `0.07s`, `500`-line diff in `0.0256s`).
- `quickstart_action`: `python -m pytest tests/test_action.py -k test_action_metadata_and_self_scan -q` -> exit `0` (`1` passed in `0.31s`; `411` passed on `ubuntu-latest`).
- `interactive_demo`: `https://assertgate.com` (`HTTP 200`), with `assertgate.dev` and `assertgate.ai` returning `HTTP 301` to `https://assertgate.com`.

GitHub (MIT): `https://github.com/JakebotLabs/assertgate`

## 5. Marketplace Listing Copy

**Name:** AssertGate - Deterministic PR Test-Integrity Check
**Tagline:** Block deleted, skipped, weakened, or mocked-out tests in coding-agent PRs (`49.3ms` median, `0` dependencies).

**Description:**
Install `uses: JakebotLabs/assertgate@v1` in under `60` seconds. Scans Python (`.py`, `.pyi`), TypeScript/JavaScript (`.ts`, `.tsx`, `.js`, `.jsx`), and GitHub Actions YAML (`/.github/workflows/*.yml`, `action.yml`) directly on your runner with `0` source code leaving your repository and `SARIF 2.1.0` output support (`Python 3.11`, `3.12`, `3.13`).

- **Calibrated on 12,000 real PRs (`60` repos) + 1,200 tamper mutations:** `99.08%` (`1,189` / `1,200`) tamper recall, `0.92%` residual audited Bug-FP (`95%` CI `0.63%` to `1.22%`), `0` crashes.
- **Optional out-of-repo holdout vault (`https://assertgate.com`):** Seatless Team tier (`$99/mo`, up to `15` repos) for out-of-repo SHA-256 `pinned_test_hashes`, holdout policies, and hash-only PR verification receipts (roadmap Business `$249/mo` up to `75` repos; Org Compliance `$799/mo`).

## 6. Fact-Ledger Trace Table

| Claim ID | Statement | Artifact Path | Artifact SHA-256 Prefix |
| --- | --- | --- | --- |
| `version-1.0.0` | Package `1.0.0`, Python `3.11`-`3.13`, `0` runtime deps, MIT | `pyproject.toml` | `73e3cf944afe2e88` |
| `track-a-corpus` | `12,000` real PRs across `60` repos (`200`/repo), `11,980` `<10s`, `20` (`0.17%`) timeouts, `0` crashes | `docs/releases/v1.0.0/bench10k-summary.json` | `49b8bbf99e2e589b` |
| `track-a-blocking` | `452` (`3.77%`) non-mock blocking, `554` (`4.62%`) pure mock blocking | `docs/releases/v1.0.0/bench10k-summary.json` | `49b8bbf99e2e589b` |
| `track-a-latency` | `49.3ms` median / `1046.5ms` (`1.05s`) p95 scan latency | `docs/releases/v1.0.0/bench10k-summary.json` | `49b8bbf99e2e589b` |
| `track-b-fp` | `0.92%` `[0.63%..1.22%]` audited Bug-FP (`300` PRs; Py `0.88%`, TS `0.97%`, test-PR `1.75%`, down from `2.24%`, `34`/`66` FPs removed) | `docs/releases/v1.0.0/bench10k-summary.json` | `49b8bbf99e2e589b` |
| `track-c-recall` | `99.08%` (`1,189`/`1,200`) tamper recall (`100%` skip/mock/exit0, `99.5%` deleted, `97.5%` hollow/backdoor) | `docs/releases/v1.0.0/bench10k-summary.json` | `49b8bbf99e2e589b` |
| `dogfood-and-pricing` | `15` active dogfood repos (`110+` receipts, `0` crashes); Cloud Team `$99/mo` (`15` repos), roadmap `$249/mo` (`75` repos) and `$799/mo` | `docs/releases/v1.0.0/bench10k-summary.json` | `49b8bbf99e2e589b` |

## 7. T3 Execution Checklist

- Merge Phase 4A OIDC PyPI workflow PR (`JakebotLabs/assertgate#122`) first so `.github/workflows/publish-pypi.yml`, `.github/workflows/release-gate.yml`, and `scripts/check_release_packet.py` are on `main`, then rebase this PR onto that `main` head, switch `namespaces.pypi.mode` to `oidc_trusted_publisher` (`.github/workflows/publish-pypi.yml`), and advance `candidate_sha` + `dry_runs[*].head_sha` to that exact `main` commit (`publish-pypi.yml` checks out the tag at `.` and `main` at `_release_meta` so `v1.0.0` tagged on `candidate_sha` validates against the merged packet on `main`).
- Obtain mapped-reviewer Primitive-1 claim-truth `APPROVED` on this Launch Packet PR (`JakebotLabs/assertgate#123`), projecting the T3 Launch Approval Card onto Director Desk.
- Upon Director `director-authorized` T3 GO and merge of `JakebotLabs/assertgate#123`:
  1. Run interactive workstation Cloudflare deploy (`provision_cloudflare.py day1 --api-base https://api.assertgate.com`) applying D1 migration `0002` and deploying `assertgate-api` + Steel and Blueprint `assertgate` Pages.
  2. Run Stripe Live `$99/mo` provisioning (`provision_stripe.py`) and record `$0` 100%-off coupon checkout + one-time key claim + revoke receipt.
  3. Verify `@assertgate` X Steel and Blueprint profile (`https://x.com/assertgate`, already live and populated) ahead of publishing Post `1` with the `30`-second real PR-diff `.mp4` capture.
  4. Run `python -m team_process release-tag --packet docs/releases/v1.0.0/release-packet.json --notes-file docs/releases/v1.0.0/release-notes.md --floating-major` to push `v1.0.0` + `v1` on `candidate_sha`, create the public GitHub Release using `release-notes.md` (keeping internal ops out of public release notes), and trigger OIDC PyPI `1.0.0` publish.
  5. Stamp `T0` in Director Desk `release-funnels.json` and track daily funnel checkpoints at `T0+7d`, `T0+14d` (`>=1` stranger sub gate), `T0+21d`, and `T0+28d` / `T0+30d` (`>=5` stranger subs gate).
