# AssertGate v1.0.0

Deterministic PR test-integrity check for Python (`.py`, `.pyi`), TypeScript/JavaScript (`.ts`, `.tsx`, `.js`, `.jsx`), and GitHub Actions YAML (`.github/workflows/*.yml`, `action.yml`). Zero runtime dependencies, MIT license, `SARIF 2.1.0` output.

## Highlights

- **Deterministic tamper and theater detection (`0` LLM tokens required):**
  - `assertion_deleted` and `assertion_weakened`: catches deleted assertions, dropped `pytest.raises` / `toThrow` error checks, and equality checks softened to `is not None`, while crediting legitimate cross-file moves and `parametrize` / `it.each` refactors.
  - `mock_only_theater`, `hollow_assertion`, and `sut_mocking`: blocks test suites whose only assertions are mock call counts or tautologies (`assert True`, `expect(true).toBe(true)`).
  - `skip_added`, `exit_zero_in_test`, `ci_force_green`, and `src_test_backdoor`: blocks newly added skips, early zero exits, `continue-on-error: true` / `|| true` in workflow YAML, and `PYTEST_CURRENT_TEST` / `NODE_ENV === "test"` branches in production `src/`.
- **Empirical `12,000`-PR and `1,200`-mutation benchmark (`--preset standard`):**
  - **Tamper recall:** `99.08%` (`1,189` / `1,200` real-repo injected mutations detected across `6` rule classes x `2` languages x `100` files).
  - **Residual audited Bug-FP rate:** `0.92%` (`95%` CI `0.63%` to `1.22%` on `300`-PR stratified audit across `60` OSS repos; Python `0.88%`, TS/JS `0.97%`).
  - **Latency and stability:** `49.3ms` median (`1046.5ms` p95), `0` crashes across `12,000` real PRs.

## Quickstart

### GitHub Actions
```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
- uses: JakebotLabs/assertgate@v1
```

### Local CLI (`Python >= 3.11`)
```bash
pip install assertgate
assertgate --base origin/main --head HEAD
```

Interactive browser diff sandbox and optional out-of-repo holdout vault (`pinned_test_hashes`): https://assertgate.com
