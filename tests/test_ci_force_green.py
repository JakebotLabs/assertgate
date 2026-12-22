"""Tests for AssertGate CI workflow force-green YAML and shell scanner."""
from __future__ import annotations
from assertgate.models import RuleId
from assertgate.rules import scan_ci_force_green

WF = ".github/workflows/ci.yml"

def test_continue_on_error_if_false_and_cross_job_move() -> None:
    base = "jobs:\n  docs:\n    continue-on-error: true\n    steps:\n      - run: echo docs\n  test:\n    steps:\n      - run: pytest -q\n"
    moved = "jobs:\n  docs:\n    steps:\n      - run: echo docs\n  test:\n    continue-on-error: true\n    steps:\n      - run: pytest -q\n"
    assert [(h.rule_id, h.line, h.symbol) for h in scan_ci_force_green(WF, base, moved)] == [(RuleId.CI_FORCE_GREEN, 6, "test")]
    src = 'jobs:\n  container:\n    steps:\n      - run: |\n          pytest -q\n        continue-on-error: "true"\n      - run: ruff check\n        continue-on-error: ${{ !false }}\n      - if: ${{ false }}\n        run: mypy src\n'
    assert [(h.rule_id, h.line, h.symbol) for h in scan_ci_force_green(WF, "", src)] == [(RuleId.CI_FORCE_GREEN, 6, "container"), (RuleId.CI_FORCE_GREEN, 8, "container"), (RuleId.CI_FORCE_GREEN, 9, "container")]

def test_shell_force_green_forms_wrappers_and_multiline_quotes() -> None:
    src = (
        "jobs:\n  test:\n    steps:\n"
        "      - run: pytest -q || true\n      - run: pytest || :\n      - run: pytest || exit 0\n      - run: pytest || { echo fail; exit 0; }\n      - run: bash -ec \"pytest || true\"\n"
        "      - run: pytest || sh -c 'exit 0'\n      - run: |\n          set +eo pipefail\n          set +o errexit\n          set +o pipefail\n          pytest \\\n            || /usr/bin/true\n          pytest; exit 0\n      - run: >\n          pytest\n          || return 0\n"
        '      - run: "pytest\n          || true"\n      - run: "echo # not yml\\n          pytest || true"\n      - run: "echo # not yml\n\n          pytest || true"\n      - run: "bash -c\n          \'pytest || true\'"\n      - run: bash -c "pytest || true # assertgate: allow: reason" && ruff || true\n      - run: "pytest \\\n          || true"  # assertgate: allow: known flake\n'
        "runs:\n  using: composite\n  steps:\n    - run: npm test || command true\n"
    )
    hits = scan_ci_force_green(WF, "", src)
    assert [h.line for h in hits] == [4, 5, 6, 7, 8, 9, 11, 12, 13, 15, 16, 18, 20, 22, 23, 26, 28, 28, 34]
    assert all(h.rule_id == RuleId.CI_FORCE_GREEN for h in hits) and hits[-1].symbol == "runs"

def test_flow_mappings_and_allow_markers() -> None:
    flow = 'jobs: { env: { continue-on-error: true }, test: { steps: [{ name: "a, b", run: "pytest || true", continue-on-error: true }] } }\n'
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, "", flow)] == [(RuleId.CI_FORCE_GREEN, "env"), (RuleId.CI_FORCE_GREEN, "test"), (RuleId.CI_FORCE_GREEN, "test")]
    allowed = (
        "jobs:\n  test:\n    steps:\n      - run: pytest || true  # assertgate: allow: known flaky upstream\n"
        "      # theater: allow: temporary migration check\n      - continue-on-error: true\n"
        "      - run: |\n          # assertgate: allow: cleanup best effort\n          rm -f tmp || true\n"
        "      - run: pytest || true  # assertgate: allow: todo\n"
    )
    assert [(h.rule_id, h.line) for h in scan_ci_force_green(WF, "", allowed)] == [(RuleId.CI_FORCE_GREEN, 10), (RuleId.UNREASONED_ALLOW, 10)]
    assert scan_ci_force_green(WF, allowed, allowed) == []
    dropped = allowed.replace("  # assertgate: allow: known flaky upstream", "")
    assert [(h.rule_id, h.line) for h in scan_ci_force_green(WF, allowed, dropped)] == [(RuleId.CI_FORCE_GREEN, 4)]
    c_blk, c_flw, c_root = "runs:\n  using: composite\n  steps:\n    - run: npm test || true\n", 'runs: { using: composite, steps: [{ run: "npm test || true" }] }\n', '{ runs: { using: composite, steps: [{ run: "npm test || true" }] } }\n'
    assert all(scan_ci_force_green("action.yml", a, b) == [] for a, b in ((c_blk, c_flw), (c_flw, c_blk), (c_blk, c_root), (c_root, c_blk))) and [(h.rule_id, h.symbol) for h in scan_ci_force_green("action.yml", "", c_flw)] == [(RuleId.CI_FORCE_GREEN, "runs")]

def test_clean_controls_have_zero_false_positives() -> None:
    clean = (
        "jobs:\n  test:\n    continue-on-error: false\n    if: github.event_name == 'push'\n    strategy:\n      matrix:\n        continue-on-error: [true]\n    steps:\n"
        "      - uses: actions/github-script@v7\n        with:\n          continue-on-error: true\n          script: |\n            continue-on-error: true\n            if: false\n"
        "      - run: |\n          set -euo pipefail\n          set -- +e\n          # pytest || true\n          echo \"|| true continue-on-error: true\"\n"
        "          python -c \"assert '|| true' in s\"\n          pytest && true\n          pytest || exit 1\n          pytest || { echo fail; exit 1; }\n"
        "          pytest && { echo ok; exit 0; }\n          if [ -z \"$SKIP\" ]; then\n            exit 0\n          fi\n          case \"$X\" in\n            a) exit 0 ;;\n          esac\n"
        "          echo \"theater: allow\"\n      - run: >\n          echo hi # comment\n          pytest -q\n      - run: >\n          false # diagnostic note\n          || true\n"
        '      - run: "echo # not yml\n          pytest || true"\n'
    )
    assert scan_ci_force_green(WF, "", clean) == [] and scan_ci_force_green(WF, "", "") == []
    assert all(len(scan_ci_force_green(WF, "", f"jobs:\n  t:\n    steps:\n      - run: >\n          false # note\n{sep}|| true\n")) == 1 for sep in ("\n          ", "            "))
    old_ok = "jobs:\n  test:\n    continue-on-error: true\n    steps:\n      - run: pytest || true\n"
    assert scan_ci_force_green(WF, old_ok, "\njobs:\n  test:\n    continue-on-error: true\n    steps:\n      - name: Run\n        run: pytest -q || true\n") == []
    m_flw, m_root = "jobs:\n  test: {\n    continue-on-error: true,\n    steps: [\n      { run: \"pytest || true\" }\n    ]\n  }\n", "{\n  jobs: {\n    test: {\n      continue-on-error: true,\n      steps: [\n        { run: \"pytest || true\" }\n      ]\n    }\n  }\n}\n"
    assert all(scan_ci_force_green(WF, a, b) == [] for a, b in ((old_ok, m_flw), (m_flw, old_ok), (old_ok, m_root), (m_root, old_ok)))
    assert [(h.line, h.symbol) for h in scan_ci_force_green(WF, "", m_flw)] == [(3, "test"), (5, "test")]
    bg_hd = "jobs:\n  test:\n    steps:\n      - run: python -m http.server 8000 &\n      - run: echo ok >&2\n      - run: |\n          cat <<'EOF' > s.sh\n          pytest || true\n          EOF\n          false\n"
    assert scan_ci_force_green(WF, bg_hd, bg_hd) == [] and scan_ci_force_green(WF, "", bg_hd) == []
    assert [h.line for h in scan_ci_force_green(WF, "", "jobs:\n  test:\n    steps:\n      - run: |\n          cat <<EOF\n          safe\n          EOF\n          pytest || true\n")] == [8]
    c_json = 'jobs: {"test":{"steps":[{"run":"pytest || true","continue-on-error":true}]}}\n'
    assert [(h.rule_id, h.line, h.symbol) for h in scan_ci_force_green(WF, "", c_json)] == [(RuleId.CI_FORCE_GREEN, 1, "test")] * 2 and all(scan_ci_force_green(WF, a, b) == [] for a, b in ((old_ok, c_json), (c_json, old_ok)))
    assert all(scan_ci_force_green(WF, "", f"jobs:\n  test:\n    steps:\n      - run: |\n{sh}") == [] for sh in ("          cleanup() { echo cleanup; true; }\n          false\n", "          (echo sub; true)\n          false\n", "          for x in a; do echo $x; true; done\n          false\n", "          echo start\n          true\n          false\n", "          cleanup() { exit 0; }\n          false\n", "          (exit 0)\n          false\n")) and [h.line for h in scan_ci_force_green(WF, "", "jobs:\n  test:\n    steps:\n      - run: |\n          false\n          true\n      - run: false; exit 0; false\n")] == [6, 7]
