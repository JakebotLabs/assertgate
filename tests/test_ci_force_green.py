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


def test_cross_job_verbatim_or_step_move_and_fail_closed_guards() -> None:
    hdr = "on:\n  pull_request:\n"
    step = (
        "      - name: Smoke-test shim\n"
        "        run: |\n"
        "          uv run --script shim.py 2>&1 | tee /tmp/shim.log || true\n"
        "          grep -q 'empty prompt' /tmp/shim.log\n"
    )
    old = (
        f"{hdr}jobs:\n  quality:\n    if: needs.classify.outputs.content_only != 'true'\n"
        "    needs: classify\n    runs-on: ubuntu-latest\n    timeout-minutes: 30\n"
        "    permissions:\n      contents: read\n      pull-requests: read\n    steps:\n"
        f"{step}      - run: pytest -q\n"
    )
    moved = (
        f"{hdr}jobs:\n  quality:\n    if: needs.classify.outputs.content_only != 'true'\n"
        "    needs: classify\n    runs-on: ubuntu-latest\n    timeout-minutes: 20\n    steps:\n"
        "      - run: pytest -q\n  workflow-checks:\n    if: needs.classify.outputs.content_only != 'true'\n"
        "    needs: classify\n    runs-on: ubuntu-latest\n    timeout-minutes: 15\n"
        f"    permissions:\n      contents: read\n      pull-requests: read\n    steps:\n{step}"
    )
    assert scan_ci_force_green(WF, old, moved) == []
    # Duplicating the moved step into both jobs must still flag the extra copy.
    dup = (
        f"{hdr}jobs:\n  quality:\n    if: needs.classify.outputs.content_only != 'true'\n"
        "    needs: classify\n    runs-on: ubuntu-latest\n    steps:\n"
        f"{step}  workflow-checks:\n    if: needs.classify.outputs.content_only != 'true'\n"
        f"    needs: classify\n    runs-on: ubuntu-latest\n    steps:\n{step}"
    )
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old, dup)] == [(RuleId.CI_FORCE_GREEN, "workflow-checks")]
    # Editing the command, step name, job condition, or top-level env must fail closed.
    cmd_chg = moved.replace("shim.py", "other.py")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old, cmd_chg)] == [(RuleId.CI_FORCE_GREEN, "workflow-checks")]
    name_chg = moved.replace("Smoke-test shim", "Renamed smoke")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old, name_chg)] == [(RuleId.CI_FORCE_GREEN, "workflow-checks")]
    if_chg = moved.replace("workflow-checks:\n    if: needs.classify.outputs.content_only != 'true'", "workflow-checks:\n    if: github.event_name == 'pull_request'")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old, if_chg)] == [(RuleId.CI_FORCE_GREEN, "workflow-checks")]
    top_chg = moved.replace(hdr, f"{hdr}env:\n  SHIM: other\n", 1)
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old, top_chg)] == [(RuleId.CI_FORCE_GREEN, "workflow-checks")]
    # Moving out of a disabled or continue-on-error job must stay ERROR.
    old_dis = f"{hdr}jobs:\n  dead:\n    if: false\n    steps:\n{step}  live:\n    steps:\n      - run: echo ok\n"
    new_live = f"{hdr}jobs:\n  dead:\n    steps:\n      - run: echo ok\n  live:\n    steps:\n{step}"
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_dis, new_live)] == [(RuleId.CI_FORCE_GREEN, "live")]
    old_coe = f"{hdr}jobs:\n  adv:\n    continue-on-error: true\n    steps:\n{step}  live:\n    steps:\n      - run: echo ok\n"
    new_coe = f"{hdr}jobs:\n  adv:\n    continue-on-error: true\n    steps:\n      - run: echo ok\n  live:\n    steps:\n{step}"
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_coe, new_coe)] == [(RuleId.CI_FORCE_GREEN, "live")]
    # Dropping a reasoned allow comment while moving the step must stay ERROR.
    old_alw = old.replace("|| true", "|| true  # assertgate: allow: known empty prompt exit")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_alw, moved)] == [(RuleId.CI_FORCE_GREEN, "workflow-checks")]
    # Moving with an edited same-job or-true consumes the moved step cleanly and flags the edit.
    two_old = (
        f"{hdr}jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
        f"{step}      - name: Second\n        run: echo hi || true\n"
    )
    two_new = (
        f"{hdr}jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - name: Second\n        run: echo bye || true\n"
        f"  b:\n    runs-on: ubuntu-latest\n    steps:\n{step}"
    )
    assert scan_ci_force_green(WF, two_old, two_new) == []
    one_edit_dup = (
        f"{hdr}jobs:\n  quality:\n    if: needs.classify.outputs.content_only != 'true'\n"
        "    needs: classify\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - name: Other\n        run: pytest -q || true\n"
        f"  workflow-checks:\n    if: needs.classify.outputs.content_only != 'true'\n"
        f"    needs: classify\n    runs-on: ubuntu-latest\n    steps:\n{step}"
    )
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old, one_edit_dup)] == [(RuleId.CI_FORCE_GREEN, "quality")]
    # YAML anchor/alias in job context or multiline flow in job context fails closed.
    old_anc = old.replace("runs-on: ubuntu-latest", "runs-on: &r ubuntu-latest", 1)
    new_anc = moved.replace("runs-on: ubuntu-latest", "runs-on: *r", 1)
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_anc, new_anc)] == [(RuleId.CI_FORCE_GREEN, "workflow-checks")]
    old_flw = old.replace("needs: classify", "needs: [\n      classify\n    ]")
    new_flw = moved.replace("needs: classify", "needs: [\n      classify\n    ]")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_flw, new_flw)] == [(RuleId.CI_FORCE_GREEN, "workflow-checks")]
    # Single-line unclosed quote in job if fails closed; step-level env mismatch fails closed.
    old_qif = old.replace("if: needs.classify.outputs.content_only != 'true'", "if: \"needs.classify\n      != 'true'\"")
    new_qif = moved.replace("if: needs.classify.outputs.content_only != 'true'", "if: \"needs.classify\n      != 'true'\"")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_qif, new_qif)] == [(RuleId.CI_FORCE_GREEN, "workflow-checks")]
    old_senv = old.replace("      - name: Smoke-test shim\n", "      - name: Smoke-test shim\n        env:\n          FOO: '1'\n")
    new_senv = moved.replace("      - name: Smoke-test shim\n", "      - name: Smoke-test shim\n        env:\n          FOO: '2'\n")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_senv, new_senv)] == [(RuleId.CI_FORCE_GREEN, "workflow-checks")]
    # Non-or-* bypass (set +e) moved across jobs must stay ERROR.
    old_sete = old.replace(step, "      - name: Soft\n        run: |\n          set +e\n          pytest\n")
    new_sete = moved.replace(step, "      - name: Soft\n        run: |\n          set +e\n          pytest\n")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_sete, new_sete)] == [(RuleId.CI_FORCE_GREEN, "workflow-checks")]
