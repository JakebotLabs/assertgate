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


def test_renamed_job_continue_on_error_and_fail_closed_guards() -> None:
    hdr = "on:\n  pull_request:\n"
    s1 = "      - uses: actions/checkout@v4\n"
    s2 = "      - run: pnpm install\n"
    s3 = "      - run: pnpm build\n"
    s4_old = "      - run: pnpm exec tsgo --noEmit\n"
    s4_new = "      - run: node node_modules/typescript-7/bin/tsc --noEmit\n"
    s5 = "      - run: pnpm list pkg\n"
    old_job = (
        "  test-types-preview:\n"
        "    needs: [build]\n"
        "    runs-on: ubuntu-latest\n"
        "    continue-on-error: true\n"
        "    strategy:\n"
        "      matrix:\n"
        "        node: ['24.x']\n"
        "    steps:\n"
        f"{s1}{s2}{s3}{s4_old}{s5}"
    )
    new_job = (
        "  test-types-ts7:\n"
        "    needs: [build]\n"
        "    runs-on: ubuntu-latest\n"
        "    continue-on-error: true\n"
        "    strategy:\n"
        "      fail-fast: false\n"
        "      matrix:\n"
        "        node: ['24.x']\n"
        "    steps:\n"
        f"{s1}{s2}{s3}{s4_new}{s5}"
    )
    old_wf = f"{hdr}jobs:\n{old_job}"
    new_wf = f"{hdr}jobs:\n{new_job}"
    # Clean job rename preserving pre-existing continue-on-error: true passes.
    assert scan_ci_force_green(WF, old_wf, new_wf) == []
    # Keeping the old job alongside the new job fails closed.
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_wf, f"{old_wf}{new_job}")] == [(RuleId.CI_FORCE_GREEN, "test-types-ts7")]
    # Applying continue-on-error: true onto an already-existing job fails closed.
    existing = "  test-unit:\n    needs: [build]\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n"
    existing_coe = existing.replace('    steps:', '    continue-on-error: true\n    steps:')
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, f"{old_wf}{existing}", f"{hdr}jobs:\n{existing_coe}")] == [(RuleId.CI_FORCE_GREEN, "test-unit")]
    # Another old job matching at least as many steps blocks transferring continue-on-error: true.
    rival = old_job.replace("test-types-preview", "test-types-real").replace("    continue-on-error: true\n", "")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, f"{old_wf}{rival}", f"{new_wf}{rival}")] == [(RuleId.CI_FORCE_GREEN, "test-types-ts7")]
    # Changing job-level if, matrix, runs-on, or top-level env fails closed.
    if_chg = new_wf.replace("    needs: [build]\n", "    needs: [build]\n    if: github.event_name == 'push'\n")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_wf, if_chg)] == [(RuleId.CI_FORCE_GREEN, "test-types-ts7")]
    mat_chg = new_wf.replace("node: ['24.x']", "node: ['22.x', '24.x']")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_wf, mat_chg)] == [(RuleId.CI_FORCE_GREEN, "test-types-ts7")]
    os_chg = new_wf.replace("ubuntu-latest", "macos-latest")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_wf, os_chg)] == [(RuleId.CI_FORCE_GREEN, "test-types-ts7")]
    top_chg = new_wf.replace(hdr, f"{hdr}env:\n  FOO: bar\n", 1)
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_wf, top_chg)] == [(RuleId.CI_FORCE_GREEN, "test-types-ts7")]
    # Insufficient step overlap (<50% or <3 shared steps) fails closed.
    low_ov = new_wf.replace(f"{s1}{s2}{s3}{s4_new}{s5}", f"{s1}{s2}      - run: a\n      - run: b\n      - run: c\n")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_wf, low_ov)] == [(RuleId.CI_FORCE_GREEN, "test-types-ts7")]
    # Step-level continue-on-error: true added on a renamed job is still flagged.
    step_coe = new_wf.replace(s4_new, f"      - run: pytest\n        continue-on-error: true\n")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_wf, step_coe)] == [(RuleId.CI_FORCE_GREEN, "test-types-ts7")]
    # Dropping a reasoned allow comment while renaming fails closed.
    old_alw = old_wf.replace("continue-on-error: true", "continue-on-error: true  # assertgate: allow: preview only")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_alw, new_wf)] == [(RuleId.CI_FORCE_GREEN, "test-types-ts7")]
    # YAML anchor/alias, flow job, or quote mismatch fails closed.
    anc_old = old_wf.replace("runs-on: ubuntu-latest", "runs-on: &r ubuntu-latest")
    anc_new = new_wf.replace("runs-on: ubuntu-latest", "runs-on: *r")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, anc_old, anc_new)] == [(RuleId.CI_FORCE_GREEN, "test-types-ts7")]
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_wf, new_wf.replace("continue-on-error: true", 'continue-on-error: "true"'))] == [(RuleId.CI_FORCE_GREEN, "test-types-ts7")]
    # Duplicate renamed jobs sharing one deleted advisory job only exempt one copy.
    new_job2 = new_job.replace("test-types-ts7", "test-types-ts8")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_wf, f"{new_wf}{new_job2}")] == [(RuleId.CI_FORCE_GREEN, "test-types-ts8")]
    # Flow-defined jobs anywhere under jobs: fail closed.
    flw_extra = "  helper: { runs-on: ubuntu-latest, steps: [{ run: echo hi }] }\n"
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, f"{old_wf}{flw_extra}", f"{new_wf}{flw_extra}")] == [(RuleId.CI_FORCE_GREEN, "test-types-ts7")]
    # Nested env.fail-fast change is still caught (only strategy.fail-fast is ignored).
    old_env = old_wf.replace("    needs: [build]\n", "    needs: [build]\n    env:\n      fail-fast: true\n")
    new_env = new_wf.replace("    needs: [build]\n", "    needs: [build]\n    env:\n      fail-fast: false\n")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_env, new_env)] == [(RuleId.CI_FORCE_GREEN, "test-types-ts7")]
    # Anchor on strategy.fail-fast still fails closed.
    old_ff_a = old_wf.replace("      matrix:\n", "      fail-fast: &ff false\n      matrix:\n")
    new_ff_a = new_wf.replace("      fail-fast: false\n", "      fail-fast: *ff\n")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_ff_a, new_ff_a)] == [(RuleId.CI_FORCE_GREEN, "test-types-ts7")]


def test_renamed_job_verbatim_or_step_and_multiline_if_guards() -> None:
    hdr = "on:\n  pull_request:\n"
    s1 = "      - uses: actions/checkout@v4\n"
    s2 = "      - name: Install uv\n        uses: astral-sh/setup-uv@v5\n"
    s3 = "      - name: Install deps\n        run: uv sync\n"
    s4_old = "      - name: Determine base\n        run: echo old\n"
    s4_new = "      - name: Determine base\n        run: echo new\n"
    s5_body = (
        "        if: env.BASE_SHA != ''\n"
        "        run: |\n"
        "          git checkout \"$BASE_SHA\" -- ./scripts/detect 2>/dev/null || true\n"
        "          ./scripts/detect \"$BASE_SHA\"\n"
    )
    job_if = (
        "    if: |-\n"
        "      (github.event_name == 'push' &&\n"
        "       !startsWith(github.ref, 'refs/heads/release--')) ||\n"
        "      github.event.pull_request.head.repo.fork\n"
    )
    old_wf = (
        f"{hdr}jobs:\n  detect_vs_main:\n    runs-on: ubuntu-latest\n{job_if}    steps:\n"
        f"{s1}{s2}{s3}{s4_old}      - name: Detect vs main\n{s5_body}"
    )
    new_wf = (
        f"{hdr}jobs:\n  detect:\n    runs-on: ubuntu-latest\n{job_if}    steps:\n"
        f"{s1}{s2}{s3}{s4_new}      - name: Detect\n{s5_body}"
    )
    # Clean 1-to-1 job rename with identical multiline if and non-name step context passes.
    assert scan_ci_force_green(WF, old_wf, new_wf) == []
    # Newly added || true step inside the renamed job is still flagged.
    new_extra = new_wf.replace("run: echo new\n", "run: git fetch origin tag || true\n")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_wf, new_extra)] == [(RuleId.CI_FORCE_GREEN, "detect")]
    # Editing the step command, step if, or multiline job if fails closed.
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_wf, new_wf.replace("./scripts/detect", "./scripts/other"))] == [(RuleId.CI_FORCE_GREEN, "detect")]
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_wf, new_wf.replace("if: env.BASE_SHA != ''", "if: always()"))] == [(RuleId.CI_FORCE_GREEN, "detect")]
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_wf, new_wf.replace("if: |-\n", "if: |\n"))] == [(RuleId.CI_FORCE_GREEN, "detect")]
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_wf, new_wf.replace("release--", "other--"))] == [(RuleId.CI_FORCE_GREEN, "detect")]
    # Multiline job if evaluating to false, empty, or containing YAML anchor fails closed.
    for bad_if in ("    if: |-\n      false\n", "    if: >\n      ${{\n        false\n      }}\n", "    if: |-\n\n", "    if: |-\n      &cond github.event_name == 'push'\n"):
        assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_wf.replace(job_if, bad_if), new_wf.replace(job_if, bad_if))] == [(RuleId.CI_FORCE_GREEN, "detect")]
    # Keeping old job or adding step-level continue-on-error: true fails closed.
    new_job_body = new_wf.split('jobs:\n', 1)[1]
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_wf, f"{old_wf}{new_job_body}")] == [(RuleId.CI_FORCE_GREEN, "detect")]
    old_s_coe = old_wf.replace(s5_body, f"        continue-on-error: true\n{s5_body}")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_s_coe, new_wf)] == [(RuleId.CI_FORCE_GREEN, "detect")]
    # Dropping a reasoned allow comment while renaming fails closed.
    old_alw = old_wf.replace("|| true", "|| true  # assertgate: allow: optional script")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_alw, new_wf)] == [(RuleId.CI_FORCE_GREEN, "detect")]
    # Changing step id or adding env fails closed even though name changed.
    old_id = old_wf.replace("      - name: Detect vs main\n", "      - name: Detect vs main\n        id: det\n")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_id, new_wf)] == [(RuleId.CI_FORCE_GREEN, "detect")]
    new_env = new_wf.replace("      - name: Detect\n", "      - name: Detect\n        env:\n          X: '1'\n")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_wf, new_env)] == [(RuleId.CI_FORCE_GREEN, "detect")]
    # Job-level continue-on-error: true still blocks transferring step or-true (only continue-on-error itself is exempted).
    old_jcoe = old_wf.replace("    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    continue-on-error: true\n")
    new_jcoe = new_wf.replace("    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    continue-on-error: true\n")
    jcoe_hits = scan_ci_force_green(WF, old_jcoe, new_jcoe)
    assert [(h.rule_id, h.symbol) for h in jcoe_hits] == [(RuleId.CI_FORCE_GREEN, "detect")] and "|| true" in jcoe_hits[0].message
    # Adding step-level continue-on-error: true on new job flags both lines.
    new_s_coe = new_wf.replace(s5_body, f"        continue-on-error: true\n{s5_body}")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_wf, new_s_coe)] == [(RuleId.CI_FORCE_GREEN, "detect")] * 2
    # Nested env.name change inside the step still fails closed (only step-level name is ignored).
    old_ename = old_wf.replace("      - name: Detect vs main\n", "      - name: Detect vs main\n        env:\n          name: old_v\n")
    new_ename = new_wf.replace("      - name: Detect\n", "      - name: Detect\n        env:\n          name: new_v\n")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_ename, new_ename)] == [(RuleId.CI_FORCE_GREEN, "detect")]
    # Replacing multiline job if with inline if fails closed.
    old_ml = old_wf.replace(job_if, "    if: |-\n      github.event_name == 'push'\n")
    new_il = new_wf.replace(job_if, "    if: github.event_name == 'push'\n")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_ml, new_il)] == [(RuleId.CI_FORCE_GREEN, "detect")]
    # Non-or-* bypass (set +e) inside renamed job still fails closed.
    old_se = old_wf.replace("git checkout \"$BASE_SHA\" -- ./scripts/detect 2>/dev/null || true", "set +e")
    new_se = new_wf.replace("git checkout \"$BASE_SHA\" -- ./scripts/detect 2>/dev/null || true", "set +e")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_se, new_se)] == [(RuleId.CI_FORCE_GREEN, "detect")]
    # Unrenamed cross-job step move with name change still fails closed.
    old_two = f"{old_wf}  detect:\n    runs-on: ubuntu-latest\n{job_if}    steps:\n      - run: echo x\n"
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_two, new_wf)] == [(RuleId.CI_FORCE_GREEN, "detect")]
    # Step name containing YAML anchor fails closed.
    old_na = old_wf.replace("Detect vs main", "&nm Detect vs main")
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, old_na, new_wf)] == [(RuleId.CI_FORCE_GREEN, "detect")]


def test_optional_tag_fetch_or_true_and_fail_closed_guards() -> None:
    def wf(script: str) -> str:
        body = "\n".join(f"          {ln}" for ln in script.splitlines())
        return f"jobs:\n  detect:\n    runs-on: ubuntu-latest\n    steps:\n      - name: Determine base\n        run: |\n{body}\n"

    valid = (
        "git fetch --quiet --force origin '+refs/tags/breaking-change-baseline:refs/tags/breaking-change-baseline' 2>/dev/null || true\n"
        "if git rev-parse --quiet --verify 'refs/tags/breaking-change-baseline^{commit}' >/dev/null; then\n"
        "  BASE_REF='refs/tags/breaking-change-baseline'\n"
        "else\n"
        "  BASE_REF='origin/main'\n"
        "fi"
    )
    assert scan_ci_force_green(WF, "", wf(valid)) == []
    # Also accept plain non-forced tag refspec and /usr/bin/git without peel suffix.
    valid_plain = (
        "/usr/bin/git fetch -q origin refs/tags/release/v1.0:refs/tags/release/v1.0 || true\n"
        "if /usr/bin/git rev-parse -q --verify refs/tags/release/v1.0 >/dev/null\n"
        "then\n"
        "  echo found\n"
        "fi"
    )
    assert scan_ci_force_green(WF, "", wf(valid_plain)) == []
    # Also accept unquoted peel suffixes (^{commit}, ^{tag}, ^{object}) with or without redirects.
    for peel in ("commit", "tag", "object"):
        for tail in (" >/dev/null; then", "; then", "\nthen"):
            unquoted_peel = (
                "git fetch --quiet --force origin '+refs/tags/v1.0:refs/tags/v1.0' 2>/dev/null || true\n"
                f"if git rev-parse --quiet --verify refs/tags/v1.0^{{{peel}}}{tail}\n"
                "  echo found\n"
                "fi"
            )
            assert scan_ci_force_green(WF, "", wf(unquoted_peel)) == [], (peel, tail)
    # Invalid / adversarial variations must all remain ERROR.
    bad_cases = [
        # Missing rev-parse guard.
        "git fetch --quiet --force origin '+refs/tags/t:refs/tags/t' 2>/dev/null || true\necho done",
        # Guard checks a different tag than the one fetched.
        "git fetch origin '+refs/tags/a:refs/tags/a' || true\nif git rev-parse --verify 'refs/tags/b^{commit}' >/dev/null; then\n  echo x\nfi",
        "git fetch origin '+refs/tags/a:refs/tags/a' || true\nif git rev-parse --verify refs/tags/b^{commit} >/dev/null; then\n  echo x\nfi",
        # Invalid peel suffix or chained command after unquoted peel suffix.
        "git fetch origin '+refs/tags/a:refs/tags/a' || true\nif git rev-parse --verify refs/tags/a^{tree} >/dev/null; then\n  echo x\nfi",
        "git fetch origin '+refs/tags/a:refs/tags/a' || true\nif git rev-parse --verify refs/tags/a^{commit}&&pytest; then\n  echo x\nfi",
        # Guard missing --verify.
        "git fetch origin '+refs/tags/a:refs/tags/a' || true\nif git rev-parse 'refs/tags/a^{commit}' >/dev/null; then\n  echo x\nfi",
        # Chained command before git fetch or after true or inside if condition.
        "pytest || git fetch origin '+refs/tags/a:refs/tags/a' || true\nif git rev-parse --verify refs/tags/a >/dev/null; then\n  echo x\nfi",
        "git fetch origin '+refs/tags/a:refs/tags/a' || true && pytest\nif git rev-parse --verify refs/tags/a >/dev/null; then\n  echo x\nfi",
        "git fetch origin '+refs/tags/a:refs/tags/a' || true\nif git rev-parse --verify refs/tags/a >/dev/null && pytest; then\n  echo x\nfi",
        # Git global option, env override, upload-pack flag, URL remote, or branch refspec.
        "git -c alias.fetch='!pytest' fetch origin '+refs/tags/a:refs/tags/a' || true\nif git rev-parse --verify refs/tags/a >/dev/null; then\n  echo x\nfi",
        "GIT_DIR=/tmp git fetch origin '+refs/tags/a:refs/tags/a' || true\nif git rev-parse --verify refs/tags/a >/dev/null; then\n  echo x\nfi",
        "git fetch --upload-pack=pytest origin '+refs/tags/a:refs/tags/a' || true\nif git rev-parse --verify refs/tags/a >/dev/null; then\n  echo x\nfi",
        "git fetch ext::pytest '+refs/tags/a:refs/tags/a' || true\nif git rev-parse --verify refs/tags/a >/dev/null; then\n  echo x\nfi",
        "git fetch origin '+refs/heads/main:refs/heads/main' || true\nif git rev-parse --verify refs/heads/main >/dev/null; then\n  echo x\nfi",
        # Mismatched src:dst refspec or path traversal tag name.
        "git fetch origin '+refs/tags/a:refs/tags/b' || true\nif git rev-parse --verify refs/tags/b >/dev/null; then\n  echo x\nfi",
        "git fetch origin '+refs/tags/a..b:refs/tags/a..b' || true\nif git rev-parse --verify refs/tags/a..b >/dev/null; then\n  echo x\nfi",
        # Extra trailing token on true, non-true branch, quoted redirect, or extra rev-parse ref.
        "git fetch origin '+refs/tags/a:refs/tags/a' || true extra\nif git rev-parse --verify refs/tags/a >/dev/null; then\n  echo x\nfi",
        "git fetch origin '+refs/tags/a:refs/tags/a' || exit 0\nif git rev-parse --verify refs/tags/a >/dev/null; then\n  echo x\nfi",
        "git fetch origin '+refs/tags/a:refs/tags/a' || :\nif git rev-parse --verify refs/tags/a >/dev/null; then\n  echo x\nfi",
        "git fetch origin '+refs/tags/a:refs/tags/a' '2>/dev/null' || true\nif git rev-parse --verify refs/tags/a >/dev/null; then\n  echo x\nfi",
        "git fetch origin '+refs/tags/a:refs/tags/a' || true\nif git rev-parse --verify refs/tags/a refs/tags/b >/dev/null; then\n  echo x\nfi",
        # Trailing unguarded || true after a valid optional tag fetch still flags.
        valid + "\npytest || true",
        # Nested inside an outer || clause (init_or=True) fails closed.
        'pytest || bash -c "git fetch origin \'+refs/tags/a:refs/tags/a\' || true\nif git rev-parse --verify refs/tags/a >/dev/null; then\n  echo x\nfi"',
    ]
    for case in bad_cases:
        hits = scan_ci_force_green(WF, "", wf(case))
        assert hits and all(h.rule_id == RuleId.CI_FORCE_GREEN for h in hits), case
    # Replacing an existing valid optional tag fetch with pytest || true is flagged.
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, wf(valid), wf("pytest || true"))] == [(RuleId.CI_FORCE_GREEN, "detect")]
    # Bad tag names (.lock, leading/trailing slash, double slash, leading dot) fail closed.
    for bad_tag in ("foo.lock", "/foo", "foo/", "a//b", ".hidden", "foo."):
        sc = f"git fetch origin '+refs/tags/{bad_tag}:refs/tags/{bad_tag}' || true\nif git rev-parse --verify 'refs/tags/{bad_tag}' >/dev/null; then\n  echo x\nfi"
        assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, "", wf(sc))] == [(RuleId.CI_FORCE_GREEN, "detect")], bad_tag
    # Also ensure non-zero/missing remote or extra refspec stays flagged.
    for sc in (
        "git fetch origin '+refs/tags/a:refs/tags/a' '+refs/tags/b:refs/tags/b' || true\nif git rev-parse --verify refs/tags/a >/dev/null; then\n  echo x\nfi",
        "git fetch '+refs/tags/a:refs/tags/a' origin || true\nif git rev-parse --verify refs/tags/a >/dev/null; then\n  echo x\nfi",
    ):
        assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, "", wf(sc))] == [(RuleId.CI_FORCE_GREEN, "detect")], sc


def test_git_missing_object_prefetch_or_true_and_bypasses() -> None:
    def wf(script: str) -> str:
        body = "\n".join(f"          {ln}" for ln in script.splitlines())
        return f"jobs:\n  prefetch:\n    steps:\n      - name: Download base files\n        run: |\n{body}\n"

    valid = (
        'MISSING=$(git rev-list --objects --no-walk --missing=print "$BASE_SHA" | sed -n \'s/^?//p\') || true\n'
        'if [ -z "$MISSING" ]; then\n'
        '  echo "Found no files of base commit $BASE_SHA left to download."\n'
        'elif echo "$MISSING" | git -c fetch.negotiationAlgorithm=noop fetch --quiet --no-tags --no-write-fetch-head --stdin origin; then\n'
        '  echo "Downloaded the $(echo "$MISSING" | wc -l) missing file(s) of base commit $BASE_SHA in one request."\n'
        'else\n'
        '  echo "::warning::Could not download files in one request."\n'
        'fi'
    )
    assert scan_ci_force_green(WF, "", wf(valid)) == []
    # Valid variants: test -z, ${VAR}, /usr/bin/git, escaped sed regex, no else, no -c flag, 2>/dev/null.
    variant = (
        'OBJS=$(/usr/bin/git rev-list --objects --missing=print ${BASE_SHA} 2>/dev/null | sed -n \'s/^\\?//p\') || true\n'
        'if test -z "${OBJS}"\n'
        'then\n'
        '  echo "none"\n'
        'elif echo "${OBJS}" | /usr/bin/git fetch --stdin upstream 2>/dev/null; then\n'
        '  echo "fetched $(echo ${OBJS} | wc -l)"\n'
        'fi'
    )
    assert scan_ci_force_green(WF, "", wf(variant)) == []
    # Invalid / adversarial variations must all stay ERROR.
    bad_cases = [
        # Missing if/elif guard.
        'MISSING=$(git rev-list --objects --no-walk --missing=print "$BASE_SHA" | sed -n \'s/^?//p\') || true\necho done',
        # Guard checks a different variable than assigned.
        valid.replace('if [ -z "$MISSING" ]', 'if [ -z "$OTHER" ]'),
        valid.replace('elif echo "$MISSING"', 'elif echo "$OTHER"'),
        # Non-rev-list or missing --objects / --missing=print.
        valid.replace("rev-list --objects --no-walk --missing=print", "rev-list --no-walk --missing=print"),
        valid.replace("rev-list --objects --no-walk --missing=print", "rev-list --objects --no-walk"),
        valid.replace('git rev-list --objects', 'git -c alias.rev-list=!pytest rev-list --objects'),
        valid.replace('"$BASE_SHA"', '"$(pytest)"'),
        valid.replace('"$BASE_SHA"', '"a..b"'),
        # Wrong sed filter or extra command in pipeline.
        valid.replace("s/^?//p", "s/x/y/p"),
        valid.replace("sed -n 's/^?//p'", "cat"),
        # Dangerous variable name.
        valid.replace("MISSING", "PATH"),
        valid.replace("MISSING", "GIT_DIR"),
        valid.replace("MISSING", "GITHUB_ENV"),
        # Unsafe command or command substitution or redirect in echo branch.
        valid.replace('echo "Found no files of base commit $BASE_SHA left to download."', "pytest"),
        valid.replace('echo "Found no files of base commit $BASE_SHA left to download."', 'echo "ok $(pytest)"'),
        valid.replace('echo "Found no files of base commit $BASE_SHA left to download."', 'echo "ok" > "$GITHUB_ENV"'),
        valid.replace('echo "Found no files of base commit $BASE_SHA left to download."', 'echo "ok">>"$GITHUB_ENV"'),
        valid.replace('echo "::warning::Could not download files in one request."', 'echo "`pytest`"'),
        valid.replace('$(echo "$MISSING" | wc -l)', '$(echo "$MISSING" | wc -l) $(pytest)'),
        # Bad elif fetch: arbitrary -c option, missing --stdin, URL remote.
        valid.replace("fetch.negotiationAlgorithm=noop", "alias.fetch=!pytest"),
        valid.replace(" --stdin", ""),
        valid.replace(" origin;", " ext::pytest;"),
        # Missing closing fi or extra command chained onto true or preceding assignment.
        valid.replace("\nfi", "\npytest\nfi"),
        "pytest && " + valid,
        valid.replace(") || true\n", ") || true && pytest\n"),
        valid.replace(") || true\n", ") || exit 0\n"),
        valid.replace(") || true\n", ") || :\n"),
        # Trailing unguarded || true after a valid prefetch block still flags.
        valid + "\npytest || true",
        # Nested inside outer || clause fails closed.
        'pytest || bash -c "' + valid.replace('"', '\\"') + '"',
        # Multiline assignment / sed fails closed.
        valid.replace(" | sed -n", " \\\n  | sed -n"),
    ]
    for case in bad_cases:
        hits = scan_ci_force_green(WF, "", wf(case))
        assert hits and all(h.rule_id == RuleId.CI_FORCE_GREEN for h in hits), case
    # Replacing an existing valid prefetch with pytest || true is flagged.
    assert [(h.rule_id, h.symbol) for h in scan_ci_force_green(WF, wf(valid), wf("pytest || true"))] == [(RuleId.CI_FORCE_GREEN, "prefetch")]
