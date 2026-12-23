"""Tests for AssertGate holdout policy rules and normalized AST test hashing."""
from __future__ import annotations
import hashlib, pytest
from assertgate import CloudPolicyBundle, RuleId, Severity, parse_unified_diff
from assertgate.rules import compute_test_ast_hash, evaluate_holdout_policy, parse_policy_bundle

def test_parse_policy_bundle_validation() -> None:
    h = "a" * 64
    pol = parse_policy_bundle({"locked_paths": ["tests/"], "max_added_lines": 50, "required_test_pairings": {"src/**": "tests/**"}, "pinned_test_hashes": {"./tests/test_a.py": h}, "denied_patterns": [r"eval\("]})
    assert pol.locked_paths == ("tests/",) and pol.max_added_lines == 50 and pol.required_test_pairings == {"src/**": ("tests/**",)} and pol.pinned_test_hashes == {"tests/test_a.py": h}
    for bad in ({"max_added_lines": True}, {"max_added_lines": -1}, {"locked_paths": [""]}, {"locked_paths": ["src/[z-a].py"]}, {"locked_paths": ["a\x00b.py"]}, {"required_test_pairings": {"src/**": []}}, {"required_test_pairings": {"src/[z-a].py": "tests/**"}}, {"required_test_pairings": {"src/**": ["tests/[!z-a].py"]}}, {"pinned_test_hashes": {"tests/a.py": "sha256:" + h}}, {"pinned_test_hashes": {"tests/a.py": h + "\n"}}, {"pinned_test_hashes": {"tests/a.py": h.upper()}}, {"pinned_test_hashes": {"../escape.py": h}}, {"pinned_test_hashes": {"tests/a.py": h, "./tests/a.py": "b" * 64}}, {"denied_patterns": ["[unclosed"]}, {"pinned_test_hashes": {"a\x00b.py": h}}):
        with pytest.raises(ValueError): parse_policy_bundle(bad)

def test_locked_paths_and_globs_renames_and_copies() -> None:
    diff = parse_unified_diff(
        "diff --git a/tests/test_a.py b/tmp/a.py\nrename from tests/test_a.py\nrename to tmp/a.py\n" "diff --git a/src/a.py b/config/a.yaml\ncopy from src/a.py\ncopy to config/a.yaml\n"
        "diff --git a/src/../.github/workflows/ci.yml b/src/../.github/workflows/ci.yml\n--- a/src/../.github/workflows/ci.yml\n+++ b/src/../.github/workflows/ci.yml\n@@ -1 +1 @@\n-a\n+b\n"
        "diff --git a/uv.lock b/uv.lock\n--- a/uv.lock\n+++ b/uv.lock\n@@ -1 +1 @@\n-1\n+2\n" "diff --git a/sub/uv.lock b/sub/uv.lock\n--- a/sub/uv.lock\n+++ b/sub/uv.lock\n@@ -1 +1 @@\n-1\n+2\n"
    )
    hits = evaluate_holdout_policy(diff, CloudPolicyBundle(locked_paths=("tests/", "config/**/*.yaml", ".github/workflows/", "*.lock")))
    assert [(h.path, h.symbol) for h in hits] == [("tests/test_a.py", "locked_paths"), ("config/a.yaml", "locked_paths"), (".github/workflows/ci.yml", "locked_paths"), ("uv.lock", "locked_paths")]
    assert all(h.rule_id == RuleId.POLICY_VIOLATION and h.severity == Severity.ERROR for h in hits)
    assert evaluate_holdout_policy(parse_unified_diff("diff --git a/tests/base.py b/scratch/base.py\ncopy from tests/base.py\ncopy to scratch/base.py\n"), CloudPolicyBundle(locked_paths=("tests/",))) == []
    bad_hits = evaluate_holdout_policy(diff[:1], CloudPolicyBundle(locked_paths=("src/[z-a].py",), required_test_pairings={"src/[z-a].py": ("tests/**",), "src/**": ("tests/[z-a].py",)}))
    assert [h.symbol for h in bad_hits] == ["locked_paths", "required_test_pairings", "required_test_pairings"] and all("invalid" in h.message for h in bad_hits)

def test_max_added_lines_and_required_test_pairings() -> None:
    def d(path: str, body: str) -> str: return f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n{body}"
    src_d, pol = d("src/app.py", "@@ -1 +1 @@\n-x=1\n+x=2\n"), CloudPolicyBundle(required_test_pairings={"src/**": ("tests/**",)})
    hits = evaluate_holdout_policy(parse_unified_diff(d("src/app.py", "@@ -1 +1,3 @@\n-x=1\n+x=2\n+y=3\n+z=4\n")), CloudPolicyBundle(max_added_lines=2, required_test_pairings={"src/**": ("tests/**",)}))
    assert [(h.symbol, h.path) for h in hits] == [("max_added_lines", ""), ("required_test_pairings", "src/app.py")]
    for non_sub in (
        d("tests/test_app.py", "@@ -1,2 +1 @@\n-assert True\n assert 1 == 1\n"), "diff --git a/tests/test_app.py b/tests/test_app.py\nnew file mode 100644\n", d("tests/test_app.py", "@@ -1 +1,3 @@\n+\n+   \n assert 1 == 1\n"), d("tests/test_app.py", "@@ -1,2 +1,2 @@\n-assert True\n+# formatting only\n assert 1 == 1\n"), d("tests/app.test.ts", "@@ -1 +1,5 @@\n+// note\n+/*\n+ * block note\n+ */\n expect(1).toBe(1);\n"), d("tests/app_test.go", "@@ -1 +1,4 @@\n+/*\n+ note\n+*/\n assertEq(1, 1)\n"),
        d("tests/app_test.go", "@@ -1 +1 @@\n-assertEq(1, 1)\n+assertEq(1, 1) // formatting only\n"), d("tests/app_test.go", "@@ -1 +1 @@\n-assertEq(1, 1)\n+assertEq(1, /* note */ 1)\n"), d("tests/app_test.sh", "@@ -1 +1 @@\n-check_ok\n+check_ok # note\n"), d("tests/query_test.sql", "@@ -1 +1 @@\n-SELECT 1\n+SELECT 1 -- note\n"), d("tests/test_app.py", "@@ -1,2 +1,3 @@\n         x = 1\n     return x\n+        # only a comment\n"), d("tests/test_app.py", "@@ -1,3 +1,3 @@\n if ok:\n-    a = 1\n-    assert a == 1\n+  a = 1\n+  assert a == 1\n"), d("tests/app.test.ts", "@@ -1 +1,2 @@\n-const n = a + b;\n+const n = a\n++ b;\n"),
    ):
        assert [(h.symbol, h.path) for h in evaluate_holdout_policy(parse_unified_diff(src_d + non_sub), pol)] == [("required_test_pairings", "src/app.py")]
    goods = (d("tests/test_app.py", "@@ -1 +1,2 @@\n pass\n+assert x == 2\n"), d("tests/test_app.py", "@@ -1,2 +1,3 @@\n         x = 1\n     return x\n+        assert x == 2\n"), d("tests/test_app.py", "@@ -1,3 +1,3 @@\n if ok:\n     f()\n-    assert x\n+assert x\n"), d("tests/app_test.go", '@@ -1 +1 @@\n-url := "https://a.test"\n+url := "https://b.test"\n'), d("tests/app_test.go", "@@ -1,3 +1,3 @@\n s := `a\n-// v1\n+// v2\n `\n"), d("tests/app_test.rs", "@@ -1 +1,2 @@\n fn f() {}\n+#[test]\n"), d("tests/app_test.txt", "@@ -1 +1 @@\n-run --old\n+run --new\n"))
    for good in goods: assert evaluate_holdout_policy(parse_unified_diff(src_d + good), CloudPolicyBundle(max_added_lines=2, required_test_pairings={"src/**": ("tests/**",)})) == []
    del_s, ren_s = "diff --git a/src/app.py b/dev/null\ndeleted file mode 100644\n--- a/src/app.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-x=1\n", "diff --git a/src/app.py b/other/app.py\nrename from src/app.py\nrename to other/app.py\n"
    assert [(h.symbol, h.path) for h in evaluate_holdout_policy(parse_unified_diff(del_s), pol)] == [(h.symbol, h.path) for h in evaluate_holdout_policy(parse_unified_diff(ren_s), pol)] == [("required_test_pairings", "src/app.py")]
    assert evaluate_holdout_policy(parse_unified_diff(del_s + goods[0]), pol) == [] and evaluate_holdout_policy(parse_unified_diff(d("src/app.test.ts", "@@ -1 +1 @@\n-a\n+b\n")), CloudPolicyBundle(required_test_pairings={"src/**": ("**/*.test.ts",)})) == []

def test_pinned_test_hashes_python_ts_and_tamper_modes() -> None:
    py_orig, py_fmt, py_bad = "def test_sum():\n    assert 1 + 1 == 2\n", "# note\ndef test_sum():\n    assert (1 + 1) == 2  # ok\n", "def test_sum():\n    assert 1 + 1 == 3\n"
    ts_orig, ts_fmt, ts_bad = "it('adds', () => { expect(1 + 1).toBe(2); });\n", "// note\nit('adds', () => {\n  expect(1 + 1).toBe(2);\n});\n", "it('adds', () => { expect(1 + 1).toBe(3); });\n"
    assert compute_test_ast_hash("tests/test_a.py", py_orig) == compute_test_ast_hash("tests/test_a.py", py_fmt) == compute_test_ast_hash("tests/test_a.py", "def test_sum():\n  assert 1 + 1 == 2\n") != compute_test_ast_hash("tests/test_a.py", py_bad)
    for py_dir in ("  # assertgate: allow - legacy adapter contract", "  # pragma: no cover", "  # noqa: F401", "  # type: ignore[arg-type]", "  # pyright: ignore", "  # mypy: ignore-errors", "  # nosec B101"):
        assert compute_test_ast_hash("tests/test_a.py", "def test_m():\n    m.assert_called_once()\n") != compute_test_ast_hash("tests/test_a.py", f"def test_m():\n    m.assert_called_once(){py_dir}\n")
    assert compute_test_ast_hash("tests/test_a.py", "def test_a():\n    # assertgate: allow - legacy\n    f()\ndef test_b():\n    g()\n") != compute_test_ast_hash("tests/test_a.py", "def test_a():\n    f()\ndef test_b():\n    # assertgate: allow - legacy\n    g()\n") and compute_test_ast_hash("tests/test_a.py", "if ok:\n    a()  # pragma: no cover\nelse:\n    b()\n") != compute_test_ast_hash("tests/test_a.py", "if ok:\n    a()\nelse:\n    b()  # pragma: no cover\n") and compute_test_ast_hash("tests/test_a.py", "def test_m():\n    m.assert_called_once()  # pragma: no cover\n") == compute_test_ast_hash("tests/test_a.py", "# note\ndef test_m():\n  m.assert_called_once()  # pragma: no cover\n") and compute_test_ast_hash("tests/test_a.py", "def test_m():\n    m.assert_called_once()  # mention noqa in prose\n") == compute_test_ast_hash("tests/test_a.py", "def test_m():\n    m.assert_called_once()\n")
    base_ts = compute_test_ast_hash("tests/a.test.ts", ts_orig); assert base_ts == compute_test_ast_hash("tests/a.test.ts", ts_fmt) != compute_test_ast_hash("tests/a.test.ts", ts_bad) and compute_test_ast_hash("tests/a.test.ts", "const n = a + b;\n") == compute_test_ast_hash("tests/a.test.ts", "const n = a\n+ b;\n") and compute_test_ast_hash("tests/a.test.ts", "const n = a ? b : c;\n") == compute_test_ast_hash("tests/a.test.ts", "const n = a\n? b\n: c;\n")
    for prose in ("// ask @alice\n", "/** @param x number\n * @returns boolean */\n", "/// ordinary prose\n", "/*! license by @alice */\n", "// mention eslint or c8 in prose\n"):
        assert compute_test_ast_hash("tests/a.test.ts", prose + ts_orig) == base_ts
    for pragma in ("// @vitest-environment node\n", "/*\n * @jest-environment\n * jsdom\n */\n", '/// <reference types="vitest/globals" />\n', "// @ts-nocheck\n", "/* c8 ignore next */\n", "// eslint-disable-next-line\n", "/* @jsxImportSource react */\n", "// assertgate: allow: reason\n"):
        assert compute_test_ast_hash("tests/a.test.ts", pragma + ts_orig) != base_ts
    assert compute_test_ast_hash("tests/a.test.ts", "// @vitest-environment node\n" + ts_orig) != compute_test_ast_hash("tests/a.test.ts", "// @vitest-environment jsdom\n" + ts_orig)
    assert compute_test_ast_hash("tests/a.test.ts", "function f() { return\n{ ok: true }; }\n") != compute_test_ast_hash("tests/a.test.ts", "function f() { return { ok: true }; }\n") and compute_test_ast_hash("tests/a.test.ts", "a\n++b\n") != compute_test_ast_hash("tests/a.test.ts", "a++\nb\n") and compute_test_ast_hash("tests/a.test.ts", "return /*\n*/ { ok: true };\n") != compute_test_ast_hash("tests/a.test.ts", "return /* note */ { ok: true };\n")
    assert compute_test_ast_hash("tests/a.test.ts", "if (x) {\n/* c8 ignore next */\na();\n} else {\nb();\n}\n") != compute_test_ast_hash("tests/a.test.ts", "if (x) {\na();\n} else {\n/* c8 ignore next */\nb();\n}\n") and compute_test_ast_hash("tests/a.test.ts", "/* c8 ignore next */ a(); b();\n") != compute_test_ast_hash("tests/a.test.ts", "a(); /* c8 ignore next */ b();\n") and compute_test_ast_hash("tests/a.test.ts", "a(); // @ts-expect-error\nb();\n") != compute_test_ast_hash("tests/a.test.ts", "a();\n// @ts-expect-error\nb();\n") and compute_test_ast_hash("tests/a.test.ts", "// @ts-expect-error\nb();\n") != compute_test_ast_hash("tests/a.test.ts", "// @ts-expect-error\n\nb();\n")
    assert compute_test_ast_hash("tests/data.txt", "a\r\nb\n") == hashlib.sha256(b"a\nb\n").hexdigest()
    pol = CloudPolicyBundle(pinned_test_hashes={"tests/test_a.py": compute_test_ast_hash("tests/test_a.py", py_orig), "tests/a.test.ts": base_ts})
    mod = parse_unified_diff("diff --git a/tests/test_a.py b/tests/test_a.py\n--- a/tests/test_a.py\n+++ b/tests/test_a.py\n@@ -1 +1 @@\n-x\n+y\n" "diff --git a/tests/a.test.ts b/tests/a.test.ts\n--- a/tests/a.test.ts\n+++ b/tests/a.test.ts\n@@ -1 +1 @@\n-x\n+y\n")
    assert evaluate_holdout_policy(mod, pol, {"./tests/test_a.py": py_fmt, "tests/a.test.ts": ts_fmt}) == []
    assert len(evaluate_holdout_policy(mod, pol, {"tests/test_a.py": py_bad, "tests/a.test.ts": ts_bad})) == 2 and len(evaluate_holdout_policy(mod, pol, None)) == 2 and "mismatch" in evaluate_holdout_policy(mod[1:], pol, {"tests/a.test.ts": "// @vitest-environment node\n" + ts_orig})[0].message and "mismatch" in evaluate_holdout_policy(mod[:1], pol, {"tests/test_a.py": py_orig.rstrip() + "  # assertgate: allow - legacy adapter contract\n"})[0].message and "could not be parsed" in evaluate_holdout_policy(mod[:1], pol, {"tests/test_a.py": "def broken(:\n"})[0].message
    assert [h.path for h in evaluate_holdout_policy(parse_unified_diff("diff --git a/tests/test_a.py b/dev/null\ndeleted file mode 100644\n--- a/tests/test_a.py\n+++ /dev/null\n" "diff --git a/tests/a.test.ts b/tests/moved.test.ts\nrename from tests/a.test.ts\nrename to tests/moved.test.ts\n"), pol)] == ["tests/test_a.py", "tests/a.test.ts"] and "binary" in evaluate_holdout_policy(parse_unified_diff("diff --git a/tests/test_a.py b/tests/test_a.py\nBinary files a/tests/test_a.py and b/tests/test_a.py differ\n"), pol)[0].message
    assert "mismatch" in evaluate_holdout_policy([], pol, {"tests/test_a.py": py_bad})[0].message and "conflicting" in evaluate_holdout_policy([], pol, {"tests/test_a.py": py_orig, "./tests/test_a.py": py_bad})[0].message and "invalid pinned hash" in evaluate_holdout_policy([], CloudPolicyBundle(pinned_test_hashes={"tests/test_a.py": "a" * 64 + "\n"}))[0].message

def test_denied_patterns_added_only_and_allow_markers_do_not_bypass() -> None:
    diff = parse_unified_diff("diff --git a/src/util.py b/src/util.py\n--- a/src/util.py\n+++ b/src/util.py\n@@ -1 +1 @@\n-eval(old)\n+eval(user_input)  # assertgate: allow: ignored by holdout\n")
    assert [(h.path, h.line, h.symbol) for h in evaluate_holdout_policy(diff, CloudPolicyBundle(denied_patterns=(r"\beval\(",)))] == [("src/util.py", 1, "denied_patterns")]
    assert "invalid denied_patterns regex" in evaluate_holdout_policy(diff, CloudPolicyBundle(denied_patterns=("[invalid",)))[0].message
