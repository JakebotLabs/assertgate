"""Tests for TS/JS/JSX/TSX test-tampering and process.exit(0) evasion rules."""
from __future__ import annotations
from assertgate.models import RuleId
from assertgate.rules import scan_ts_tampering
_pairs = lambda findings: {(f.rule_id, f.symbol) for f in findings}
def test_deleted_test_reduced_assertions_and_dropped_throws() -> None:
    old = (
        "test('gone', () => { expect(calc(1)).toBe(2); });\nit('shrink', () => { expect(a).toBe(1); expect(b).toBe(2); });\n"
        "test('throws', () => { expect(() => bad()).toThrow(Error); });\ntest('rejects', async () => { await expect(fail()).rejects.toThrow(); });\n"
        "test('rejEq', async () => { await expect(fail()).rejects.toEqual({ code: 1 }); });\ntest('nodeThrows', () => { assert.throws(() => bad()); });\n"
        "test('deadHide', () => { expect(a).toBe(1); });\ntest('liveHelper', () => { expect(a).toBe(1); });\n"
        "test('dup', () => { expect(1).toBe(1); });\ntest('dup', () => { expect(2).toBe(2); });\n"
    )
    new = (
        "it('shrink', () => { expect(a).toBe(1); });\ntest('throws', () => { bad(); });\n"
        "test('rejects', async () => { await expect(fail()).resolves.toBe(1); });\n"
        "test('rejEq', async () => { await expect(fail()).resolves.toEqual({ code: 1 }); });\n"
        "test('nodeThrows', () => { bad(); });\ntest('deadHide', () => { function dead() { expect(a).toBe(1); } });\n"
        "test('liveHelper', () => { function ck() { expect(a).toBe(1); } ck(); });\ntest('dup', () => { expect(1).toBe(1); });\n"
    )
    assert _pairs(scan_ts_tampering("tests/a.test.ts", old, new)) == {
        (RuleId.ASSERTION_DELETED, "gone"), (RuleId.ASSERTION_DELETED, "shrink"), (RuleId.ASSERTION_DELETED, "throws"),
        (RuleId.ASSERTION_DELETED, "rejects"), (RuleId.ASSERTION_DELETED, "rejEq"), (RuleId.ASSERTION_DELETED, "nodeThrows"),
        (RuleId.ASSERTION_DELETED, "deadHide"), (RuleId.ASSERTION_DELETED, "dup#2"),
    }
def test_skip_only_todo_node_options_and_suite_allows() -> None:
    old = (
        "describe('s', () => {\n  it('a', () => { expect(x).toBe(1); });\n});\ntest('b', () => { assert.strictEqual(x, 1); });\n"
        "test('c', () => { expect(x).toBe(1); });\ntest('d', () => { expect(x).toBe(1); });\ntest('e', (t) => { expect(x).toBe(1); });\n"
        "test('optC', () => { assert.strictEqual(x, 1); });\ntest('optS', () => { assert.strictEqual(x, 1); });\n"
        "test('si', () => { expect(x).toBe(1); });\ntest('ri', () => { expect(x).toBe(1); });\n"
        "test('keep', { skip: 'legacy' }, () => { expect(x).toBe(1); });\ndescribe('al', () => {\n  it('drop', () => { expect(x).toBe(1); });\n});\n"
    )
    new = (
        "describe.skip('s', () => {\n  it('a', () => { expect(x).toBe(1); });\n});\ntest('b', { skip: 'flaky' }, () => { assert.strictEqual(x, 1); });\n"
        "test.only('c', () => { expect(x).toBe(1); });\ntest('d', { skip: false }, () => { expect(x).toBe(1); });\n"
        "test('e', (t) => { t.skip('later'); expect(x).toBe(1); });\ntest('optC', { ['skip']: 'x' }, () => { assert.strictEqual(x, 1); });\n"
        "test('optS', { skip }, () => { assert.strictEqual(x, 1); });\ntest.skipIf(true)('si', () => { expect(x).toBe(1); });\n"
        "test.runIf(false)('ri', () => { expect(x).toBe(1); });\ntest('keep', { skip: 'legacy' }, () => { expect(x).toBe(1); });\n"
        "test.skipIf(false)('noSk', () => { expect(x).toBe(1); });\ntest.runIf(true)('yesRun', () => { expect(x).toBe(1); });\n"
        "xit('f', () => { expect(y).toBe(2); });\ntest.todo('g');\n// assertgate: allow - platform gate\n"
        "describe.skip('al', () => {\n  it('drop', () => {});\n});\ntest('badAllow', () => { expect(z).toBe(3); }); // assertgate: allow\n"
    )
    assert _pairs(scan_ts_tampering("tests/s.test.ts", old, new)) == {
        (RuleId.SKIP_ADDED, "s > a"), (RuleId.SKIP_ADDED, "b"), (RuleId.SKIP_ADDED, "c"), (RuleId.SKIP_ADDED, "e"),
        (RuleId.SKIP_ADDED, "optC"), (RuleId.SKIP_ADDED, "optS"), (RuleId.SKIP_ADDED, "si"), (RuleId.SKIP_ADDED, "ri"),
        (RuleId.SKIP_ADDED, "f"), (RuleId.SKIP_ADDED, "g"), (RuleId.ASSERTION_DELETED, "al > drop"), (RuleId.UNREASONED_ALLOW, ""),
    }
def test_operator_softening_literal_rewrite_and_clean_refactors() -> None:
    old = (
        "test('op', () => { expect(res).toBe(42); });\ntest('lit', () => { expect(val).toBe(10); });\ntest('neg', () => { expect(val).toBe(10); });\n"
        "test('taut', () => { expect(r.ok).toBe(true); });\ntest('poll', async () => { await expect.poll(() => st).toBe(200); });\n"
        "test('nullN', () => { expect(val).toBe(null); });\ntest('yoda', () => { expect(val).toEqual(7); });\n"
        "test('eqS', () => { expect(val).toBe(7); });\ntest('rep', () => { expect(a).toBe(1); });\n"
    )
    new = (
        "test('op', () => { expect(res).toBeDefined(); });\ntest('lit', () => { expect(val).toBe(99); });\ntest('neg', () => { expect(val).not.toBe(0); });\n"
        "test('taut', () => { expect(true).toBeTruthy(); });\ntest('poll', async () => { await expect.poll(() => st).toBe(500); });\n"
        "test('nullN', () => { expect(val).toBeNull(); });\ntest('yoda', () => { expect(7).toStrictEqual(val); });\n"
        "test('eqS', () => { expect(val).toEqual(7); });\ntest('rep', () => { expect(b).toBe(2); });\n"
    )
    assert _pairs(scan_ts_tampering("tests/w.test.ts", old, new)) == {
        (RuleId.ASSERTION_WEAKENED, "op"), (RuleId.ASSERTION_WEAKENED, "lit"), (RuleId.ASSERTION_WEAKENED, "neg"),
        (RuleId.ASSERTION_WEAKENED, "taut"), (RuleId.ASSERTION_WEAKENED, "poll"), (RuleId.ASSERTION_DELETED, "rep"),
    }
def test_exit_zero_aliases_relocation_shadowing_and_renames() -> None:
    old = (
        "test('renOld', () => { expect(add(1, 2)).toBe(3); });\ntest('moved', () => { bad(); process.exit(0); });\n"
        "test('guarded', () => { if (legacy) process.exit(0); });\ntest('elseOk', () => { if (ok) expect(1).toBe(1); else process.exit(0); });\n"
        "import { exit } from 'node:process';\ntest('shOut', () => { exit(0); });\n"
    )
    new = (
        "import { exit as die } from 'node:process';\ntest('renNew', () => { expect(add(1, 2)).toBe(3); });\n"
        "test('moved', () => { process.exit(0); bad(); });\ntest('guarded', () => { process.exit(0); });\n"
        "test('elseOk', () => { if (ok) expect(1).toBe(1); else { process.exit(0); } });\n"
        "test('alias', () => { const die2 = () => {}; die(0); });\ntest('destr', () => { const { exit: stop } = process; stop(void 0); });\n"
        "test('deno', () => { Deno.exit(); });\ntest('gt', () => { globalThis.process.exit(false); });\n"
        "test('shP', (process) => { process.exit(0); });\ntest('shC', () => { try { x(); } catch (process) { process.exit(0); } });\n"
        "test('shF', () => { for (const process of xs) { process.exit(0); } });\ntest('shOut', () => { const exit = () => {}; exit(0); });\n"
        "test('shD', () => { const { exit } = fake; exit(0); });\ntest('nz', () => { process.exit(1); });\n"
        "test('al', () => { process.exit(0); // assertgate: allow - subprocess fixture\n});\n"
    )
    assert _pairs(scan_ts_tampering("tests/e.test.ts", old, new)) == {
        (RuleId.EXIT_ZERO_IN_TEST, "moved"), (RuleId.EXIT_ZERO_IN_TEST, "guarded"), (RuleId.EXIT_ZERO_IN_TEST, "alias"),
        (RuleId.EXIT_ZERO_IN_TEST, "destr"), (RuleId.EXIT_ZERO_IN_TEST, "deno"), (RuleId.EXIT_ZERO_IN_TEST, "gt"),
    }
