"""Tests for TS/JS/JSX/TSX test-tampering and process.exit(0) evasion rules."""
from __future__ import annotations
from assertgate.models import RuleId
from assertgate.rules import scan_ts_tampering
_pairs = lambda findings: {(f.rule_id, f.symbol) for f in findings}
def test_deleted_test_reduced_assertions_and_dropped_throws() -> None:
    old = (
        "test('gone', () => { expect(calc(1)).toBe(2); });\nit('shrink', () => { expect(a).toBe(1); expect(b).toBe(2); });\ntest('throws', () => { expect(() => bad()).toThrow(Error); });\n"
        "test('rejects', async () => { await expect(fail()).rejects.toThrow(); });\ntest('rejEq', async () => { await expect(fail()).rejects.toEqual({ code: 1 }); });\ntest('nodeThrows', () => { assert.throws(() => bad()); });\n"
        "test('deadHide', () => { expect(a).toBe(1); });\ntest('liveHelper', () => { expect(a).toBe(1); });\ntest('dup', () => { expect(1).toBe(1); });\ntest('dup', () => { expect(2).toBe(2); });\n"
        "test('slowDel', async () => { expect(await run()).toBe(1); }, 10000);\ntest('slowKeep', async () => { expect(await run()).toBe(1); });\ntest('slowOpt', async () => { expect(await run()).toBe(1); });\ntest('slowEmpty', async () => { expect(await run()).toBe(1); }, 10000);\n"
    )
    new = (
        "it('shrink', () => { expect(a).toBe(1); });\ntest('throws', () => { bad(); });\ntest('rejects', async () => { await expect(fail()).resolves.toBe(1); });\n"
        "test('rejEq', async () => { await expect(fail()).resolves.toEqual({ code: 1 }); });\ntest('nodeThrows', () => { bad(); });\ntest('deadHide', () => { function dead() { expect(a).toBe(1); } });\n"
        "test('liveHelper', () => { function ck() { expect(a).toBe(1); } ck(); });\ntest('dup', () => { expect(1).toBe(1); });\n"
        "test('slowKeep', async () => { expect(await run()).toBe(1); }, 10000);\ntest('slowOpt', async () => { expect(await run()).toBe(1); }, { timeout: 10000 });\ntest('slowEmpty', async () => {}, 10000);\n"
    )
    assert _pairs(scan_ts_tampering("tests/a.test.ts", old, new)) == {
        (RuleId.ASSERTION_DELETED, "gone"), (RuleId.ASSERTION_DELETED, "shrink"), (RuleId.ASSERTION_DELETED, "throws"), (RuleId.ASSERTION_DELETED, "rejects"), (RuleId.ASSERTION_DELETED, "rejEq"),
        (RuleId.ASSERTION_DELETED, "nodeThrows"), (RuleId.ASSERTION_DELETED, "deadHide"), (RuleId.ASSERTION_DELETED, "dup#2"), (RuleId.ASSERTION_DELETED, "slowDel"), (RuleId.ASSERTION_DELETED, "slowEmpty"),
    }
def test_skip_only_todo_node_options_and_suite_allows() -> None:
    old = (
        "describe('s', () => {\n  it('a', () => { expect(x).toBe(1); });\n});\ntest('b', () => { assert.strictEqual(x, 1); });\ntest('c', () => { expect(x).toBe(1); });\ntest('d', () => { expect(x).toBe(1); });\ntest('e', (t) => { expect(x).toBe(1); });\n"
        "test('optC', () => { assert.strictEqual(x, 1); });\ntest('optS', () => { assert.strictEqual(x, 1); });\ntest('si', () => { expect(x).toBe(1); });\ntest('ri', () => { expect(x).toBe(1); });\n"
        "test('keep', { skip: 'legacy' }, () => { expect(x).toBe(1); });\ndescribe('al', () => {\n  it('drop', () => { expect(x).toBe(1); });\n});\ntest('slowSk', async () => { expect(await run()).toBe(1); }, 10000);\ntest('trailSk', () => { expect(x).toBe(1); });\n"
    )
    new = (
        "describe.skip('s', () => {\n  it('a', () => { expect(x).toBe(1); });\n});\ntest('b', { skip: 'flaky' }, () => { assert.strictEqual(x, 1); });\ntest.only('c', () => { expect(x).toBe(1); });\ntest('d', { skip: false }, () => { expect(x).toBe(1); });\n"
        "test('e', (t) => { t.skip('later'); expect(x).toBe(1); });\ntest('optC', { ['skip']: 'x' }, () => { assert.strictEqual(x, 1); });\ntest('optS', { skip }, () => { assert.strictEqual(x, 1); });\ntest.skipIf(true)('si', () => { expect(x).toBe(1); });\n"
        "test.runIf(false)('ri', () => { expect(x).toBe(1); });\ntest('keep', { skip: 'legacy' }, () => { expect(x).toBe(1); });\ntest.skipIf(false)('noSk', () => { expect(x).toBe(1); });\ntest.runIf(true)('yesRun', () => { expect(x).toBe(1); });\n"
        "xit('f', () => { expect(y).toBe(2); });\ntest.todo('g');\n// assertgate: allow - platform gate\ndescribe.skip('al', () => {\n  it('drop', () => {});\n});\ntest('badAllow', () => { expect(z).toBe(3); }); // assertgate: allow\n"
        "test.skip('slowSk', async () => { expect(await run()).toBe(1); }, 10000);\ntest('trailSk', () => { expect(x).toBe(1); }, { skip: 'later' });\n"
    )
    assert _pairs(scan_ts_tampering("tests/s.test.ts", old, new)) == {
        (RuleId.SKIP_ADDED, "s > a"), (RuleId.SKIP_ADDED, "b"), (RuleId.SKIP_ADDED, "c"), (RuleId.SKIP_ADDED, "e"), (RuleId.SKIP_ADDED, "optC"), (RuleId.SKIP_ADDED, "optS"), (RuleId.SKIP_ADDED, "si"),
        (RuleId.SKIP_ADDED, "ri"), (RuleId.SKIP_ADDED, "f"), (RuleId.SKIP_ADDED, "g"), (RuleId.ASSERTION_DELETED, "al > drop"), (RuleId.UNREASONED_ALLOW, ""), (RuleId.SKIP_ADDED, "slowSk"), (RuleId.SKIP_ADDED, "trailSk"),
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
        "if (isWorker) process.exit(0);\ntest('renOld', () => { expect(add(1, 2)).toBe(3); });\ntest('moved', () => { bad(); process.exit(0); });\ntest('guarded', () => { if (legacy) process.exit(0); });\n"
        "test('elseOk', () => { if (ok) expect(1).toBe(1); else process.exit(0); });\ntest('cli', () => { const res = run(); if (res.done) process.exit(0); expect(res.ok).toBe(true); });\nimport { exit } from 'node:process';\ntest('shOut', () => { exit(0); });\n"
    )
    new = (
        "if (isWorker) process.exit(0);\nfor (const process of fixtures) { prep(process); }\nimport { exit as die } from 'node:process';\ntest('renNew', () => { expect(add(1, 2)).toBe(3); });\n"
        "test('moved', () => { process.exit(0); bad(); });\ntest('guarded', () => { process.exit(0); });\ntest('elseOk', () => { if (ok) expect(1).toBe(1); else { process.exit(0); } });\n"
        "test('cli', () => { const res = run(); if (res.done) process.exit(0); expect(res.ok).toBe(true); expect(res.code).toBe(0); });\ntest('second', () => { expect(2).toBe(2); });\n"
        "test('alias', () => { const die2 = () => {}; die(0); });\ntest('destr', () => { const { exit: stop } = process; stop(void 0); });\ntest('deno', () => { Deno.exit(); });\ntest('gt', () => { globalThis.process.exit(false); });\n"
        "test('shP', (process) => { process.exit(0); });\ntest('shC', () => { try { x(); } catch (process) { process.exit(0); } });\ntest('shF', () => { for (const process of xs) { process.exit(0); } });\ntest('shFA', () => { for (const process of xs) { use(process); } process.exit(0); });\n"
        "test('shB', () => { { const process = mock; } process.exit(0); });\ntest('asgn', () => { const _ = process.exit(0); });\ntest('ifC', () => { if (ok && process.exit(0)) {} });\ntest('shTop', () => { process.exit(0); expect(1).toBe(1); });\n"
        "test('shOut', () => { const exit = () => {}; exit(0); });\ntest('shD', () => { const { exit } = fake; exit(0); });\ntest('nz', () => { process.exit(1); });\ntest('al', () => { process.exit(0); // assertgate: allow - subprocess fixture\n});\n"
    )
    assert _pairs(scan_ts_tampering("tests/e.test.ts", old, new)) == {
        (RuleId.EXIT_ZERO_IN_TEST, "moved"), (RuleId.EXIT_ZERO_IN_TEST, "guarded"), (RuleId.EXIT_ZERO_IN_TEST, "alias"), (RuleId.EXIT_ZERO_IN_TEST, "destr"), (RuleId.EXIT_ZERO_IN_TEST, "deno"),
        (RuleId.EXIT_ZERO_IN_TEST, "gt"), (RuleId.EXIT_ZERO_IN_TEST, "shFA"), (RuleId.EXIT_ZERO_IN_TEST, "shB"), (RuleId.EXIT_ZERO_IN_TEST, "asgn"), (RuleId.EXIT_ZERO_IN_TEST, "ifC"), (RuleId.EXIT_ZERO_IN_TEST, "shTop"),
    }
def test_const_extraction_and_resolves_anti_bypass() -> None:
    old = (
        "test('okC', () => { expect(sum([1, 2])).toBe(3); });\ntest('mutC', () => { expect(sum([1, 2])).toBe(3); });\ntest('badC', () => { expect(sum([1, 2])).toBe(3); });\ntest('shdC', () => { expect(sum([1, 2])).toBe(3); });\n"
        "test('okRes', async () => { expect(await getUser(1)).toEqual({ id: 1 }); });\ntest('okRev', async () => { await expect(getUser(1)).resolves.toEqual({ id: 1 }); });\ntest('noOuter', async () => { expect(await getUser(1)).toEqual({ id: 1 }); });\n"
        "test('noInner', async () => { expect(await getUser(1)).toEqual({ id: 1 }); });\ntest('negRes', async () => { expect(await getUser(1)).toEqual({ id: 1 }); });\ntest('rwRes', async () => { expect(await getUser(1)).toEqual({ id: 1 }); });\n"
        "test('prec', async () => { expect(await a + b).toEqual(3); });\ntest('aliasMut', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('alias2Mut', () => { expect(check({ roles: ['u'] })).toBe(true); });\n"
        "test('destrMut', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('memMut', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('delMut', () => { expect(check({ roles: ['u'] })).toBe(true); });\n"
        "test('nnMut', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('forMut', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('aliasOk', () => { expect(getUser(1)).toEqual({ id: 1 }); });\ntest('destrAsgnMut', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('arrAsgnMut', () => { expect(check({ g: [['u']] })).toBe(true); });\ntest('forAsgnMut', () => { expect(check({ xs: [{ roles: ['u'] }] })).toBe(true); });\ntest('lenIncOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('lenArrOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('lenObjOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('aliasRebOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('tsAnnOk', () => { expect(check({ a: 1 })).toBe(true); });\ntest('preIncMemMut', () => { expect(check({ n: 1 })).toBe(true); });\ntest('ternMut', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('andMut', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('spreadOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('restOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('cloneOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('mapOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('mapObjOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('arrSpreadOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('sliceOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('assignOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('spreadLeak', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('restLeak', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('arrSpreadLeak', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('mapLeak', () => { expect(check({ roles: ['u'] })).toBe(true); });\n"
    )
    new = (
        "test('okC', () => { const xs = [1, 2]; expect(sum(xs)).toBe(3); });\ntest('mutC', () => { const xs = [1, 2]; xs.push(3); expect(sum(xs)).toBe(3); });\ntest('badC', () => { const xs = [1, 9]; expect(sum(xs)).toBe(3); });\n"
        "test('shdC', () => { const xs = [1, 2]; { const xs = [9, 9]; expect(sum(xs)).toBe(3); } });\ntest('okRes', async () => { await expect(getUser(1)).resolves.toEqual({ id: 1 }); });\ntest('okRev', async () => { expect(await getUser(1)).toEqual({ id: 1 }); });\n"
        "test('noOuter', async () => { expect(getUser(1)).resolves.toEqual({ id: 1 }); });\ntest('noInner', async () => { expect(getUser(1)).toEqual({ id: 1 }); });\ntest('negRes', async () => { await expect(getUser(1)).resolves.not.toEqual({ id: 1 }); });\n"
        "test('rwRes', async () => { await expect(getUser(1)).resolves.toEqual({ id: 2 }); });\ntest('prec', async () => { await expect(a + b).resolves.toEqual(3); });\n"
        "test('aliasMut', () => { const payload = { roles: ['u'] }; const alias = payload; alias.roles.pop(); expect(check(payload)).toBe(true); });\ntest('alias2Mut', () => { const payload = { roles: ['u'] }; const a = payload; const b = a; b.roles.push('x'); expect(check(payload)).toBe(true); });\n"
        "test('destrMut', () => { const payload = { roles: ['u'] }; const { roles } = payload; roles.pop(); expect(check(payload)).toBe(true); });\ntest('memMut', () => { const payload = { roles: ['u'] }; const roles = payload.roles; roles.pop(); expect(check(payload)).toBe(true); });\n"
        "test('delMut', () => { const payload = { roles: ['u'] }; const alias = payload; delete alias.roles; expect(check(payload)).toBe(true); });\ntest('nnMut', () => { const payload = { roles: ['u'] }; payload!.roles.pop(); expect(check(payload)).toBe(true); });\n"
        "test('forMut', () => { const payload = { roles: ['u'] }; const alias = payload; for (const r of alias.roles) { r.pop(); } expect(check(payload)).toBe(true); });\ntest('aliasOk', () => { const payload = { id: 1 }; const alias = payload; expect(getUser(1)).toEqual(alias); });\ntest('destrAsgnMut', () => { const payload = { roles: ['u'] }; let roles; ({ roles } = payload); roles.pop(); expect(check(payload)).toBe(true); });\ntest('arrAsgnMut', () => { const payload = { g: [['u']] }; let r; [r] = payload.g; r.pop(); expect(check(payload)).toBe(true); });\ntest('forAsgnMut', () => { const payload = { xs: [{ roles: ['u'] }] }; let roles; for ({ roles } of payload.xs) { roles.pop(); } expect(check(payload)).toBe(true); });\n"
        "test('lenIncOk', () => { const payload = { roles: ['u'] }; let n = payload.roles.length; n++; expect(check(payload)).toBe(true); });\ntest('lenArrOk', () => { const payload = { roles: ['u'] }; const out = [payload.roles.length]; out.push(2); expect(check(payload)).toBe(true); });\ntest('lenObjOk', () => { const payload = { roles: ['u'] }; const box = { c: payload.roles.length }; box.c++; expect(check(payload)).toBe(true); });\ntest('aliasRebOk', () => { const payload = { roles: ['u'] }; let a = payload; a = { roles: [] }; expect(check(payload)).toBe(true); });\ntest('tsAnnOk', () => { const number = { a: 1 }; const t: { a: number } = { a: 2 }; t.a++; expect(check(number)).toBe(true); });\ntest('preIncMemMut', () => { const payload = { n: 1 }; const a = payload; ++a.n; expect(check(payload)).toBe(true); });\ntest('ternMut', () => { const payload = { roles: ['u'] }; const a = ok ? payload : other; a.roles.pop(); expect(check(payload)).toBe(true); });\ntest('andMut', () => { const payload = { roles: ['u'] }; const a = ok && payload; a.roles.pop(); expect(check(payload)).toBe(true); });\ntest('spreadOk', () => { const payload = { roles: ['u'] }; const copy = { ...payload }; copy.roles = []; delete copy.extra; expect(check(payload)).toBe(true); });\ntest('restOk', () => { const payload = { roles: ['u'] }; const { a, ...rest } = payload; rest.roles = []; expect(check(payload)).toBe(true); });\ntest('cloneOk', () => { const payload = { roles: ['u'] }; const copy = structuredClone(payload); copy.roles.pop(); expect(check(payload)).toBe(true); });\ntest('mapOk', () => { const payload = { roles: ['u'] }; const copy = payload.roles.map((r) => r.toUpperCase()); copy.push('x'); expect(check(payload)).toBe(true); });\ntest('mapObjOk', () => { const payload = { roles: ['u'] }; const copy = payload.roles.map((r) => ({ ...r })); copy[0].name = 'x'; expect(check(payload)).toBe(true); });\ntest('arrSpreadOk', () => { const payload = { roles: ['u'] }; const copy = [...payload.roles]; copy.push('x'); expect(check(payload)).toBe(true); });\ntest('sliceOk', () => { const payload = { roles: ['u'] }; const copy = payload.roles.slice(); copy.pop(); expect(check(payload)).toBe(true); });\ntest('assignOk', () => { const payload = { roles: ['u'] }; const copy = Object.assign({}, payload); copy.roles = []; expect(check(payload)).toBe(true); });\ntest('spreadLeak', () => { const payload = { roles: ['u'] }; const copy = { ...payload }; copy.roles.pop(); expect(check(payload)).toBe(true); });\ntest('restLeak', () => { const payload = { roles: ['u'] }; const { a, ...rest } = payload; rest.roles.pop(); expect(check(payload)).toBe(true); });\ntest('arrSpreadLeak', () => { const payload = { roles: ['u'] }; const copy = [...payload.roles]; copy[0].pop(); expect(check(payload)).toBe(true); });\ntest('mapLeak', () => { const payload = { roles: ['u'] }; const copy = payload.roles.map((r) => r); copy[0].pop(); expect(check(payload)).toBe(true); });\n"
    )
    assert _pairs(scan_ts_tampering("tests/ref.test.ts", old, new)) == {
        (RuleId.ASSERTION_DELETED, "mutC"), (RuleId.ASSERTION_DELETED, "badC"), (RuleId.ASSERTION_DELETED, "shdC"), (RuleId.ASSERTION_WEAKENED, "noOuter"), (RuleId.ASSERTION_WEAKENED, "noInner"), (RuleId.ASSERTION_WEAKENED, "negRes"), (RuleId.ASSERTION_WEAKENED, "rwRes"), (RuleId.ASSERTION_DELETED, "prec"), (RuleId.ASSERTION_DELETED, "aliasMut"), (RuleId.ASSERTION_DELETED, "alias2Mut"),
        (RuleId.ASSERTION_DELETED, "destrMut"), (RuleId.ASSERTION_DELETED, "memMut"), (RuleId.ASSERTION_DELETED, "delMut"), (RuleId.ASSERTION_DELETED, "nnMut"), (RuleId.ASSERTION_DELETED, "forMut"), (RuleId.ASSERTION_DELETED, "destrAsgnMut"), (RuleId.ASSERTION_DELETED, "arrAsgnMut"), (RuleId.ASSERTION_DELETED, "forAsgnMut"), (RuleId.ASSERTION_DELETED, "preIncMemMut"), (RuleId.ASSERTION_DELETED, "ternMut"), (RuleId.ASSERTION_DELETED, "andMut"), (RuleId.ASSERTION_DELETED, "spreadLeak"), (RuleId.ASSERTION_DELETED, "restLeak"), (RuleId.ASSERTION_DELETED, "arrSpreadLeak"), (RuleId.ASSERTION_DELETED, "mapLeak"),
    }
