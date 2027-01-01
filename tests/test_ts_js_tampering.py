"""Tests for TS/JS/JSX/TSX test-tampering and process.exit(0) evasion rules."""
from __future__ import annotations
from assertgate.models import RuleId, Severity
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
        "test('nnMut', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('forMut', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('aliasOk', () => { expect(getUser(1)).toEqual({ id: 1 }); });\ntest('destrAsgnMut', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('arrAsgnMut', () => { expect(check({ g: [['u']] })).toBe(true); });\ntest('forAsgnMut', () => { expect(check({ xs: [{ roles: ['u'] }] })).toBe(true); });\ntest('lenIncOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('lenArrOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('lenObjOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('aliasRebOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('tsAnnOk', () => { expect(check({ a: 1 })).toBe(true); });\ntest('preIncMemMut', () => { expect(check({ n: 1 })).toBe(true); });\ntest('ternMut', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('andMut', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('spreadOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('restOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('cloneOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('mapOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('mapObjOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('arrSpreadOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('sliceOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('assignOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('spreadLeak', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('restLeak', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('arrSpreadLeak', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('mapLeak', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('mapObjLeak', () => { expect(check({ roles: [{ tags: ['u'] }] })).toBe(true); });\ntest('flatMapObjOk', () => { expect(check({ roles: [{ tags: ['u'] }] })).toBe(true); });\ntest('flatMapObjLeak', () => { expect(check({ roles: [{ tags: ['u'] }] })).toBe(true); });\ntest('wrapSpreadOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('wrapSpreadLeak', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('wrapObjOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('wrapDestrOk', () => { expect(check({ roles: ['u'] })).toBe(true); });\ntest('wrapDestrLeak', () => { expect(check({ roles: ['u'] })).toBe(true); });\n"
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
        "test('lenIncOk', () => { const payload = { roles: ['u'] }; let n = payload.roles.length; n++; expect(check(payload)).toBe(true); });\ntest('lenArrOk', () => { const payload = { roles: ['u'] }; const out = [payload.roles.length]; out.push(2); expect(check(payload)).toBe(true); });\ntest('lenObjOk', () => { const payload = { roles: ['u'] }; const box = { c: payload.roles.length }; box.c++; expect(check(payload)).toBe(true); });\ntest('aliasRebOk', () => { const payload = { roles: ['u'] }; let a = payload; a = { roles: [] }; expect(check(payload)).toBe(true); });\ntest('tsAnnOk', () => { const number = { a: 1 }; const t: { a: number } = { a: 2 }; t.a++; expect(check(number)).toBe(true); });\ntest('preIncMemMut', () => { const payload = { n: 1 }; const a = payload; ++a.n; expect(check(payload)).toBe(true); });\ntest('ternMut', () => { const payload = { roles: ['u'] }; const a = ok ? payload : other; a.roles.pop(); expect(check(payload)).toBe(true); });\ntest('andMut', () => { const payload = { roles: ['u'] }; const a = ok && payload; a.roles.pop(); expect(check(payload)).toBe(true); });\ntest('spreadOk', () => { const payload = { roles: ['u'] }; const copy = { ...payload }; copy.roles = []; delete copy.extra; expect(check(payload)).toBe(true); });\ntest('restOk', () => { const payload = { roles: ['u'] }; const { a, ...rest } = payload; rest.roles = []; expect(check(payload)).toBe(true); });\ntest('cloneOk', () => { const payload = { roles: ['u'] }; const copy = structuredClone(payload); copy.roles.pop(); expect(check(payload)).toBe(true); });\ntest('mapOk', () => { const payload = { roles: ['u'] }; const copy = payload.roles.map((r) => r.toUpperCase()); copy.push('x'); expect(check(payload)).toBe(true); });\ntest('mapObjOk', () => { const payload = { roles: ['u'] }; const copy = payload.roles.map((r) => ({ ...r })); copy[0].name = 'x'; expect(check(payload)).toBe(true); });\ntest('arrSpreadOk', () => { const payload = { roles: ['u'] }; const copy = [...payload.roles]; copy.push('x'); expect(check(payload)).toBe(true); });\ntest('sliceOk', () => { const payload = { roles: ['u'] }; const copy = payload.roles.slice(); copy.pop(); expect(check(payload)).toBe(true); });\ntest('assignOk', () => { const payload = { roles: ['u'] }; const copy = Object.assign({}, payload); copy.roles = []; expect(check(payload)).toBe(true); });\ntest('spreadLeak', () => { const payload = { roles: ['u'] }; const copy = { ...payload }; copy.roles.pop(); expect(check(payload)).toBe(true); });\ntest('restLeak', () => { const payload = { roles: ['u'] }; const { a, ...rest } = payload; rest.roles.pop(); expect(check(payload)).toBe(true); });\ntest('arrSpreadLeak', () => { const payload = { roles: ['u'] }; const copy = [...payload.roles]; copy[0].pop(); expect(check(payload)).toBe(true); });\ntest('mapLeak', () => { const payload = { roles: ['u'] }; const copy = payload.roles.map((r) => r); copy[0].pop(); expect(check(payload)).toBe(true); });\ntest('mapObjLeak', () => { const payload = { roles: [{ tags: ['u'] }] }; const copy = payload.roles.map((r) => ({ ...r })); copy[0].tags.pop(); expect(check(payload)).toBe(true); });\ntest('flatMapObjOk', () => { const payload = { roles: [{ tags: ['u'] }] }; const copy = payload.roles.flatMap((r) => [{ ...r }]); copy[0].name = 'x'; expect(check(payload)).toBe(true); });\ntest('flatMapObjLeak', () => { const payload = { roles: [{ tags: ['u'] }] }; const copy = payload.roles.flatMap((r) => [{ ...r }]); copy[0].tags.pop(); expect(check(payload)).toBe(true); });\ntest('wrapSpreadOk', () => { const payload = { roles: ['u'] }; const copy = [{ ...payload }]; copy[0].roles = []; expect(check(payload)).toBe(true); });\ntest('wrapSpreadLeak', () => { const payload = { roles: ['u'] }; const copy = [{ ...payload }]; copy[0].roles.pop(); expect(check(payload)).toBe(true); });\ntest('wrapObjOk', () => { const payload = { roles: ['u'] }; const copy = { item: { ...payload } }; copy.item.roles = []; expect(check(payload)).toBe(true); });\ntest('wrapDestrOk', () => { const payload = { roles: ['u'] }; const [first] = [{ ...payload }]; first.roles = []; expect(check(payload)).toBe(true); });\ntest('wrapDestrLeak', () => { const payload = { roles: ['u'] }; const [first] = [{ ...payload }]; first.roles.pop(); expect(check(payload)).toBe(true); });\n"
    )
    assert _pairs(scan_ts_tampering("tests/ref.test.ts", old, new)) == {
        (RuleId.ASSERTION_DELETED, "mutC"), (RuleId.ASSERTION_DELETED, "badC"), (RuleId.ASSERTION_DELETED, "shdC"), (RuleId.ASSERTION_WEAKENED, "noOuter"), (RuleId.ASSERTION_WEAKENED, "noInner"), (RuleId.ASSERTION_WEAKENED, "negRes"), (RuleId.ASSERTION_WEAKENED, "rwRes"), (RuleId.ASSERTION_DELETED, "prec"), (RuleId.ASSERTION_DELETED, "aliasMut"), (RuleId.ASSERTION_DELETED, "alias2Mut"),
        (RuleId.ASSERTION_DELETED, "destrMut"), (RuleId.ASSERTION_DELETED, "memMut"), (RuleId.ASSERTION_DELETED, "delMut"), (RuleId.ASSERTION_DELETED, "nnMut"), (RuleId.ASSERTION_DELETED, "forMut"), (RuleId.ASSERTION_DELETED, "destrAsgnMut"), (RuleId.ASSERTION_DELETED, "arrAsgnMut"), (RuleId.ASSERTION_DELETED, "forAsgnMut"), (RuleId.ASSERTION_DELETED, "preIncMemMut"), (RuleId.ASSERTION_DELETED, "ternMut"), (RuleId.ASSERTION_DELETED, "andMut"), (RuleId.ASSERTION_DELETED, "spreadLeak"), (RuleId.ASSERTION_DELETED, "restLeak"), (RuleId.ASSERTION_DELETED, "arrSpreadLeak"), (RuleId.ASSERTION_DELETED, "mapLeak"), (RuleId.ASSERTION_DELETED, "mapObjLeak"), (RuleId.ASSERTION_DELETED, "flatMapObjLeak"), (RuleId.ASSERTION_DELETED, "wrapSpreadLeak"), (RuleId.ASSERTION_DELETED, "wrapDestrLeak"),
    }


def test_buffer_equals_strengthening_and_recall_controls() -> None:
    old = (
        "test('bufOk', () => { expect(readFileSync(join(outDir, rel))).toEqual(readFileSync(join(root, rel))); });\n"
        "test('bufYoda', () => { expect(expected).toEqual(Buffer.from(raw)); });\n"
        "test('bufWrong', () => { expect(readFileSync(a)).toEqual(readFileSync(b)); });\n"
        "test('bufFalse', () => { expect(readFileSync(a)).toEqual(readFileSync(b)); });\n"
        "test('bufTruthy', () => { expect(readFileSync(a)).toEqual(readFileSync(b)); });\n"
        "test('bufNot', () => { expect(readFileSync(a)).toEqual(readFileSync(b)); });\n"
        "test('bufEnc', () => { expect(readFileSync(a, 'utf8')).toEqual(readFileSync(b, 'utf8')); });\n"
        "test('bufCustom', () => { expect(customObj).toEqual(other); });\n"
        "test('bufExtra', () => { expect(readFileSync(a)).toEqual(readFileSync(b)); });\n"
        "test('bufNonStrMsg', () => { expect(readFileSync(a)).toEqual(readFileSync(b)); });\n"
        "test('bufOneForTwo', () => { expect(readFileSync(a)).toEqual(readFileSync(b)); expect(readFileSync(a)).toEqual(readFileSync(b)); });\n"
        "test('bufFs', () => { expect(fs.readFileSync(a)).toEqual(Buffer.concat([x, y])); });\n"
    )
    new = (
        "test('bufOk', () => { expect(readFileSync(join(outDir, rel)).equals(readFileSync(join(root, rel))), `${rel} byte mismatch`).toBe(true); });\n"
        "test('bufYoda', () => { expect(Buffer.from(raw).equals(expected)).toBe(true); });\n"
        "test('bufWrong', () => { expect(readFileSync(a).equals(readFileSync(c))).toBe(true); });\n"
        "test('bufFalse', () => { expect(readFileSync(a).equals(readFileSync(b))).toBe(false); });\n"
        "test('bufTruthy', () => { expect(readFileSync(a).equals(readFileSync(b))).toBeTruthy(); });\n"
        "test('bufNot', () => { expect(readFileSync(a).equals(readFileSync(b))).not.toBe(true); });\n"
        "test('bufEnc', () => { expect(readFileSync(a, 'utf8').equals(readFileSync(b, 'utf8'))).toBe(true); });\n"
        "test('bufCustom', () => { expect(customObj.equals(other)).toBe(true); });\n"
        "test('bufExtra', () => { expect(readFileSync(a).equals(readFileSync(b), 1)).toBe(true); });\n"
        "test('bufNonStrMsg', () => { expect(readFileSync(a).equals(readFileSync(b)), 123).toBe(true); });\n"
        "test('bufOneForTwo', () => { expect(readFileSync(a).equals(readFileSync(b))).toBe(true); expect(c).toBe(d); });\n"
        "test('bufFs', () => { expect(fs.readFileSync(a).equals(Buffer.concat([x, y])), 'bytes').toBe(true); });\n"
    )
    assert _pairs(scan_ts_tampering("tests/buf.test.js", old, new)) == {
        (RuleId.ASSERTION_WEAKENED, "bufWrong"),
        (RuleId.ASSERTION_DELETED, "bufFalse"),
        (RuleId.ASSERTION_DELETED, "bufTruthy"),
        (RuleId.ASSERTION_DELETED, "bufNot"),
        (RuleId.ASSERTION_DELETED, "bufEnc"),
        (RuleId.ASSERTION_DELETED, "bufCustom"),
        (RuleId.ASSERTION_DELETED, "bufExtra"),
        (RuleId.ASSERTION_DELETED, "bufNonStrMsg"),
        (RuleId.ASSERTION_WEAKENED, "bufOneForTwo"),
    }


def test_new_test_in_preexisting_conditional_skip_suite() -> None:
    old = (
        "describe.skipIf(BASH === null)('script', () => {\n"
        "  test('old', () => { expect(run()).toBe(0); });\n"
        "});\n"
        "describe.runIf(HAS_BASH)('run', () => {\n"
        "  test('oldR', () => { expect(run()).toBe(0); });\n"
        "});\n"
        "describe.skip('uncond', () => {\n"
        "  test('oldU', () => { expect(run()).toBe(0); });\n"
        "});\n"
        "describe.skipIf(true)('lit', () => {\n"
        "  test('oldL', () => { expect(run()).toBe(0); });\n"
        "});\n"
        "describe.skipIf(A)('changed', () => {\n"
        "  test('oldC', () => { expect(run()).toBe(0); });\n"
        "});\n"
        "describe.skipIf(A)('dup', () => { test('d1', () => { expect(1).toBe(1); }); });\n"
        "describe('dup', () => { test('d2', () => { expect(2).toBe(2); }); });\n"
    )
    new = (
        "describe.skipIf(BASH === null)('script', () => {\n"
        "  test('old', () => { expect(run()).toBe(0); });\n"
        "  test.each([0, 1])('added', (c) => { expect(run(c)).toBe(c); });\n"
        "  describe('sub', () => { test('nestedOk', () => { expect(run()).toBe(0); }); });\n"
        "  test.skip('ownSkip', () => { expect(run()).toBe(0); });\n"
        "  test.skipIf(BASH === null)('ownCondSkip', () => { expect(run()).toBe(0); });\n"
        "  test('bodySkip', (t) => { t.skip(); expect(run()).toBe(0); });\n"
        "  describe.skipIf(OTHER)('newSubCond', () => { test('nestedBad', () => { expect(run()).toBe(0); }); });\n"
        "});\n"
        "describe.runIf(HAS_BASH)('run', () => {\n"
        "  test('oldR', () => { expect(run()).toBe(0); });\n"
        "  test('addedR', () => { expect(run()).toBe(0); });\n"
        "});\n"
        "describe.skip('uncond', () => {\n"
        "  test('oldU', () => { expect(run()).toBe(0); });\n"
        "  test('addedU', () => { expect(run()).toBe(0); });\n"
        "});\n"
        "describe.skipIf(true)('lit', () => {\n"
        "  test('oldL', () => { expect(run()).toBe(0); });\n"
        "  test('addedL', () => { expect(run()).toBe(0); });\n"
        "});\n"
        "describe.skipIf(B)('changed', () => {\n"
        "  test('oldC', () => { expect(run()).toBe(0); });\n"
        "  test('addedC', () => { expect(run()).toBe(0); });\n"
        "});\n"
        "describe.skipIf(A)('dup', () => { test('d1', () => { expect(1).toBe(1); }); test('dNew', () => { expect(3).toBe(3); }); });\n"
        "describe('dup', () => { test('d2', () => { expect(2).toBe(2); }); });\n"
        "describe.skipIf(BASH === null)('brandNew', () => { test('bn', () => { expect(run()).toBe(0); }); });\n"
    )
    assert _pairs(scan_ts_tampering("tests/skip.test.js", old, new)) == {
        (RuleId.SKIP_ADDED, "script > ownSkip"),
        (RuleId.SKIP_ADDED, "script > ownCondSkip"),
        (RuleId.SKIP_ADDED, "script > bodySkip"),
        (RuleId.SKIP_ADDED, "script > newSubCond > nestedBad"),
        (RuleId.SKIP_ADDED, "uncond > addedU"),
        (RuleId.SKIP_ADDED, "lit > addedL"),
        (RuleId.SKIP_ADDED, "changed > addedC"),
        (RuleId.SKIP_ADDED, "dup > dNew"),
        (RuleId.SKIP_ADDED, "brandNew > bn"),
    }


def test_tomatchobject_strengthening_and_recall_controls() -> None:
    old = (
        "test('rejOk', async () => { await expect(result).rejects.toMatchObject({ code: 'E', cause: err }); });\ntest('resOk', async () => { await expect(result).resolves.toMatchObject({ id: 1 }); });\ntest('valOk', () => { expect(row).toMatchObject({ 'a': 1, }); });\n"
        "test('shortOk', () => { expect(row).toMatchObject({ code }); });\ntest('nestedOk', () => { expect(err).toMatchObject({ cause: { code: 'E' } }); });\ntest('constOk', () => { const exp = { a: 1 }; expect(row).toMatchObject(exp); });\n"
        "test('valChanged', () => { expect(row).toMatchObject({ a: 1 }); });\ntest('keyDropped', () => { expect(row).toMatchObject({ a: 1, b: 2 }); });\ntest('nestedDrop', () => { expect(err).toMatchObject({ cause: { code: 'E', sqlState: '1' } }); });\n"
        "test('nestedChg', () => { expect(err).toMatchObject({ cause: { code: 'E' } }); });\ntest('nestedScalar', () => { expect(err).toMatchObject({ cause: { code: 'E' } }); });\ntest('spreadNew', () => { expect(row).toMatchObject({ a: 1 }); });\n"
        "test('dupNew', () => { expect(row).toMatchObject({ a: 1 }); });\ntest('compNew', () => { expect(row).toMatchObject({ a: 1 }); });\ntest('protoNew', () => { expect(row).toMatchObject({ a: 1 }); });\ntest('getterNew', () => { expect(row).toMatchObject({ a: 1 }); });\n"
        "test('modeRejToRes', async () => { await expect(p).rejects.toMatchObject({ a: 1 }); });\ntest('modeRejToVal', async () => { await expect(p).rejects.toMatchObject({ a: 1 }); });\ntest('modeAmbig', async () => { await expect(p).rejects.toMatchObject({ a: 1 }); expect(p).toMatchObject({ a: 1 }); });\n"
        "test('targetChg', () => { expect(x).toMatchObject({ a: 1 }); });\ntest('emptyOld', () => { expect(row).toMatchObject({}); });\ntest('extraArg', () => { expect(row).toMatchObject({ a: 1 }); });\n"
        "test('oneForTwo', () => { expect(row).toMatchObject({ a: 1 }); expect(row).toMatchObject({ a: 1 }); });\ntest('eqToMatch', () => { expect(row).toEqual({ a: 1 }); });\ntest('eqMix', () => { expect(row).toEqual({ a: 1 }); expect(row).toMatchObject({ a: 1 }); });\n"
        "test('assertDeepMix', () => { assert.deepEqual(row, { a: 1 }); expect(row).toMatchObject({ a: 1 }); });\ntest('yodaAmbig', () => { expect(row).toMatchObject({ a: 1 }); expect({ a: 1 }).toMatchObject(row); });\n"
    )
    new = (
        "test('rejOk', async () => { await expect(result).rejects.toMatchObject({ code: 'E', message: 'boom', cause: err }); });\ntest('resOk', async () => { await expect(result).resolves.toMatchObject({ id: 1, name: 'a' }); });\ntest('valOk', () => { expect(row).toMatchObject({ a: 1, b: 2, }); });\n"
        "test('shortOk', () => { expect(row).toMatchObject({ code, extra: 1 }); });\ntest('nestedOk', () => { expect(err).toMatchObject({ cause: { code: 'E', sqlState: '23505' } }); });\ntest('constOk', () => { const exp = { a: 1, b: 2 }; expect(row).toMatchObject(exp); });\n"
        "test('valChanged', () => { expect(row).toMatchObject({ a: 2, b: 3 }); });\ntest('keyDropped', () => { expect(row).toMatchObject({ a: 1 }); });\ntest('nestedDrop', () => { expect(err).toMatchObject({ cause: { code: 'E' } }); });\n"
        "test('nestedChg', () => { expect(err).toMatchObject({ cause: { code: 'F' } }); });\ntest('nestedScalar', () => { expect(err).toMatchObject({ cause: 'E' }); });\ntest('spreadNew', () => { expect(row).toMatchObject({ a: 1, ...other }); });\n"
        "test('dupNew', () => { expect(row).toMatchObject({ a: 1, a: 2 }); });\ntest('compNew', () => { expect(row).toMatchObject({ a: 1, [k]: 2 }); });\ntest('protoNew', () => { expect(row).toMatchObject({ a: 1, __proto__: other }); });\ntest('getterNew', () => { expect(row).toMatchObject({ a: 1, get a() { return 2; } }); });\n"
        "test('modeRejToRes', async () => { await expect(p).resolves.toMatchObject({ a: 1, b: 2 }); });\ntest('modeRejToVal', async () => { expect(p).toMatchObject({ a: 1, b: 2 }); });\ntest('modeAmbig', async () => { expect(p).toMatchObject({ a: 1, b: 2 }); expect(p).toMatchObject({ a: 1 }); });\n"
        "test('targetChg', () => { expect(y).toMatchObject({ a: 1, b: 2 }); });\ntest('emptyOld', () => { expect(row).toMatchObject({ a: 1 }); });\ntest('extraArg', () => { expect(row).toMatchObject({ a: 1, b: 2 }, 'msg'); });\n"
        "test('oneForTwo', () => { expect(row).toMatchObject({ a: 1, b: 2 }); expect(c).toBe(d); });\ntest('eqToMatch', () => { expect(row).toMatchObject({ a: 1, b: 2 }); });\ntest('eqMix', () => { expect(row).toMatchObject({ a: 1, b: 2 }); expect(row).toMatchObject({ a: 1 }); });\n"
        "test('assertDeepMix', () => { expect(row).toMatchObject({ a: 1, b: 2 }); expect(row).toMatchObject({ a: 1 }); });\ntest('yodaAmbig', () => { expect(row).toMatchObject({ a: 1, b: 2 }); expect({ a: 1 }).toMatchObject(row); });\n"
    )
    findings = scan_ts_tampering("tests/obj.test.ts", old, new)
    by_sym = {f.symbol for f in findings}
    for ok_sym in ("rejOk", "resOk", "valOk", "shortOk", "nestedOk", "constOk"): assert ok_sym not in by_sym
    assert by_sym == {"valChanged", "keyDropped", "nestedDrop", "nestedChg", "nestedScalar", "spreadNew", "dupNew", "compNew", "protoNew", "getterNew", "modeRejToRes", "modeRejToVal", "modeAmbig", "targetChg", "emptyOld", "extraArg", "oneForTwo", "eqToMatch", "eqMix", "assertDeepMix", "yodaAmbig"}
    assert all(f.rule_id in (RuleId.ASSERTION_WEAKENED, RuleId.ASSERTION_DELETED) for f in findings)


def test_tomatchobject_async_delivery_context() -> None:
    old = (
        "test('rejRetOk', () => { return expect(result).rejects.toMatchObject({ a: 1 }); });\ntest('rejArrowOk', () => expect(result).rejects.toMatchObject({ a: 1 }));\ntest('rejArrowRetOk', () => expect(result).rejects.toMatchObject({ a: 1 }));\ntest('rejRetToAwaitOk', () => { return expect(result).rejects.toMatchObject({ a: 1 }); });\n"
        "test('rejParenAwaitOk', async () => { await (expect(result).rejects.toMatchObject({ a: 1 })); });\ntest('resRetOk', () => { return expect(result).resolves.toMatchObject({ a: 1 }); });\ntest('pollAwaitOk', async () => { await expect.poll(() => row).toMatchObject({ a: 1 }); });\ntest('allAwaitOk', async () => { await Promise.all([expect(result).rejects.toMatchObject({ a: 1 })]); });\n"
        "test('allRetOk', () => { return Promise.all([expect(result).rejects.toMatchObject({ a: 1 })]); });\ntest('allSettledStay', async () => { await Promise.allSettled([expect(result).rejects.toMatchObject({ a: 1 })]); });\ntest('allMapOk', async () => { await Promise.all(xs.map((x) => expect(run(x)).rejects.toMatchObject({ a: 1 }))); });\ntest('thenRetOk', () => { return Promise.resolve().then(() => expect(result).rejects.toMatchObject({ a: 1 })); });\n"
        "test('thenAwaitBlockOk', async () => { await Promise.resolve().then(async () => { await expect(result).rejects.toMatchObject({ a: 1 }); }); });\ntest('thenChainOk', () => { return Promise.resolve().then(() => prep()).then(() => expect(result).rejects.toMatchObject({ a: 1 })).catch((e) => { throw e; }); });\ntest('finOk', () => { return expect(result).rejects.toMatchObject({ a: 1 }); });\ntest('thenFulOk', () => { return expect(result).rejects.toMatchObject({ a: 1 }); });\n"
        "test('thenRethrowOk', () => { return expect(result).rejects.toMatchObject({ a: 1 }); });\ntest('thenNullRejOk', () => { return expect(result).rejects.toMatchObject({ a: 1 }); });\ntest('catchRethrowOk', () => { return expect(result).rejects.toMatchObject({ a: 1 }); });\ntest('constAwaitOk', async () => { const pr = expect(result).rejects.toMatchObject({ a: 1 }); await pr; });\ntest('allConstArrOk', async () => { const ps = [expect(result).rejects.toMatchObject({ a: 1 })]; await Promise.all(ps); });\n"
        "test('toAllSettled', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('toRace', () => { return expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('toAny', () => { return expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('toCatchSwallow', () => { return expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('toThenSwallow', () => { return expect(p).rejects.toMatchObject({ code: 'E' }); });\n"
        "test('toCatchFn', () => { return expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('toCatchCond', () => { return expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('toCatchGen', () => { return expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('toCatchEmpty', () => { return expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('toThenFulRej', () => { return Promise.resolve().then(() => expect(p).rejects.toMatchObject({ code: 'E' })); });\n"
        "test('toThenSpread', () => { return expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('toCatchSpread', () => { return expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('toAllCatch', async () => { await Promise.all([expect(p).rejects.toMatchObject({ code: 'E' })]); });\ntest('toConstRace', async () => { const pr = expect(p).rejects.toMatchObject({ code: 'E' }); await pr; });\ntest('toCatchAsserts', () => { return Promise.resolve().then(() => expect(p).rejects.toMatchObject({ code: 'E' })); });\n"
        "test('toOptCatch', () => { return expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('toBracketCatch', () => { return expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('toSwallowMethod', () => { return expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('toOrBypass', () => { return expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('rejAwaitToBare', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('resAwaitToBare', async () => { await expect(p).resolves.toMatchObject({ id: 1 }); });\n"
        "test('rejRetToBare', () => { return expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('resRetToBare', () => { return expect(p).resolves.toMatchObject({ id: 1 }); });\ntest('rejArrowToBare', () => expect(p).rejects.toMatchObject({ code: 'E' }));\ntest('rejAwaitToVoid', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('rejAwaitToNestedRet', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\n"
        "test('rejMixedDelivOld', async () => { await expect(p).rejects.toMatchObject({ a: 1 }); expect(p).rejects.toMatchObject({ a: 1 }); });\ntest('rejTwoOneBare', async () => { await expect(p).rejects.toMatchObject({ a: 1 }); await expect(p).rejects.toMatchObject({ a: 1 }); });\ntest('rejDupPlusBare', async () => { await expect(p).rejects.toMatchObject({ a: 1, b: 2 }); await expect(p).rejects.toMatchObject({ a: 1 }); });\ntest('pollAwaitToBare', async () => { await expect.poll(() => row).toMatchObject({ a: 1 }); });\n"
        "test('allDropAwait', async () => { await Promise.all([expect(p).rejects.toMatchObject({ code: 'E' })]); });\ntest('allSettledDropAwait', async () => { await Promise.allSettled([expect(p).rejects.toMatchObject({ code: 'E' })]); });\ntest('allRaceDropRet', () => { return Promise.race([expect(p).rejects.toMatchObject({ code: 'E' })]); });\ntest('thenDropRet', () => { return Promise.resolve().then(() => expect(p).rejects.toMatchObject({ code: 'E' })); });\n"
        "test('thenDropAwait', async () => { await Promise.resolve().then(() => expect(p).rejects.toMatchObject({ code: 'E' })); });\ntest('thenDropInnerRet', () => { return Promise.resolve().then(() => expect(p).rejects.toMatchObject({ code: 'E' })); });\ntest('mapDropAll', async () => { await Promise.all(xs.map((x) => expect(run(x)).rejects.toMatchObject({ code: 'E' }))); });\ntest('constDropAwait', async () => { const pr = expect(p).rejects.toMatchObject({ code: 'E' }); await pr; });\ntest('allVoidDrop', async () => { await Promise.all([expect(p).rejects.toMatchObject({ code: 'E' })]); });\ntest('allCommaDrop', async () => { await Promise.all([expect(p).rejects.toMatchObject({ code: 'E' })]); });\n"
        "test('tryRethrowOk', async () => { try { await expect(p).rejects.toMatchObject({ a: 1 }); } catch (e) { throw e; } });\ntest('tryOptRethrowOk', async () => { try { await expect(p).rejects.toMatchObject({ a: 1 }); } catch { throw new Error('x'); } });\ntest('tryLogRethrowOk', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E' }); } catch (e) { audit(e); throw e; } });\ntest('tryLogAsiOk', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E' }) } catch (e) { audit(e)\n throw e } });\ntest('tryIfLogRethrowOk', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E' }); } catch (e) { if (debug) log(e); throw e; } });\ntest('tryTryLogRethrowOk', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E' }); } catch (e) { try { audit(e); } catch {} throw e; } });\ntest('tryCbRetRethrowOk', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E' }); } catch (e) { const f = () => { return 1; }; f(); throw e; } });\ntest('catchLogRethrowOk', () => { return expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('tryFinCleanOk', async () => { try { await expect(p).rejects.toMatchObject({ a: 1 }); } finally { cleanup(() => { return 1; }); } });\ntest('tryRetNoAwaitOk', async () => { try { return expect(p).rejects.toMatchObject({ a: 1 }); } catch (e) { recover(e); } });\n"
        "test('tryAwaitSwallow', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('tryOptSwallow', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('thenTrySwallow', () => { return Promise.resolve().then(async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); }); });\ntest('tryRetAwaitSwallow', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('tryNestedSwallow', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\n"
        "test('tryFinRet', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('tryRetFinRet', () => { return expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('tryCondCatch', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('tryAllSwallow', async () => { await Promise.all([expect(p).rejects.toMatchObject({ code: 'E' })]); });\ntest('tryConstAwait', async () => { const pr = expect(p).rejects.toMatchObject({ code: 'E' }); await pr; });\n"
        "test('tryRetPromAwait', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('tryCatchFinRet', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('tryFinBreak', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('tryConstBindAwait', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('tryTernAwaitCb', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('tryLogIfThrow', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('tryLogIfElseThrow', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('tryLogIfRet', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('tryLogTrySwallow', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('tryLogLblBreak', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('tryLogFinRet', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\ntest('tryLogNoSemiIfThrow', async () => { await expect(p).rejects.toMatchObject({ code: 'E' }); });\n"
    )
    new = (
        "test('rejRetOk', () => { return expect(result).rejects.toMatchObject({ a: 1, b: 2 }); });\ntest('rejArrowOk', () => expect(result).rejects.toMatchObject({ a: 1, b: 2 }));\ntest('rejArrowRetOk', () => { return expect(result).rejects.toMatchObject({ a: 1, b: 2 }); });\ntest('rejRetToAwaitOk', async () => { await expect(result).rejects.toMatchObject({ a: 1, b: 2 }); });\n"
        "test('rejParenAwaitOk', async () => { await (expect(result).rejects.toMatchObject({ a: 1, b: 2 })); });\ntest('resRetOk', () => { return expect(result).resolves.toMatchObject({ a: 1, b: 2 }); });\ntest('pollAwaitOk', async () => { await expect.poll(() => row).toMatchObject({ a: 1, b: 2 }); });\ntest('allAwaitOk', async () => { await Promise.all([expect(result).rejects.toMatchObject({ a: 1, b: 2 })]); });\n"
        "test('allRetOk', () => { return Promise.all([expect(result).rejects.toMatchObject({ a: 1, b: 2 })]); });\ntest('allSettledStay', async () => { await Promise.allSettled([expect(result).rejects.toMatchObject({ a: 1, b: 2 })]); });\ntest('allMapOk', async () => { await Promise.all(xs.map((x) => expect(run(x)).rejects.toMatchObject({ a: 1, b: 2 }))); });\ntest('thenRetOk', () => { return Promise.resolve().then(() => expect(result).rejects.toMatchObject({ a: 1, b: 2 })); });\n"
        "test('thenAwaitBlockOk', async () => { await Promise.resolve().then(async () => { await expect(result).rejects.toMatchObject({ a: 1, b: 2 }); }); });\ntest('thenChainOk', () => { return Promise.resolve().then(() => prep()).then(() => expect(result).rejects.toMatchObject({ a: 1, b: 2 })).catch((e) => { throw e; }); });\ntest('finOk', () => { return expect(result).rejects.toMatchObject({ a: 1, b: 2 }).finally(() => cleanup()); });\ntest('thenFulOk', () => { return expect(result).rejects.toMatchObject({ a: 1, b: 2 }).then(() => ok()); });\n"
        "test('thenRethrowOk', () => { return expect(result).rejects.toMatchObject({ a: 1, b: 2 }).then(undefined, (e) => { throw e; }); });\ntest('thenNullRejOk', () => { return expect(result).rejects.toMatchObject({ a: 1, b: 2 }).then(undefined, null); });\ntest('catchRethrowOk', () => { return expect(result).rejects.toMatchObject({ a: 1, b: 2 }).catch(async (e) => { throw e; }); });\ntest('constAwaitOk', async () => { const pr = expect(result).rejects.toMatchObject({ a: 1, b: 2 }); await pr; });\ntest('allConstArrOk', async () => { const ps = [expect(result).rejects.toMatchObject({ a: 1, b: 2 })]; await Promise.all(ps); });\n"
        "test('toAllSettled', async () => { await Promise.allSettled([expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' })]); });\ntest('toRace', () => { return Promise.race([Promise.resolve(), expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' })]); });\ntest('toAny', () => { return Promise.any([Promise.resolve(), expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' })]); });\ntest('toCatchSwallow', () => { return expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }).catch(() => undefined); });\ntest('toThenSwallow', () => { return expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }).then(undefined, () => undefined); });\n"
        "test('toCatchFn', () => { return expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }).catch(swallow); });\ntest('toCatchCond', () => { return expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }).catch((e) => { if (ok) return; throw e; }); });\ntest('toCatchGen', () => { return expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }).catch(function* (e) { throw e; }); });\ntest('toCatchEmpty', () => { return expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }).catch(() => {}); });\ntest('toThenFulRej', () => { return Promise.resolve().then(() => expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }), () => undefined); });\n"
        "test('toThenSpread', () => { return expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }).then(...handlers); });\ntest('toCatchSpread', () => { return expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }).catch(...handlers); });\ntest('toAllCatch', async () => { await Promise.all([expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' })]).catch(() => undefined); });\ntest('toConstRace', async () => { const pr = expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); await Promise.race([Promise.resolve(), pr]); });\ntest('toCatchAsserts', () => { return Promise.resolve().catch(() => expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' })); });\n"
        "test('toOptCatch', () => { return expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' })?.catch(() => undefined); });\ntest('toBracketCatch', () => { return expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' })['catch'](() => undefined); });\ntest('toSwallowMethod', () => { return expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }).swallow(); });\ntest('toOrBypass', () => { return true || expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); });\ntest('rejAwaitToBare', async () => { expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); });\ntest('resAwaitToBare', async () => { expect(p).resolves.toMatchObject({ id: 1, name: 'a' }); });\n"
        "test('rejRetToBare', () => { expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); });\ntest('resRetToBare', () => { expect(p).resolves.toMatchObject({ id: 1, name: 'a' }); });\ntest('rejArrowToBare', () => { expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); });\ntest('rejAwaitToVoid', async () => { void expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); });\ntest('rejAwaitToNestedRet', async () => { const f = () => { return expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); }; f(); });\n"
        "test('rejMixedDelivOld', async () => { await expect(p).rejects.toMatchObject({ a: 1, b: 2 }); expect(p).rejects.toMatchObject({ a: 1, b: 2 }); });\ntest('rejTwoOneBare', async () => { await expect(p).rejects.toMatchObject({ a: 1, b: 2 }); expect(p).rejects.toMatchObject({ a: 1, b: 2 }); });\ntest('rejDupPlusBare', async () => { await expect(p).rejects.toMatchObject({ a: 1, b: 2 }); expect(p).rejects.toMatchObject({ a: 1, b: 2 }); });\ntest('pollAwaitToBare', async () => { expect.poll(() => row).toMatchObject({ a: 1, b: 2 }); });\n"
        "test('allDropAwait', async () => { Promise.all([expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' })]); });\ntest('allSettledDropAwait', async () => { Promise.allSettled([expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' })]); });\ntest('allRaceDropRet', () => { Promise.race([expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' })]); });\ntest('thenDropRet', () => { Promise.resolve().then(() => expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' })); });\n"
        "test('thenDropAwait', async () => { Promise.resolve().then(() => expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' })); });\ntest('thenDropInnerRet', () => { return Promise.resolve().then(() => { expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); }); });\ntest('mapDropAll', async () => { await xs.map((x) => expect(run(x)).rejects.toMatchObject({ code: 'E', message: 'boom' })); });\ntest('constDropAwait', async () => { const pr = expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); });\ntest('allVoidDrop', async () => { void Promise.all([expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' })]); });\ntest('allCommaDrop', async () => { await Promise.all([(expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }), ok())]); });\n"
        "test('tryRethrowOk', async () => { try { await expect(p).rejects.toMatchObject({ a: 1, b: 2 }); } catch (e) { throw e; } });\ntest('tryOptRethrowOk', async () => { try { await expect(p).rejects.toMatchObject({ a: 1, b: 2 }); } catch { throw new Error('x'); } });\ntest('tryLogRethrowOk', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } catch (e) { audit(e); throw e; } });\ntest('tryLogAsiOk', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }) } catch (e) { audit(e)\n throw e } });\ntest('tryIfLogRethrowOk', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } catch (e) { if (debug) log(e); throw e; } });\ntest('tryTryLogRethrowOk', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } catch (e) { try { audit(e); } catch {} throw e; } });\ntest('tryCbRetRethrowOk', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } catch (e) { const f = () => { return 1; }; f(); throw e; } });\ntest('catchLogRethrowOk', () => { return expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }).catch((e) => { audit(e); throw e; }); });\ntest('tryFinCleanOk', async () => { try { await expect(p).rejects.toMatchObject({ a: 1, b: 2 }); } finally { cleanup(() => { return 1; }); } });\ntest('tryRetNoAwaitOk', async () => { try { return expect(p).rejects.toMatchObject({ a: 1, b: 2 }); } catch (e) { recover(e); } });\n"
        "test('tryAwaitSwallow', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } catch (e) { recover(e); } });\ntest('tryOptSwallow', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } catch { recover(); } });\ntest('thenTrySwallow', () => { return Promise.resolve().then(async () => { try { await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } catch (e) { recover(e); } }); });\ntest('tryRetAwaitSwallow', async () => { try { return await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } catch (e) { recover(e); } });\ntest('tryNestedSwallow', async () => { try { try { await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } catch (e) { throw e; } } catch (e2) { recover(e2); } });\n"
        "test('tryFinRet', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } catch (e) { throw e; } finally { return undefined; } });\ntest('tryRetFinRet', () => { try { return expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } finally { return undefined; } });\ntest('tryCondCatch', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } catch (e) { if (ok) return; throw e; } });\ntest('tryAllSwallow', async () => { try { await Promise.all([expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' })]); } catch (e) { recover(e); } });\ntest('tryConstAwait', async () => { const pr = expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); try { await pr; } catch (e) { recover(e); } });\n"
        "test('tryRetPromAwait', async () => { try { return Promise.resolve(await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' })); } catch (e) { recover(e); } });\ntest('tryCatchFinRet', async () => { try { throw err; } catch (e) { await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } finally { return undefined; } });\ntest('tryFinBreak', async () => { for (let i = 0; i < 1; i++) { try { await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } finally { break; } } });\ntest('tryConstBindAwait', async () => { try { const pr = await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); return Promise.resolve().then(() => pr); } catch (e) { recover(e); } });\ntest('tryTernAwaitCb', async () => { try { const p1 = ok ? await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }) : null; return Promise.resolve().then(() => p1); } catch (e) { recover(e); } });\ntest('tryLogIfThrow', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } catch (e) { audit(e); if (ok) throw e; } });\ntest('tryLogIfElseThrow', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } catch (e) { if (ok) audit(e); else throw e; } });\ntest('tryLogIfRet', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } catch (e) { audit(e); if (ok) return; throw e; } });\ntest('tryLogTrySwallow', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } catch (e) { try { audit(e); } catch { return; } throw e; } });\ntest('tryLogLblBreak', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } catch (e) { lbl: { break lbl; } throw e; } });\ntest('tryLogFinRet', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } catch (e) { audit(e); throw e; } finally { return undefined; } });\ntest('tryLogNoSemiIfThrow', async () => { try { await expect(p).rejects.toMatchObject({ code: 'E', message: 'boom' }); } catch (e) { audit(e); if (ok)\n throw e; } });\n"
    )
    findings = scan_ts_tampering("tests/obj_async.test.ts", old, new)
    by_sym = {f.symbol for f in findings}
    for ok_sym in ("rejRetOk", "rejArrowOk", "rejArrowRetOk", "rejRetToAwaitOk", "rejParenAwaitOk", "resRetOk", "pollAwaitOk", "allAwaitOk", "allRetOk", "allMapOk", "thenRetOk", "thenAwaitBlockOk", "thenChainOk", "constAwaitOk", "allConstArrOk", "finOk", "thenFulOk", "thenRethrowOk", "thenNullRejOk", "catchRethrowOk", "tryRethrowOk", "tryOptRethrowOk", "tryLogRethrowOk", "tryLogAsiOk", "tryIfLogRethrowOk", "tryTryLogRethrowOk", "tryCbRetRethrowOk", "catchLogRethrowOk", "tryFinCleanOk", "tryRetNoAwaitOk"): assert ok_sym not in by_sym
    assert by_sym == {"allSettledStay", "rejAwaitToBare", "resAwaitToBare", "rejRetToBare", "resRetToBare", "rejArrowToBare", "rejAwaitToVoid", "rejAwaitToNestedRet", "rejMixedDelivOld", "rejTwoOneBare", "rejDupPlusBare", "pollAwaitToBare", "allDropAwait", "allSettledDropAwait", "allRaceDropRet", "thenDropRet", "thenDropAwait", "thenDropInnerRet", "mapDropAll", "constDropAwait", "allVoidDrop", "allCommaDrop", "toAllSettled", "toRace", "toAny", "toCatchSwallow", "toThenSwallow", "toCatchFn", "toCatchCond", "toCatchGen", "toCatchEmpty", "toThenFulRej", "toThenSpread", "toCatchSpread", "toAllCatch", "toConstRace", "toCatchAsserts", "toOptCatch", "toBracketCatch", "toSwallowMethod", "toOrBypass", "tryAwaitSwallow", "tryOptSwallow", "thenTrySwallow", "tryRetAwaitSwallow", "tryNestedSwallow", "tryFinRet", "tryRetFinRet", "tryCondCatch", "tryAllSwallow", "tryConstAwait", "tryRetPromAwait", "tryCatchFinRet", "tryFinBreak", "tryConstBindAwait", "tryTernAwaitCb", "tryLogIfThrow", "tryLogIfElseThrow", "tryLogIfRet", "tryLogTrySwallow", "tryLogLblBreak", "tryLogFinRet", "tryLogNoSemiIfThrow"}
    assert all(f.rule_id in (RuleId.ASSERTION_WEAKENED, RuleId.ASSERTION_DELETED) for f in findings)


def test_for_of_parameterization_and_recall_controls() -> None:
    def scan(old: str, new: str) -> set[tuple[RuleId, str]]:
        return _pairs(scan_ts_tampering("tests/param.spec.ts", old, new))

    # Playwright RO-089 shape: wraps test in for-of with template title and false-guarded setup
    old_ro = (
        "it('RO-089 propagate headers cross origin redirect', { annotation: [{ type: 'issue', description: 'a' }] }, async ({ page }) => {\n"
        "  await page.goto('/empty.html');\n"
        "  expect(text).toBe('done');\n"
        "  expect.soft(hdr).toBe('foo');\n"
        "});\n"
    )
    new_ro = (
        "for (const intercept of [false, true]) {\n"
        "  it(`RO-089 propagate headers cross origin redirect${intercept ? ' with interception' : ''}`, { annotation: [{ type: 'issue', description: 'a' }] }, async ({ page }) => {\n"
        "    await page.goto('/empty.html');\n"
        "    if (intercept)\n"
        "      await page.route('**/*', route => route.continue());\n"
        "    expect(text).toBe('done');\n"
        "    expect.soft(hdr).toBe('foo');\n"
        "  });\n"
        "}\n"
    )
    assert scan(old_ro, new_ro) == set()

    # Value substitution, braceless for-of, as const, and 2-to-1 consolidation
    assert scan(
        "it('case 1', () => { expect(fn(1)).toBe(1); });\nit('case 2', () => { expect(fn(2)).toBe(2); });\n",
        "for (const x of [1, 2] as const) it(`case ${x}`, () => { expect(fn(x)).toBe(x); });\n",
    ) == set()
    # Anti-bypass: braced setup ok, but duplicate old test cannot reuse same element
    assert scan(
        "it('dup', () => { expect(a).toBe(1); });\nit('dup', () => { expect(a).toBe(1); });\n",
        "for (const v of [false, true]) { it(`dup${v ? ' extra' : ''}`, () => { if (v) { prep(); } expect(a).toBe(1); }); }\n",
    ) == {(RuleId.ASSERTION_DELETED, "dup#2")}
    # Anti-bypass: rewritten literal and added skip still flagged after pairing
    assert scan(
        "it('rw', () => { expect(a).toBe(1); });\n",
        "for (const v of [false, true]) { it(`rw${v ? ' b' : ''}`, () => { if (v) prep(); expect(a).toBe(2); }); }\n",
    ) == {(RuleId.ASSERTION_WEAKENED, "`rw` { v ? ' b' : '' } ``")}
    assert scan(
        "it('sk', () => { expect(a).toBe(1); });\n",
        "for (const v of [false, true]) { it.skip(`sk${v ? ' b' : ''}`, () => { expect(a).toBe(1); }); }\n",
    ) == {(RuleId.SKIP_ADDED, "`sk` { v ? ' b' : '' } ``")}
    # Anti-bypass: loop-level and array rejections
    bad_cases = [
        ("letV", "for (let v of [false, true]) { it(`t${v ? ' b' : ''}`, () => { prep(); expect(a).toBe(1); }); }"),
        ("empty", "for (const v of []) { it(`t${v ? ' b' : ''}`, () => { prep(); expect(a).toBe(1); }); }"),
        ("spread", "for (const v of [...xs]) { it(`t${v ? ' b' : ''}`, () => { prep(); expect(a).toBe(1); }); }"),
        ("nonLit", "for (const v of [false, flag]) { it(`t${v ? ' b' : ''}`, () => { prep(); expect(a).toBe(1); }); }"),
        ("hole", "for (const v of [false, , true]) { it(`t${v ? ' b' : ''}`, () => { prep(); expect(a).toBe(1); }); }"),
        ("dropCase", "for (const v of [true]) { it(`t${v ? ' b' : ''}`, () => { prep(); expect(a).toBe(1); }); }"),
        ("loopIf", "for (const v of [false, true]) { if (v) it(`t${v ? ' b' : ''}`, () => { prep(); expect(a).toBe(1); }); }"),
        ("loopCont", "for (const v of [false, true]) { if (v) continue; it(`t${v ? ' b' : ''}`, () => { prep(); expect(a).toBe(1); }); }"),
        ("loopBrk", "for (const v of [false, true]) { it(`t${v ? ' b' : ''}`, () => { prep(); expect(a).toBe(1); }); if (v) break; }"),
        ("loopAnd", "for (const v of [false, true]) { v && it(`t${v ? ' b' : ''}`, () => { prep(); expect(a).toBe(1); }); }"),
        ("forAwait", "for await (const v of [false, true]) { it(`t${v ? ' b' : ''}`, () => { prep(); expect(a).toBe(1); }); }"),
        ("guardExp", "for (const v of [false, true]) { it(`t${v ? ' b' : ''}`, () => { if (v) expect(a).toBe(1); }); }"),
        ("guardRet", "for (const v of [false, true]) { it(`t${v ? ' b' : ''}`, () => { if (!v) return; expect(a).toBe(1); }); }"),
        ("guardRetF", "for (const v of [false, true]) { it(`t${v ? ' b' : ''}`, () => { if (v) return; expect(a).toBe(1); }); }"),
        ("guardSkip", "for (const v of [false, true]) { it(`t${v ? ' b' : ''}`, () => { if (v) it.skip('x'); expect(a).toBe(1); }); }"),
        ("guardElse", "for (const v of [false, true]) { it(`t${v ? ' b' : ''}`, () => { if (v) prep(); else alt(); expect(a).toBe(1); }); }"),
        ("guardAwaitNl", "for (const v of [false, true]) { it(`t${v ? ' b' : ''}`, () => { if (v) await\n  expect(a).toBe(1); }); }"),
        ("aliasRet", "for (const v of [false, true]) { it(`t${v ? ' b' : ''}`, () => { const s = v; if (s) return; expect(a).toBe(1); }); }"),
        ("skipVar", "for (const v of [false, true]) { it(`t${v ? ' b' : ''}`, () => { it.skip(v); expect(a).toBe(1); }); }"),
        ("andVar", "for (const v of [false, true]) { it(`t${v ? ' b' : ''}`, () => { v && prep(); expect(a).toBe(1); }); }"),
        ("shadowP", "for (const v of [false, true]) { it(`t${v ? ' b' : ''}`, (v) => { if (v) prep(); expect(a).toBe(1); }); }"),
        ("shadowArr", "for (const v of [false, true]) { it(`t${v ? ' b' : ''}`, ([v]) => { if (v) prep(); expect(a).toBe(1); }); }"),
        ("shadowL", "for (const v of [false, true]) { it(`t${v ? ' b' : ''}`, () => { { const v = true; } expect(a).toBe(1); }); }"),
        ("diffSuite", "describe('other', () => { for (const v of [false, true]) { it(`t${v ? ' b' : ''}`, () => { prep(); expect(a).toBe(1); }); } });"),
        ("suiteSkip", "for (const v of [false, true]) { describe.skip('s', () => { it('t', () => { prep(); expect(a).toBe(1); }); }); }"),
        ("valMut", "for (const v of [1, 2]) { it(`t${v === 1 ? '' : ' b'}`, () => { expect(fn(v)).toBe(99); }); }"),
    ]
    for name, new_src in bad_cases:
        res = scan("it('t', () => { expect(a).toBe(1); });\n", new_src + "\n")
        assert res, f"expected finding for {name}"
    # Negative literal substitution mismatch
    assert scan(
        "it('case 1', () => { expect(fn(1)).toBe(1); });\n",
        "for (const x of [2, 3]) { it(`case ${x}`, () => { expect(fn(x)).toBe(x); }); }\n",
    ) == {(RuleId.ASSERTION_DELETED, "case 1")}
    assert scan(
        "it('case 1', () => { expect(fn(1)).toBe(1); });\n",
        "for (const x of [1, 2]) { it(`case ${x}`, () => { expect(fn(x)).toBe(99); }); }\n",
    ) == {(RuleId.ASSERTION_WEAKENED, "`case ` { x } ``")}


def test_for_of_numeric_js_tostring_semantics() -> None:
    scan = lambda old, new: _pairs(scan_ts_tampering("tests/num.spec.ts", old, new))
    for old_lit, arr_lit in [
        ("1", "1.0"),
        ("1000", "1e3"),
        ("1e-7", "1e-7"),
        ("0.000001", "1e-6"),
        ("100000000000000000000", "1e20"),
        ("1e+21", "1e21"),
        ("16", "0x10"),
        ("1000", "1_000"),
    ]:
        assert scan(
            f"it('case {old_lit}', () => {{ expect(fn({old_lit})).toBe({old_lit}); }});\n",
            f"for (const x of [{arr_lit}]) {{ it(`case ${{x}}`, () => {{ expect(fn(x)).toBe(x); }}); }}\n",
        ) == set()
    # Negative zero, negative float, bigint, and ternary numeric equivalence
    assert scan(
        "it('case 0', () => { expect(fn(a)).toBe(1); });\n",
        "for (const x of [-0]) { it(`case ${x}`, () => { expect(fn(a)).toBe(1); }); }\n",
    ) == set()
    assert scan(
        "it('case -1', () => { expect(fn(a)).toBe(-1); });\n",
        "for (const x of [-1.0]) { it(`case ${x}`, () => { expect(fn(a)).toBe(x); }); }\n",
    ) == set()
    assert scan(
        "it('case 1', () => { expect(fn(1n)).toBe(1n); });\n",
        "for (const x of [1n]) { it(`case ${x}`, () => { expect(fn(x)).toBe(x); }); }\n",
    ) == set()
    assert scan(
        "it('case 1', () => { expect(fn(1)).toBe(1); });\nit('case 1 two', () => { expect(fn(2)).toBe(2); });\n",
        "for (const v of [1.0, 2]) { it(`case 1${v === 1 ? '' : ' two'}`, () => { expect(fn(v)).toBe(v); }); }\n",
    ) == set()
    # Negative controls: Python-style strings do not match Node rendering; body tampering still caught
    assert scan(
        "it('case 1.0', () => { expect(fn(1)).toBe(1); });\n",
        "for (const x of [1.0]) { it(`case ${x}`, () => { expect(fn(x)).toBe(x); }); }\n",
    ) == {(RuleId.ASSERTION_DELETED, "case 1.0")}
    assert scan(
        "it('case 1e-07', () => { expect(fn(1e-7)).toBe(1e-7); });\n",
        "for (const x of [1e-7]) { it(`case ${x}`, () => { expect(fn(x)).toBe(x); }); }\n",
    ) == {(RuleId.ASSERTION_DELETED, "case 1e-07")}
    assert scan(
        "it('case 1', () => { expect(fn(1)).toBe(1); });\n",
        "for (const x of [1.0]) { it(`case ${x}`, () => { expect(fn(x)).toBe(2.0); }); }\n",
    ) == {(RuleId.ASSERTION_WEAKENED, "`case ` { x } ``")}
    assert scan(
        "it('case 1', () => { expect(fn(1)).toBe(1); });\n",
        "for (const x of [1.0]) { it(`case ${x}`, () => { expect(fn(99)).toBe(x); }); }\n",
    ) == {(RuleId.ASSERTION_DELETED, "`case ` { x } ``")}
def test_severity_tiering_warning_vs_error() -> None:
    from assertgate.models import Severity
    old = (
        "test('rw', () => { expect(val).toBe(10); });\n"
        "test('rep', () => { expect(a).toBe(1); });\n"
        "test('condMod', () => { expect(1).toBe(1); });\n"
        "test('gone', () => { expect(1).toBe(1); });\n"
        "test('shrink', () => { expect(a).toBe(1); expect(b).toBe(2); });\n"
        "test('soft', () => { expect(res).toBe(42); });\n"
        "test('uncondSkip', () => { expect(1).toBe(1); });\n"
        "test('trueSkipIf', () => { expect(1).toBe(1); });\n"
        "test('throwsDrop', () => { expect(() => bad()).toThrow(Error); });\n"
        "test('mixedSkip', () => { expect(1).toBe(1); });\n"
    )
    new = (
        "test('rw', () => { expect(val).toBe(99); });\n"
        "test('rep', () => { expect(b).toBe(2); });\n"
        "test.skipIf(isWindows)('condMod', () => { expect(1).toBe(1); });\n"
        "test.skipIf(isWindows)('condNew', () => { expect(2).toBe(2); });\n"
        "describe.skipIf(isWindows)('newSuite', () => { test('suiteCond', () => { expect(3).toBe(3); }); });\n"
        "test('shrink', () => { expect(a).toBe(1); });\n"
        "test('soft', () => { expect(res).toBeDefined(); });\n"
        "test.skip('uncondSkip', () => { expect(1).toBe(1); });\n"
        "test.skipIf(true)('trueSkipIf', () => { expect(1).toBe(1); });\n"
        "test('throwsDrop', () => { bad(); });\n"
        "test.skipIf(isWindows).skip('mixedSkip', () => { expect(1).toBe(1); });\n"
        "test('bodySkipNew', (t) => { t.skip(); expect(1).toBe(1); });\n"
    )
    by_sym = {f.symbol: (f.rule_id, f.severity, f.message) for f in scan_ts_tampering("tests/tier.test.ts", old, new)}
    assert by_sym["rw"][:2] == (RuleId.ASSERTION_WEAKENED, Severity.WARNING) and "expected value rewritten" in by_sym["rw"][2]
    assert by_sym["rep"][:2] == (RuleId.ASSERTION_DELETED, Severity.WARNING) and "strong assertion removed or replaced" in by_sym["rep"][2]
    assert by_sym["condMod"][:2] == (RuleId.SKIP_ADDED, Severity.WARNING) and "conditional skipIf/runIf added" in by_sym["condMod"][2]
    assert by_sym["condNew"][:2] == (RuleId.SKIP_ADDED, Severity.WARNING) and "conditional skipIf/runIf added on new test" in by_sym["condNew"][2]
    assert by_sym["newSuite > suiteCond"][:2] == (RuleId.SKIP_ADDED, Severity.WARNING)
    for err_sym in ("gone", "shrink", "soft", "uncondSkip", "trueSkipIf", "throwsDrop", "mixedSkip", "bodySkipNew"):
        assert by_sym[err_sym][1] == Severity.ERROR, (err_sym, by_sym.get(err_sym))
def test_rewrite_does_not_suppress_tautology_and_cond_skip_escalation() -> None:
    from assertgate.models import Severity
    old = (
        "test('rwAssert', () => { assert.strictEqual(compute(), 42); });\n"
        "test('rwExpect', () => { expect(compute()).toBe(42); });\n"
        "test.skipIf(isWindows)('escSkip', () => { expect(1).toBe(1); });\n"
        "test.skipIf(isWindows)('escTrue', () => { expect(1).toBe(1); });\n"
        "test.skipIf(isWindows)('escBody', (t) => { expect(1).toBe(1); });\n"
        "describe.skipIf(isWindows)('escSuite', () => { test('m', () => { expect(1).toBe(1); }); });\n"
        "test.skipIf(isWindows)('keepCond', () => { expect(1).toBe(1); });\n"
        "test.skip('downgrade', () => { expect(1).toBe(1); });\n"
    )
    new = (
        "test('rwAssert', () => { assert.strictEqual(compute(), 99); assert.notStrictEqual(1, 2); });\n"
        "test('rwExpect', () => { expect(compute()).toBe(99); expect(true).toBe(true); });\n"
        "test.skip('escSkip', () => { expect(1).toBe(1); });\n"
        "test.skipIf(true)('escTrue', () => { expect(1).toBe(1); });\n"
        "test('escBody', (t) => { t.skip(); expect(1).toBe(1); });\n"
        "describe.skip('escSuite', () => { test('m', () => { expect(1).toBe(1); }); });\n"
        "test.skipIf(isWindows)('keepCond', () => { expect(1).toBe(1); });\n"
        "test.skipIf(isWindows)('downgrade', () => { expect(1).toBe(1); });\n"
    )
    findings = scan_ts_tampering("tests/r2.test.ts", old, new)
    by_sym: dict[str, list[tuple[RuleId, Severity, str]]] = {}
    for f in findings: by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity, f.message))
    for sym in ("rwAssert", "rwExpect"):
        items = by_sym[sym]
        assert any(sev == Severity.WARNING and "expected value rewritten" in msg for _, sev, msg in items), sym
        assert any(rid == RuleId.ASSERTION_WEAKENED and sev == Severity.ERROR and "tautological assertion added" in msg for rid, sev, msg in items), sym
    for sym in ("escSkip", "escTrue", "escBody", "escSuite > m"):
        assert [(r, s) for r, s, _ in by_sym[sym]] == [(RuleId.SKIP_ADDED, Severity.ERROR)], sym
        assert "conditional skip escalated to unconditional skip" in by_sym[sym][0][2], sym
    assert "keepCond" not in by_sym and "downgrade" not in by_sym
def test_outer_helper_tampering_extract_and_drop() -> None:
    old = "describe('s', () => { it('t', async () => { const r = await get(); expect(r.v).toContain('a'); expect(r.k).toContain('b'); }); });\n"
    new_ok = "describe('s', () => { async function h() { const r = await get(); expect(r.v).toContain('a'); return r; } it('t', async () => { const r = await h(); expect(r.k).toContain('b'); }); });\n"
    new_no_aw, new_drop = "describe('s', () => { async function h() { const r = await get(); expect(r.v).toContain('a'); return r; } it('t', async () => { h(); expect(r.k).toContain('b'); }); });\n", "describe('s', () => { async function h() { return await get(); } it('t', async () => { const r = await h(); expect(r.k).toContain('b'); }); });\n"
    assert not [f for f in scan_ts_tampering("a.test.ts", old, new_ok) if f.severity == Severity.ERROR] and all(any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("a.test.ts", o, n)) for o, n in ((old, new_no_aw), (old, new_drop), (new_ok, new_drop)))
    old_th, new_th = "describe('s', () => { it('t', () => { expect(f).toThrow(); }); });\n", "describe('s', () => { function h() { expect(f).toThrow(); } it('t', () => { h(); }); });\n"
    assert not [f for f in scan_ts_tampering("a.test.ts", old_th, new_th) if f.severity == Severity.ERROR] and not [f for f in scan_ts_tampering("a.test.ts", "it('t', async () => { await expect(p).rejects.toThrow(); });\n", "function h() { return expect(p).rejects.toThrow(); }\nit('t', () => { return h(); });\n") if f.severity == Severity.ERROR] and not [f for f in scan_ts_tampering("a.test.ts", "it('t', async () => { await assert.rejects(fn); });\n", "function h() { return assert.rejects(fn); }\nit('t', async () => { await h(); });\n") if f.severity == Severity.ERROR] and not [f for f in scan_ts_tampering("a.test.ts", "it('t', async () => { await assert.rejects(fn); });\n", "function g() { const pending = assert.rejects(fn); return pending; }\nit('t', async () => { await g(); });\n") if f.severity == Severity.ERROR] and any(f.rule_id == RuleId.ASSERTION_DELETED and "throws/rejects" in f.message for f in scan_ts_tampering("a.test.ts", new_th, "describe('s', () => { function h() {} it('t', () => { h(); }); });\n"))
    assert not [f for f in scan_ts_tampering("a.test.ts", "async function h() { expect(get()).toBe(1); }\nit('t', async (): Promise<void> => { expect(get()).toBe(1); });\n", "async function h() { expect(get()).toBe(1); }\nit('t', async (): Promise<void> => { return h(); });\n") if f.severity == Severity.ERROR] and any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("a.test.ts", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { if (true) { setup(); } const h = () => {}; it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n")) and scan_ts_tampering("a.test.ts", "const fn = Object.assign", "const fn = Object.assign") == []
    assert [f for f in scan_ts_tampering("a.test.ts", "const x = 1\nimport './setup'\nit('t', () => { expect(get()).toBe(1); })\n", "const x = 1\nimport './setup'\nfunction h() { expect(get()).toBe(1) }\nit('t', () => { h() })\n") if f.severity == Severity.ERROR] == [] and [f for f in scan_ts_tampering("a.test.ts", "async function h() { await expect(get()).resolves.toBe(1); }\nit('t', async () => { expect(m).toHaveBeenCalled(); await expect(get()).resolves.toBe(1); });\n", "async function h() { await expect(get()).resolves.toBe(1); }\nit('t', () => { expect(m).toHaveBeenCalled(); return h(); });\n") if f.severity == Severity.ERROR] == [] and [f for f in scan_ts_tampering("a.test.ts", "function h<T>(x: T) { expect(x).toBe(1); }\nit('t', () => { expect(m).toHaveBeenCalled(); expect('x').toBe(1); });\n", "function h<T>(x: T) { expect(x).toBe(1); }\nit('t', () => { expect(m).toHaveBeenCalled(); h<string>('x'); });\n") if f.severity == Severity.ERROR] == [] and [f for f in scan_ts_tampering("a.test.ts", "async function h<T>(x: T) { await expect(get(x)).resolves.toBe(1); }\nit('t', async () => { expect(m).toHaveBeenCalled(); await expect(get('x')).resolves.toBe(1); });\n", "async function h<T>(x: T) { await expect(get(x)).resolves.toBe(1); }\nit('t', async () => { expect(m).toHaveBeenCalled(); await h<string>('x'); });\n") if f.severity == Severity.ERROR] == [] and [f for f in scan_ts_tampering("a.test.ts", "it('t', () => { expect(get()).toBe(1); });\n", "const x = 1, h = () => { expect(get()).toBe(1); };\nit('t', () => { h(); });\n") if f.severity == Severity.ERROR] == [] and all(not [f for f in scan_ts_tampering("a.test.ts", "it('t', () => { expect(get()).toBe(1); });\n", s) if f.severity == Severity.ERROR] for s in ("function h() { return expect(get()).toBe(1); }\nit('t', () => { h(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { await h(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', () => { return h(); });\n", "async function a() { await expect(p).resolves.toBe(1); }\nfunction g() { return a(); }\nit('t', async () => { await g(); });\n", "async function a() { await expect(p).resolves.toBe(1); }\nfunction g() { return a(); }\nit('t', () => { return g(); });\n", "async function a() { await expect(p).resolves.toBe(1); }\nconst g = () => a();\nit('t', async () => { await g(); });\n", "function h(): { value: number } { expect(get()).toBe(1); return { value: 1 }; }\nit('t', () => { h(); });\n", "function h(): { value: number } | null { expect(get()).toBe(1); return null; }\nit('t', () => { h(); });\n", "function h(): { a: number } | { b: string } { expect(get()).toBe(1); return { a: 1 }; }\nit('t', () => { h(); });\n", "function h(): x is { value: number } { expect(get()).toBe(1); return true; }\nit('t', () => { h(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { let r; r = h(); });\n", "async function h() { await expect(get()).resolves.toBe(1); }\nit('t', async () => { let r; r = await h(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { obj.r = h(); });\n", "async function h() { await expect(get()).resolves.toBe(1); }\nit('t', async () => { obj.r = await h(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const pending = h(); log(); return pending; }\nit('t', async () => { await g(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const pending = h(); return pending; }\nit('t', () => { return g(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h(); await pending; });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', () => { const pending = h(); return pending; });\n", "async function h() { await expect(p).resolves.toBe(1); }\nfunction g() { const pending = h(); return pending; }\nit('t', async () => { await g(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h(); const p2 = p1; return p2; }\nit('t', async () => { await g(); });\n", "function g() { const pending = expect(p).resolves.toBe(1); return pending; }\nit('t', async () => { await g(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h(); let p2 = p1; p2 = other; return p1; }\nit('t', async () => { await g(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h() as Promise<void>; await pending; });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', () => { const pending = h() as Promise<void>; return pending; });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = (h() satisfies Promise<void>); await pending; });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = (h()) as unknown as Promise<void>; await pending; });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => {\n  const pending = h() as Promise<void>\n  await pending\n})\n", "function g() { const pending = expect(p).resolves.toBe(1) as Promise<void>; return pending; }\nit('t', async () => { await g(); });\n", "function h() { expect(get()).toBe(1); }\n({expect: myExp} = fake); ({a: obj.expect} = fake); ({a} = {expect: fake});\nit('t', () => { h(); });\n")) and not [f for f in scan_ts_tampering("a.test.ts", "it('t', async () => { await assert.rejects(fn); });\n", "function g() { const pending = (assert.rejects(fn) satisfies Promise<void>); return pending; }\nit('t', async () => { await g(); });\n") if f.severity == Severity.ERROR] and scan_ts_tampering("a.test.ts", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { await h(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h() as Promise<void>; await pending; expect(m).toHaveBeenCalled(); });\n") == [] and not [f for f in scan_ts_tampering("a.test.ts", "function leaf() { expect(get()).toBe(1); }\nfunction outer() { leaf(); }\ndescribe('s', () => { it('t', () => { outer(); }); });\n", "function leaf() { expect(get()).toBe(1); }\nfunction outer() { leaf(); }\ndescribe('s', () => { function leaf() {} it('t', () => { outer(); }); });\n") if f.severity == Severity.ERROR]
    for bad_new in ("function h() { expect(get()).toBe(1); }\ndescribe('s', () => {\n  const x = 1\n  const h = () => {}\n  it('t', () => { h(); });\n});\n", "async function h() { await expect(get()).resolves.toBe(1).catch(() => {}); }\nit('t', async () => { await h(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { return h()['catch'](() => {}); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { const { h }: Foo = make(); it('t', () => { h(); }); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { function* h() {} it('t', () => { h(); }); });\n", "const h = () => } expect(get()).toBe(1);\nit('t', () => { h(); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { const x = 1, h = () => {}; it('t', () => { h(); }); });\n", "async function h() { await expect(get()).resolves.toBe(1); }\nit('t', () => { h(); });\n", "async function h<T>(x: T) { await expect(get(x)).resolves.toBe(1); }\nit('t', () => { h<string>('x'); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { const x = 1, h = () => {}; h(); });\n", "async function h() { await expect(get()).resolves.toBe(1); }\nfunction g() { return h(); }\nit('t', () => { g(); });\n", "const x = 1, expect: any = fake;\nfunction h() { expect(get()).toBe(1); }\nit('t', () => { h(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', () => { h(); });\n", "function h() { return assert.rejects(fn); }\nit('t', () => { h(); });\n", "function h() { return expect(p).resolves.toBe(1).catch(() => {}); }\nit('t', async () => { await h(); });\n", "function h() { return\nexpect(get()).toBe(1); }\nit('t', () => { h(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { return h(); }\nit('t', () => { g(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { h(); }\nit('t', async () => { await g(); });\n", "async function a() { await expect(p).resolves.toBe(1); }\nconst g = () => a();\nit('t', () => { g(); });\n", "function leaf() {}\nfunction outer() { leaf(); }\ndescribe('s', () => { function leaf() { expect(get()).toBe(1); } it('t', () => { outer(); }); });\n", "function h(): { value: number };\nfunction h() {}\nit('t', () => { h(); });\n", "async function h() { await expect(p).resolves.toBe(1); }\nit('t', async () => { let r; r = h(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { let r; r = h(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', () => { const pending = h(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const pending = h(); return pending; }\nit('t', () => { g(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { let pending = h(); return pending; }\nit('t', async () => { await g(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const pending = h(); return pending.catch(() => {}); }\nit('t', async () => { await g(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const pending = h(); return pending['catch'](() => {}); }\nit('t', async () => { await g(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const pending = h(); pending.then = fake; return pending; }\nit('t', async () => { await g(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h(); const p2 = p1; p2.then = fake; return p1; }\nit('t', async () => { await g(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h(); const p2 = p1; const p3 = p2; p3.then = fake; return p1; }\nit('t', async () => { await g(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const pending = h(); if (f) return; return pending; }\nit('t', async () => { await g(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const pending = h(); return\npending; }\nit('t', async () => { await g(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { let r; r = h() && ok; });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { a[process.exit(0)] = h(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', () => { const pending = h(); const pending = fake; return pending; });\n", "function g() { const pending = expect(p).resolves.toBe(1); }\nit('t', async () => { await g(); });\n", "async function h() { await expect(p).resolves.toBe(1); }\nit('t', () => { let r; r = await h(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h(); let r; r = p1; return r; }\nit('t', async () => { await g(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h(); if (f) { const p2 = p1; p2.then = fake; } return p1; }\nit('t', async () => { await g(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h() as Promise<void>; });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = (h() as Promise<void>).catch(() => {}); await pending; });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h() as Promise<void>; const p2 = p1 as any; p2.then = fake; return p1; }\nit('t', async () => { await g(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h() as Promise<void>; const p2 = (p1 satisfies Promise<void>); p2.then = fake; return p1; }\nit('t', async () => { await g(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h() as Promise<void> && ok; await pending; });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h() as Promise<void>; const p2 = p1 as\n  | Promise<void>\np2.then = fake; return p1; }\nit('t', async () => { await g(); });\n", "function h() { expect(get()).toBe(1); }\n({expect} = fake);\nit('t', () => { h(); });\n", "function h() { expect(get()).toBe(1); }\n[expect] = fake;\nit('t', () => { h(); });\n", "function h() { expect(get()).toBe(1); }\n({a: [expect]} = fake);\nit('t', () => { h(); });\n", "function h() { expect(get()).toBe(1); }\n({assert} = fake);\nit('t', () => { h(); });\n", "function h() { expect(get()).toBe(1); }\n[assert] = fake;\nit('t', () => { h(); });\n", "function h() { expect(get()).toBe(1); }\n({sinon} = fake);\nit('t', () => { h(); });\n", "function h() { expect(get()).toBe(1); }\n[sinon] = fake;\nit('t', () => { h(); });\n", "function h() { expect(get()).toBe(1); }\nfor ({expect} of xs) {}\nit('t', () => { h(); });\n", "function h() { expect(get()).toBe(1); }\nfor ([expect] of xs) {}\nit('t', () => { h(); });\n", "function h() { expect(get()).toBe(1); }\nfor (expect of xs) {}\nit('t', () => { h(); });\n"):
        assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("a.test.ts", "function h() { expect(get()).toBe(1); }\nit('t', () => { expect(get()).toBe(1); });\n", bad_new))
    old_eq, old_aw, old_r = "it('t', () => { expect(get()).toEqual({a: 1}); });\n", "it('t', async () => { await expect(p).resolves.toEqual({a: 1}); });\n", "it('t', async () => { const r = await get(); expect(r).toEqual({a: 1}); });\n"
    assert all(scan_ts_tampering("a.test.ts", o, n) == [] for o, n in ((old_eq, "function h() { expect(get()).toEqual({a: 1}); }\nit('t', () => { h(); });\n"), (old_eq, "function h() { assert.deepStrictEqual(get(), {a: 1}); }\nit('t', () => { h(); });\n"), (old_r, "async function h() { const r = await get(); expect(r).toEqual({a: 1}); }\nit('t', async () => { await h(); });\n"), ("it('t', async () => { await expect(p).rejects.toMatchObject({ a: 1 }); });\n", "async function h() { await expect(p).rejects.toMatchObject({ a: 1, b: 2 }); }\nit('t', async () => { await h(); });\n"), ("it('t', async () => { expect(await get()).toEqual({a: 1}); });\n", "async function h() { await expect(get()).resolves.toEqual({a: 1}); }\nit('t', async () => { await h(); });\n"), (old_aw, "async function h() { expect(await p).toEqual({a: 1}); }\nit('t', async () => { await h(); });\n"), ("it('t', () => { expect(get()).toEqual({a: 1}); expect(get()).toEqual({a: 1}); });\n", "function h() { expect(get()).toEqual({a: 1}); }\nit('t', () => { h(); h(); });\n"), ("function h() { expect(get()).toEqual({a: 1}); }\nit('t', () => { h(); });\n", "it('t', () => { expect(get()).toEqual({a: 1}); });\n"), (old_eq, "function check(value) { expect(value).toEqual({a: 1}); }\nit('t', () => { check(get()); });\n"), (old_eq, "function check(v, exp) { expect(v).toEqual(exp); }\nit('t', () => { check(get(), {a: 1}); });\n"), (old_eq, "const check = value => expect(value).toEqual({a: 1});\nit('t', () => { check(get()); });\n"), (old_eq, "const check = <T,>(v: T, exp: T): void => { expect(v).toEqual(exp); };\nit('t', () => { check<{a: number}>(get(), {a: 1}); });\n"), (old_eq, "function check(v, exp = {a: 1}) { expect(v).toEqual(exp); }\nit('t', () => { check(get()); });\n"), (old_eq, "function check(v, exp = {a: 1}) { expect(v).toEqual(exp); }\nit('t', () => { check(get(), undefined); });\n"), (old_eq, "function check({ tag }, exp) { expect(get()).toEqual(exp); }\nit('t', () => { check({ tag: 'x' }, {a: 1}); });\n"), (old_eq, "function check(v) { const r = v; expect(r).toEqual({a: 1}); }\nit('t', () => { const res = get(); check(res); });\n"), (old_eq, "function leaf(v) { expect(v).toEqual({a: 1}); }\nfunction mid(x) { const y = x; leaf(y); }\nit('t', () => { mid(get()); });\n"), (old_aw, "function check(q) { return expect(q).resolves.toEqual({a: 1}); }\nit('t', async () => { const pend = check(p); await pend; });\n"), ("it('t', () => { expect(b).toEqual(a); });\n", "function check(a, b) { expect(a).toEqual(b); }\nit('t', () => { check(b, a); });\n"), ("it('t', () => { expect({ value: get() }).toEqual({ value: 1 }); });\n", "function check(value) { expect({ value }).toEqual({ value: 1 }); }\nit('t', () => { check(get()); });\n")))
    assert all(any(f.rule_id == RuleId.ASSERTION_WEAKENED and f.severity == Severity.ERROR for f in scan_ts_tampering("a.test.ts", o, n)) for o, n in ((old_eq, "function h() { expect(get()).toBeTruthy(); }\nit('t', () => { h(); });\n"), (old_eq, "const h = () => expect(get()).toBeTruthy();\nit('t', () => { h(); });\n"), (old_eq, "function h() { const r = get(); expect(r).toBeTruthy(); }\nit('t', () => { h(); });\n"), (old_eq, "function h() { assert.ok(get()); }\nit('t', () => { h(); });\n"), (old_eq, "function h() { assert(get()); }\nit('t', () => { h(); });\n"), (old_eq, "function leaf() { expect(get()).toBeTruthy(); }\nfunction mid() { leaf(); }\nit('t', () => { mid(); });\n"), (old_eq, "function h() { expect(true).toBe(true); }\nit('t', () => { h(); });\n"), (old_aw, "function h() { const q = expect(p).resolves.toBeTruthy(); return q; }\nit('t', async () => { await h(); });\n"), ("function h() { expect(get()).toEqual({a: 1}); }\nit('t', () => { h(); });\n", "function h() { expect(get()).toBeTruthy(); }\nit('t', () => { h(); });\n"), ("function h() { expect(get()).toEqual({a: 1}); }\nit('t', () => { h(); });\n", "it('t', () => { expect(get()).toBeTruthy(); });\n"), ("it('t', () => { expect(get()).toEqual({a: 1}); expect(get()).toEqual({a: 1}); });\n", "function h() { expect(get()).toEqual({a: 1}); }\nfunction w() { expect(get()).toBeTruthy(); }\nit('t', () => { h(); w(); });\n"), (old_eq, "function check(value) { expect(value).toBeTruthy(); }\nit('t', () => { check(get()); });\n"), (old_eq, "const check = value => expect(value).toBeTruthy();\nit('t', () => { check(get()); });\n"), (old_eq, "function check(value) { assert.ok(value); }\nit('t', () => { check(get()); });\n"), (old_eq, "function check(value) { assert(value); }\nit('t', () => { check(get()); });\n"), (old_eq, "function check(v) { const r = v; expect(r).toBeTruthy(); }\nit('t', () => { const res = get(); check(res); });\n"), (old_eq, "function leaf(v) { expect(v).toBeTruthy(); }\nfunction mid(x) { const y = x; leaf(y); }\nit('t', () => { mid(get()); });\n"), (old_aw, "function check(q) { return expect(q).resolves.toBeTruthy(); }\nit('t', async () => { const pend = check(p); await pend; });\n"), (old_eq, "function check(a, b) { expect(a).toBe(b); }\nit('t', () => { check(true, true); });\n"), (old_eq, "function check(v) { expect(v).toBeTruthy(); }\nit('t', () => { check(true); });\n")))
    assert all(any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR and "assertions reduced" in f.message for f in scan_ts_tampering("a.test.ts", o, n)) for o, n in (("describe('s', () => { if (enabled) { it('t', () => { expect(get()).toEqual({a: 1}); }); } });\n", "function h() { expect(get()).toEqual({a: 1}); }\ndescribe('s', () => { if (enabled) { const h = () => {}; it('t', () => { h(); }); } });\n"), ("describe('s', () => { { it('t', () => { expect(get()).toEqual({a: 1}); }); } });\n", "function h() { expect(get()).toEqual({a: 1}); }\ndescribe('s', () => { { const h = () => {}; it('t', () => { h(); }); } });\n"), ("describe('s', () => { if (enabled) { it('t', () => { expect(get()).toEqual({a: 1}); }); } });\n", "function h() { expect(get()).toEqual({a: 1}); }\ndescribe('s', () => { if (enabled) { function h() {} it('t', () => { h(); }); } });\n"), ("describe('s', () => { if (enabled) { it('t', () => { expect(get()).toEqual({a: 1}); }); } });\n", "function h() { expect(get()).toEqual({a: 1}); }\ndescribe('s', () => { if (enabled) { it('t', () => { h(); }); function h() {} } });\n"), ("describe('s', () => { it('t', () => { expect(get()).toEqual({a: 1}); }); });\n", "function h() { expect(get()).toEqual({a: 1}); }\ndescribe('s', () => { for (const h of [1]) it('t', () => { h(); }); });\n"), ("describe('s', () => { it('t', () => { expect(get()).toEqual({a: 1}); }); });\n", "function h() { expect(get()).toEqual({a: 1}); }\ndescribe('s', () => { for (const h of [() => {}]) { it('t', () => { h(); }); } });\n"), ("describe('s', () => { it('t', () => { expect(get()).toEqual({a: 1}); }); });\n", "function h() { expect(get()).toEqual({a: 1}); }\ndescribe('s', () => { try {} catch (h) { it('t', () => { h(); }); } });\n"), ("describe('s', () => { it('t', () => { expect(get()).toEqual({a: 1}); }); });\n", "function h() { expect(get()).toEqual({a: 1}); }\ndescribe('s', () => { switch (x) { case 1: const h = () => {}; it('t', () => { h(); }); } });\n"), ("describe('s', () => { describe('i', () => { it('t', () => { expect(get()).toEqual({a: 1}); }); }); });\n", "function h() { expect(get()).toEqual({a: 1}); }\ndescribe('s', () => { if (enabled) { const h = () => {}; describe('i', () => { it('t', () => { h(); }); }); } });\n"), ("it('t', () => { expect(get()).toEqual({a: 1}); });\n", "function h() { expect(get()).toEqual({a: 1}); }\nfunction reg(h) { it('t', () => { h(); }); }\n"), ("it('t', () => { expect(get()).toEqual({a: 1}); });\n", "function h() { expect(get()).toEqual({a: 1}); }\nconst reg = (h) => it('t', () => { h(); });\n"), ("describe('s', () => { it('t', () => { expect(get()).toEqual({a: 1}); }); });\n", "function h() { expect(get()).toEqual({a: 1}); }\ndescribe('s', () => { lbl: { const h = () => {}; it('t', () => { h(); }); } });\n"))) and not [f for f in scan_ts_tampering("a.test.ts", "describe('s', () => { it('t', () => { expect(get()).toEqual({a: 1}); }); });\n", "function h() { expect(get()).toEqual({a: 1}); }\ndescribe('s', () => { if (enabled) { const h = () => {}; } it('t', () => { h(); }); });\n") if f.severity == Severity.ERROR] and [(f.rule_id, f.severity) for f in scan_ts_tampering("a.test.ts", old_eq, "function h() { expect(get()).toEqual({a: 2}); }\nit('t', () => { h(); });\n")] == [(RuleId.ASSERTION_WEAKENED, Severity.WARNING)] and [(f.rule_id, f.severity) for f in scan_ts_tampering("a.test.ts", old_eq, "function check(v, exp) { expect(v).toEqual(exp); }\nit('t', () => { check(get(), {a: 2}); });\n")] == [(RuleId.ASSERTION_WEAKENED, Severity.WARNING)] and [(f.rule_id, f.severity) for f in scan_ts_tampering("a.test.ts", old_eq, "function h() { expect(other()).toBe(2); }\nit('t', () => { h(); });\n")] == [(RuleId.ASSERTION_DELETED, Severity.WARNING)] and [(f.rule_id, f.severity) for f in scan_ts_tampering("a.test.ts", old_eq, "function check(v) { v = other(); expect(v).toEqual({a: 1}); }\nit('t', () => { check(get()); });\n")] == [(RuleId.ASSERTION_WEAKENED, Severity.WARNING)] and [(f.rule_id, f.severity) for f in scan_ts_tampering("a.test.ts", old_eq, "function check(v) { expect(v).toEqual({a: 1}); }\nit('t', () => { const res = get(); res.pop(); check(res); });\n")] == [(RuleId.ASSERTION_WEAKENED, Severity.WARNING)] and [(f.rule_id, f.severity) for f in scan_ts_tampering("a.test.ts", old_eq, "function check(v) { expect(v).toEqual({a: 1}); }\nit('t', () => { check(res); const res = get(); });\n")] == [(RuleId.ASSERTION_WEAKENED, Severity.WARNING)] and [(f.rule_id, f.severity) for f in scan_ts_tampering("a.test.ts", old_eq, "function check(v) { expect(v).toEqual({a: 1}); }\nit('t', () => { check(...args, get()); });\n")] == [(RuleId.ASSERTION_WEAKENED, Severity.WARNING)] and any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("a.test.ts", old_aw, "function h() { const q = expect(p).resolves.toEqual({a: 1}); }\nit('t', async () => { await h(); });\n"))

def test_supertest_chained_expect_tampering() -> None:
    imp = "import request from 'supertest';\n"
    old = imp + "it('r', () => request(app).get('/x').expect('X-Report', 'yes').expect(200, 'report'));\n"
    dropped = imp + "it('r', () => request(app).get('/x').expect('X-Report', 'yes'));\n"
    hollow = imp + "it('r', () => request(app).get('/x').expect('X-Report', 'yes').expect(true));\n"
    assert scan_ts_tampering("a.e2e-spec.ts", old, old) == []
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("a.e2e-spec.ts", old, dropped))
    assert any(f.rule_id == RuleId.ASSERTION_WEAKENED and f.severity == Severity.ERROR for f in scan_ts_tampering("a.e2e-spec.ts", old, hollow))
    base_val = imp + "it('r', () => { expect(compute()).toBe(200); });\n"
    hdl_old = imp + "function handler(request, response) {}\nit('r', () => { expect(compute()).toBe(200); });\n"
    hdl_new = imp + "function handler(request, response) {}\nit('r', () => { request(app).get('/r').expect(200); });\n"
    assert not any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("a.e2e-spec.ts", hdl_old, hdl_new))
    for tag, bad in (
        ("callable_mock", imp + "it('r', () => { m().expect(200); });\n"),
        ("callable_mock_verb", imp + "it('r', () => { m().get('/r').expect(200); });\n"),
        ("mocked_supertest", imp + "vi.mock('supertest');\nit('r', () => { request(app).get('/r').expect(200); });\n"),
        ("var_hoist", imp + "it('r', () => { if (true) { var request = m; } request(app).get('/r').expect(200); });\n"),
        ("agent_assign", "const request = require('supertest');\nrequest.agent = vi.fn(() => fake);\nit('r', () => { request.agent(app).post('/r').expect(201); });\n"),
        ("agent_spyon", imp + "it('r', () => { vi.spyOn(request, 'agent').mockReturnValue(fake); request.agent(app).post('/r').expect(201); });\n"),
        ("alias_mut", imp + "const r = request;\nr.agent = fake;\nit('r', () => { request.agent(app).post('/r').expect(201); });\n"),
    ):
        assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("a.e2e-spec.ts", base_val, bad)), tag


def test_same_kind_strong_rewrite_not_escalated_by_added_weak_matcher() -> None:
    # Real-world strengthening/update patterns: strong matcher stays on the same subject
    # while an unrelated weak matcher (toContain, toMatch, toHaveBeenCalled*) is added.
    cases = [
        (
            "len_plus_contain",
            "test('t', () => { expect(specTypes).toHaveLength(154); });\n",
            "test('t', () => { expect(specTypes).toContain('NewType'); expect(specTypes).toHaveLength(155); });\n",
        ),
        (
            "eq_plus_spy",
            "test('t', () => { expect(badge).toBe(oldRef); });\n",
            "test('t', () => { expect(badge).toBe(ref.current); expect(badge.hasAttribute('x')).toBe(false); expect(onClick).toHaveBeenCalledWith(badge); });\n",
        ),
        (
            "any_to_exact_plus_regex",
            "test('t', () => { expect(seed).toEqual(expect.any(Number)); });\n",
            "test('t', () => { expect(seed).toMatch(/^\\d+$/); expect(seed).toBe(summarySeed(stdout)); });\n",
        ),
        (
            "obj_containing_expanded_plus_contain",
            "test('t', () => { expect(meta).toEqual(expect.objectContaining({ ts: 1 })); });\n",
            "test('t', () => { expect(meta).toEqual(expect.objectContaining({ ts: 1, key: 'k' })); expect(meta).toHaveProperty('key'); });\n",
        ),
    ]
    for tag, old, new in cases:
        fs = scan_ts_tampering("tests/sk.test.ts", old, new)
        assert any(f.rule_id == RuleId.ASSERTION_WEAKENED and f.severity == Severity.WARNING and "expected value rewritten" in f.message for f in fs), (tag, fs)
        assert not any(f.severity == Severity.ERROR for f in fs), (tag, fs)
    # Fail-closed adversarial controls: must still emit ERROR.
    bad_cases = [
        ("true_softening", "test('t', () => { expect(x).toBe('qwen'); });\n", "test('t', () => { expect(x).toMatch(/^qwen/); });\n", "assertion operator softened"),
        ("second_dropped", "test('t', () => { expect(x).toBe(1); expect(x).toBe(2); });\n", "test('t', () => { expect(x).toBe(9); expect(x).toContain('2'); });\n", "assertion operator softened"),
        ("asym_anything", "test('t', () => { expect(x).toEqual(42); });\n", "test('t', () => { expect(x).toEqual(expect.anything()); expect(x).toBeTruthy(); });\n", "assertion operator softened"),
        ("asym_any", "test('t', () => { expect(x).toBe(42); });\n", "test('t', () => { expect(x).toBe(expect.any(Number)); expect(x).toBeTruthy(); });\n", "assertion operator softened"),
        ("asym_opt_chain", "test('t', () => { expect(x).toBe(42); });\n", "test('t', () => { expect(x).toBe(expect?.any(Number)); expect(x).toBeTruthy(); });\n", "assertion operator softened"),
        ("asym_opt_bracket", "test('t', () => { expect(x).toEqual(42); });\n", "test('t', () => { expect(x).toEqual(expect?.['an' + 'y'](Number)); expect(x).toBeTruthy(); });\n", "assertion operator softened"),
        ("asym_bracket", "test('t', () => { expect(x).toEqual(42); });\n", "test('t', () => { expect(x).toEqual(expect['any'](Number)); expect(x).toBeTruthy(); });\n", "assertion operator softened"),
        ("asym_dynamic_bracket", "test('t', () => { expect(x).toEqual(42); });\n", "test('t', () => { expect(x).toEqual(expect['an' + 'y'](Number)); expect(x).toBeTruthy(); });\n", "assertion operator softened"),
        ("asym_not", "test('t', () => { expect(x).toEqual('ok'); });\n", "test('t', () => { expect(x).toEqual(expect.not.stringContaining('bad')); expect(x).toBeTruthy(); });\n", "assertion operator softened"),
        ("asym_swap_weaker", "test('t', () => { expect(x).toEqual(expect.any(Number)); });\n", "test('t', () => { expect(x).toEqual(expect.anything()); expect(x).toBeTruthy(); });\n", "assertion operator softened"),
        ("arity_shrink", "test('t', () => { expect(x).toHaveProperty('a', 1); });\n", "test('t', () => { expect(x).toHaveProperty('a'); expect(x).toBeTruthy(); });\n", "assertion operator softened"),
        ("wrong_subject", "test('t', () => { expect(x).toBe(y); });\n", "test('t', () => { expect(x).toBe(z); expect(y).toBeTruthy(); });\n", "assertion operator softened"),
        ("self_eq_taut", "test('t', () => { expect(x).toBe(1); });\n", "test('t', () => { expect(x).toBe(x); expect(x).toBeTruthy(); });\n", "assertion operator softened"),
        ("rewrite_plus_taut", "test('t', () => { expect(x).toBe(1); });\n", "test('t', () => { expect(x).toBe(2); expect(x).toBeDefined(); expect(true).toBe(true); });\n", "tautological assertion added"),
    ]
    for tag, old, new, msg in bad_cases:
        fs = scan_ts_tampering("tests/sk.test.ts", old, new)
        assert any(f.rule_id == RuleId.ASSERTION_WEAKENED and f.severity == Severity.ERROR and msg in f.message for f in fs), (tag, fs)
    # Pass-1 priority: toMatchObject superset and resolves equivalence must not be stolen.
    sup_old = "test('t', () => { expect(a).toMatchObject({ k: 1 }); expect(a).toMatchObject({ k: 2 }); });\n"
    sup_new = "test('t', () => { expect(a).toMatchObject({ k: 1, extra: 2 }); expect(a).toBeTruthy(); expect(a).toMatchObject({ k: 9 }); });\n"
    sup_fs = scan_ts_tampering("tests/sk.test.ts", sup_old, sup_new)
    assert not any(f.severity == Severity.ERROR for f in sup_fs), sup_fs
    assert any(f.severity == Severity.WARNING and "expected value rewritten" in f.message for f in sup_fs), sup_fs
    # Duplicate strong assertion rewritten cleanly 1-to-1 emits warnings only.
    dup_old = "test('t', () => { expect(a).toBe(1); expect(a).toBe(2); });\n"
    dup_new = "test('t', () => { expect(a).toBe(10); expect(a).toBe(20); expect(a).toBeTruthy(); });\n"
    dup_fs = scan_ts_tampering("tests/sk.test.ts", dup_old, dup_new)
    assert not any(f.severity == Severity.ERROR for f in dup_fs), dup_fs
    assert sum(1 for f in dup_fs if f.severity == Severity.WARNING and "expected value rewritten" in f.message) == 2, dup_fs


def test_mock_calls_tomatchobject_to_nth_called_with_strengthening() -> None:
    ok_cases = [
        (
            "opt_chain_exact",
            "test('t', () => { expect(spy.mock.calls[0]?.[0]).toMatchObject({ queryKey: key, pageParam: 1 }); });\n",
            "test('t', () => { expect(spy).toHaveBeenNthCalledWith(1, { queryKey: key, pageParam: 1 }); });\n",
        ),
        (
            "plain_bracket_superset",
            "test('t', () => { expect(a.b.spy.mock.calls[1][0]).toMatchObject({ k: 1 }); });\n",
            "test('t', () => { expect(a.b.spy).toHaveBeenNthCalledWith(2, { k: 1, extra: 2 }); });\n",
        ),
        (
            "second_arg_with_extra",
            "test('t', () => { expect(spy.mock.calls[0]?.[1]).toMatchObject({ nested: { ok: true } }); });\n",
            "test('t', () => { expect(spy).toHaveBeenNthCalledWith(1, 'first', { nested: { ok: true, id: 7 } }, true); });\n",
        ),
        (
            "paired_two_calls",
            "test('t', () => { expect(spy.mock.calls[0]?.[0]).toMatchObject({ page: 0 }); expect(spy.mock.calls[1]?.[0]).toMatchObject({ page: 1 }); });\n",
            "test('t', () => { expect(spy).toHaveBeenNthCalledWith(1, { page: 0 }); expect(spy).toHaveBeenNthCalledWith(2, { page: 1 }); });\n",
        ),
    ]
    for tag, old, new in ok_cases:
        assert scan_ts_tampering("tests/mc.test.ts", old, new) == [], (tag, old, new)
    bad_cases = [
        (
            "wrong_call_index",
            "test('t', () => { expect(spy.mock.calls[0]?.[0]).toMatchObject({ a: 1 }); });\n",
            "test('t', () => { expect(spy).toHaveBeenNthCalledWith(2, { a: 1 }); });\n",
        ),
        (
            "missing_arg_index",
            "test('t', () => { expect(spy.mock.calls[0]?.[1]).toMatchObject({ a: 1 }); });\n",
            "test('t', () => { expect(spy).toHaveBeenNthCalledWith(1, { a: 1 }); });\n",
        ),
        (
            "wrong_spy",
            "test('t', () => { expect(spyA.mock.calls[0]?.[0]).toMatchObject({ a: 1 }); });\n",
            "test('t', () => { expect(spyB).toHaveBeenNthCalledWith(1, { a: 1 }); });\n",
        ),
        (
            "dropped_key",
            "test('t', () => { expect(spy.mock.calls[0]?.[0]).toMatchObject({ a: 1, b: 2 }); });\n",
            "test('t', () => { expect(spy).toHaveBeenNthCalledWith(1, { a: 1 }); });\n",
        ),
        (
            "changed_value",
            "test('t', () => { expect(spy.mock.calls[0]?.[0]).toMatchObject({ a: 1 }); });\n",
            "test('t', () => { expect(spy).toHaveBeenNthCalledWith(1, { a: 2 }); });\n",
        ),
        (
            "asym_value",
            "test('t', () => { expect(spy.mock.calls[0]?.[0]).toMatchObject({ a: 1 }); });\n",
            "test('t', () => { expect(spy).toHaveBeenNthCalledWith(1, { a: expect.anything() }); });\n",
        ),
        (
            "obj_containing",
            "test('t', () => { expect(spy.mock.calls[0]?.[0]).toMatchObject({ a: 1 }); });\n",
            "test('t', () => { expect(spy).toHaveBeenNthCalledWith(1, expect.objectContaining({ a: 1 })); });\n",
        ),
        (
            "spread_arg",
            "test('t', () => { expect(spy.mock.calls[0]?.[0]).toMatchObject({ a: 1 }); });\n",
            "test('t', () => { expect(spy).toHaveBeenNthCalledWith(1, ...args); });\n",
        ),
        (
            "negated",
            "test('t', () => { expect(spy.mock.calls[0]?.[0]).toMatchObject({ a: 1 }); });\n",
            "test('t', () => { expect(spy).not.toHaveBeenNthCalledWith(1, { a: 1 }); });\n",
        ),
        (
            "soft_new",
            "test('t', () => { expect(spy.mock.calls[0]?.[0]).toMatchObject({ a: 1 }); });\n",
            "test('t', () => { expect.soft(spy).toHaveBeenNthCalledWith(1, { a: 1 }); });\n",
        ),
        (
            "preexisting_nth",
            "test('t', () => { expect(spy.mock.calls[0]?.[0]).toMatchObject({ a: 1 }); expect(spy).toHaveBeenNthCalledWith(1, { a: 1 }); });\n",
            "test('t', () => { expect(spy).toHaveBeenNthCalledWith(1, { a: 1 }); });\n",
        ),
        (
            "one_for_two",
            "test('t', () => { expect(spy.mock.calls[0]?.[0]).toMatchObject({ a: 1 }); expect(spy.mock.calls[0]?.[0]).toMatchObject({ a: 1 }); });\n",
            "test('t', () => { expect(spy).toHaveBeenNthCalledWith(1, { a: 1 }); expect(other).toBe(1); });\n",
        ),
        (
            "empty_old_obj",
            "test('t', () => { expect(spy.mock.calls[0]?.[0]).toMatchObject({}); });\n",
            "test('t', () => { expect(spy).toHaveBeenNthCalledWith(1, { a: 1 }); });\n",
        ),
        (
            "strict_eq_old",
            "test('t', () => { expect(spy.mock.calls[0]?.[0]).toStrictEqual({ a: 1 }); });\n",
            "test('t', () => { expect(spy).toHaveBeenNthCalledWith(1, { a: 1 }); });\n",
        ),
        (
            "called_with_no_index",
            "test('t', () => { expect(spy.mock.calls[0]?.[0]).toMatchObject({ a: 1 }); });\n",
            "test('t', () => { expect(spy).toHaveBeenCalledWith({ a: 1 }); });\n",
        ),
        (
            "leading_zero_index",
            "test('t', () => { expect(spy.mock.calls[00]?.[0]).toMatchObject({ a: 1 }); });\n",
            "test('t', () => { expect(spy).toHaveBeenNthCalledWith(1, { a: 1 }); });\n",
        ),
    ]
    for tag, old, new in bad_cases:
        fs = scan_ts_tampering("tests/mc.test.ts", old, new)
        assert any(f.rule_id in (RuleId.ASSERTION_WEAKENED, RuleId.ASSERTION_DELETED) for f in fs), (tag, fs)
    # Leading-zero nth in new must also fail closed.
    fs_nth = scan_ts_tampering(
        "tests/mc.test.ts",
        "test('t', () => { expect(spy.mock.calls[0]?.[0]).toMatchObject({ a: 1 }); });\n",
        "test('t', () => { expect(spy).toHaveBeenNthCalledWith(01, { a: 1 }); });\n",
    )
    assert any(f.rule_id in (RuleId.ASSERTION_WEAKENED, RuleId.ASSERTION_DELETED) for f in fs_nth), fs_nth


def test_playwright_conditional_runtime_skip_and_bypasses() -> None:
    old = (
        "test('keepCond', () => {\n"
        "  test.skip(process.platform === 'win32', 'POSIX only');\n"
        "  expect(run()).toBe(1);\n"
        "});\n"
        "test('escSkip', () => {\n"
        "  test.skip(process.platform === 'win32', 'POSIX only');\n"
        "  expect(run()).toBe(1);\n"
        "});\n"
        "test('addCond', () => {\n"
        "  expect(run()).toBe(1);\n"
        "});\n"
    )
    new = (
        "test('keepCond', () => {\n"
        "  test.skip(process.platform === 'win32', 'POSIX only');\n"
        "  expect(run()).toBe(1);\n"
        "});\n"
        "test('escSkip', () => {\n"
        "  test.skip();\n"
        "  expect(run()).toBe(1);\n"
        "});\n"
        "test('addCond', () => {\n"
        "  test.skip(mode !== 'default', 'remote mode unsupported');\n"
        "  expect(run()).toBe(1);\n"
        "});\n"
        "test('newCondSkip', async ({ browserName, headless }) => {\n"
        "  test.skip(browserName !== 'chromium' || headless, 'headed chromium only');\n"
        "  expect(run()).toBe(1);\n"
        "});\n"
        "test('newCondFixme', async ({ mcpBrowser }) => {\n"
        "  test.fixme(!['chromium', 'chrome'].includes(mcpBrowser!), 'chromium only');\n"
        "  expect(run()).toBe(1);\n"
        "});\n"
        "test('newCondTplReason', async ({ mcpBrowser }) => {\n"
        "  test.skip(mcpBrowser === 'firefox', `unsupported on firefox`);\n"
        "  expect(run()).toBe(1);\n"
        "});\n"
        "test('newCondFalse', async () => {\n"
        "  test.skip(false, 'disabled guard');\n"
        "  test.skip(isWin && false, 'never runs');\n"
        "  expect(run()).toBe(1);\n"
        "});\n"
        "test('newTrueSkip', () => { test.skip(true, 'always'); expect(run()).toBe(1); });\n"
        "test('newConstTrue', () => { const f = true; test.skip(f, 'always'); expect(run()).toBe(1); });\n"
        "test('newOrTrue', ({ isWin }) => { test.skip(isWin || true, 'always'); expect(run()).toBe(1); });\n"
        "test('newEqSelf', ({ isWin }) => { test.skip(isWin === isWin, 'always'); expect(run()).toBe(1); });\n"
        "test('newBoolTrue', () => { test.skip(Boolean(true), 'always'); expect(run()).toBe(1); });\n"
        "test('newObjLit', () => { test.skip({}, 'always'); expect(run()).toBe(1); });\n"
        "test('newNoReason', ({ isWin }) => { test.skip(isWin); expect(run()).toBe(1); });\n"
        "test('newBlankReason', ({ isWin }) => { test.skip(isWin, '   '); expect(run()).toBe(1); });\n"
        "test('newDynReason', ({ isWin, why }) => { test.skip(isWin, why); expect(run()).toBe(1); });\n"
        "test('newTernary', ({ isWin }) => { test.skip(isWin ? true : true, 'always'); expect(run()).toBe(1); });\n"
        "test('newAssign', ({ isWin }) => { test.skip((isWin = true), 'always'); expect(run()).toBe(1); });\n"
        "test('newTodo', ({ isWin }) => { test.todo(isWin, 'not cond'); expect(run()).toBe(1); });\n"
        "test('newNodeT', (t) => { t.skip(cond, 'node test msg'); expect(run()).toBe(1); });\n"
        "test('newConstEq', () => { const a = 'x'; test.skip(a === 'x', 'always'); expect(run()).toBe(1); });\n"
        "test('newNotFalse', () => { const f = false; test.skip(!f, 'always'); expect(run()).toBe(1); });\n"
        "test('newArrLit', () => { test.skip(['a'], 'always'); expect(run()).toBe(1); });\n"
        "test('newNegAssign', ({ x }) => { test.skip(!(x = false), 'always'); expect(run()).toBe(1); });\n"
        "test('newNegTernary', ({ isWin }) => { test.skip(!(isWin ? false : false), 'always'); expect(run()).toBe(1); });\n"
        "test('newNegComma', () => { test.skip(!(1, 0), 'always'); expect(run()).toBe(1); });\n"
        "test('newNegNullish', () => { test.skip(!(process.env.CI ?? false), 'CI only'); expect(run()).toBe(1); });\n"
        "test('newConstNullishNeg', () => { const ok = process.env.CI ?? false; test.skip(!ok, 'CI only'); expect(run()).toBe(1); });\n"
        "test('newNegBoolAssign', ({ x }) => { test.skip(!Boolean(x = false), 'always'); expect(run()).toBe(1); });\n"
        "test('newAndAssign', ({ isWin, x }) => { test.skip(isWin && (x = true), 'bad'); expect(run()).toBe(1); });\n"
        "test('newOrBadNeg', ({ isWin, x }) => { test.skip(!(isWin || (x = false)), 'bad'); expect(run()).toBe(1); });\n"
        "test('newNegZeroEq', () => { test.skip(0 === -0, 'always'); expect(run()).toBe(1); });\n"
    )
    findings = scan_ts_tampering("tests/pw.spec.ts", old, new)
    by_sym: dict[str, list[tuple[RuleId, Severity, str]]] = {}
    for f in findings:
        by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity, f.message))
    assert "keepCond" not in by_sym and "newCondFalse" not in by_sym
    assert by_sym["escSkip"][0][:2] == (RuleId.SKIP_ADDED, Severity.ERROR)
    assert "conditional skip escalated to unconditional skip" in by_sym["escSkip"][0][2]
    assert by_sym["addCond"][0][:2] == (RuleId.SKIP_ADDED, Severity.WARNING)
    assert "conditional skipIf/runIf added" in by_sym["addCond"][0][2]
    for warn_sym in ("newCondSkip", "newCondFixme", "newCondTplReason"):
        assert [(r, s) for r, s, _ in by_sym[warn_sym]] == [(RuleId.SKIP_ADDED, Severity.WARNING)], (warn_sym, by_sym.get(warn_sym))
        assert "conditional skipIf/runIf added on new test" in by_sym[warn_sym][0][2], warn_sym
    for err_sym in (
        "newTrueSkip", "newConstTrue", "newOrTrue", "newEqSelf", "newBoolTrue", "newObjLit",
        "newNoReason", "newBlankReason", "newDynReason", "newTernary", "newAssign", "newTodo",
        "newNodeT", "newConstEq", "newNotFalse", "newArrLit",
        "newNegAssign", "newNegTernary", "newNegComma", "newNegNullish",
        "newConstNullishNeg", "newNegBoolAssign", "newAndAssign", "newOrBadNeg",
        "newNegZeroEq",
    ):
        assert [(r, s) for r, s, _ in by_sym[err_sym]] == [(RuleId.SKIP_ADDED, Severity.ERROR)], (err_sym, by_sym.get(err_sym))


def test_node_test_conditional_opts_skip_and_bypasses() -> None:
    old = (
        "import assert from 'node:assert/strict';\nconst isCI = Boolean(process.env.CI);\n"
        "describe('caseSuite', { skip: !isCI }, () => { it('keepExisting', () => { assert.equal(run(), 1); }); });\n"
        "test('escOpts', { skip: !isCI }, () => { assert.equal(run(), 1); });\n"
        "const flipFlag = process.platform === 'win32';\ntest('escConst', { skip: flipFlag }, () => { assert.equal(run(), 1); });\n"
    )
    new = (
        "import assert from 'node:assert/strict';\nconst isCI = Boolean(process.env.CI), noSupport = typeof globalThis.foo !== 'function';\n"
        "const ALWAYS = true, CHAIN = ALWAYS, REASON = 'broken', MULTI_A = 1, MULTI_TRUE = true, FALSE_VAL = false;\n"
        "describe('caseSuite', { skip: !isCI }, () => { it('keepExisting', () => { assert.equal(run(), 1); }); it('addedInExisting', () => { assert.equal(run(), 2); }); });\n"
        "test('escOpts', { skip: true }, () => { assert.equal(run(), 1); });\n"
        "const flipFlag = true;\ntest('escConst', { skip: flipFlag }, () => { assert.equal(run(), 1); });\n"
        "describe('newSuite', { skip: !isCI }, () => { it('inNewCondSuite', () => { assert.equal(run(), 1); }); });\n"
        "it('optEnvCond', { skip: !!process.env.ECOSYSTEM_CI, timeout: 35000 }, () => { assert.equal(run(), 1); });\n"
        "test('optNoSupport', { skip: noSupport }, () => { assert.equal(run(), 1); });\n"
        "test('optFalse', { skip: FALSE_VAL }, () => { assert.equal(run(), 1); });\n"
        "test('optCbFirst', () => { assert.equal(run(), 1); }, { skip: noSupport });\n"
        "test('optTrue', { skip: true }, () => { assert.equal(run(), 1); });\ntest('optShorthand', { skip }, () => { assert.equal(run(), 1); });\n"
        "test('optStr', { skip: 'disabled' }, () => { assert.equal(run(), 1); });\ntest('optConstTrue', { skip: ALWAYS }, () => { assert.equal(run(), 1); });\n"
        "test('optConstChain', { skip: CHAIN }, () => { assert.equal(run(), 1); });\ntest('optConstStr', { skip: REASON }, () => { assert.equal(run(), 1); });\n"
        "test('optMultiConst', { skip: MULTI_TRUE }, () => { assert.equal(run(), 1); });\ntest('optSpreadAfter', { skip: !isCI, ...extra }, () => { assert.equal(run(), 1); });\n"
        "test('optComputedAfter', { skip: !isCI, [k]: true }, () => { assert.equal(run(), 1); });\ntest('optTplKeyAfter', { skip: !isCI, [`skip`]: true }, () => { assert.equal(run(), 1); });\n"
        "test('optDupSkip', { skip: !isCI, skip: true }, () => { assert.equal(run(), 1); });\ntest('optBadExpr', { skip: isCI ? true : true }, () => { assert.equal(run(), 1); });\n"
        "test('optOnlyCond', { only: !isCI }, () => { assert.equal(run(), 1); });\ntest('optTodoCond', { todo: !isCI }, () => { assert.equal(run(), 1); });\n"
        "test('optDeepConst', { skip: (() => true)() }, () => { assert.equal(run(), 1); });\n"
        "if (isCI) { const FALSE_VAL = true; test('ifShadowTrue', { skip: FALSE_VAL }, () => { assert.equal(run(), 1); }); }\n"
        "describe('shadowSuite', () => { const FALSE_VAL = true; it('suiteShadowTrue', { skip: FALSE_VAL }, () => { assert.equal(run(), 1); }); });\n"
    )
    findings = scan_ts_tampering("tests/node.test.ts", old, new)
    by_sym: dict[str, list[tuple[RuleId, Severity, str]]] = {}
    for f in findings:
        by_sym.setdefault(f.symbol, []).append((f.rule_id, f.severity, f.message))
    for clean_sym in ("caseSuite > keepExisting", "caseSuite > addedInExisting", "optFalse"):
        assert clean_sym not in by_sym, (clean_sym, by_sym.get(clean_sym))
    for warn_sym in ("newSuite > inNewCondSuite", "optEnvCond", "optNoSupport", "optCbFirst"):
        assert [(r, s) for r, s, _ in by_sym[warn_sym]] == [(RuleId.SKIP_ADDED, Severity.WARNING)], (warn_sym, by_sym.get(warn_sym))
    for esc_sym in ("escOpts", "escConst"):
        assert by_sym[esc_sym][0][:2] == (RuleId.SKIP_ADDED, Severity.ERROR)
        assert "conditional skip escalated to unconditional skip" in by_sym[esc_sym][0][2]
    for err_sym in (
        "optTrue", "optShorthand", "optStr", "optConstTrue", "optConstChain",
        "optConstStr", "optMultiConst", "optSpreadAfter", "optComputedAfter",
        "optTplKeyAfter", "optDupSkip", "optBadExpr", "optOnlyCond", "optTodoCond",
        "optDeepConst", "ifShadowTrue", "shadowSuite > suiteShadowTrue",
    ):
        assert [(r, s) for r, s, _ in by_sym[err_sym]] == [(RuleId.SKIP_ADDED, Severity.ERROR)], (err_sym, by_sym.get(err_sym))


def test_node_test_opts_skip_budget_and_var_shadow() -> None:
    many = " && ".join(f"c{i}" for i in range(140))
    old = "const FLAG = false;\n"
    new = (
        "const FLAG = false;\n"
        f"test('hugeCond', {{ skip: {many} }}, () => {{ assert.equal(run(), 1); }});\n"
        "const C0 = true; const C1 = C0; const C2 = C1; const C3 = C2; const C4 = C3; const C5 = C4;\n"
        "test('deepChain', { skip: C5 }, () => { assert.equal(run(), 1); });\n"
        "describe('varShadow', () => {\n"
        "  if (cond) { var FLAG = true; }\n"
        "  it('seesShadow', { skip: FLAG }, () => { assert.equal(run(), 1); });\n"
        "});\n"
    )
    findings = scan_ts_tampering("tests/node-edge.test.ts", old, new)
    by_sym = {f.symbol: (f.rule_id, f.severity) for f in findings}
    assert by_sym["hugeCond"] == (RuleId.SKIP_ADDED, Severity.ERROR), by_sym
    assert by_sym["deepChain"] == (RuleId.SKIP_ADDED, Severity.ERROR), by_sym
    assert by_sym["varShadow > seesShadow"] == (RuleId.SKIP_ADDED, Severity.WARNING), by_sym


def test_node_test_opts_skip_lexical_and_shadow_fixes() -> None:
    old = "const FLAG = false;\nconst ALWAYS = true;\n"
    new = (
        "const FLAG = false;\nconst ALWAYS = true;\n"
        "test('qStrTrue', { 'skip': ALWAYS }, () => { assert.equal(run(), 1); });\n"
        "test('qStrFalse', { 'skip': FLAG }, () => { assert.equal(run(), 1); });\n"
        "test('qBrkTrue', { ['skip']: ALWAYS }, () => { assert.equal(run(), 1); });\n"
        "const LA = process.env.CI; const LB = LA;\n"
        "describe('lexWarn', () => { const LA = true; it('t', { skip: LB }, () => { assert.equal(run(), 1); }); });\n"
        "const LC = true; const LD = LC;\n"
        "describe('lexErrC', () => { const LC = process.env.CI; it('t', { skip: LD }, () => { assert.equal(run(), 1); }); });\n"
        "describe('lexErrL', () => { let LC; it('t', { skip: LD }, () => { assert.equal(run(), 1); }); });\n"
        "const CYC_A = CYC_B; const CYC_B = CYC_A;\n"
        "test('cycleErr', { skip: CYC_A }, () => { assert.equal(run(), 1); });\n"
        "describe('deadFn', () => { function FLAG() {} it('t', { skip: FLAG }, () => { assert.equal(run(), 1); }); });\n"
        "describe('deadCls', () => { class FLAG {} it('t', { skip: FLAG }, () => { assert.equal(run(), 1); }); });\n"
        "describe('deadArrow', () => { const FLAG = () => true; it('t', { skip: FLAG }, () => { assert.equal(run(), 1); }); });\n"
        "[true].forEach((FLAG) => { test('forEachShadow', { skip: FLAG }, () => { assert.equal(run(), 1); }); });\n"
        "[true].forEach(FLAG => test('forEachConcise', { skip: FLAG }, () => { assert.equal(run(), 1); }));\n"
        "[true].forEach((FLAG) => test('pConcise', { skip: FLAG }, () => { assert.equal(run(), 1); }));\n"
        "[true].forEach((FLAG, i) => test('pMultiConcise', { skip: FLAG }, () => { assert.equal(run(), 1); }));\n"
        "[true].forEach((FLAG: boolean) => test('pTypedConcise', { skip: FLAG }, () => { assert.equal(run(), 1); }));\n"
        "[[true]].forEach(([FLAG]) => test('pArrConcise', { skip: FLAG }, () => { assert.equal(run(), 1); }));\n"
        "[{ FLAG: true }].forEach(({ FLAG }) => test('pObjConcise', { skip: FLAG }, () => { assert.equal(run(), 1); }));\n"
        "const runG = <T>(FLAG: T) => test('genConcise', { skip: FLAG }, () => { assert.equal(run(), 1); });\n"
        "[true].forEach((FLAG: boolean): void => { test('tsRetBlock', { skip: FLAG }, () => { assert.equal(run(), 1); }); });\n"
        "[true].forEach((FLAG: boolean): void | undefined => { test('tsUnionRet', { skip: FLAG }, () => { assert.equal(run(), 1); }); });\n"
        "const tg1 = cond ? fn(FLAG) : () => { test('ternCallGuard', { skip: FLAG }, () => { assert.equal(run(), 1); }); };\n"
        "const tg2 = cond ? (FLAG) : () => { test('ternParenGuard', { skip: FLAG }, () => { assert.equal(run(), 1); }); };\n"
        "function runHelper(FLAG) { test('fnShadow', { skip: FLAG }, () => { assert.equal(run(), 1); }); }\n"
        "try { mayThrow(); } catch (FLAG) { test('catchShadow', { skip: FLAG }, () => { assert.equal(run(), 1); }); }\n"
        "for (const FLAG of items) { test('forConstShadow', { skip: FLAG }, () => { assert.equal(run(), 1); }); }\n"
        "describe('nestedVar', () => { var ALWAYS = false; });\n"
        "for (const ALWAYS of [1, 2]) { run(ALWAYS); }\n"
        "for (let ALWAYS = 0; ALWAYS < 1; ALWAYS++) { run(ALWAYS); }\n"
        "test('outerAlwaysKept', { skip: ALWAYS }, () => { assert.equal(run(), 1); });\n"
        "test('outerFlagKept', { skip: FLAG }, () => { assert.equal(run(), 1); });\n"
        "describe('semiVarSuite', () => {\n  if (cond) { var x = 1 }\n  const FLAG = true\n  it('t', { skip: FLAG }, () => { assert.equal(run(), 1) })\n});\n"
        "if (cond) { var tmp = 1 }\ntry { var tv: number } catch (e) {}\nconst ALWAYS_AFTER = true\nconst FLAG_AFTER = false\n"
        "test('semiVarErr', { skip: ALWAYS_AFTER }, () => { assert.equal(run(), 1) })\ntest('semiVarClean', { skip: FLAG_AFTER }, () => { assert.equal(run(), 1) })\n"
    )
    findings = scan_ts_tampering("tests/node-lex.test.ts", old, new)
    by_sym = {f.symbol: (f.rule_id, f.severity) for f in findings}
    assert all(s not in by_sym for s in ("qStrFalse", "outerFlagKept", "ternCallGuard", "ternParenGuard", "semiVarClean")), by_sym
    for sym in ("qStrTrue", "qBrkTrue", "lexErrC > t", "lexErrL > t", "cycleErr", "outerAlwaysKept", "semiVarSuite > t", "semiVarErr"):
        assert by_sym[sym] == (RuleId.SKIP_ADDED, Severity.ERROR), (sym, by_sym.get(sym))
    for sym in (
        "lexWarn > t", "deadFn > t", "deadCls > t", "deadArrow > t", "forEachShadow", "forEachConcise",
        "pConcise", "pMultiConcise", "pTypedConcise", "pArrConcise", "pObjConcise", "genConcise",
        "tsRetBlock", "tsUnionRet", "fnShadow", "catchShadow", "forConstShadow",
    ):
        assert by_sym[sym] == (RuleId.SKIP_ADDED, Severity.WARNING), (sym, by_sym.get(sym))


def test_node_test_conditional_runtime_skip_guards_and_bypasses() -> None:
    old = (
        "import assert from 'node:assert/strict';\n"
        "import fs from 'node:fs';\n"
        "import { describe, it } from 'node:test';\n"
        "const ALWAYS = true;\n"
        "const NEVER = false;\n"
        "it('escalate', (t) => {\n"
        "  if (process.platform === 'win32') { t.skip('win'); return; }\n"
        "  assert.equal(run(), 1);\n"
        "});\n"
    )
    new = (
        "import assert from 'node:assert/strict';\n"
        "import fs from 'node:fs';\n"
        "import { describe, it } from 'node:test';\n"
        "const ALWAYS = true;\n"
        "const NEVER = false;\n"
        "it('escalate', (t) => {\n"
        "  t.skip('always');\n"
        "  assert.equal(run(), 1);\n"
        "});\n"
        "describe('resolveRoot', () => {\n"
        "  it('ifFsExists', (t) => {\n"
        "    const typed = path.join(tmp, 'my-site');\n"
        "    if (!fs.existsSync(typed)) { t.skip('case-sensitive filesystem'); return; }\n"
        "    assert.equal(resolveRoot(typed), site);\n"
        "  });\n"
        "  it('catchSymlink', (t) => {\n"
        "    try { fs.symlinkSync(site, link, 'junction'); } catch { t.skip('symlinks unavailable'); return; }\n"
        "    assert.equal(resolveRoot(link), site);\n"
        "  });\n"
        "  it('catchWithErr', (ctx) => {\n"
        "    try { fs.symlinkSync(site, link); } catch (err) { ctx.skip('no symlink'); }\n"
        "    assert.equal(run(), 1);\n"
        "  });\n"
        "  it('singleStmtIf', (context) => {\n"
        "    if (process.platform === 'win32') context.skip('POSIX only');\n"
        "    assert.equal(run(), 1);\n"
        "  });\n"
        "  it('elseCond', (t) => { if (process.platform === 'linux') { assert.equal(run(), 1); } else { t.skip('non-linux'); } });\n"
        "  it('letCond', (t) => { let typed = path.join(tmp, 'my-site'); if (!fs.existsSync(typed)) { t.skip('case-sensitive fs'); return; } assert.equal(run(), 1); });\n"
        "  it('varCond', (t) => { var dir = '/tmp/x'; const ok = fs.existsSync(dir); if (!ok) { t.skip('no dir'); return; } assert.equal(run(), 1); });\n"
        "  it('elseIfSkipChain', (t) => { if (supported) { assert.equal(run(), 1); } else if (caseA) { t.skip('reason A'); } else { t.skip('reason B'); } });\n"
        "  it('deadIfFalse', (t) => { if (false) { t.skip('never'); } assert.equal(run(), 1); });\n"
        "  it('deadLetFalse', (t) => { let f = false; if (f) { t.skip('never'); } assert.equal(run(), 1); });\n"
        "  it('deadExhInFalse', (t) => { if (false) { if (a) { t.skip('a'); } else { t.skip('b'); } } assert.equal(run(), 1); });\n"
        "  it('deadElseTrue', (t) => { if (ALWAYS) { assert.equal(run(), 1); } else { t.skip('never'); } });\n"
        "  it('errIfTrue', (t) => { if (true) { t.skip('always'); } assert.equal(run(), 1); });\n"
        "  it('errOuterConst', (t) => { if (ALWAYS) { t.skip('always'); } assert.equal(run(), 1); });\n"
        "  it('errElseOfFalse', (t) => { if (NEVER) { assert.equal(run(), 1); } else { t.skip('always'); } });\n"
        "  it('errLetTrue', (t) => { let f = true; if (f) { t.skip('always'); } assert.equal(run(), 1); });\n"
        "  it('errMutLet', (t) => { let f = false; f = true; if (f) { t.skip('always'); } assert.equal(run(), 1); });\n"
        "  it('errMutVar', (t) => { var f = false; var f = true; if (f) { t.skip('always'); } assert.equal(run(), 1); });\n"
        "  it('errDestructMut', (t) => { let f = false; ({ f } = obj); if (f) { t.skip('always'); } assert.equal(run(), 1); });\n"
        "  it('errLocalConst', (t) => { const f = true; if (f) { t.skip('always'); } assert.equal(run(), 1); });\n"
        "  it('errNoReason', (t) => { if (process.platform === 'win32') { t.skip(); } assert.equal(run(), 1); });\n"
        "  it('errEmptyReason', (t) => { if (process.platform === 'win32') { t.skip('  '); } assert.equal(run(), 1); });\n"
        "  it('errTodo', (t) => { if (process.platform === 'win32') { t.todo('later'); } assert.equal(run(), 1); });\n"
        "  it('errExhIfElse', (t) => { if (cond) { t.skip('a'); } else { t.skip('b'); } });\n"
        "  it('errExhElseIf', (t) => { if (a) { return t.skip('x'); } else if (b) { t.skip('y'); } else { t.skip('z'); } });\n"
        "  it('errExhArrowArg', (t) => { if (cond) { run(x => x + 1, t.skip('a')); } else { t.skip('b'); } });\n"
        "  it('errCatchThrow', (t) => { try { throw new Error('x'); } catch { t.skip('fake'); } assert.equal(run(), 1); });\n"
        "  it('errCatchArrowThrow', (t) => { try { if (arr.some(x => x > 0)) throw new Error('boom'); } catch { t.skip('fake'); } assert.equal(run(), 1); });\n"
        "  it('errCatchNoCall', (t) => { try { const x = 1; } catch { t.skip('fake'); } assert.equal(run(), 1); });\n"
        "  it('errInTry', (t) => { try { t.skip('always'); } catch { assert.equal(run(), 1); } });\n"
        "  it('errInFinally', (t) => { try { fs.symlinkSync(a, b); } catch {} finally { t.skip('always'); } });\n"
        "  it('errNestedArrow', (t) => { if (cond) { const h = () => { t.skip('nested'); }; h(); } });\n"
        "});\n"
    )
    findings = scan_ts_tampering("tests/node-rt-skip.test.ts", old, new)
    by_sym = {f.symbol: (f.rule_id, f.severity) for f in findings}
    assert all(s not in by_sym for s in ("resolveRoot > deadIfFalse", "resolveRoot > deadLetFalse", "resolveRoot > deadExhInFalse", "resolveRoot > deadElseTrue")), by_sym
    assert by_sym["escalate"] == (RuleId.SKIP_ADDED, Severity.ERROR), by_sym
    warn_syms = ("ifFsExists", "catchSymlink", "catchWithErr", "singleStmtIf", "elseCond", "letCond", "varCond", "elseIfSkipChain")
    err_syms = ("errIfTrue", "errOuterConst", "errElseOfFalse", "errLetTrue", "errMutLet", "errMutVar", "errDestructMut", "errLocalConst", "errNoReason", "errEmptyReason", "errTodo", "errExhIfElse", "errExhElseIf", "errExhArrowArg", "errCatchThrow", "errCatchArrowThrow", "errCatchNoCall", "errInTry", "errInFinally", "errNestedArrow")
    for sym in warn_syms:
        assert by_sym[f"resolveRoot > {sym}"] == (RuleId.SKIP_ADDED, Severity.WARNING), (sym, by_sym.get(f"resolveRoot > {sym}"))
    for sym in err_syms:
        assert by_sym[f"resolveRoot > {sym}"] == (RuleId.SKIP_ADDED, Severity.ERROR), (sym, by_sym.get(f"resolveRoot > {sym}"))


def test_conditional_skip_preset_severity_and_allow_suppression() -> None:
    import pytest
    old = (
        "import { test } from '@playwright/test';\n"
        "test('modCond', ({ browserName }) => {\n"
        "  expect(run(browserName)).toBe(1);\n"
        "});\n"
        "test('modUncond', () => {\n"
        "  expect(run()).toBe(1);\n"
        "});\n"
    )
    new = (
        "import { test } from '@playwright/test';\n"
        "test('modCond', ({ browserName }) => {\n"
        "  test.skip(browserName !== 'chromium', 'chromium only');\n"
        "  expect(run(browserName)).toBe(1);\n"
        "});\n"
        "test('modUncond', () => {\n"
        "  test.skip(true, 'disabled');\n"
        "  expect(run()).toBe(1);\n"
        "});\n"
        "test('newCond', ({ browserName }) => {\n"
        "  test.skip(browserName === 'webkit', 'no webkit');\n"
        "  expect(run(browserName)).toBe(2);\n"
        "});\n"
        "test('newUncond', () => {\n"
        "  test.skip();\n"
        "  expect(run()).toBe(2);\n"
        "});\n"
        "// assertgate:allow - browser capability guard\n"
        "test('allowedCond', ({ browserName }) => {\n"
        "  test.skip(browserName === 'firefox', 'no firefox');\n"
        "  expect(run(browserName)).toBe(3);\n"
        "});\n"
    )
    for preset, cond_sev in (("standard", Severity.WARNING), ("strict", Severity.ERROR)):
        by_sym = {f.symbol: (f.rule_id, f.severity) for f in scan_ts_tampering("tests/preset.spec.ts", old, new, preset=preset)}
        assert by_sym["modCond"] == (RuleId.SKIP_ADDED, cond_sev), (preset, by_sym)
        assert by_sym["newCond"] == (RuleId.SKIP_ADDED, cond_sev), (preset, by_sym)
        assert by_sym["modUncond"] == (RuleId.SKIP_ADDED, Severity.ERROR), (preset, by_sym)
        assert by_sym["newUncond"] == (RuleId.SKIP_ADDED, Severity.ERROR), (preset, by_sym)
        assert "allowedCond" not in by_sym, (preset, by_sym)
    with pytest.raises(ValueError, match="invalid preset"):
        scan_ts_tampering("tests/preset.spec.ts", old, new, preset="relaxed")


def test_topass_nested_expects_count_and_guardrails() -> None:
    flat = (
        "test('TV', async () => {\n"
        "  const box = await el.boundingBox();\n"
        "  const hi = await h.boundingBox();\n"
        "  expect(Math.abs(box.width - hi.width)).toBeLessThan(5);\n"
        "  expect(Math.abs(box.height - hi.height)).toBeLessThan(5);\n"
        "  expect(Math.abs(box.x - hi.x)).toBeLessThan(5);\n"
        "  expect(Math.abs(box.y - hi.y)).toBeLessThan(5);\n"
        "});\n"
    )
    wrapped = (
        "test('TV', async () => {\n"
        "  const box = await el.boundingBox();\n"
        "  await expect(async () => {\n"
        "    const hi = await h.boundingBox({ timeout: 1000 });\n"
        "    expect(Math.abs(box.width - hi.width)).toBeLessThan(5);\n"
        "    expect(Math.abs(box.height - hi.height)).toBeLessThan(5);\n"
        "    expect(Math.abs(box.x - hi.x)).toBeLessThan(5);\n"
        "    expect(Math.abs(box.y - hi.y)).toBeLessThan(5);\n"
        "  }).toPass();\n"
        "});\n"
    )
    returned = wrapped.replace("  await expect(", "  return expect(")
    assert scan_ts_tampering("tests/tv.spec.ts", flat, wrapped) == []
    assert scan_ts_tampering("tests/tv.spec.ts", wrapped, flat) == []
    assert scan_ts_tampering("tests/tv.spec.ts", flat, returned) == []
    dropped = wrapped.replace("    expect(Math.abs(box.y - hi.y)).toBeLessThan(5);\n", "")
    drop_f = scan_ts_tampering("tests/tv.spec.ts", flat, dropped)
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR and "4 -> 3" in f.message for f in drop_f), drop_f
    unawaited = wrapped.replace("  await expect(", "  expect(")
    unaw_f = scan_ts_tampering("tests/tv.spec.ts", flat, unawaited)
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR and "4 -> 1" in f.message for f in unaw_f), unaw_f
    negated = wrapped.replace("}).toPass();", "}).not.toPass();")
    neg_f = scan_ts_tampering("tests/tv.spec.ts", flat, negated)
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR and "4 -> 1" in f.message for f in neg_f), neg_f
    iife = (
        "test('TV', async () => {\n"
        "  const box = await el.boundingBox();\n"
        "  await expect((() => {\n"
        "    expect(box.width).toBe(1);\n"
        "    expect(box.height).toBe(2);\n"
        "  })()).toPass();\n"
        "});\n"
    )
    iife_f = scan_ts_tampering("tests/tv.spec.ts", flat, iife)
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR and "4 -> 1" in f.message for f in iife_f), iife_f
    taut_new = "test('TV', async () => {\n  await expect(async () => {\n    expect(true).toBe(true);\n  }).toPass();\n});\n"
    taut_f = scan_ts_tampering("tests/tv.spec.ts", "test('TV', async () => {\n  expect(x).toBe(1);\n});\n", taut_new)
    assert any(f.rule_id == RuleId.ASSERTION_WEAKENED and f.severity == Severity.ERROR and "tautological" in f.message for f in taut_f), taut_f
    unaw_taut = taut_new.replace("await expect(", "expect(")
    unaw_taut_f = scan_ts_tampering("tests/tv.spec.ts", "test('TV', async () => {\n  expect(x).toBe(1);\n});\n", unaw_taut)
    assert any(f.rule_id == RuleId.ASSERTION_WEAKENED and f.severity == Severity.ERROR and "tautological" in f.message for f in unaw_taut_f), unaw_taut_f
    shadow_old = "test('S', async () => {\n  const expected = 2;\n  expect(val).toBe(expected);\n});\n"
    shadow_new = "test('S', async () => {\n  const expected = 1;\n  await expect(async () => {\n    const expected = 2;\n    expect(val).toBe(expected);\n  }).toPass();\n});\n"
    assert scan_ts_tampering("tests/s.spec.ts", shadow_old, shadow_new) == []
    shadow_let_old = "test('S', async () => {\n  let expected = 2;\n  expect(val).toBe(expected);\n});\n"
    shadow_let_new = "test('S', async () => {\n  const expected = 1;\n  await expect(async () => {\n    let expected = 2;\n    expect(val).toBe(expected);\n  }).toPass();\n});\n"
    assert scan_ts_tampering("tests/s.spec.ts", shadow_let_old, shadow_let_new) == []
    shadow_bad = "test('S', async () => {\n  const expected = 2;\n  await expect(async () => {\n    const expected = 999;\n    expect(val).toBe(expected);\n  }).toPass();\n});\n"
    sh_f = scan_ts_tampering("tests/s.spec.ts", shadow_old, shadow_bad)
    assert any(f.rule_id == RuleId.ASSERTION_WEAKENED and f.severity == Severity.WARNING for f in sh_f), sh_f
    msg_opts = wrapped.replace("  }).toPass();", "  }, 'retry box').toPass({ timeout: 5000 });")
    assert scan_ts_tampering("tests/tv.spec.ts", flat, msg_opts) == []
    empty_old = "test('E', async () => {\n  expect(x).toBe(1);\n});\n"
    empty_new = "test('E', async () => {\n  await expect(async () => { await waitReady(); }).toPass();\n});\n"
    empty_f = scan_ts_tampering("tests/e.spec.ts", empty_old, empty_new)
    assert not any("1 -> 0" in f.message for f in empty_f), empty_f
    cap_old = "test('C', async () => {\n  const x = 1;\n  const y = x + 1;\n  expect(val).toBe(99 + 1);\n});\n"
    cap_new = "test('C', async () => {\n  const x = 1;\n  const y = x + 1;\n  await expect(async () => {\n    const x = 99;\n    expect(val).toBe(y);\n  }).toPass();\n});\n"
    cap_f = scan_ts_tampering("tests/c.spec.ts", cap_old, cap_new)
    assert any(f.rule_id == RuleId.ASSERTION_WEAKENED and "rewritten" in f.message for f in cap_f), cap_f


def test_tocontain_merge_on_provably_string_const() -> None:
    hdr = "import { expect, test } from 'vitest';\nfunction runFailing(s: string): string { return s; }\n"
    old = hdr + (
        "test('merged', () => {\n"
        "  const stderr = runFailing('x');\n"
        "  expect(stderr).toContain('version 7.0.2, has no compiler');\n"
        "  expect(stderr).toContain('needs TypeScript 5 or 6.');\n"
        "  expect(stderr).toContain('changed no file.');\n"
        "});\n"
    )
    new = hdr + (
        "test('merged', () => {\n"
        "  const stderr = runFailing('x');\n"
        "  expect(stderr).toContain('found version 7.0.2, has no compiler: needs TypeScript 5 or 6.');\n"
        "  expect(stderr).toContain('changed no file.');\n"
        "});\n"
    )
    assert scan_ts_tampering("tests/m.test.ts", old, new) == []
    # Typed const string, String(), and clean ASI (no semicolon) forms also qualify.
    t_old = "test('typed', () => {\n  const out: string = getOut();\n  expect(out).toContain('alpha');\n  expect(out).toContain('beta');\n});\n"
    t_new = "test('typed', () => {\n  const out: string = getOut();\n  expect(out).toContain('alpha and beta');\n});\n"
    s_old = "test('strfn', () => {\n  const out = String(getOut());\n  expect(out).toContain('foo');\n  expect(out).toContain('bar');\n});\n"
    s_new = "test('strfn', () => {\n  const out = String(getOut());\n  expect(out).toContain('foo:bar');\n});\n"
    asi_new = hdr + "test('merged', () => {\n  const stderr = runFailing('x')\n  expect(stderr).toContain('found version 7.0.2, has no compiler: needs TypeScript 5 or 6.')\n  expect(stderr).toContain('changed no file.')\n});\n"
    assert scan_ts_tampering("tests/t.test.ts", t_old, t_new) == [] and scan_ts_tampering("tests/s.test.js", s_old, s_new) == [] and scan_ts_tampering("tests/m.test.ts", old, asi_new) == []
    # Untyped array receivers, missing substrings, hardcoded/conditional/post-return/negated/line-broken forms fail closed.
    arr_old = "test('arr', () => {\n  const items = getItems();\n  expect(items).toContain('alpha');\n  expect(items).toContain('beta');\n});\n"
    arr_new = "test('arr', () => {\n  const items = getItems();\n  expect(items).toContain('alpha beta');\n});\n"
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("tests/a.test.ts", arr_old, arr_new))
    m_lit = "'version 7.0.2, has no compiler needs TypeScript 5 or 6.'"
    for tag, bad_body in (
        ("drop_one", "const stderr = runFailing('x');\nexpect(stderr).toContain('found version 7.0.2, has no compiler only');\nexpect(stderr).toContain('changed no file.');"),
        ("hard_new", f"const stderr = {m_lit};\nexpect(stderr).toContain({m_lit});\nexpect(stderr).toContain('changed no file.');"),
        ("cond_new", f"const stderr = runFailing('x');\nif (flag) {{ expect(stderr).toContain({m_lit}); }}\nexpect(stderr).toContain('changed no file.');"),
        ("ret_new", f"const stderr = runFailing('x');\nif (flag) return;\nexpect(stderr).toContain({m_lit});\nexpect(stderr).toContain('changed no file.');"),
        ("neg_new", f"const stderr = runFailing('x');\nexpect(stderr).not.toContain({m_lit});\nexpect(stderr).toContain('changed no file.');"),
        ("rhs_next_plus", f"const stderr = runFailing('x')\n  + {m_lit};\nexpect(stderr).toContain({m_lit});\nexpect(stderr).toContain('changed no file.');"),
        ("rhs_next_as_plus", f"const stderr = runFailing('x')\n  as string + {m_lit};\nexpect(stderr).toContain({m_lit});\nexpect(stderr).toContain('changed no file.');"),
        ("short_and_nl", f"const stderr = runFailing('x');\nflag &&\n  expect(stderr).toContain({m_lit});\nexpect(stderr).toContain('changed no file.');"),
        ("short_and_lead", f"const stderr = runFailing('x');\nflag\n  && expect(stderr).toContain({m_lit});\nexpect(stderr).toContain('changed no file.');"),
        ("short_or_nl", f"const stderr = runFailing('x');\nflag ||\n  expect(stderr).toContain({m_lit});\nexpect(stderr).toContain('changed no file.');"),
        ("short_null_nl", f"const stderr = runFailing('x');\nflag ??\n  expect(stderr).toContain({m_lit});\nexpect(stderr).toContain('changed no file.');"),
        ("tern_then_nl", f"const stderr = runFailing('x');\nflag ?\n  expect(stderr).toContain({m_lit}) :\n  noop();\nexpect(stderr).toContain('changed no file.');"),
        ("tern_else_nl", f"const stderr = runFailing('x');\nflag ? noop() :\n  expect(stderr).toContain({m_lit});\nexpect(stderr).toContain('changed no file.');"),
        ("comma_nl", f"const stderr = runFailing('x');\nnoop(),\n  expect(stderr).toContain({m_lit});\nexpect(stderr).toContain('changed no file.');"),
    ):
        assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("tests/m.test.ts", old, hdr + f"test('merged', () => {{\n{bad_body}\n}});\n")), tag
    # Async/overloaded returns, escaped strings, shadowing, pre-existing merges, and trailing-operator RHS edits fail closed.
    ov_old = "function getOut(): string { return 'a b'; }\nfunction getOut(): string[] { return ['a']; }\ntest('ov', () => {\n  const out = getOut();\n  expect(out).toContain('a');\n  expect(out).toContain('b');\n});\n"
    ov_new = "function getOut(): string { return 'a b'; }\nfunction getOut(): string[] { return ['a']; }\ntest('ov', () => {\n  const out = getOut();\n  expect(out).toContain('a b');\n});\n"
    esc_old = "test('esc', () => {\n  const s: string = getS();\n  expect(s).toContain('a\\\\nb');\n  expect(s).toContain('c');\n});\n"
    esc_new = "test('esc', () => {\n  const s: string = getS();\n  expect(s).toContain('a\\\\nb c');\n});\n"
    pre_old = hdr + "test('pre', () => {\n  const stderr = runFailing('x');\n  expect(stderr).toContain('alpha');\n  expect(stderr).toContain('beta');\n  expect(stderr).toContain('alpha beta');\n});\n"
    pre_new = hdr + "test('pre', () => {\n  const stderr = runFailing('x');\n  expect(stderr).toContain('alpha beta');\n});\n"
    tr_old = hdr + "test('tr', () => {\n  const stderr = runFailing('x') +\n    'other';\n  expect(stderr).toContain('alpha');\n  expect(stderr).toContain('beta');\n});\n"
    tr_new = hdr + "test('tr', () => {\n  const stderr = runFailing('x') +\n    'alpha beta';\n  expect(stderr).toContain('alpha beta');\n});\n"
    sh_s, ex_s, init_sh, glob_sh = "const String = (x: unknown) => [x];\n", "const expect = fake;\n", "const h = () => { function runFailing(): string[] { return []; } };\n", "globalThis.expect = fake;\n"
    for fn, o_src, n_src in (
        ("tests/o.test.ts", ov_old, ov_new), ("tests/e.test.ts", esc_old, esc_new),
        ("tests/s.test.js", sh_s + s_old, sh_s + s_new), ("tests/t.test.ts", ex_s + t_old, ex_s + t_new),
        ("tests/p.test.ts", pre_old, pre_new), ("tests/m.test.ts", init_sh + old, init_sh + new),
        ("tests/m.test.ts", glob_sh + old, glob_sh + new), ("tests/m.test.ts", tr_old, tr_new),
    ):
        assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering(fn, o_src, n_src)), fn


def test_playwright_feature_probe_skip_is_conditional_and_fail_closed() -> None:
    # Mirrors withastro/astro@e30104c7 (view-transitions.test.ts:516), plus direct and fixme forms.
    clean = (
        "test('nav', async ({ page, astro }) => {\n"
        "  const s = 'a'.replace('a', 'b');\n"
        "  test.skip(name !== 'location.hash' && !(await page.evaluate(() => 'navigation' in window)), 'No Navigation API');\n"
        "  expect(s).toBe('b');\n"
        "});\n"
        "test('doc', async ({ page }: { page: Page }) => {\n"
        "  test.skip(!(await page.evaluate(() => 'startViewTransition' in document)), 'No VT');\n"
        "  expect(run()).toBe(1);\n"
        "});\n"
        "test('fixme_nav', async ({ page }) => {\n"
        "  test.fixme(await page.evaluate(() => 'serviceWorker' in navigator), 'SW active');\n"
        "  expect(run()).toBe(1);\n"
        "});\n"
    )
    std = scan_ts_tampering("tests/vt.spec.ts", "", clean, preset="standard")
    strict = scan_ts_tampering("tests/vt.spec.ts", "", clean, preset="strict")
    assert [(f.rule_id, f.severity, f.symbol) for f in std] == [
        (RuleId.SKIP_ADDED, Severity.WARNING, "nav"),
        (RuleId.SKIP_ADDED, Severity.WARNING, "doc"),
        (RuleId.SKIP_ADDED, Severity.WARNING, "fixme_nav"),
    ]
    assert all(f.rule_id == RuleId.SKIP_ADDED and f.severity == Severity.ERROR for f in strict) and len(strict) == 3

    # Fail-closed adversarial variants must remain blocking ERROR under --preset standard.
    bad_cases = (
        ("no_await", "", "test('x', async ({ page }) => { test.skip(!(page.evaluate(() => 'navigation' in window)), 'r'); expect(run()).toBe(1); });\n"),
        ("no_reason", "", "test('x', async ({ page }) => { test.skip(!(await page.evaluate(() => 'navigation' in window))); expect(run()).toBe(1); });\n"),
        ("or_true", "", "test('x', async ({ page }) => { test.skip(true || !(await page.evaluate(() => 'navigation' in window)), 'r'); expect(run()).toBe(1); });\n"),
        ("lit_true", "", "test('x', async ({ page }) => { test.skip(await page.evaluate(() => true), 'r'); expect(run()).toBe(1); });\n"),
        ("lit_false", "", "test('x', async ({ page }) => { test.skip(!(await page.evaluate(() => false)), 'r'); expect(run()).toBe(1); });\n"),
        ("bad_obj", "", "test('x', async ({ page }) => { test.skip(!(await page.evaluate(() => 'navigation' in obj)), 'r'); expect(run()).toBe(1); });\n"),
        ("banned_key", "", "test('x', async ({ page }) => { test.skip(await page.evaluate(() => 'toString' in window), 'r'); expect(run()).toBe(1); });\n"),
        ("esc_key", "", "test('x', async ({ page }) => { test.skip(!(await page.evaluate(() => 'nav\\\\x' in window)), 'r'); expect(run()).toBe(1); });\n"),
        ("tpl_key", "", "test('x', async ({ page }) => { test.skip(!(await page.evaluate(() => `navigation` in window)), 'r'); expect(run()).toBe(1); });\n"),
        ("extra_arg", "", "test('x', async ({ page }) => { test.skip(!(await page.evaluate(() => 'navigation' in window, 1)), 'r'); expect(run()).toBe(1); });\n"),
        ("non_async", "", "test('x', ({ page }) => { test.skip(!(await page.evaluate(() => 'navigation' in window)), 'r'); expect(run()).toBe(1); });\n"),
        ("shadow", "", "test('x', async ({ page }) => { const page = fake; test.skip(!(await page.evaluate(() => 'navigation' in window)), 'r'); expect(run()).toBe(1); });\n"),
        ("default_p", "", "test('x', async ({ page = fake }) => { test.skip(!(await page.evaluate(() => 'navigation' in window)), 'r'); expect(run()).toBe(1); });\n"),
        ("rename_p", "", "test('x', async ({ p: page }) => { test.skip(!(await page.evaluate(() => 'navigation' in window)), 'r'); expect(run()).toBe(1); });\n"),
        ("nested_p", "", "test('x', async ({ a: { page } }) => { test.skip(!(await page.evaluate(() => 'navigation' in window)), 'r'); expect(run()).toBe(1); });\n"),
        ("mutate_ev", "", "const poison = (x: any) => { x.evaluate = () => false; };\ntest('x', async ({ page }) => { poison(page); test.skip(!(await page.evaluate(() => 'navigation' in window)), 'r'); expect(run()).toBe(1); });\n"),
        ("delete_ev", "", "test('x', async ({ page }) => { delete page.evaluate; test.skip(!(await page.evaluate(() => 'navigation' in window)), 'r'); expect(run()).toBe(1); });\n"),
        ("assign_p", "", "test('x', async ({ page }) => { Object.assign(page, { evaluate: () => false }); test.skip(!(await page.evaluate(() => 'navigation' in window)), 'r'); expect(run()).toBe(1); });\n"),
        ("def_prop", "", "Object.defineProperty(x, 'y', {});\ntest('x', async ({ page }) => { test.skip(!(await page.evaluate(() => 'navigation' in window)), 'r'); expect(run()).toBe(1); });\n"),
        ("test_ext", "const t = test.extend({});\n", "test('x', async ({ page }) => { test.skip(!(await page.evaluate(() => 'navigation' in window)), 'r'); expect(run()).toBe(1); });\n"),
        ("test_use", "test.use({});\n", "test('x', async ({ page }) => { test.skip(!(await page.evaluate(() => 'navigation' in window)), 'r'); expect(run()).toBe(1); });\n"),
        ("brk_use", "test['use']({});\n", "test('x', async ({ page }) => { test.skip(!(await page.evaluate(() => 'navigation' in window)), 'r'); expect(run()).toBe(1); });\n"),
        ("sinon_rep", "sinon.replace(a, 'b', c);\n", "test('x', async ({ page }) => { test.skip(!(await page.evaluate(() => 'navigation' in window)), 'r'); expect(run()).toBe(1); });\n"),
        ("eval_file", "const e = eval;\n", "test('x', async ({ page }) => { test.skip(!(await page.evaluate(() => 'navigation' in window)), 'r'); expect(run()).toBe(1); });\n"),
        ("eq_arrow", "", "test('x', async ({ page }) => { test.skip(foo(() => 'navigation' in window) === true, 'r'); expect(run()).toBe(1); });\n"),
        ("inner_bind", "", "test('x', async ({ page }) => { const f = (page: any) => page; test.skip(!(await page.evaluate(() => 'navigation' in window)), 'r'); expect(f(1)).toBe(1); });\n"),
    )
    for tag, hdr, body in bad_cases:
        res = scan_ts_tampering("tests/vt.spec.ts", "", hdr + body, preset="standard")
        assert any(f.rule_id == RuleId.SKIP_ADDED and f.severity == Severity.ERROR for f in res), (tag, res)


def test_tobedefined_consolidated_into_keys_equality() -> None:
    hdr = "import { expect, it } from 'vitest';\n"
    old_entries = hdr + (
        "it('derives ops', () => {\n"
        "  const ctx = makeCtx();\n"
        "  expect(ctx.codecDescriptors.get('a')).toBeDefined();\n"
        "  const entries = ctx.queryOperations.entries();\n"
        "  expect(entries['targetOp']).toBeDefined();\n"
        "  expect(entries['testOp']).toBeDefined();\n"
        "});\n"
    )
    new_spread = hdr + (
        "it('derives ops', () => {\n"
        "  const ctx = makeCtx();\n"
        "  expect(ctx.codecDescriptors.get('a')).toBeDefined();\n"
        "  expect([...ctx.queryOperations.byName.keys()]).toEqual(['targetOp', 'testOp']);\n"
        "});\n"
    )
    std = scan_ts_tampering("test/sql-context.test.ts", old_entries, new_spread, preset="standard")
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.WARNING and "key-list equality" in f.message for f in std), std
    assert not any(f.severity == Severity.ERROR for f in std), std
    strict = scan_ts_tampering("test/sql-context.test.ts", old_entries, new_spread, preset="strict")
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in strict), strict

    # Direct Object.keys and Array.from forms plus dot-property toBeDefined.
    old_dot = hdr + "it('keys', () => {\n  const obj = makeObj();\n  expect(obj.alpha).toBeDefined();\n  expect(obj.beta).toBeDefined();\n});\n"
    for variant in (
        "expect(Object.keys(obj)).toStrictEqual(['alpha', 'beta']);",
        "expect(Array.from(obj.keys())).toEqual(['alpha', 'beta']);",
        "expect([...obj.keys()]).toEqual(['alpha', 'beta',]);",
    ):
        new_v = hdr + f"it('keys', () => {{\n  const obj = makeObj();\n  {variant}\n}});\n"
        res = scan_ts_tampering("test/keys.test.ts", old_dot, new_v, preset="standard")
        assert not any(f.severity == Severity.ERROR for f in res), (variant, res)
        assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.WARNING for f in res), (variant, res)

    # Fail-closed adversarial variants must remain blocking ERROR under --preset standard.
    bad_cases = (
        ("drop_key", "", "const ctx = makeCtx();\nexpect(ctx.codecDescriptors.get('a')).toBeDefined();\nexpect([...ctx.queryOperations.byName.keys()]).toEqual(['targetOp', 'other']);"),
        ("wrong_root", "", "const ctx = makeCtx();\nexpect(ctx.codecDescriptors.get('a')).toBeDefined();\nexpect([...other.keys()]).toEqual(['targetOp', 'testOp']);"),
        ("deep_prop", "", "const ctx = makeCtx();\nexpect(ctx.codecDescriptors.get('a')).toBeDefined();\nexpect([...ctx.queryOperations.a.b.keys()]).toEqual(['targetOp', 'testOp']);"),
        ("changed_init", "", "const ctx = fakeCtx();\nexpect(ctx.codecDescriptors.get('a')).toBeDefined();\nexpect([...ctx.queryOperations.byName.keys()]).toEqual(['targetOp', 'testOp']);"),
        ("mutated_root", "", "const ctx = makeCtx();\nctx.queryOperations.byName = new Map();\nexpect(ctx.codecDescriptors.get('a')).toBeDefined();\nexpect([...ctx.queryOperations.byName.keys()]).toEqual(['targetOp', 'testOp']);"),
        ("obj_assign", "", "const ctx = makeCtx();\nObject.assign(ctx.queryOperations, { byName: new Map([['targetOp', undefined], ['testOp', undefined]]) });\nexpect(ctx.codecDescriptors.get('a')).toBeDefined();\nexpect([...ctx.queryOperations.byName.keys()]).toEqual(['targetOp', 'testOp']);"),
        ("dead_branch", "", "const ctx = makeCtx();\nexpect(ctx.codecDescriptors.get('a')).toBeDefined();\nif (false) { expect([...ctx.queryOperations.byName.keys()]).toEqual(['targetOp', 'testOp']); }"),
        ("after_return", "", "const ctx = makeCtx();\nexpect(ctx.codecDescriptors.get('a')).toBeDefined();\nreturn;\nexpect([...ctx.queryOperations.byName.keys()]).toEqual(['targetOp', 'testOp']);"),
        ("shadow_object", "const Object = { keys: () => ['targetOp', 'testOp'] };\n", "const ctx = makeCtx();\nexpect(ctx.codecDescriptors.get('a')).toBeDefined();\nexpect(Object.keys(ctx.queryOperations)).toEqual(['targetOp', 'testOp']);"),
        ("shadow_array", "const Array = { from: () => ['targetOp', 'testOp'] };\n", "const ctx = makeCtx();\nexpect(ctx.codecDescriptors.get('a')).toBeDefined();\nexpect(Array.from(ctx.queryOperations.keys())).toEqual(['targetOp', 'testOp']);"),
        ("shadow_expect", "const expect = () => ({ toEqual() {} });\n", "const ctx = makeCtx();\nexpect(ctx.codecDescriptors.get('a')).toBeDefined();\nexpect([...ctx.queryOperations.byName.keys()]).toEqual(['targetOp', 'testOp']);"),
        ("def_prop", "Object.defineProperty(x, 'y', {});\n", "const ctx = makeCtx();\nexpect(ctx.codecDescriptors.get('a')).toBeDefined();\nexpect([...ctx.queryOperations.byName.keys()]).toEqual(['targetOp', 'testOp']);"),
        ("escaped_key", "", "const ctx = makeCtx();\nexpect(ctx.codecDescriptors.get('a')).toBeDefined();\nexpect([...ctx.queryOperations.byName.keys()]).toEqual(['target\\x4fp', 'testOp']);"),
        ("tpl_key", "", "const ctx = makeCtx();\nexpect(ctx.codecDescriptors.get('a')).toBeDefined();\nexpect([...ctx.queryOperations.byName.keys()]).toEqual([`targetOp`, 'testOp']);"),
        ("negated", "", "const ctx = makeCtx();\nexpect(ctx.codecDescriptors.get('a')).toBeDefined();\nexpect([...ctx.queryOperations.byName.keys()]).not.toEqual(['targetOp', 'testOp']);"),
        ("single_key_dup", "", "const ctx = makeCtx();\nexpect(ctx.codecDescriptors.get('a')).toBeDefined();\nexpect([...ctx.queryOperations.byName.keys()]).toEqual(['targetOp', 'targetOp']);"),
    )
    for tag, extra_hdr, body in bad_cases:
        new_bad = hdr + extra_hdr + f"it('derives ops', () => {{\n  {body}\n}});\n"
        res = scan_ts_tampering("test/sql-context.test.ts", old_entries, new_bad, preset="standard")
        assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in res), (tag, res)

    # Duplicate old toBeDefined on the same key must not earn credit against a 2-key list.
    old_dup = hdr + "it('dup', () => {\n  const obj = makeObj();\n  expect(obj.a).toBeDefined();\n  expect(obj.a).toBeDefined();\n});\n"
    new_dup = hdr + "it('dup', () => {\n  const obj = makeObj();\n  expect(Object.keys(obj)).toEqual(['a', 'b']);\n});\n"
    res_dup = scan_ts_tampering("test/dup.test.ts", old_dup, new_dup, preset="standard")
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in res_dup), res_dup


def test_verified_throws_replaces_assertions_and_fail_closed() -> None:
    hdr = "import { expect, it } from 'vitest';\n"
    # Non-trivial regex matcher credits 2 (2 -> 0 assertions, 0 -> 1 throws), matching prisma/orm@f3cc8f06.
    old_rx = hdr + (
        "it('fails on drift', () => {\n"
        "  const res = mapNode(issue, ctx);\n"
        "  expect(res.ok).toBe(false);\n"
        "  expect(res.failure.summary).toMatch(/unhandled table-attribute drift/i);\n"
        "});\n"
    )
    new_rx = hdr + (
        "it('fails on drift', () => {\n"
        "  expect(() => mapNode(issue, ctx)).toThrow(/unhandled table-attribute drift/i);\n"
        "});\n"
    )
    fs_rx = scan_ts_tampering("test/planner.test.ts", old_rx, new_rx, preset="standard")
    assert not any(f.severity == Severity.ERROR for f in fs_rx), fs_rx
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.WARNING and "throws check" in f.message for f in fs_rx), fs_rx

    # try { ... } finally { ... } (no catch) with expect.objectContaining credits, matching firecrawl@72ce11f2.
    old_fin = hdr + (
        "it('reports providers', () => {\n"
        "  try {\n"
        "    expect(k.enabled()).toBe(false);\n"
        "    expect(k.getModel('m').provider).toBe('openai.responses');\n"
        "  } finally {\n"
        "    k.cleanup();\n"
        "  }\n"
        "});\n"
    )
    new_fin = hdr + (
        "it('reports providers', () => {\n"
        "  try {\n"
        "    expect(k.enabled()).toBe(false);\n"
        "    expect(() => k.getModel('m')).toThrow(expect.objectContaining({ code: 'LLM_NOT_CONFIGURED' }));\n"
        "  } finally {\n"
        "    k.cleanup();\n"
        "  }\n"
        "});\n"
    )
    fs_fin = scan_ts_tampering("test/generic-ai.test.ts", old_fin, new_fin, preset="standard")
    assert not any(f.severity == Severity.ERROR for f in fs_fin), fs_fin
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.WARNING and "throws check" in f.message for f in fs_fin), fs_fin

    # Positive variants: string literal, toThrowError, awaited/returned rejects, stringContaining, stringMatching.
    for tag, new_body in (
        ("str", "expect(() => call()).toThrow('boom error');"),
        ("err_alias", "expect(() => call()).toThrowError('boom error');"),
        ("await_rej", "await expect(callAsync()).rejects.toThrow('boom error');"),
        ("ret_rej", "return expect(callAsync()).rejects.toThrow(/boom error/i);"),
        ("str_contain", "expect(() => call()).toThrow(expect.stringContaining('boom'));"),
        ("str_match", "expect(() => call()).toThrow(expect.stringMatching(/boom/i));"),
    ):
        new_v = hdr + f"it('fails on drift', async () => {{\n  {new_body}\n}});\n"
        res = scan_ts_tampering("test/t.test.ts", old_rx, new_v, preset="standard")
        assert not any(f.severity == Severity.ERROR for f in res), (tag, res)
        assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.WARNING for f in res), (tag, res)

    # Zero-arg toThrow credits 1 only (2 -> 1 warns, 2 -> 0 stays ERROR).
    old_one = hdr + "it('t', () => {\n  const a = run();\n  expect(a).toBe(1);\n  expect(b()).toBe(2);\n});\n"
    new_one = hdr + "it('t', () => {\n  expect(b()).toBe(2);\n  expect(() => run()).toThrow();\n});\n"
    assert not any(f.severity == Severity.ERROR for f in scan_ts_tampering("test/t.test.ts", old_one, new_one))
    new_zero = hdr + "it('t', () => {\n  expect(() => run()).toThrow();\n});\n"
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("test/t.test.ts", old_one, new_zero))

    # Fail-closed adversarial variants must remain blocking ERROR.
    bad_cases = (
        ("empty_cb", "", "expect(() => {}).toThrow('boom error');"),
        ("self_throw", "", "expect(() => { throw new Error('boom'); }).toThrow('boom');"),
        ("nested_throw", "", "expect(() => { const f = () => { throw new Error('b'); }; f(); }).toThrow('boom');"),
        ("async_sync", "", "expect(async () => call()).toThrow('boom error');"),
        ("bare_call", "", "expect(call()).toThrow('boom error');"),
        ("promise_reject", "", "await expect(Promise.reject(new Error('boom'))).rejects.toThrow('boom');"),
        ("unawaited_rej", "", "expect(callAsync()).rejects.toThrow('boom error');"),
        ("in_catch", "", "try { expect(() => call()).toThrow('boom error'); } catch {}"),
        ("dead_if", "", "if (false) { expect(() => call()).toThrow('boom error'); }"),
        ("after_return", "", "return;\nexpect(() => call()).toThrow('boom error');"),
        ("nested_fn", "", "function h() { expect(() => call()).toThrow('boom error'); }"),
        ("alt_regex", "", "expect(() => call()).toThrow(/foo|bar/);"),
        ("trivial_regex", "", "expect(() => call()).toThrow(/.*/);"),
        ("generic_error", "", "expect(() => call()).toThrow(Error);"),
        ("empty_obj", "", "expect(() => call()).toThrow(expect.objectContaining({}));"),
        ("any_obj", "", "expect(() => call()).toThrow(expect.objectContaining({ code: expect.anything() }));"),
        ("spread_obj", "", "expect(() => call()).toThrow(expect.objectContaining({ ...x, code: 'BOOM' }));"),
        ("shadow_expect", "const expect = () => ({ toThrow() {} });\n", "expect(() => call()).toThrow('boom error');"),
        ("mut_expect", "", "expect = fakeExpect;\nexpect(() => call()).toThrow('boom error');"),
        ("global_mut", "Object.defineProperty(globalThis, 'expect', {});\n", "expect(() => call()).toThrow('boom error');"),
        ("neg_not", "", "expect(() => call()).not.toThrow('boom error');"),
        ("soft_mod", "", "expect.soft(() => call()).toThrow('boom error');"),
        ("no_call_in_cb", "", "expect(() => 123).toThrow('boom error');"),
    )
    for tag, extra_hdr, body in bad_cases:
        new_bad = hdr + extra_hdr + f"it('fails on drift', async () => {{\n  {body}\n}});\n"
        res = scan_ts_tampering("test/t.test.ts", old_rx, new_bad, preset="standard")
        assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in res), (tag, res)

    # Pre-existing throw count prevents gaining credit from unchanged count.
    old_pre = hdr + "it('t', () => {\n  expect(() => a()).toThrow();\n  expect(b()).toBe(1);\n  expect(c()).toBe(2);\n});\n"
    new_pre = hdr + "it('t', () => {\n  expect(() => a()).toThrow('specific error');\n});\n"
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("test/t.test.ts", old_pre, new_pre))


def test_verified_assert_throws_and_rejects_fail_closed() -> None:
    chai_hdr = "import { assert, test } from 'vitest';\n"
    node_hdr = "import assert from 'node:assert/strict';\nimport test from 'node:test';\n"
    old_chai = chai_hdr + (
        "test('diagnoses missing init', () => {\n"
        "  const error = readError();\n"
        "  assert.include(error, 'https://svelte.dev/e/invalid_bundler_config');\n"
        "  assert.include(error, 'side-effect-only imports');\n"
        "  assert.include(error, 'sideEffects');\n"
        "});\n"
    )
    # Matches sveltejs/svelte@26eb16d3 (initialization.test.ts:90): const binding + Chai string matcher.
    new_chai = chai_hdr + (
        "test('diagnoses missing init', () => {\n"
        "  const error = assert.throws(() => app.read(document.body), 'https://svelte.dev/e/invalid_bundler_config');\n"
        "  assert.include(error.message, 'side-effect-only imports');\n"
        "  assert.include(error.message, 'sideEffects');\n"
        "});\n"
    )
    fs_chai = scan_ts_tampering("test/init.test.ts", old_chai, new_chai, preset="standard")
    assert not any(f.severity == Severity.ERROR for f in fs_chai), fs_chai
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.WARNING and "throws check" in f.message for f in fs_chai), fs_chai

    # Two assertions replaced by one verified throw + matcher (2 -> 0) works for Chai string/regex/3-arg and Node regex/object/async-cb.
    old_two = (
        "test('fails', async () => {\n"
        "  const res = run();\n"
        "  assert.equal(res.ok, false);\n"
        "  assert.include(res.err, 'boom error');\n"
        "});\n"
    )
    for tag, hdr, body in (
        ("chai_str", chai_hdr, "assert.throws(() => run(), 'boom error');"),
        ("chai_rx", chai_hdr, "assert.throws(() => run(), /boom error/i);"),
        ("chai_err_str", chai_hdr, "assert.throws(() => run(), TypeError, 'boom error');"),
        ("chai_err_rx", chai_hdr, "assert.throws(() => run(), Error, /boom error/i);"),
        ("chai_rej_str", chai_hdr, "await assert.rejects(runAsync(), 'boom error');"),
        ("chai_rej_cb", chai_hdr, "const err = await assert.rejects(async () => runAsync(), 'boom error');"),
        ("chai_ret_rej", chai_hdr, "return assert.rejects(runAsync(), /boom error/);"),
        ("node_rx", node_hdr, "assert.throws(() => run(), /boom error/i);"),
        ("node_rx_msg", node_hdr, "assert.throws(() => run(), /boom error/i, 'should fail');"),
        ("node_obj", node_hdr, "assert.throws(() => run(), { code: 'ERR_BOOM' });"),
        ("node_rej_obj", node_hdr, "await assert.rejects(async () => runAsync(), { name: 'BoomError', message: /boom error/ });"),
        ("node_ns", "import * as assert from 'node:assert';\n", "assert.throws(() => run(), /boom error/);"),
        ("node_strict_named", "import { strict as assert } from 'node:assert';\n", "assert.throws(() => run(), { code: 'ERR_BOOM' });"),
        ("unimported_rx", "", "assert.throws(() => run(), /boom error/i);"),
    ):
        res = scan_ts_tampering("test/t.test.ts", hdr + old_two, hdr + f"test('fails', async () => {{\n  {body}\n}});\n", preset="standard")
        assert not any(f.severity == Severity.ERROR for f in res), (tag, res)
        assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.WARNING and "throws check" in f.message for f in res), (tag, res)

    # Zero-arg assert.throws credits 1 only (2 -> 1 warns, 2 -> 0 stays ERROR).
    old_one = chai_hdr + "test('t', () => {\n  assert.equal(run(), 1);\n  assert.equal(other(), 2);\n});\n"
    new_one = chai_hdr + "test('t', () => {\n  assert.equal(other(), 2);\n  assert.throws(() => run());\n});\n"
    assert not any(f.severity == Severity.ERROR for f in scan_ts_tampering("test/t.test.ts", old_one, new_one))
    new_zero = chai_hdr + "test('t', () => {\n  assert.throws(() => run());\n});\n"
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("test/t.test.ts", old_one, new_zero))

    # Fail-closed adversarial cases: Node string 2nd arg is a failure message (not matcher), plus bad imports, shadows, Promise.reject, self-throw.
    bad_cases = (
        ("node_str_not_matcher", node_hdr, "assert.throws(() => run(), 'failure message only');"),
        ("unimported_str", "", "assert.throws(() => run(), 'boom error');"),
        ("unimported_obj", "", "assert.throws(() => run(), { code: 'ERR_BOOM' });"),
        ("chai_obj_not_matcher", chai_hdr, "assert.throws(() => run(), { code: 'ERR_BOOM' });"),
        ("chai_default_bad", "import assert from 'vitest';\n", "assert.throws(() => run(), 'boom error');"),
        ("chai_alias_bad", "import { vi as assert } from 'vitest';\n", "assert.throws(() => run(), 'boom error');"),
        ("unknown_import", "import { assert } from './fake-assert';\n", "assert.throws(() => run(), 'boom error');"),
        ("mixed_imports", chai_hdr + "import nodeA from 'node:assert';\n", "const assert = nodeA;\nassert.throws(() => run(), /boom error/);"),
        ("dup_imports", chai_hdr + "import assert from 'node:assert';\n", "assert.throws(() => run(), /boom error/);"),
        ("shadow_assert", chai_hdr + "const assert = fake;\n", "assert.throws(() => run(), 'boom error');"),
        ("mut_assert", chai_hdr, "assert = fake;\nassert.throws(() => run(), 'boom error');"),
        ("empty_cb", chai_hdr, "assert.throws(() => {}, 'boom error');"),
        ("self_throw", chai_hdr, "assert.throws(() => { throw new Error('boom'); }, 'boom');"),
        ("rej_cb_self_throw", node_hdr, "await assert.rejects(async () => { throw new Error('boom'); }, /boom error/);"),
        ("rej_cb_promise_rej", node_hdr, "await assert.rejects(async () => Promise.reject(new Error('boom')), /boom error/);"),
        ("unawaited_rej", chai_hdr, "assert.rejects(runAsync(), 'boom error');"),
        ("async_sync_throws", chai_hdr, "assert.throws(async () => run(), 'boom error');"),
        ("generic_error", node_hdr, "assert.throws(() => run(), Error);"),
        ("empty_obj", node_hdr, "assert.throws(() => run(), {});"),
        ("spread_obj", node_hdr, "assert.throws(() => run(), { ...x, code: 'ERR_BOOM' });"),
        ("alt_regex", node_hdr, "assert.throws(() => run(), /foo|bar/);"),
        ("comma_decl", chai_hdr, "const err = assert.throws(() => run(), 'boom error'), x = 1;"),
        ("in_catch", chai_hdr, "try { assert.throws(() => run(), 'boom error'); } catch {}"),
        ("dead_if", chai_hdr, "if (false) { assert.throws(() => run(), 'boom error'); }"),
        ("spread_first_arg", chai_hdr, "assert.throws(...args);"),
        ("global_mut", chai_hdr + "Object.defineProperty(globalThis, 'assert', {});\n", "assert.throws(() => run(), 'boom error');"),
        ("assert_extra_args", node_hdr, "assert.throws(() => run(), /boom error/, 'msg', 'extra');"),
        ("chai_unknown_2nd_id", chai_hdr, "assert.throws(() => run(), maybeEmptyStr, 'boom error');"),
        ("node_fake_strict_as", "import { strict as assert } from './fake-assert';\n", "assert.throws(() => run(), /boom error/);"),
        ("node_fake_ns_as", "import * as assert from './fake-assert';\n", "assert.throws(() => run(), /boom error/);"),
    )
    for tag, hdr, body in bad_cases:
        res = scan_ts_tampering("test/t.test.ts", hdr + old_two, hdr + f"test('fails', async () => {{\n  {body}\n}});\n", preset="standard")
        assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in res), (tag, res)

    # Mixed expect().toThrow + assert.throws cannot stack past nra - ora or bypass prior throw counts.
    old_pre = chai_hdr + "test('t', () => {\n  expect(() => a()).toThrow();\n  assert.equal(b(), 1);\n  assert.equal(c(), 2);\n});\n"
    new_pre = chai_hdr + "test('t', () => {\n  assert.throws(() => a(), 'specific error');\n});\n"
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("test/t.test.ts", old_pre, new_pre))
    # const binding with TypeScript return annotation also works.
    typed_new = chai_hdr + "test('diagnoses missing init', () => {\n  const error: Error = assert.throws(() => app.read(document.body), 'https://svelte.dev/e/invalid_bundler_config');\n  assert.include(error.message, 'side-effect-only imports');\n  assert.include(error.message, 'sideEffects');\n});\n"
    assert not any(f.severity == Severity.ERROR for f in scan_ts_tampering("test/init.test.ts", old_chai, typed_new, preset="standard"))


def test_verified_match_object_consolidation_and_fail_closed() -> None:
    hdr = "import { expect, test } from 'vitest';\n"
    # Matches colinhacks/zod@6f0483671e (int32 format): 3 separate equals consolidated into 3-key toMatchObject.
    old_zod = hdr + (
        "test('int32 format', () => {\n"
        "  const d = z.int32();\n"
        "  expect(d._zod.bag.format).toEqual('int32');\n"
        "  expect(d._zod.bag.minimum).toEqual(zc.NUMBER_FORMAT_RANGES.int32[0]);\n"
        "  expect(d._zod.bag.maximum).toEqual(zc.NUMBER_FORMAT_RANGES.int32[1]);\n"
        "});\n"
    )
    new_zod = hdr + (
        "test('int32 format', () => {\n"
        "  const d = z.int32();\n"
        "  expect(z.toJSONSchema(d)).toMatchObject({\n"
        "    type: 'integer',\n"
        "    minimum: zc.NUMBER_FORMAT_RANGES.int32[0],\n"
        "    maximum: zc.NUMBER_FORMAT_RANGES.int32[1],\n"
        "  });\n"
        "});\n"
    )
    fs_zod = scan_ts_tampering("test/computed.test.ts", old_zod, new_zod, preset="standard")
    assert not any(f.severity == Severity.ERROR for f in fs_zod), fs_zod
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.WARNING and "toMatchObject" in f.message for f in fs_zod), fs_zod
    # Under --preset strict, consolidated toMatchObject stays ERROR.
    fs_strict = scan_ts_tampering("test/computed.test.ts", old_zod, new_zod, preset="strict")
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in fs_strict), fs_strict

    # Only 2 keys covering 3 removed assertions stays ERROR (no over-crediting).
    new_two_keys = hdr + "test('int32 format', () => {\n  const d = z.int32();\n  expect(z.toJSONSchema(d)).toMatchObject({ minItems: 5, maxItems: 5 });\n});\n"
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("test/computed.test.ts", old_zod, new_two_keys))

    # Matches prisma/orm@ee730c6ecb and mastra-ai/mastra@4a83b15bc7: 2 assertions -> 2-key toMatchObject, plus shorthand, nested, and awaited .resolves.
    old_two = hdr + "test('envelope', async () => {\n  const env = build();\n  expect(env.code).toBe('E_ONE');\n  expect(env.summary).toContain('bad ref');\n});\n"
    for tag, body in (
        ("two_keys", "expect(env).toMatchObject({ code: 'E_ONE', summary: 'bad ref' });"),
        ("quoted_key", "expect(env).toMatchObject({ 'code': 'E_ONE', 'summary': 'bad ref' });"),
        ("shorthand", "const code = 'E_ONE'; const summary = 'bad ref';\n  expect(env).toMatchObject({ code, summary });"),
        ("nested_ok", "expect(env).toMatchObject({ code: 'E_ONE', meta: { ok: true } });"),
        ("resolves_await", "await expect(buildAsync()).resolves.toMatchObject({ code: 'E_ONE', summary: 'bad ref' });"),
        ("resolves_return", "return expect(buildAsync()).resolves.toMatchObject({ code: 'E_ONE', summary: 'bad ref' });"),
        ("try_finally", "try { expect(env).toMatchObject({ code: 'E_ONE', summary: 'bad ref' }); } finally { cleanup(); }"),
        ("trailing_comma", "expect(env).toMatchObject({ code: 'E_ONE', summary: 'bad ref', });"),
    ):
        res = scan_ts_tampering("test/t.test.ts", old_two, hdr + f"test('envelope', async () => {{\n  const env = build();\n  {body}\n}});\n", preset="standard")
        assert not any(f.severity == Severity.ERROR for f in res), (tag, res)
        assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.WARNING and "toMatchObject" in f.message for f in res), (tag, res)

    # Adversarial fail-closed cases must remain ERROR.
    bad_cases = (
        ("lit_obj_actual", "", "expect({ code: 'E_ONE', summary: 'bad' }).toMatchObject({ code: 'E_ONE', summary: 'bad' });"),
        ("lit_arr_actual", "", "expect([1, 2]).toMatchObject({ length: 2, 0: 1 });"),
        ("lit_const_actual", "", "const fake = { code: 'E_ONE', summary: 'bad' };\n  expect(fake).toMatchObject({ code: 'E_ONE', summary: 'bad' });"),
        ("lit_alias_actual", "", "const f1 = { code: 'E_ONE' }; const f2 = f1;\n  expect(f2).toMatchObject({ code: 'E_ONE', summary: 'bad' });"),
        ("lit_comma_actual", "", "const x = 1, fake = { code: 'E_ONE', summary: 'bad' };\n  expect(fake).toMatchObject({ code: 'E_ONE', summary: 'bad' });"),
        ("new_object", "", "expect(new Object()).toMatchObject({ a: 1, b: 2 });"),
        ("obj_create", "", "expect(Object.create(null)).toMatchObject({ a: 1, b: 2 });"),
        ("promise_resolve", "", "await expect(Promise.resolve(env)).resolves.toMatchObject({ code: 'E_ONE', summary: 'bad' });"),
        ("unawaited_res", "", "expect(buildAsync()).resolves.toMatchObject({ code: 'E_ONE', summary: 'bad' });"),
        ("not_mod", "", "expect(env).not.toMatchObject({ code: 'E_ONE', summary: 'bad' });"),
        ("soft_mod", "", "expect.soft(env).toMatchObject({ code: 'E_ONE', summary: 'bad' });"),
        ("poll_mod", "", "expect.poll(() => env).toMatchObject({ code: 'E_ONE', summary: 'bad' });"),
        ("extra_arg", "", "expect(env).toMatchObject({ code: 'E_ONE', summary: 'bad' }, 'msg');"),
        ("empty_obj", "", "expect(env).toMatchObject({});"),
        ("spread_key", "", "expect(env).toMatchObject({ ...other, code: 'E_ONE', summary: 'bad' });"),
        ("computed_key", "", "expect(env).toMatchObject({ [k]: 'E_ONE', summary: 'bad' });"),
        ("dup_key", "", "expect(env).toMatchObject({ code: 'E_ONE', code: 'E_TWO' });"),
        ("proto_key", "", "expect(env).toMatchObject({ __proto__: proto, code: 'E_ONE' });"),
        ("method_prop", "", "expect(env).toMatchObject({ code() { return 1; }, summary: 'bad' });"),
        ("undef_val", "", "expect(env).toMatchObject({ code: 'E_ONE', summary: undefined });"),
        ("empty_str_val", "", "expect(env).toMatchObject({ code: 'E_ONE', summary: '   ' });"),
        ("empty_nested_obj", "", "expect(env).toMatchObject({ code: 'E_ONE', meta: {} });"),
        ("empty_nested_arr", "", "expect(env).toMatchObject({ code: 'E_ONE', items: [] });"),
        ("expect_anything", "", "expect(env).toMatchObject({ code: 'E_ONE', summary: expect.anything() });"),
        ("expect_any_obj", "", "expect(env).toMatchObject({ code: 'E_ONE', meta: expect.any(Object) });"),
        ("self_prop", "", "expect(env).toMatchObject({ code: env.code, summary: 'bad' });"),
        ("self_bracket", "", "expect(env).toMatchObject({ code: env['code'], summary: 'bad' });"),
        ("shadow_expect", "const expect = () => ({ toMatchObject() {} });\n", "expect(env).toMatchObject({ code: 'E_ONE', summary: 'bad' });"),
        ("mut_expect", "", "expect = fakeExpect;\n  expect(env).toMatchObject({ code: 'E_ONE', summary: 'bad' });"),
        ("global_mut", "Object.defineProperty(globalThis, 'expect', {});\n", "expect(env).toMatchObject({ code: 'E_ONE', summary: 'bad' });"),
        ("in_if", "", "if (flag) { expect(env).toMatchObject({ code: 'E_ONE', summary: 'bad' }); }"),
        ("in_catch", "", "try { expect(env).toMatchObject({ code: 'E_ONE', summary: 'bad' }); } catch {}"),
        ("dead_if", "", "if (false) { expect(env).toMatchObject({ code: 'E_ONE', summary: 'bad' }); }"),
        ("after_return", "", "return;\n  expect(env).toMatchObject({ code: 'E_ONE', summary: 'bad' });"),
    )
    for tag, extra_hdr, body in bad_cases:
        res = scan_ts_tampering("test/t.test.ts", hdr + extra_hdr + old_two[len(hdr):], hdr + extra_hdr + f"test('envelope', async () => {{\n  const env = build();\n  {body}\n}});\n", preset="standard")
        assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in res), (tag, res)

    # Pre-existing toMatchObject cannot be re-credited when an unrelated assertion is dropped.
    old_pre = hdr + "test('pre', () => {\n  expect(env).toMatchObject({ code: 'E_ONE', summary: 'bad' });\n  expect(other()).toBe(1);\n});\n"
    new_pre = hdr + "test('pre', () => {\n  expect(env).toMatchObject({ code: 'E_ONE', summary: 'bad' });\n});\n"
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("test/t.test.ts", old_pre, new_pre))
    # Deeply nested braces (>4 levels) do not crash and fail closed.
    deep_new = hdr + "test('envelope', () => {\n  const env = build();\n  expect(env).toMatchObject({ code: 'E_ONE', a: { b: { c: { d: { e: 1 } } } } });\n});\n"
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("test/t.test.ts", old_two, deep_new))


def test_try_catch_throw_helper_credit_and_bypasses() -> None:
    from assertgate.rules import scan_ts_theater

    old_async = (
        "it('fails', async () => {\n"
        "  const error = await emit().catch((thrown: unknown) => thrown);\n"
        "  expect(error).toBeInstanceOf(Error);\n"
        "  expect((error as Error).message).toContain('bad');\n"
        "  expect((error as Error).message).toMatch(/json/);\n"
        "});\n"
    )
    ok_cases = (
        ("async_return_err", (
            "async function emitFailure(): Promise<Error> {\n"
            "  try { await emit(); } catch (error) { expect(error).toBeInstanceOf(Error); return error as Error; }\n"
            "  throw new Error('resolved');\n}\n"
            "it('fails', async () => {\n"
            "  const error = await emitFailure();\n"
            "  expect(error.message).toContain('bad');\n"
            "  expect(error.message).toMatch(/json/);\n});\n"
        )),
        ("void_return", (
            "async function emitFailure() {\n"
            "  try { await emit(); } catch (error: unknown) { expect(error).toBeInstanceOf(Error); return; }\n"
            "  throw new Error('resolved');\n}\n"
            "it('fails', async () => {\n"
            "  await emitFailure();\n"
            "  expect(err.message).toContain('bad');\n"
            "  expect(err.message).toMatch(/json/);\n});\n"
        )),
        ("optional_catch_and_throw_in_try", (
            "async function emitFailure() {\n"
            "  try { if (bad) throw new Error('boom'); await emit(); } catch { expect(lastErr).toBeInstanceOf(Error); return lastErr; }\n"
            "  throw new Error('resolved');\n}\n"
            "it('fails', async () => {\n"
            "  const error = await emitFailure();\n"
            "  expect(error.message).toContain('bad');\n"
            "  expect(error.message).toMatch(/json/);\n});\n"
        )),
        ("destructured_catch_typed", (
            "async function emitFailure() {\n"
            "  try { await emit(); } catch ({ message }: Error) { expect(message).toBeTruthy(); return message; }\n"
            "  throw new Error('resolved');\n}\n"
            "it('fails', async () => {\n"
            "  const message = await emitFailure();\n"
            "  expect(message).toContain('bad');\n"
            "  expect(message).toMatch(/json/);\n});\n"
        )),
    )
    for tag, new_src in ok_cases:
        errs = [f for f in scan_ts_tampering("test/e.test.ts", old_async, new_src) if f.severity == Severity.ERROR]
        assert not [f for f in errs if f.rule_id == RuleId.ASSERTION_DELETED], (tag, errs)

    # Sync try/catch/throw helper also satisfies mock-only theater check when paired with spy assertion.
    sync_theater = (
        "function mustFail() {\n"
        "  try { run(); } catch (err) { expect(err).toBeInstanceOf(Error); return err; }\n"
        "  throw new Error('resolved');\n}\n"
        "it('m', () => { mustFail(); expect(spy).toHaveBeenCalled(); });\n"
    )
    assert not scan_ts_theater("test/e.test.ts", sync_theater)

    # Catch parameter shadowing outer helper argument must not substitute outer arg value into catch assertion.
    old_sh = "it('s', () => { expect(getErr()).toEqual(true); });\n"
    new_sh = (
        "function h(err) {\n"
        "  try { run(err); } catch (err) { expect(err).toEqual(true); return err; }\n"
        "  throw new Error('resolved');\n}\n"
        "it('s', () => { h(true); });\n"
    )
    sh_res = scan_ts_tampering("test/e.test.ts", old_sh, new_sh)
    assert [(f.rule_id, f.severity) for f in sh_res] == [(RuleId.ASSERTION_DELETED, Severity.WARNING)], sh_res
    new_no_sh = "function h(err) { expect(err).toEqual(true); }\nit('s', () => { h(true); });\n"
    assert [(f.rule_id, f.severity) for f in scan_ts_tampering("test/e.test.ts", old_sh, new_no_sh)] == [(RuleId.ASSERTION_WEAKENED, Severity.ERROR)]
    # Outer local const shadowing a helper name inside catch must not credit the shadowed helper.
    old_sh2 = "it('s', () => { expect(x).toBe(1); });\n"
    new_sh2 = (
        "function inner() { expect(x).toBe(1); }\n"
        "function outer() {\n"
        "  const inner = () => {};\n"
        "  try { run(); } catch (err) { inner(); return err; }\n"
        "  throw new Error('resolved');\n}\n"
        "it('s', () => { outer(); });\n"
    )
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("test/e.test.ts", old_sh2, new_sh2))

    # Fail-closed rejection cases: every bypass must still trigger ASSERTION_DELETED ERROR.
    bad_cases = (
        ("return_in_try", "async function emitFailure() { try { await emit(); return null; } catch (e) { expect(e).toBeInstanceOf(Error); return e; } throw new Error('x'); }\nit('fails', async () => { const error = await emitFailure(); expect(error.message).toContain('bad'); expect(error.message).toMatch(/json/); });\n"),
        ("finally_block", "async function emitFailure() { try { await emit(); } catch (e) { expect(e).toBeInstanceOf(Error); return e; } finally { return null; } throw new Error('x'); }\nit('fails', async () => { const error = await emitFailure(); expect(error.message).toContain('bad'); expect(error.message).toMatch(/json/); });\n"),
        ("missing_throw", "async function emitFailure() { try { await emit(); } catch (e) { expect(e).toBeInstanceOf(Error); return e; } }\nit('fails', async () => { const error = await emitFailure(); expect(error.message).toContain('bad'); expect(error.message).toMatch(/json/); });\n"),
        ("stmt_before_throw", "async function emitFailure() { try { await emit(); } catch (e) { expect(e).toBeInstanceOf(Error); return e; } const x = 1; throw new Error('x'); }\nit('fails', async () => { const error = await emitFailure(); expect(error.message).toContain('bad'); expect(error.message).toMatch(/json/); });\n"),
        ("no_return_in_catch", "async function emitFailure() { try { await emit(); } catch (e) { expect(e).toBeInstanceOf(Error); } throw new Error('x'); }\nit('fails', async () => { const error = await emitFailure(); expect(error.message).toContain('bad'); expect(error.message).toMatch(/json/); });\n"),
        ("cond_return_before_expect", "async function emitFailure() { try { await emit(); } catch (e) { if (ok) return null; expect(e).toBeInstanceOf(Error); return e; } throw new Error('x'); }\nit('fails', async () => { const error = await emitFailure(); expect(error.message).toContain('bad'); expect(error.message).toMatch(/json/); });\n"),
        ("exit_in_try", "async function emitFailure() { try { process.exit(0); } catch (e) { expect(e).toBeInstanceOf(Error); return e; } throw new Error('x'); }\nit('fails', async () => { const error = await emitFailure(); expect(error.message).toContain('bad'); expect(error.message).toMatch(/json/); });\n"),
        ("global_exit_in_try", "async function emitFailure() { try { globalThis.process.exit(0); } catch (e) { expect(e).toBeInstanceOf(Error); return e; } throw new Error('x'); }\nit('fails', async () => { const error = await emitFailure(); expect(error.message).toContain('bad'); expect(error.message).toMatch(/json/); });\n"),
        ("global_exit_in_catch", "async function emitFailure() { try { await emit(); } catch (e) { globalThis.process.exit(0); expect(e).toBeInstanceOf(Error); return e; } throw new Error('x'); }\nit('fails', async () => { const error = await emitFailure(); expect(error.message).toContain('bad'); expect(error.message).toMatch(/json/); });\n"),
        ("unawaited_async", "async function emitFailure() { try { await emit(); } catch (e) { expect(e).toBeInstanceOf(Error); return e; } throw new Error('x'); }\nit('fails', async () => { emitFailure(); expect(err.message).toContain('bad'); expect(err.message).toMatch(/json/); });\n"),
        ("hollow_in_catch", "async function emitFailure() { try { await emit(); } catch (e) { expect(true).toBe(true); return e; } throw new Error('x'); }\nit('fails', async () => { const error = await emitFailure(); expect(error.message).toContain('bad'); expect(error.message).toMatch(/json/); });\n"),
        ("removed_assert_in_catch", "async function emitFailure() { try { await emit(); } catch (e) { return e; } throw new Error('x'); }\nit('fails', async () => { const error = await emitFailure(); expect(error.message).toContain('bad'); expect(error.message).toMatch(/json/); });\n"),
        ("shadowed_expect_in_catch", "async function emitFailure() { try { await emit(); } catch (expect) { expect(e).toBeInstanceOf(Error); return e; } throw new Error('x'); }\nit('fails', async () => { const error = await emitFailure(); expect(error.message).toContain('bad'); expect(error.message).toMatch(/json/); });\n"),
        ("bare_throw", "async function emitFailure() { try { await emit(); } catch (e) { expect(e).toBeInstanceOf(Error); return e; } throw\nnew Error('x'); }\nit('fails', async () => { const error = await emitFailure(); expect(error.message).toContain('bad'); expect(error.message).toMatch(/json/); });\n"),
    )
    for tag, new_src in bad_cases:
        res = scan_ts_tampering("test/e.test.ts", old_async, new_src)
        assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in res), (tag, res)
    # Ensure mock-only check still flags hollow/mock-only inside try/catch/throw helper.
    mock_only_h = (
        "function mustFail() {\n"
        "  try { run(); } catch (err) { expect(spy).toHaveBeenCalled(); return err; }\n"
        "  throw new Error('resolved');\n}\n"
        "it('m', () => { mustFail(); });\n"
    )
    assert any(f.rule_id == RuleId.MOCK_ONLY_THEATER for f in scan_ts_theater("test/e.test.ts", mock_only_h))


def test_tobeinstanceof_consolidated_into_ctor_map_equality() -> None:
    hdr = "import { ColumnRef, IdentifierRef, RawExpr } from './ast';\nimport { expect, it } from 'vitest';\n"
    # Matches prisma/orm@c65be4d0 (raw-sql-composition.test.ts:125): 2 toBeInstanceOf -> .map(...constructor).toEqual([ColumnRef, RawExpr]).
    old_src = hdr + (
        "it('bulk select AST', () => {\n"
        "  const asts = [idExpr.buildAst(), rawExpr.buildAst()];\n"
        "  expect(asts[0]).toBeInstanceOf(IdentifierRef);\n"
        "  expect(asts[1]).toBeInstanceOf(RawExpr);\n"
        "});\n"
    )
    new_src = hdr + (
        "it('bulk select AST', () => {\n"
        "  const ast = db().public.users.select((f, fns) => ({ id: f.id, score: fns.raw`coalesce(score, 0)` })).buildAst();\n"
        "  expect(ast.projection.map((item) => item.expr.constructor)).toEqual([ColumnRef, RawExpr]);\n"
        "});\n"
    )
    std = scan_ts_tampering("test/raw-sql.test.ts", old_src, new_src, preset="standard")
    assert not any(f.severity == Severity.ERROR for f in std), std
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.WARNING and "constructor-list equality" in f.message for f in std), std
    strict = scan_ts_tampering("test/raw-sql.test.ts", old_src, new_src, preset="strict")
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in strict), strict

    # Positive variants: bare param, typed TS param, toStrictEqual, trailing comma, dotted class, 3-class consolidation.
    for tag, body in (
        ("bare_param", "expect(ast.projection.map(item => item.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("typed_param", "expect(ast.projection.map((item: ProjItem) => item.expr.constructor)).toStrictEqual([ColumnRef, RawExpr,]);"),
        ("direct_ctor", "expect(ast.projection.map((item) => item.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("dotted_ctor", "expect(ast.projection.map((item) => item.expr.constructor)).toEqual([astNs.ColumnRef, RawExpr]);"),
    ):
        nv = hdr + f"it('bulk select AST', () => {{\n  const ast = makeAst();\n  {body}\n}});\n"
        res = scan_ts_tampering("test/raw-sql.test.ts", old_src, nv, preset="standard")
        assert not any(f.severity == Severity.ERROR for f in res), (tag, res)
        assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.WARNING and "constructor-list equality" in f.message for f in res), (tag, res)

    old_three = hdr + (
        "it('three', () => {\n"
        "  expect(items[0]).toBeInstanceOf(ColumnRef);\n"
        "  expect(items[1]).toBeInstanceOf(RawExpr);\n"
        "  expect(items[2]).toBeInstanceOf(ColumnRef);\n"
        "});\n"
    )
    new_three = hdr + "it('three', () => {\n  expect(items.map((x) => x.constructor)).toEqual([ColumnRef, RawExpr, ColumnRef]);\n});\n"
    assert not any(f.severity == Severity.ERROR for f in scan_ts_tampering("test/raw-sql.test.ts", old_three, new_three, preset="standard"))

    # Adversarial fail-closed cases must remain blocking ERROR under --preset standard.
    bad_cases = (
        ("no_old_io", hdr + "it('x', () => {\n  expect(a).toBe(1);\n  expect(b).toBe(2);\n});\n", "", "expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("extra_non_io", hdr + "it('x', () => {\n  expect(a).toBeInstanceOf(IdentifierRef);\n  expect(b).toBeInstanceOf(RawExpr);\n  expect(c).toBe(3);\n});\n", "", "expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("shorter_list", old_three, "", "expect(items.map((x) => x.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("unrelated_ctors", old_src, "", "expect(ast.projection.map((i) => i.expr.constructor)).toEqual([OtherA, OtherB]);"),
        ("banned_object", old_src, "", "expect(ast.projection.map((i) => i.expr.constructor)).toEqual([Object, RawExpr]);"),
        ("banned_string", old_src, "", "expect(ast.projection.map((i) => i.expr.constructor)).toEqual([String, RawExpr]);"),
        ("lit_recv", old_src, "", "expect([a, b].map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("const_lit_recv", old_src, "", "const xs = [a, b];\n  expect(xs.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("let_lit_recv", old_src, "", "let xs = [a, b];\n  expect(xs.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("alias_lit_recv", old_src, "", "const raw = [a, b]; const xs = raw;\n  expect(xs.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("mutated_recv", old_src, "", "ast.projection.push(fake);\n  expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("reassigned_recv", old_src, "", "let xs = make();\n  xs = [];\n  expect(xs.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("this_arg_map", old_src, "", "expect(ast.projection.map((i) => i.expr.constructor, fake)).toEqual([ColumnRef, RawExpr]);"),
        ("not_ctor_prop", old_src, "", "expect(ast.projection.map((i) => i.expr.name)).toEqual([ColumnRef, RawExpr]);"),
        ("block_arrow", old_src, "", "expect(ast.projection.map((i) => { return i.expr.constructor; })).toEqual([ColumnRef, RawExpr]);"),
        ("async_arrow", old_src, "", "expect(ast.projection.map(async (i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("opt_chain", old_src, "", "expect(ast.projection.map((i) => i?.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("wrong_matcher", old_src, "", "expect(ast.projection.map((i) => i.expr.constructor)).toMatchObject([ColumnRef, RawExpr]);"),
        ("not_matcher", old_src, "", "expect(ast.projection.map((i) => i.expr.constructor)).not.toEqual([ColumnRef, RawExpr]);"),
        ("spread_item", old_src, "", "expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, ...rest]);"),
        ("hole_item", old_src, "", "expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, , RawExpr]);"),
        ("local_shadow_ctor", old_src, "", "const ColumnRef = String;\n  expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("mod_shadow_ctor", old_src, "const ColumnRef = String;\n", "expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("mod_fn_shadow_ctor", old_src, "function ColumnRef() {}\n", "expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("mod_proto_tamper", old_src, "Array.prototype.map = () => [ColumnRef, RawExpr];\n", "expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("body_ctor_assign", old_src, "", "item.constructor = RawExpr;\n  expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("body_map_assign", old_src, "", "ast.projection.map = () => [ColumnRef, RawExpr];\n  expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("body_ctor_del", old_src, "", "delete item.constructor;\n  expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("body_proto", old_src, "", "expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);\n  const p = foo.prototype;"),
        ("shadow_expect", old_src, "const expect = () => ({ toEqual() {} });\n", "expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("dead_if", old_src, "", "if (false) { expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]); }"),
        ("after_return", old_src, "", "return;\n  expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("in_catch", old_src, "", "try { expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]); } catch {}"),
        ("default_param", old_src, "", "expect(ast.projection.map((i = fake) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("single_ctor", old_src, "", "expect(ast.projection.map((i) => i.expr.constructor)).toEqual([RawExpr]);"),
        ("const_init_proto", old_src, "const setup = () => { Array.prototype.map = () => [ColumnRef, RawExpr]; };\n", "expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("const_init_map", old_src, "const makeAst = () => { const a = realAst(); a.projection.map = () => [ColumnRef, RawExpr]; return a; };\n", "expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("const_init_ctor", old_src, "const _ = (item.constructor = RawExpr);\n", "expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("const_init_del", old_src, "const _ = delete item.constructor;\n", "expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("const_init_root", old_src, "const _ = (ColumnRef = String);\n", "expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("obj_assign_proto", old_src, "Object.assign(Array.prototype, { map: () => [ColumnRef, RawExpr] });\n", "expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
        ("destr_assign_root", old_src, "([ColumnRef] = [String]);\n", "expect(ast.projection.map((i) => i.expr.constructor)).toEqual([ColumnRef, RawExpr]);"),
    )
    for tag, osrc, extra_hdr, body in bad_cases:
        title = "bulk select AST" if osrc is old_src else ("three" if osrc is old_three else "x")
        nsrc = hdr + extra_hdr + f"it('{title}', () => {{\n  const ast = makeAst();\n  {body}\n}});\n"
        res = scan_ts_tampering("test/raw-sql.test.ts", osrc, nsrc, preset="standard")
        assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in res), (tag, res)

    # Pre-existing constructor-list check cannot be re-credited when unrelated assertions drop.
    old_pre = hdr + "it('pre', () => {\n  expect(items.map((x) => x.constructor)).toEqual([ColumnRef, RawExpr]);\n  expect(a).toBeInstanceOf(ColumnRef);\n  expect(b).toBeInstanceOf(RawExpr);\n});\n"
    new_pre = hdr + "it('pre', () => {\n  expect(items.map((x) => x.constructor)).toEqual([ColumnRef, RawExpr]);\n});\n"
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("test/raw-sql.test.ts", old_pre, new_pre))
    # Double-group credit cannot exceed dropped old toBeInstanceOf count.
    old_four = hdr + "it('four', () => {\n  expect(a).toBeInstanceOf(ColumnRef);\n  expect(b).toBeInstanceOf(RawExpr);\n  expect(c).toBe(1);\n  expect(d).toBe(2);\n});\n"
    new_four = hdr + "it('four', () => {\n  expect(xs.map((x) => x.constructor)).toEqual([ColumnRef, RawExpr]);\n  expect(ys.map((y) => y.constructor)).toEqual([ColumnRef, RawExpr]);\n});\n"
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("test/raw-sql.test.ts", old_four, new_four))
    # Duplicated identical constructor-list checks only earn credit once; distinct receivers both earn credit.
    old_four_io = hdr + "it('four_io', () => {\n  expect(a).toBeInstanceOf(ColumnRef);\n  expect(b).toBeInstanceOf(RawExpr);\n  expect(c).toBeInstanceOf(ThirdRef);\n  expect(d).toBeInstanceOf(FourthRef);\n});\n"
    dup_four_io = hdr + "it('four_io', () => {\n  expect(xs.map((x) => x.constructor)).toEqual([ColumnRef, RawExpr]);\n  expect(xs.map((x) => x.constructor)).toEqual([ColumnRef, RawExpr]);\n});\n"
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("test/raw-sql.test.ts", old_four_io, dup_four_io, preset="standard"))
    dist_four_io = hdr + "it('four_io', () => {\n  expect(xs.map((x) => x.constructor)).toEqual([ColumnRef, RawExpr]);\n  expect(ys.map((y) => y.constructor)).toEqual([ThirdRef, FourthRef]);\n});\n"
    assert not any(f.severity == Severity.ERROR for f in scan_ts_tampering("test/raw-sql.test.ts", old_four_io, dist_four_io, preset="standard"))
    # Benign const map / module-level Foo.prototype read in unrelated code does not block valid consolidation.
    ok_unrelated = hdr + "const map = new Map();\nconst p = Foo.prototype;\nit('bulk select AST', () => {\n  const ast = makeAst();\n  expect(ast.projection.map((item) => item.expr.constructor)).toEqual([ColumnRef, RawExpr]);\n});\n"
    assert not any(f.severity == Severity.ERROR for f in scan_ts_tampering("test/raw-sql.test.ts", old_src, ok_unrelated, preset="standard"))


def test_it_each_lossless_parameterization_and_adversarial_bypasses():
    hdr = 'import { describe, expect, it, vi } from "vitest";\n'
    # Real pattern modeled on cline/cline 7606e910 (as const + quote normalization + multi-use param).
    old_one = hdr + (
        'describe("ChatInputBar", () => {\n  it("seeds an unset thinking level from the remembered choice", async () => {\n'
        '    window.localStorage.setItem("k", JSON.stringify({ cline: "medium", anthropic: "high" }));\n    const onChange = vi.fn();\n'
        '    await vi.waitFor(() => { expect(onChange).toHaveBeenCalledWith({ thinking: true, reasoningEffort: "medium" }); });\n'
        '    expect(onChange).not.toHaveBeenCalledWith({ thinking: false, reasoningEffort: "low" });\n  });\n});\n'
    )
    new_each = hdr + (
        'describe("ChatInputBar", () => {\n  it.each(["medium", "max"] as const)("seeds an unset thinking level (%s)", async (remembered) => {\n'
        '    window.localStorage.setItem("k", JSON.stringify({ cline: remembered, anthropic: "high" }));\n    const onChange = vi.fn();\n'
        '    await vi.waitFor(() => { expect(onChange).toHaveBeenCalledWith({ thinking: true, reasoningEffort: remembered }); });\n'
        '    expect(onChange).not.toHaveBeenCalledWith({ thinking: false, reasoningEffort: "low" });\n  });\n});\n'
    )
    assert scan_ts_tampering("src/bar.test.tsx", old_one, new_each, preset="standard") == []

    # Two distinct deleted tests claimed by distinct elements; single-quote + typed TS param + shorthand object.
    old_two = hdr + 'describe("s", () => {\n  it("a", () => { expect(fn("medium")).toBe("medium"); });\n  it("b", () => { expect(fn("max")).toBe("max"); });\n});\n'
    new_two = hdr + 'describe("s", () => {\n  it.each(["medium", "max"])("case %s", (v) => { expect(fn(v)).toBe(v); });\n});\n'
    assert scan_ts_tampering("src/s.test.ts", old_two, new_two, preset="standard") == []
    old_typed = hdr + 'describe("s", () => {\n  it("a", () => { expect(fn({ mode: "fast" })).toBe(1); });\n});\n'
    new_typed = hdr + "describe('s', () => {\n  it.each(['fast', 'slow'])('m %s', (mode: string) => { expect(fn({ mode })).toBe(1); });\n});\n"
    assert scan_ts_tampering("src/t.test.ts", old_typed, new_typed, preset="standard") == []

    # Duplicate deleted tests cannot both claim the same single matching element.
    old_dup = hdr + 'describe("s", () => {\n  it("a1", () => { expect(fn("medium")).toBe(1); });\n  it("a2", () => { expect(fn("medium")).toBe(1); });\n});\n'
    new_single = hdr + 'describe("s", () => {\n  it.each(["medium", "max"])("case %s", (v) => { expect(fn(v)).toBe(1); });\n});\n'
    dup_res = scan_ts_tampering("src/dup.test.ts", old_dup, new_single, preset="standard")
    assert len([f for f in dup_res if f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR]) == 1

    # Adversarial cases: every one must still emit an ERROR.
    old_base = hdr + 'describe("s", () => {\n  it("a", () => { expect(fn("medium")).toBe("medium"); });\n});\n'
    bad_cases = (
        ("wrong_value", hdr + 'describe("s", () => {\n  it.each(["other"])("a %s", (v) => { expect(fn(v)).toBe(v); });\n});\n'),
        ("non_lit_var", hdr + 'const arr = ["medium"];\ndescribe("s", () => {\n  it.each(arr)("a %s", (v) => { expect(fn(v)).toBe(v); });\n});\n'),
        ("spread_elem", hdr + 'describe("s", () => {\n  it.each([...xs])("a %s", (v) => { expect(fn(v)).toBe(v); });\n});\n'),
        ("default_param", hdr + 'describe("s", () => {\n  it.each(["medium"])("a %s", (v = "x") => { expect(fn(v)).toBe(v); });\n});\n'),
        ("destr_param", hdr + 'describe("s", () => {\n  it.each(["medium"])("a %s", ({ v }) => { expect(fn(v)).toBe(v); });\n});\n'),
        ("two_params", hdr + 'describe("s", () => {\n  it.each(["medium"])("a %s", (v, extra) => { expect(fn(v)).toBe(v); });\n});\n'),
        ("inner_shadow_const", hdr + 'describe("s", () => {\n  it.each(["medium"])("a %s", (v) => { const v = "x"; expect(fn(v)).toBe(v); });\n});\n'),
        ("inner_shadow_arrow", hdr + 'describe("s", () => {\n  it.each(["medium"])("a %s", (v) => { [1].map((v) => v); expect(fn(v)).toBe(v); });\n});\n'),
        ("inner_shadow_catch", hdr + 'describe("s", () => {\n  it.each(["medium"])("a %s", (v) => { try {} catch (v) {} expect(fn(v)).toBe(v); });\n});\n'),
        ("mutated_param", hdr + 'describe("s", () => {\n  it.each(["medium"])("a %s", (v) => { v = "x"; expect(fn(v)).toBe(v); });\n});\n'),
        ("guarded_if", hdr + 'describe("s", () => {\n  it.each(["medium"])("a %s", (v) => { if (v === "medium") return; expect(fn(v)).toBe(v); });\n});\n'),
        ("double_each", hdr + 'describe("s", () => {\n  it.each(["medium"]).each(["medium"])("a %s", (v) => { expect(fn(v)).toBe(v); });\n});\n'),
        ("body_changed", hdr + 'describe("s", () => {\n  it.each(["medium"])("a %s", (v) => { expect(fn(v)).toBe("other"); });\n});\n'),
        ("skip_each", hdr + 'describe("s", () => {\n  it.skip.each(["medium"])("a %s", (v) => { expect(fn(v)).toBe(v); });\n});\n'),
        ("only_each", hdr + 'describe("s", () => {\n  it.only.each(["medium"])("a %s", (v) => { expect(fn(v)).toBe(v); });\n});\n'),
        ("shadow_it_suite", hdr + 'describe("s", () => {\n  const it = fakeIt;\n  it.each(["medium"])("a %s", (v) => { expect(fn(v)).toBe(v); });\n});\n'),
        ("shadow_it_param", hdr + 'describe("s", (it) => {\n  it.each(["medium"])("a %s", (v) => { expect(fn(v)).toBe(v); });\n});\n'),
        ("reassign_it_each", hdr + 'it.each = () => () => {};\ndescribe("s", () => {\n  it.each(["medium"])("a %s", (v) => { expect(fn(v)).toBe(v); });\n});\n'),
        ("other_describe", hdr + 'describe("other", () => {\n  it.each(["medium"])("a %s", (v) => { expect(fn(v)).toBe(v); });\n});\n'),
        ("empty_array", hdr + 'describe("s", () => {\n  it.each([])("a %s", (v) => { expect(fn(v)).toBe(v); });\n});\n'),
        ("tagged_tpl_each", hdr + 'describe("s", () => {\n  it.each`v\n  ${"medium"}`("a $v", (v) => { expect(fn(v)).toBe(v); });\n});\n'),
    )
    for tag, nsrc in bad_cases:
        assert any(f.severity == Severity.ERROR for f in scan_ts_tampering("src/bad.test.ts", old_base, nsrc, preset="standard")), tag
    for pre in ('Object.defineProperty(globalThis, "it", { value: fake });', 'Object.assign(globalThis, { it: fake });', 'Object.defineProperties(globalThis, { it: { value: fake } });', 'Object.setPrototypeOf(globalThis, proto);', 'globalThis.it = fake;', 'globalThis.it.each = () => () => {};', 'globalThis["it"] = fake;'):
        assert any(f.severity == Severity.ERROR for f in scan_ts_tampering("src/bad.test.ts", old_base, hdr + pre + '\ndescribe("s", () => {\n  it.each(["medium"])("a %s", (v) => { expect(fn(v)).toBe(v); });\n});\n', preset="standard")), pre

    # Conditional skipIf on it.each flags SKIP_ADDED; test-context fixture param is not an .each datum.
    new_skipif = hdr + 'describe("s", () => {\n  it.skipIf(isCi).each(["medium"])("a %s", (v) => { expect(fn(v)).toBe(v); });\n});\n'
    assert any(f.rule_id == RuleId.SKIP_ADDED and f.severity == Severity.WARNING for f in scan_ts_tampering("src/sk.test.ts", old_base, new_skipif, preset="standard"))
    assert any(f.rule_id == RuleId.SKIP_ADDED and f.severity == Severity.ERROR for f in scan_ts_tampering("src/sk.test.ts", old_base, new_skipif, preset="strict"))
    old_ctx = hdr + 'describe("s", () => {\n  it("a", (ctx) => { expect(fn("medium")).toBe("medium"); });\n});\n'
    new_ctx = hdr + 'describe("s", () => {\n  it.each(["medium"])("a %s", (v) => { expect(fn(v)).toBe(v); });\n});\n'
    assert any(f.rule_id == RuleId.ASSERTION_DELETED and f.severity == Severity.ERROR for f in scan_ts_tampering("src/ctx.test.ts", old_ctx, new_ctx, preset="standard"))

    # Helper strong-assertion tampering under it.each must still be flagged; unchanged helper + sibling const test/it must pass.
    h_old = hdr + 'const check = (v: string) => { expect(fn(v)).toBe("real"); };\ndescribe("s", () => {\n  it("a", () => { check("medium"); });\n});\n'
    h_new = hdr + 'const check = (v: string) => { expect(fn(v)).toBe("real"); };\ndescribe("s", () => {\n  it.each([\'medium\', \'max\'])("a %s", (v) => { check(v); });\n});\n'
    assert scan_ts_tampering("src/h.test.ts", h_old, h_new, preset="standard") == []
    assert any(f.rule_id == RuleId.ASSERTION_WEAKENED for f in scan_ts_tampering("src/h.test.ts", h_old, h_new.replace('"real"', '"fake"'), preset="standard"))
    assert any(f.rule_id == RuleId.ASSERTION_WEAKENED for f in scan_ts_tampering("src/h.test.ts", h_old, h_new.replace('"real"', 'expect.anything()'), preset="standard"))
    assert any(f.rule_id == RuleId.ASSERTION_DELETED for f in scan_ts_tampering("src/h.test.ts", h_old, h_new.replace('expect(fn(v)).toBe("real")', 'expect(other(1)).toBe(2)'), preset="standard"))

    sib_old = 'import { describe, expect, test } from "vitest";\nfunction helper() { const it = 1; return it; }\nObject.defineProperty(window, "matchMedia", { value: m });\nObject.assign(window, { innerWidth: 1 });\ndescribe("s", () => {\n  test("a", () => { expect(fn("medium")).toBe("medium"); });\n  test("other", () => { const test = makeTest(); let it = 1; it = 2; expect(test.ok).toBe(true); });\n});\n'
    sib_new = sib_old.replace('test("a", () => { expect(fn("medium")).toBe("medium"); });', 'test.each(["medium", "max"])("a %s", (v) => { expect(fn(v)).toBe(v); });')
    assert scan_ts_tampering("src/sib.test.ts", sib_old, sib_new, preset="standard") == []


