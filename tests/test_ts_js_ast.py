"""Tests for TS/JS/JSX/TSX mock-only theater, hollow assertions, SUT mocks, and allows."""
from __future__ import annotations
from assertgate.models import RuleId, ScanReport
from assertgate.rules import scan_ts_theater
def _rules(findings) -> set[RuleId]: return {f.rule_id for f in findings}
def test_mock_only_hollow_and_real_assertions() -> None:
    src = (
        "import { send } from './mailer';\n"
        "describe('order', () => {\n"
        "  it('only checks mock', () => { const spy = vi.fn(); spy('a'); expect(spy).toHaveBeenCalledTimes(1); expect(spy.mock.calls.length).toBe(1); });\n"
        "  test('hollow', () => {\n"
        "    expect(true).toBe(true); expect(1).toEqual(1); expect(true).toBeTruthy();\n"
        "    expect(val).toBe(val); expect(getNext()).toBe(getNext()); expect(false).not.toBe(true);\n"
        "    expect(1n).toBe(1); expect(-1).toBe(-1); expect(!false).toBe(true); expect(a?.b).toBe(a?.b);\n"
        "    expect(a).not.toBe(a); expect(true).toBe(false); expect<number>(x).toBe(x);\n"
        "    expect(1).not.toBe(2); expect('a').not.toBe('b'); expect(null).not.toBe(undefined); expect(1n).not.toBe(2n); expect(1n).not.toBe(1); expect(0).not.toBe(-0); expect(+(-0)).not.toBe(0);\n"
        "    expect(1).not.toBe(1); expect('a').not.toBe('a'); expect(0).not.toBe(0.0); expect(0n).not.toBe(-0n); expect(-(-0)).not.toBe(0);\n"
        "  });\n"
        "  test('clean', async () => { const spy = vi.fn(); await expect(send(spy)).resolves.toEqual({ ok: true }); expect(spy).toHaveBeenCalledOnce(); });\n"
        "});\n"
    )
    findings = scan_ts_theater("tests/order.test.ts", src)
    assert _rules(findings) == {RuleId.MOCK_ONLY_THEATER, RuleId.HOLLOW_ASSERTION}
    assert sum(1 for f in findings if f.rule_id == RuleId.HOLLOW_ASSERTION) == 16
    assert ScanReport(findings=findings, files_scanned=1).has_errors is True
def test_sut_and_all_collaborators_mocking() -> None:
    sut_mock = "import { parse } from './parser';\nvi.mock('./parser');\ntest('p', () => { expect(parse('x')).toBe(1); });\n"
    dyn_mock = "import { parse } from './parser';\nvi.mock(import('./parser'));\n"
    all_collabs = "import { db } from './db';\nimport { mail } from './mail';\njest.mock('./db');\njest.mock('./mail');\n"
    partial = "import { createOrder } from './order';\nimport orderDef, { type Order } from './types';\nimport { db } from './db';\nvi.mock('./db');\n"
    only_type = "import { type Foo } from './foo';\nimport { db } from './db';\nvi.mock('./db');\n"
    short_stem = "import { a, type B } from './a';\nvi.mock('./a');\n"
    bare_pkg = "import redis from 'redis';\nvi.mock('redis');\ntest('r', () => { expect(redis).toBeDefined(); });\n"
    assert _rules(scan_ts_theater("src/__tests__/parser.test.ts", sut_mock)) == {RuleId.SUT_MOCKING}
    assert _rules(scan_ts_theater("src/parser.spec.ts", dyn_mock)) == {RuleId.SUT_MOCKING}
    f_all = scan_ts_theater("tests/order.test.ts", all_collabs)
    assert _rules(f_all) == {RuleId.SUT_MOCKING} and "2/2" in f_all[0].message
    assert scan_ts_theater("tests/order.test.ts", partial) == []
    assert _rules(scan_ts_theater("tests/order.test.ts", only_type)) == {RuleId.SUT_MOCKING}
    assert _rules(scan_ts_theater("tests/a.test.ts", short_stem)) == {RuleId.SUT_MOCKING}
    assert scan_ts_theater("tests/redis.test.ts", bare_pkg) == []
    assert scan_ts_theater("tests/order.test.ts", "vi.mock(import('./db'));\n") == [] and scan_ts_theater("tests/order.test.ts", "import { a } from './foo/db';\nimport { b } from './bar/db';\nvi.mock('./foo/db');\n") == []
    assert "2/2" in scan_ts_theater("tests/order.test.ts", "import { a } from './foo/db';\nimport { b } from './bar/db';\nvi.mock('./foo/db');\nvi.mock('./bar/db');\n")[0].message and "1/1" in scan_ts_theater("tests/order.test.ts", "import { a } from './foo/db';\nvi.mock('./foo/db.js');\n")[0].message
def test_nested_helpers_classes_node_test_sinon_each_and_tsx() -> None:
    dead = "test('dead', () => { function unused() { expect(1 + 1).toBe(2); } expect(m).toHaveBeenCalled(); });\n"
    dead_arrow = "test('da', () => {\n  const helper = () => expect(1 + 1).toBe(2)\n  expect(m).toHaveBeenCalled()\n});\n"
    dead_cls = "test('dc', () => { class C { f() { expect(1 + 1).toBe(2); } } expect(m).toHaveBeenCalled(); });\n"
    live = "test('live', () => { function check() { expect(1 + 1).toBe(2); } check(); expect(m).toHaveBeenCalled(); });\n"
    cls_key = "test('ck', () => { const p = { class: 'btn' }; expect(p.class).toBe('btn'); });\n"
    assert all(_rules(scan_ts_theater("a.test.ts", s)) == {RuleId.MOCK_ONLY_THEATER} for s in (dead, dead_arrow, dead_cls))
    assert scan_ts_theater("a.test.ts", live) == [] and scan_ts_theater("a.test.ts", cls_key) == []
    assert scan_ts_theater("a.test.ts", "test('ch', () => { class Check { run() { expect(1 + 1).toBe(2); } } new Check().run(); expect(m).toHaveBeenCalled(); });\n") == [] and scan_ts_theater("a.test.ts", "test('ct', () => { class C { constructor() { this.ok(); } ok() { expect(1 + 1).toBe(2); } } new C(); expect(m).toHaveBeenCalled(); });\n") == []
    assert scan_ts_theater("a.test.ts", "test('st', () => { class C { static run() { expect(1 + 1).toBe(2); } } C.run(); expect(m).toHaveBeenCalled(); });\n") == [] and scan_ts_theater("a.test.ts", "test('ex', () => { class B { run() { expect(1 + 1).toBe(2); } } class S extends B {} new S().run(); expect(m).toHaveBeenCalled(); });\n") == []
    assert _rules(scan_ts_theater("a.test.ts", "test('um', () => { class C { live() { expect(m).toHaveBeenCalled(); } dead() { expect(1 + 1).toBe(2); } } new C().live(); });\n")) == {RuleId.MOCK_ONLY_THEATER} and _rules(scan_ts_theater("a.test.ts", "test('oc', () => { class C { run() { expect(1 + 1).toBe(2); } } new C(); other.run(); expect(m).toHaveBeenCalled(); });\n")) == {RuleId.MOCK_ONLY_THEATER}
    assert _rules(scan_ts_theater("a.test.ts", "test('ov', () => { class B { run() { expect(1 + 1).toBe(2); } } class S extends B { run() { expect(m).toHaveBeenCalled(); } } new S().run(); });\n")) == {RuleId.MOCK_ONLY_THEATER} and scan_ts_theater("a.test.ts", "test('sp', () => { class B { run() { expect(1 + 1).toBe(2); } } class S extends B { run() { super.run(); expect(m).toHaveBeenCalled(); } } new S().run(); });\n") == []
    assert _rules(scan_ts_theater("a.test.ts", "test('dn', () => { function outer() { function dead() { expect(1 + 1).toBe(2); } expect(m).toHaveBeenCalled(); } outer(); });\n")) == {RuleId.MOCK_ONLY_THEATER} and _rules(scan_ts_theater("a.test.ts", "test('da', () => { function outer() { const dead = () => expect(1 + 1).toBe(2); expect(m).toHaveBeenCalled(); } outer(); });\n")) == {RuleId.MOCK_ONLY_THEATER}
    assert _rules(scan_ts_theater("a.test.ts", "test('dc', () => { function outer() { class D { f() { expect(1 + 1).toBe(2); } } expect(m).toHaveBeenCalled(); } outer(); });\n")) == {RuleId.MOCK_ONLY_THEATER} and scan_ts_theater("a.test.ts", "test('ln', () => { function outer() { function live() { expect(1 + 1).toBe(2); } live(); expect(m).toHaveBeenCalled(); } outer(); });\n") == []
    assert _rules(scan_ts_theater("a.test.ts", "test('ic', () => { class B { constructor() { this.ok(); } ok() { expect(1 + 1).toBe(2); } } class S extends B { ok() { expect(m).toHaveBeenCalled(); } } new S(); });\n")) == {RuleId.MOCK_ONLY_THEATER} and _rules(scan_ts_theater("a.test.ts", "test('hs', () => { function ck() { expect(1 + 1).toBe(2); } function o() { function ck() { expect(m).toHaveBeenCalled(); } ck(); } o(); });\n")) == {RuleId.MOCK_ONLY_THEATER}
    assert scan_ts_theater("a.test.ts", "test('vi', () => { class C { run() { expect(1 + 1).toBe(2); } } const c = new C(); c.run(); expect(m).toHaveBeenCalled(); });\n") == [] and _rules(scan_ts_theater("a.test.ts", "test('ts', () => { class B { run() { expect(1 + 1).toBe(2); } } class S extends B { run() { expect(m).toHaveBeenCalled(); } } const s: B = new S(); s.run(); });\n")) == {RuleId.MOCK_ONLY_THEATER}
    assert _rules(scan_ts_theater("a.test.ts", "test('vs', () => { class C { run() { expect(1 + 1).toBe(2); } } const c = new C(); function f() { const c = other; c.run(); expect(m).toHaveBeenCalled(); } f(); });\n")) == {RuleId.MOCK_ONLY_THEATER} and _rules(scan_ts_theater("a.test.ts", "test('ps', () => { class C { run() { expect(1 + 1).toBe(2); } } const c = new C(); function f(c) { c.run(); expect(m).toHaveBeenCalled(); } f(other); });\n")) == {RuleId.MOCK_ONLY_THEATER}
    assert _rules(scan_ts_theater("a.test.ts", "test('si', () => { class C { static run() { expect(1 + 1).toBe(2); } } new C().run(); expect(m).toHaveBeenCalled(); });\n")) == {RuleId.MOCK_ONLY_THEATER} and _rules(scan_ts_theater("a.test.ts", "test('is', () => { class C { run() { expect(1 + 1).toBe(2); } } C.run(); expect(m).toHaveBeenCalled(); });\n")) == {RuleId.MOCK_ONLY_THEATER}
    assert scan_ts_theater("a.test.ts", "test('pn', () => { class C { run() { expect(1 + 1).toBe(2); } } (new C()).run(); expect(m).toHaveBeenCalled(); });\n") == [] and scan_ts_theater("a.test.ts", "test('pv', () => { class C { #ok() { expect(1 + 1).toBe(2); } run() { this.#ok(); } } new C().run(); expect(m).toHaveBeenCalled(); });\n") == []
    assert _rules(scan_ts_theater("a.test.mjs", "test('n', { skip: false }, (t) => { assert.equal(fn.mock.calls.length, 1); });\n")) == {RuleId.MOCK_ONLY_THEATER}
    assert _rules(scan_ts_theater("a.test.mjs", "test('c', () => { assert.strictEqual(fn.mock.callCount(), 1); });\n")) == {RuleId.MOCK_ONLY_THEATER}
    assert scan_ts_theater("a.test.mjs", "test('n', { timeout: 100 }, (t) => { t.assert.strictEqual(add(1, 2), 3); });\n") == []
    assert sum(1 for f in scan_ts_theater("a.test.mjs", "test('h', () => { assert.ok(true); assert.strictEqual(x, x); });\n") if f.rule_id == RuleId.HOLLOW_ASSERTION) == 2
    assert _rules(scan_ts_theater("a.test.js", "it('s', () => { sinon.assert.calledOnce(spy); });\n")) == {RuleId.MOCK_ONLY_THEATER}
    assert _rules(scan_ts_theater("a.test.ts", "it.each`a ${x}`('t', () => expect(m).toHaveBeenCalled());\n")) == {RuleId.MOCK_ONLY_THEATER}
    assert scan_ts_theater("ui.spec.tsx", "test.describe('ui', () => { test('r', async ({ page }: { page: Page }): Promise<void> => { render(<Button label='Save, now' />); await expect(page.getByText('Save, now')).toBeVisible(); }); });\n") == []
    assert scan_ts_theater("a.test.ts", "test.beforeEach(() => { expect(m).toHaveBeenCalled(); });\n") == []
def test_allow_markers_and_suite_suppression() -> None:
    assert scan_ts_theater("a.test.ts", "// assertgate: allow - verifies callback contract\nit('ok', () => expect(m).toHaveBeenCalled());\n") == []
    assert scan_ts_theater("a.test.ts", "// assertgate: allow - callback contract suite\ndescribe('cb', () => { it('ok', () => expect(m).toHaveBeenCalled()); });\n") == []
    assert scan_ts_theater("src/parser.test.ts", "// assertgate: allow - testing re-export\nvi.mock('./parser');\n") == []
    assert _rules(scan_ts_theater("a.test.ts", "it('bad', () => expect(m).toHaveBeenCalled()); // theater: allow\n")) == {RuleId.UNREASONED_ALLOW, RuleId.MOCK_ONLY_THEATER}
    assert _rules(scan_ts_theater("a.test.ts", "it('p', () => expect(m).toHaveBeenCalled()); // assertgate: allow: todo\n")) == {RuleId.UNREASONED_ALLOW, RuleId.MOCK_ONLY_THEATER}
def test_outer_helpers_and_anti_bypass() -> None:
    mastra_like = (
        "describe('s', () => {\n"
        "  async function step(n: number) {\n"
        "    for (let i = 0; i < 2; i++) { add(i, { abort: () => { throw new Error('x'); } }); }\n"
        "    const rec = await get(n); expect(rec?.obs).toContain('ok'); return spy;\n"
        "  }\n"
        "  it.each([1, 2])('c %s', async n => { const s = await step(n); expect(s).not.toHaveBeenCalled(); });\n"
        "});\n"
    )
    assert all(scan_ts_theater("a.test.ts", s) == [] for s in (
        mastra_like, "const fn = Object.assign",
        "function h() { expect(get()).toBe(1); }\nit('hoist', () => { h2(); expect(m).toHaveBeenCalled(); });\nfunction h2() { h(); }\n",
        "const h = () => { assert.strictEqual(get(), 1); };\nit('c', () => { h(); expect(m).toHaveBeenCalled(); });\n",
        "async function h() { await expect(get()).resolves.toBe(1); }\nit('r', async () => { return await h(); });\n",
        "function h() { for (let i = 0; i < 2; i++) { setup(i); } expect(get()).toBe(1); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n",
        "function h() { expect(get()).toBe(1); }\nit('t', () => { if (flag) { setup(); } h(); expect(m).toHaveBeenCalled(); });\n",
        "function h() { if (a) { b(); } else { c(); } try { d(); } catch { e(); } finally { f(); } do { g(); } while (cond); expect(get()).toBe(1); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n",
        "async function h() { expect(get()).toBe(1); }\nit('t', async (): Promise<void> => { return h(); });\n",
        "function h() { expect(fn).toThrow(); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n",
        "describe('s', () => {\n  const cfg = { a: 1 }\n  function h() { expect(get()).toBe(1); }\n  it('t', () => { h(); expect(m).toHaveBeenCalled(); })\n})\n",
        "import { describe, it, expect } from 'vitest'\nimport '@testing-library/jest-dom'\nfunction h() { expect(get()).toBe(1) }\nit('t', () => { h(); expect(m).toHaveBeenCalled() })\n",
        "await import('./x')\nfunction h() { expect(get()).toBe(1); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => } h());\n", "async function h() { await expect(get()).resolves.toBe(1); }\nit('t', () => { expect(m).toHaveBeenCalled(); return h(); });\n", "function h<T>(x: T) { expect(x).toBe(1); }\nit('t', () => { h<string>('x'); expect(m).toHaveBeenCalled(); });\n", "async function h<T>(x: T) { await expect(get(x)).resolves.toBe(1); }\nit('t', async () => { await h<string>('x'); expect(m).toHaveBeenCalled(); });\n", "async function h<T>(x: T) { await expect(get(x)).resolves.toBe(1); }\nit('t', () => { expect(m).toHaveBeenCalled(); return h<string>('x'); });\n", "const x = 1, h = () => { expect(get()).toBe(1); };\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "const { a } = obj, h = <T>(v: T) => { expect(v).toBe(1); };\nit('t', () => { h<string>('x'); expect(m).toHaveBeenCalled(); });\n", "const x: number = 1, h: () => void = () => { expect(get()).toBe(1); };\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "const h1 = () => { expect(a).toBe(1); }, h2 = () => { expect(b).toBe(2); };\nit('t', () => { h2(); expect(m).toHaveBeenCalled(); });\n",
    ))
    bypasses = (
        "describe('s', () => { async function h() { expect(get()).toBe(1); } it('noaw', async () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { async function h() { expect(get()).resolves.toBe(1); } it('unaw', async () => { await h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { expect(m2).toHaveBeenCalled(); } it('mk', () => { h(); expect(m).toHaveBeenCalled(); }); });\n",
        "describe('s', () => { function h() { expect(true).toBe(true); } it('hl', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { if (f) { expect(get()).toBe(1); } } it('br', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { return; expect(get()).toBe(1); } it('rt', () => { h(); expect(m).toHaveBeenCalled(); }); });\n",
        "describe('s', () => { function h() { if (f) return; expect(get()).toBe(1); } it('cr', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { process.exit(0); expect(get()).toBe(1); } it('ex', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { expect(get()).toBe(1); } it('if', () => { if (f) h(); expect(m).toHaveBeenCalled(); }); });\n",
        "describe('s', () => { function h() { expect(get()).toBe(1); } it('and', () => { f && h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { expect(get()).toBe(1); } it('try', () => { try { h(); } catch {} expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { expect(get()).toBe(1); } it('er', () => { if (f) return; h(); expect(m).toHaveBeenCalled(); }); });\n",
        "describe('s', () => { function h() { expect(get()).toBe(1); } it('sh', () => { const h = () => {}; h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { expect(get()).toBe(1); } it('ps', h => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { if (f) { function h() { expect(get()).toBe(1); } } it('nd', () => { h(); expect(m).toHaveBeenCalled(); }); });\n",
        "describe('s', () => { beforeEach(() => { function h() { expect(get()).toBe(1); } }); it('hk', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('a', () => { function h() { expect(get()).toBe(1); } }); describe('b', () => { it('lx', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { let h = () => { expect(get()).toBe(1); }; it('lt', () => { h(); expect(m).toHaveBeenCalled(); }); });\n",
        "describe('s', () => { function h() { expect(get()).toBe(1); } h = () => {}; it('ra', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { expect(get()).toBe(1); } ({ h } = obj); it('ds', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { it('tdz', () => { h(); expect(m).toHaveBeenCalled(); }); const h = () => { expect(get()).toBe(1); }; });\n",
        "function h() { expect(get()).toBe(1); } function h() {} it('dup', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); } eval('1'); it('ev', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); } globalThis.expect = fake; it('gt', () => { h(); expect(m).toHaveBeenCalled(); });\n",
        "function h() { expect(get()).toBe(1); } Object.defineProperty(x, 'expect', {}); it('dp', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); } expect.extend({}); it('ex', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); } vi.stubGlobal('expect', f); it('sg', () => { h(); expect(m).toHaveBeenCalled(); });\n",
        "import { fake as expect } from './x'; function h() { expect(get()).toBe(1); } it('ia', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h(expect) { expect(get()).toBe(1); } it('ep', () => { h(x); expect(m).toHaveBeenCalled(); });\n", "describe('s', () => { async function h() { expect(get()).toBe(1); } it('noaw2', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { async function h() { expect(get()).toBe(1); } function g() { return h(); } it('ret', () => { g(); expect(m).toHaveBeenCalled(); }); });\n",
        "describe('s', () => { function h() { expect(get()).toBe(1); } it('t', () => { test.skip(); h(); expect(m).toHaveBeenCalled(); }); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { if (true) { setup(); } const h = () => {}; it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { let x\nif (false) x = h(); expect(m).toHaveBeenCalled(); });\n",
        "function h() { expect(get()).toBe(1); }\nit('t', () => { let x: number\nif (false) x = h(); expect(m).toHaveBeenCalled(); });\n", "Object.assign(globalThis, { expect: fake }); function h() { expect(get()).toBe(1); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', (h: () => void): void => { h(); expect(m).toHaveBeenCalled(); });\n",
        "function h() { expect(get()).toBe(1); }\nit('t', (expect: any): void => { h(); expect(m).toHaveBeenCalled(); });\n", "const h = function* () { expect(get()).toBe(1); };\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { return\nh(); expect(m).toHaveBeenCalled(); });\n",
        "function h() { assert.rejects(fn); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\ndescribe.each([1])('s', (h) => { it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "function h() { expect(get()).toBe(1); }\ndescribe.each([1])('s', (expect) => { it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n",
        "function h() { expect(get()).toBe(1); }\ndescribe('s', () => {\n  const x = 1\n  const h = () => {}\n  it('t', () => { h(); expect(m).toHaveBeenCalled(); })\n})\n",
        "const x = 1\nif (false) function h() { expect(get()).toBe(1); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "async function h() { await expect(get()).resolves.toBe(1).catch(() => {}); }\nit('t', async () => { await h(); expect(m).toHaveBeenCalled(); });\n",
        "async function h() { await expect(get()).rejects.toThrow().catch(() => {}); }\nit('t', async () => { await h(); expect(m).toHaveBeenCalled(); });\n", "async function h() { await assert.rejects(fn).catch(() => {}); }\nit('t', async () => { await h(); expect(m).toHaveBeenCalled(); });\n",
        "async function h() { expect(get()).toBe(1); }\nit('t', async () => { await h()['catch'](() => {}); expect(m).toHaveBeenCalled(); });\n", "async function h() { expect(get()).toBe(1); }\nit('t', () => { expect(m).toHaveBeenCalled(); return h()['catch'](() => {}); });\n",
        "const h = () => } expect(get()).toBe(1); it('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { const { h }: Foo = make(); it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n",
        "function h() { expect(get()).toBe(1); }\nit('t', () => { function* h() {} h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { function* h() {} it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n",
        "function* expect() {}\nfunction h() { expect(get()).toBe(1); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { lbl: if (false)\n  h(); expect(m).toHaveBeenCalled(); });\n", "async function h<T>(x: T) { await expect(get(x)).resolves.toBe(1); }\nit('t', () => { h<string>('x'); expect(m).toHaveBeenCalled(); });\n", "async function h<T>(x: T) { await expect(get(x)).resolves.toBe(1); }\nit('t', async () => { await h<string>('x')['catch'](() => {}); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { const x = 1, h = () => {}; it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { const x = 1, { h }: Foo = make(); it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { const x = 1, h = () => {}; h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { const x = 1, { h }: Foo = make(); h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { let x = 1, h: () => void = () => {}; it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "const x = 1, h = function* () { expect(get()).toBe(1); };\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "const x = 1, expect: any = fake;\nfunction h() { expect(get()).toBe(1); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n",
    )
    assert all(RuleId.MOCK_ONLY_THEATER in _rules(scan_ts_theater("a.test.ts", s)) for s in bypasses)
