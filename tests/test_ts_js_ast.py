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
    mastra_like = "describe('s', () => {\n  async function step(n: number) {\n    for (let i = 0; i < 2; i++) { add(i, { abort: () => { throw new Error('x'); } }); }\n    const rec = await get(n); expect(rec?.obs).toContain('ok'); return spy;\n  }\n  it.each([1, 2])('c %s', async n => { const s = await step(n); expect(s).not.toHaveBeenCalled(); });\n});\n"
    assert all(scan_ts_theater("a.test.ts", s) == [] for s in (mastra_like, "const fn = Object.assign", "function h() { expect(get()).toBe(1); }\nit('hoist', () => { h2(); expect(m).toHaveBeenCalled(); });\nfunction h2() { h(); }\n", "const h = () => { assert.strictEqual(get(), 1); };\nit('c', () => { h(); expect(m).toHaveBeenCalled(); });\n", "async function h() { await expect(get()).resolves.toBe(1); }\nit('r', async () => { return await h(); });\n", "function h() { for (let i = 0; i < 2; i++) { setup(i); } expect(get()).toBe(1); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { if (flag) { setup(); } h(); expect(m).toHaveBeenCalled(); });\n", "function h() { if (a) { b(); } else { c(); } try { d(); } catch { e(); } finally { f(); } do { g(); } while (cond); expect(get()).toBe(1); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "async function h() { expect(get()).toBe(1); }\nit('t', async (): Promise<void> => { return h(); });\n", "function h() { expect(fn).toThrow(); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "describe('s', () => {\n  const cfg = { a: 1 }\n  function h() { expect(get()).toBe(1); }\n  it('t', () => { h(); expect(m).toHaveBeenCalled(); })\n})\n", "import { describe, it, expect } from 'vitest'\nimport '@testing-library/jest-dom'\nfunction h() { expect(get()).toBe(1) }\nit('t', () => { h(); expect(m).toHaveBeenCalled() })\n", "await import('./x')\nfunction h() { expect(get()).toBe(1); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => } h());\n", "async function h() { await expect(get()).resolves.toBe(1); }\nit('t', () => { expect(m).toHaveBeenCalled(); return h(); });\n", "function h<T>(x: T) { expect(x).toBe(1); }\nit('t', () => { h<string>('x'); expect(m).toHaveBeenCalled(); });\n", "async function h<T>(x: T) { await expect(get(x)).resolves.toBe(1); }\nit('t', async () => { await h<string>('x'); expect(m).toHaveBeenCalled(); });\n", "async function h<T>(x: T) { await expect(get(x)).resolves.toBe(1); }\nit('t', () => { expect(m).toHaveBeenCalled(); return h<string>('x'); });\n", "const x = 1, h = () => { expect(get()).toBe(1); };\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "const { a } = obj, h = <T>(v: T) => { expect(v).toBe(1); };\nit('t', () => { h<string>('x'); expect(m).toHaveBeenCalled(); });\n", "const x: number = 1, h: () => void = () => { expect(get()).toBe(1); };\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "const h1 = () => { expect(a).toBe(1); }, h2 = () => { expect(b).toBe(2); };\nit('t', () => { h2(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(get()).toBe(1); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { await h(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', () => { expect(m).toHaveBeenCalled(); return h(); });\n", "function h() { return expect(p).rejects.toThrow(); }\nit('t', () => { expect(m).toHaveBeenCalled(); return h(); });\n", "function h() { return assert.rejects(fn); }\nit('t', async () => { await h(); expect(m).toHaveBeenCalled(); });\n", "async function a() { await expect(p).resolves.toBe(1); }\nfunction g() { return a(); }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "async function a() { await expect(p).resolves.toBe(1); }\nfunction g() { return a(); }\nit('t', () => { expect(m).toHaveBeenCalled(); return g(); });\n", "async function a() { await expect(p).resolves.toBe(1); }\nconst g = () => a();\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function leaf() { expect(get()).toBe(1); }\nfunction outer() { leaf(); }\ndescribe('s', () => { function leaf() {} it('t', () => { outer(); expect(m).toHaveBeenCalled(); }); });\n", "function a() { b(); }\nfunction b() { expect(get()).toBe(1); }\ndescribe('s', () => { function b() { a(); } it('t', () => { b(); expect(m).toHaveBeenCalled(); }); });\n", "function h(): { value: number } { expect(get()).toBe(1); return { value: 1 }; }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h(): { value: number } | null { expect(get()).toBe(1); return null; }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h(): { a: number } | { b: string } { expect(get()).toBe(1); return { a: 1 }; }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h(): (x: number) => { value: number } { expect(get()).toBe(1); return () => ({ value: 1 }); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h(): x is { value: number } { expect(get()).toBe(1); return true; }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h(): {\n  value: number;\n}\n| null {\n  expect(get()).toBe(1);\n  return null;\n}\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { let r; r = h(); expect(m).toHaveBeenCalled(); });\n", "async function h() { await expect(get()).resolves.toBe(1); }\nit('t', async () => { let r; r = await h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { obj.r = h(); expect(m).toHaveBeenCalled(); });\n", "async function h() { await expect(get()).resolves.toBe(1); }\nit('t', async () => { obj.r = await h(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const pending = h(); log(); return pending; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const pending = h(); return pending; }\nit('t', () => { expect(m).toHaveBeenCalled(); return g(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h(); await pending; expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', () => { const pending = h(); expect(m).toHaveBeenCalled(); return pending; });\n", "async function h() { await expect(p).resolves.toBe(1); }\nfunction g() { const pending = h(); return pending; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h(); const p2 = p1; return p2; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function g() { const pending = expect(p).resolves.toBe(1); return pending; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function g() { const pending = assert.rejects(fn); return pending; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const pending = h(); return pending; }\nit('t', async () => { let r; r = await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const p1 = h(); const p2 = p1; let r; r = await p2; expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h(); let p2 = p1; p2 = other; return p1; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h() as Promise<void>; await pending; expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', () => { const pending = h() as Promise<void>; expect(m).toHaveBeenCalled(); return pending; });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h() satisfies Promise<void>; await pending; expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = (h() as Promise<void>); await pending; expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', () => { const pending = (h()) as Promise<void>; expect(m).toHaveBeenCalled(); return pending; });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h() as unknown as Promise<void>; await pending; expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = (h() as Promise<void>) satisfies Promise<void>; await pending; expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h()!; await pending; expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h() as { a: number } | null; await pending; expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h() as const; await pending; expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h() as\n  | Promise<void>\n  | undefined\nawait pending; expect(m).toHaveBeenCalled(); });\n", "function g() { const pending = expect(p).resolves.toBe(1) as Promise<void>; return pending; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function g() { const pending = (assert.rejects(fn) satisfies Promise<void>); return pending; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h() as Promise<void>; const p2 = (p1 satisfies Promise<void>); return p2 as Promise<void>; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "async function h() { await expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = (await h()) as Promise<void>; expect(m).toHaveBeenCalled(); });\n", "async function h() { await expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = await (h() as Promise<void>); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h() as (x: number) => Promise<void>; await (pending as Promise<void>); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => {\n  const pending = h() as Promise<void>\n  await pending\n  expect(m).toHaveBeenCalled()\n})\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { ({expect: myExp} = fake); ({a: obj.expect} = fake); ({expect: obj.x} = fake); ({a} = {expect: fake}); h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { if (enabled) { const h = () => {}; } it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n"))
    bypasses = ("describe('s', () => { async function h() { expect(get()).toBe(1); } it('noaw', async () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { async function h() { expect(get()).resolves.toBe(1); } it('unaw', async () => { await h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { expect(m2).toHaveBeenCalled(); } it('mk', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { expect(true).toBe(true); } it('hl', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { if (f) { expect(get()).toBe(1); } } it('br', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { return; expect(get()).toBe(1); } it('rt', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { if (f) return; expect(get()).toBe(1); } it('cr', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { process.exit(0); expect(get()).toBe(1); } it('ex', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { expect(get()).toBe(1); } it('if', () => { if (f) h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { expect(get()).toBe(1); } it('and', () => { f && h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { expect(get()).toBe(1); } it('try', () => { try { h(); } catch {} expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { expect(get()).toBe(1); } it('er', () => { if (f) return; h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { expect(get()).toBe(1); } it('sh', () => { const h = () => {}; h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { expect(get()).toBe(1); } it('ps', h => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { if (f) { function h() { expect(get()).toBe(1); } } it('nd', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { beforeEach(() => { function h() { expect(get()).toBe(1); } }); it('hk', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('a', () => { function h() { expect(get()).toBe(1); } }); describe('b', () => { it('lx', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { let h = () => { expect(get()).toBe(1); }; it('lt', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { expect(get()).toBe(1); } h = () => {}; it('ra', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { expect(get()).toBe(1); } ({ h } = obj); it('ds', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { it('tdz', () => { h(); expect(m).toHaveBeenCalled(); }); const h = () => { expect(get()).toBe(1); }; });\n", "function h() { expect(get()).toBe(1); } function h() {} it('dup', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); } eval('1'); it('ev', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); } globalThis.expect = fake; it('gt', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); } Object.defineProperty(x, 'expect', {}); it('dp', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); } expect.extend({}); it('ex', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); } vi.stubGlobal('expect', f); it('sg', () => { h(); expect(m).toHaveBeenCalled(); });\n", "import { fake as expect } from './x'; function h() { expect(get()).toBe(1); } it('ia', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h(expect) { expect(get()).toBe(1); } it('ep', () => { h(x); expect(m).toHaveBeenCalled(); });\n", "describe('s', () => { async function h() { expect(get()).toBe(1); } it('noaw2', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { async function h() { expect(get()).toBe(1); } function g() { return h(); } it('ret', () => { g(); expect(m).toHaveBeenCalled(); }); });\n", "describe('s', () => { function h() { expect(get()).toBe(1); } it('t', () => { test.skip(); h(); expect(m).toHaveBeenCalled(); }); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { if (true) { setup(); } const h = () => {}; it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { let x\nif (false) x = h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { let x: number\nif (false) x = h(); expect(m).toHaveBeenCalled(); });\n", "Object.assign(globalThis, { expect: fake }); function h() { expect(get()).toBe(1); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', (h: () => void): void => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', (expect: any): void => { h(); expect(m).toHaveBeenCalled(); });\n", "const h = function* () { expect(get()).toBe(1); };\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { return\nh(); expect(m).toHaveBeenCalled(); });\n", "function h() { assert.rejects(fn); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\ndescribe.each([1])('s', (h) => { it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "function h() { expect(get()).toBe(1); }\ndescribe.each([1])('s', (expect) => { it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => {\n  const x = 1\n  const h = () => {}\n  it('t', () => { h(); expect(m).toHaveBeenCalled(); })\n})\n", "const x = 1\nif (false) function h() { expect(get()).toBe(1); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "async function h() { await expect(get()).resolves.toBe(1).catch(() => {}); }\nit('t', async () => { await h(); expect(m).toHaveBeenCalled(); });\n", "async function h() { await expect(get()).rejects.toThrow().catch(() => {}); }\nit('t', async () => { await h(); expect(m).toHaveBeenCalled(); });\n", "async function h() { await assert.rejects(fn).catch(() => {}); }\nit('t', async () => { await h(); expect(m).toHaveBeenCalled(); });\n", "async function h() { expect(get()).toBe(1); }\nit('t', async () => { await h()['catch'](() => {}); expect(m).toHaveBeenCalled(); });\n", "async function h() { expect(get()).toBe(1); }\nit('t', () => { expect(m).toHaveBeenCalled(); return h()['catch'](() => {}); });\n", "const h = () => } expect(get()).toBe(1); it('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { const { h }: Foo = make(); it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { function* h() {} h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { function* h() {} it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "function* expect() {}\nfunction h() { expect(get()).toBe(1); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { lbl: if (false)\n  h(); expect(m).toHaveBeenCalled(); });\n", "async function h<T>(x: T) { await expect(get(x)).resolves.toBe(1); }\nit('t', () => { h<string>('x'); expect(m).toHaveBeenCalled(); });\n", "async function h<T>(x: T) { await expect(get(x)).resolves.toBe(1); }\nit('t', async () => { await h<string>('x')['catch'](() => {}); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { const x = 1, h = () => {}; it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { const x = 1, { h }: Foo = make(); it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { const x = 1, h = () => {}; h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { const x = 1, { h }: Foo = make(); h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { let x = 1, h: () => void = () => {}; it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "const x = 1, h = function* () { expect(get()).toBe(1); };\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "const x = 1, expect: any = fake;\nfunction h() { expect(get()).toBe(1); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { return assert.rejects(fn); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1).catch(() => {}); }\nit('t', async () => { await h(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(m2).toHaveBeenCalled(); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(true).toBe(true); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { return\nexpect(get()).toBe(1); }\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "async function a() { await expect(p).resolves.toBe(1); }\nfunction g() { return a(); }\nit('t', () => { g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { return h(); }\nit('t', () => { g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { h(); }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "async function a() { await expect(p).resolves.toBe(1); }\nconst g = () => a();\nit('t', () => { g(); expect(m).toHaveBeenCalled(); });\n", "function leaf() {}\nfunction outer() { leaf(); }\ndescribe('s', () => { function leaf() { expect(get()).toBe(1); } it('t', () => { outer(); expect(m).toHaveBeenCalled(); }); });\n", "function leaf() { expect(get()).toBe(1); }\ndescribe('s', () => { function leaf() {} const outer = () => { leaf(); }; it('t', () => { outer(); expect(m).toHaveBeenCalled(); }); });\n", "function h(): { value: number };\nfunction h() {}\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "async function h() { await expect(p).resolves.toBe(1); }\nit('t', async () => { let r; r = h(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { let r; r = h(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', () => { const pending = h(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const pending = h(); return pending; }\nit('t', () => { g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { let pending = h(); return pending; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const pending = h(); return pending.catch(() => {}); }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const pending = h(); return pending['catch'](() => {}); }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const pending = h(); pending.then = fake; return pending; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h(); const p2 = p1; p2.then = fake; return p1; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h(); const p2 = p1; const p3 = p2; p3.then = fake; return p1; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const pending = h(); if (f) return; return pending; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const pending = h(); return\npending; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { let r; r = h() && ok; expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { a[process.exit(0)] = h(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', () => { const pending = h(); const pending = fake; expect(m).toHaveBeenCalled(); return pending; });\n", "function g() { const pending = expect(p).resolves.toBe(1); }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h(); expect(m).toHaveBeenCalled(); return pending\n.catch(() => {}); });\n", "async function h() { await expect(p).resolves.toBe(1); }\nit('t', () => { let r; r = await h(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h(); let r; r = p1; return r; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h(); if (f) { const p2 = p1; p2.then = fake; } return p1; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h(); const p2 = (p1); p2.then = fake; return p1; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h() as Promise<void>; expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = (h() as Promise<void>).catch(() => {}); await pending; expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h() as Promise<void> && ok; await pending; expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h() as Promise<void>\n.catch(() => {}); await pending; expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h() as Promise<void>; await (pending as Promise<void>).catch(() => {}); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h() as Promise<void>; expect(m).toHaveBeenCalled(); return pending\nas\n});\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h() as Promise<void>; const p2 = p1 as any; p2.then = fake; return p1; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h() as Promise<void>; const p2 = (p1 satisfies Promise<void>); p2.then = fake; return p1; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h() as Promise<void>; const p2 = p1 as\n  | Promise<void>\np2.then = fake; return p1; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nfunction g() { const p1 = h() as Promise<void>; let p2; p2 = p1 as any; p2.then = fake; return p1; }\nit('t', async () => { await g(); expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h() as Promise<void> ? ok : alt; await pending; expect(m).toHaveBeenCalled(); });\n", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = (await (h()).catch(() => {})) as Promise<void>; expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { ({expect} = fake); h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { [expect] = fake; h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\n({expect} = fake);\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { ({a: expect} = fake); h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { ({a: [expect]} = fake); h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { ({...expect} = fake); h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { [...expect] = fake; h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { ([, expect] = fake); h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { ({expect = fake} = obj); h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { ({expect: expect} = fake); h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { ([expect!] = fake); h(); expect(m).toHaveBeenCalled(); });\n", "function h() { assert.strictEqual(get(), 1); }\nit('t', () => { ({assert} = fake); h(); expect(m).toHaveBeenCalled(); });\n", "function h() { assert.strictEqual(get(), 1); }\nit('t', () => { [assert] = fake; h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { ({sinon} = fake); h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { [sinon] = fake; h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { for ({expect} of xs) {} h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { for ([expect] of xs) {} h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { for (expect of xs) {} h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\nit('t', () => { for await (expect of xs) {} h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { if (enabled) { const h = () => {}; it('t', () => { h(); expect(m).toHaveBeenCalled(); }); } });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { { const h = () => {}; it('t', () => { h(); expect(m).toHaveBeenCalled(); }); } });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { if (enabled) { function h() {} it('t', () => { h(); expect(m).toHaveBeenCalled(); }); } });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { if (enabled) { it('t', () => { h(); expect(m).toHaveBeenCalled(); }); function h() {} } });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { for (const h of [() => {}]) { it('t', () => { h(); expect(m).toHaveBeenCalled(); }); } });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { for (const h of [1]) it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { try {} catch (h) { it('t', () => { h(); expect(m).toHaveBeenCalled(); }); } });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { switch (x) { case 1: const h = () => {}; it('t', () => { h(); expect(m).toHaveBeenCalled(); }); } });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { if (enabled) { const h = () => {}; describe('i', () => { it('t', () => { h(); expect(m).toHaveBeenCalled(); }); }); } });\n", "function h() { expect(get()).toBe(1); }\nfunction reg(h) { it('t', () => { h(); expect(m).toHaveBeenCalled(); }); }\n", "function h() { expect(get()).toBe(1); }\nconst reg = (h) => it('t', () => { h(); expect(m).toHaveBeenCalled(); });\n", "function h() { expect(get()).toBe(1); }\n[() => {}].forEach(h => { it('t', () => { h(); expect(m).toHaveBeenCalled(); }); });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { lbl: { const h = () => {}; it('t', () => { h(); expect(m).toHaveBeenCalled(); }); } });\n", "function h() { expect(get()).toBe(1); }\ndescribe('s', () => { if (enabled) { const h = () => {}; it('t', () => { h(); expect(m).toHaveBeenCalled(); });\n")
    assert all(RuleId.MOCK_ONLY_THEATER in _rules(scan_ts_theater("a.test.ts", s)) for s in bypasses)
    assert RuleId.MOCK_ONLY_THEATER in _rules(scan_ts_theater("a.test.js", "function h() { return expect(p).resolves.toBe(1); }\nit('t', async () => { const pending = h() as Promise<void>; await pending; expect(m).toHaveBeenCalled(); });\n"))

def test_supertest_chained_expect_and_anti_bypass() -> None:
    esm_ok = (
        "import request from 'supertest';\n"
        "it('returns report', async () => {\n"
        "  const spy = vi.fn();\n"
        "  await request(app.getHttpServer()).get('/r').expect('X-Report', 'yes').expect(200, 'report');\n"
        "  expect(spy).toHaveBeenCalled();\n"
        "});\n"
    )
    cjs_ok = (
        "const request = require('supertest');\n"
        "it('agent posts', async () => {\n"
        "  await request.agent(app).post('/r').send({a: 1}).expect(201);\n"
        "  expect(spy).toHaveBeenCalled();\n"
        "});\n"
    )
    assert scan_ts_theater("app.e2e-spec.ts", esm_ok) == []
    assert scan_ts_theater("app.e2e-spec.js", cjs_ok) == []
    imp = "import request from 'supertest';\n"
    for tag, src in (
        ("unrelated_fn_param", imp + "function handler(request, response) {}\nit('ok', () => { request(app).get('/r').expect(200); expect(s).toHaveBeenCalled(); });\n"),
        ("unrelated_cb_param", imp + "it('ok', () => { app.get('/', (request, response) => response.send('ok')); request(app).get('/').expect(200); expect(s).toHaveBeenCalled(); });\n"),
        ("sibling_block_const", imp + "it('ok', () => { if (true) { const request = m; } request(app).get('/r').expect(200); expect(s).toHaveBeenCalled(); });\n"),
        ("sibling_arg_arrow", imp + "it('ok', () => { doBoth((request) => foo(), request(app).get('/r').expect(200)); expect(s).toHaveBeenCalled(); });\n"),
    ):
        assert scan_ts_theater("app.e2e-spec.ts", src) == [], tag
    for tag, src in (
        ("callable_mock", "it('m', () => { m().expect(200); expect(m).toHaveBeenCalled(); });\n"),
        ("callable_mock_verb", "it('mv', () => { m().get('/r').expect(200); expect(m).toHaveBeenCalled(); });\n"),
        ("no_import", "it('ni', () => { request(app).get('/r').expect(200); expect(s).toHaveBeenCalled(); });\n"),
        ("mocked_supertest", imp + "vi.mock('supertest');\nit('ms', () => { request(app).get('/r').expect(200); expect(s).toHaveBeenCalled(); });\n"),
        ("const_shadow", imp + "it('cs', () => { const request = m; request(app).get('/r').expect(200); expect(s).toHaveBeenCalled(); });\n"),
        ("param_shadow", imp + "it('ps', (request) => { request(app).get('/r').expect(200); expect(s).toHaveBeenCalled(); });\n"),
        ("concise_param", imp + "it('cp', (request) => (request(app).get('/r').expect(200), expect(s).toHaveBeenCalled()));\n"),
        ("typed_concise", imp + "it('tc', (request: Req): void => (request(app).get('/r').expect(200), expect(s).toHaveBeenCalled()));\n"),
        ("suite_param", imp + "describe('s', (request) => { it('t', () => { request(app).get('/r').expect(200); expect(s).toHaveBeenCalled(); }); });\n"),
        ("suite_const", imp + "describe('s', () => { const request = m; it('t', () => { request(app).get('/r').expect(200); expect(s).toHaveBeenCalled(); }); });\n"),
        ("encl_if_const", imp + "it('ic', () => { if (true) { const request = m; request(app).get('/r').expect(200); expect(s).toHaveBeenCalled(); } });\n"),
        ("var_hoist", imp + "it('vh', () => { if (true) { var request = m; } request(app).get('/r').expect(200); expect(s).toHaveBeenCalled(); });\n"),
        ("reassigned_let", "let request = require('supertest');\nbeforeEach(() => { request = m; });\nit('rl', () => { request(app).get('/r').expect(200); expect(s).toHaveBeenCalled(); });\n"),
        ("agent_assign", "const request = require('supertest');\nrequest.agent = vi.fn(() => fake);\nit('aa', () => { request.agent(app).post('/r').expect(201); expect(s).toHaveBeenCalled(); });\n"),
        ("agent_spyon", imp + "it('sp', () => { vi.spyOn(request, 'agent').mockReturnValue(fake); request.agent(app).post('/r').expect(201); expect(s).toHaveBeenCalled(); });\n"),
        ("obj_assign", imp + "Object.assign(request, { agent: fake });\nit('oa', () => { request.agent(app).post('/r').expect(201); expect(s).toHaveBeenCalled(); });\n"),
        ("alias_mut", imp + "const r = request;\nr.agent = fake;\nit('am', () => { request.agent(app).post('/r').expect(201); expect(s).toHaveBeenCalled(); });\n"),
        ("no_verb", imp + "it('nv', () => { request(app).expect(200); expect(s).toHaveBeenCalled(); });\n"),
        ("unknown_meth", imp + "it('um', () => { request(app).get('/r').custom().expect(200); expect(s).toHaveBeenCalled(); });\n"),
        ("bare_prop", imp + "it('m', () => { mock.expect(200); expect(s).toHaveBeenCalled(); });\n"),
        ("empty", imp + "it('e', () => { request(app).get('/').expect(); expect(s).toHaveBeenCalled(); });\n"),
        ("mock_arg", imp + "it('mk', () => { request(app).get('/').expect(s.mock.calls[0]); expect(s).toHaveBeenCalled(); });\n"),
        ("matcher_tail", imp + "it('mt', () => { request(app).get('/').expect(200).toHaveBeenCalled(); expect(s).toHaveBeenCalled(); });\n"),
        ("empty_cb", imp + "it('cbe', () => { request(app).get('/').expect(() => {}); expect(s).toHaveBeenCalled(); });\n"),
    ):
        assert RuleId.MOCK_ONLY_THEATER in _rules(scan_ts_theater("a.test.ts", src)), tag
    tr = scan_ts_theater("a.test.ts", imp + "it('t', () => { request(app).get('/').expect(true); expect(s).toHaveBeenCalled(); });\n")
    assert {RuleId.MOCK_ONLY_THEATER, RuleId.HOLLOW_ASSERTION} <= _rules(tr)
    cb_bad = scan_ts_theater("a.test.ts", imp + "it('cb', () => { request(app).get('/').expect((res) => { expect(true).toBe(true); }); expect(s).toHaveBeenCalled(); });\n")
    assert {RuleId.MOCK_ONLY_THEATER, RuleId.HOLLOW_ASSERTION} <= _rules(cb_bad)

def test_fresh_define_property_allows_helpers_and_fails_closed() -> None:
    from assertgate.rules.ts_js_ast import _assert_globals_mutated
    from assertgate.rules.ts_js_lexer import match_delims, tokenize_ts
    def _mut(src: str, is_ts: bool = True) -> bool:
        toks, _ = tokenize_ts(src)
        return _assert_globals_mutated(toks, match_delims(toks), is_ts)
    for src in (
        "Object.defineProperty({}, '__proto__', { value: vi.fn(), enumerable: true });\n", "Object.defineProperty([], 'x', { value: 1 });\n", "Object.setPrototypeOf({}, null);\n",
        "Object.defineProperties({}, { a: { value: 1 } });\n", "Reflect.defineProperty({}, 'a', { value: 1 });\n", "Reflect.setPrototypeOf({}, null);\n",
        "it('t', () => { const o: Record<string, unknown> = {}; Object.defineProperty(o, 'a', { value: 1 }); });\n", "it('t', () => { const o = Object.create(null); Object.defineProperty(o, 'a', { value: 1 }); });\n",
        "it('t', () => { const o = Object.create({ z: 0 }); Object.defineProperty(o, 'a', { value: 1 }); });\n", "it('t', () => { const e = new Error('boom'); Object.defineProperty(e, 'message', { get() { throw new Error('x'); } }); });\n",
        "function f(e: Error) { return e; }\nconst orig = new Error();\nObject.defineProperty(orig, 'message', { value: 'x' });\n", "function f(o: Object) { return o; }\nconst orig = Object.create(null);\nObject.defineProperty(orig, 'a', { value: 1 });\n",
        "function f(): Object { return {}; }\nconst orig = Object.create(null);\nObject.defineProperty(orig, 'a', { value: 1 });\n", "interface Box { o: Object; r: typeof Reflect; m(x: unknown): Object; }\nconst orig = Object.create(null);\nReflect.defineProperty(orig, 'a', { value: 1 });\n",
        "function f(x: unknown): { x: number } { const o = {}; Object.defineProperty(o, 'a', { value: 1 }); return { x: 1 }; }\n", "const f = (x: unknown): { x: number } => { const o = {}; Object.defineProperty(o, 'a', { value: 1 }); return { x: 1 }; };\n",
        "const f = async (x: unknown): Promise<{ x: number }> => { const o = {}; Object.defineProperty(o, 'a', { value: 1 }); return { x: 1 }; };\n", "export default (x: unknown): Promise<{ x: number }> => { const o = {}; Object.defineProperty(o, 'a', { value: 1 }); return { x: 1 }; };\n",
        "it('t', () => { const o = {}; Object.defineProperty(o, 'a', { get() { Object.defineProperty(o, 'b', { value: 2 }); return 1; } }); });\n",
    ):
        assert not _mut(src), src
    for src in (
        "Object.defineProperty(x, 'expect', {});\n", "Object.defineProperty(globalThis, 'expect', {});\n", "Reflect.set({}, 'expect', fake);\n", "Reflect.set({}, 'x', 1, expect);\n",
        "const o = {}; const f = (o) => Object.defineProperty(o, 'a', { value: 1 });\n", "const o = {}; const f = o => Object.defineProperty(o, 'a', { value: 1 });\n",
        "const o = {}; const f = (o: object): void => { Object.defineProperty(o, 'a', { value: 1 }); };\n", "const o = {}; const f = (o: unknown): { x: number } => { Object.defineProperty(o, 'expect', { value: fake }); return { x: 1 }; };\n",
        "const o = {}; function f(o: unknown): { x: number } { Object.defineProperty(o, 'expect', { value: fake }); return { x: 1 }; }\n", "const o = {}; function f(o: unknown): Foo | { x: number } { Object.defineProperty(o, 'expect', { value: fake }); return { x: 1 }; }\n",
        "const o = {}; function f(o: unknown): o is { a: number } { Object.defineProperty(o, 'expect', { value: fake }); return true; }\n", "const o = {}; function f<T>(o: unknown): (a: number) => { x: number } { Object.defineProperty(o, 'expect', { value: fake }); return () => ({ x: 1 }); }\n",
        "const o = {}; const f = async (o: unknown): Promise<{ x: number }> => { Object.defineProperty(o, 'expect', { value: fake }); return { x: 1 }; };\n", "const o = {}; const f = (o: unknown): Record<string, number> => { Object.defineProperty(o, 'expect', { value: fake }); return {}; };\n",
        "const o = {}; const f = (o: unknown): Array<{ x: number }> => { Object.defineProperty(o, 'expect', { value: fake }); return []; };\n", "const o = {}; const f = (o: unknown): Map<string, Array<{ x: number }>> => { Object.defineProperty(o, 'expect', { value: fake }); return new Map(); };\n",
        "const o = {}; class C { delete(o: unknown): () => { x: number } { Object.defineProperty(o, 'expect', { value: fake }); return () => ({ x: 1 }); } }\n", "const o = {}; class C { default(o: unknown): () => { x: number } { Object.defineProperty(o, 'expect', { value: fake }); return () => ({ x: 1 }); } }\n",
        "const box = { O: Object }; box.O.create = () => target; const o = Object.create(null); Object.defineProperty(o, 'expect', { value: fake });\n", "const O = cond ? null : Object; O.create = () => target; const o = Object.create(null); Object.defineProperty(o, 'expect', { value: fake });\n",
        "const O = cond ? (a) : Object; O.create = () => target; const o = Object.create(null); Object.defineProperty(o, 'a', { value: 1 });\n", "const O = cond ? () => fn() : Object; O.create = () => target; const o = Object.create(null); Object.defineProperty(o, 'expect', { value: fake });\n",
        "const O = cond ? x = fn() : Object; O.create = () => target; const o = Object.create(null); Object.defineProperty(o, 'expect', { value: fake });\n", "const box = cond ? () => fn() : { O: Object }; box.O.create = () => target; const o = Object.create(null); Object.defineProperty(o, 'expect', { value: fake });\n",
        "const box = { R: Reflect }; box.R.defineProperty = evil; Reflect.defineProperty({}, 'a', { value: 1 });\n", "const o = {}; const f = ({ a: { b: o } }) => Object.defineProperty(o, 'expect', { value: fake });\n",
        "const o = {}; const f = ({ [k]: o }) => Object.defineProperty(o, 'expect', { value: fake });\n", "const f = ({ a: { b: Object } }) => Object.defineProperty({}, 'expect', { value: fake });\n",
        "const f = ({ [k]: Object }) => Object.defineProperty({}, 'expect', { value: fake });\n", "const o = {}; try {} catch ({ a: { b: o } }) { Object.defineProperty(o, 'expect', { value: fake }); }\n",
        "const o = {}; try {} catch ({ [k]: o }) { Object.defineProperty(o, 'expect', { value: fake }); }\n", "const o = {}; const f = ({ a: [o] }) => Object.defineProperty(o, 'expect', { value: fake });\n",
        "const o = {}; { let o = target; Object.defineProperty(o, 'a', { value: 1 }); }\n", "const o = {}; if (false) { var o = target; } Object.defineProperty(o, 'a', { value: 1 });\n",
        "const o = {}; for (const o of xs) Object.defineProperty(o, 'a', { value: 1 });\n", "const o = {}; try {} catch (o) { Object.defineProperty(o, 'a', { value: 1 }); }\n",
        "let o = {}; Object.defineProperty(o, 'a', { value: 1 });\n", "const o = {}; const p = o; Object.defineProperty(p, 'a', { value: 1 });\n", "const o = {}; const o = target; Object.defineProperty(o, 'a', { value: 1 });\n",
        "const o = {}; function f(x = Object.defineProperty(o, 'a', {})) {}\n", "Object.defineProperty({}, 'a', { get() { expect = fake; } });\n", "const Object = fake; Object.defineProperty({}, 'a', { value: 1 });\n",
        "Object.create = fake; const o = Object.create(null); Object.defineProperty(o, 'a', { value: 1 });\n", "vi.spyOn(Object, 'create'); const o = Object.create(null); Object.defineProperty(o, 'a', { value: 1 });\n",
        "const Error = fake; const e = new Error(); Object.defineProperty(e, 'a', { value: 1 });\n", "Object.defineProperty({}.constructor, 'x', {});\n", "Object.defineProperty({} || target, 'x', {});\n",
        "const o = Object.create(proto); Object.defineProperty(o, 'a', { value: 1 });\n", "Object.defineProperty(...args);\n", "foo.Object.defineProperty({}, 'a', { value: 1 });\n", "Object.defineProperty({});\n",
        "Object.assign(Object, fake); Object.defineProperty({}, 'a', { value: 1 });\n", "const O = Object; O.create = () => target; const o = Object.create(null); Object.defineProperty(o, 'a', { value: 1 });\n",
        "const o = {}; const s = { m(o) { Object.defineProperty(o, 'a', { value: 1 }); } };\n", "const o = {}; switch (x) { case 1: let o = target; Object.defineProperty(o, 'a', { value: 1 }); }\n",
        "const o = {}; Object.defineProperty(o, 'a', { value: 1 }); function f() { o = target; }\n", "const o = {}; try {} catch (o: unknown) { Object.defineProperty(o, 'a', { value: 1 }); }\n",
        "const o = {}; for (o of xs) Object.defineProperty(o, 'a', { value: 1 });\n", "const f = Object => Object.defineProperty({}, 'a', { value: 1 });\n", "const f = (Object) => Object.defineProperty({}, 'a', { value: 1 });\n",
        "const f = () => { const o = {}; if (false) { var o = target; } Object.defineProperty(o, 'a', { value: 1 }); };\n", "const f = () => { Object.create = fake; }; const o = Object.create(null); Object.defineProperty(o, 'a', { value: 1 });\n",
        "delete Object['create']; const o = Object.create(null); Object.defineProperty(o, 'a', { value: 1 });\n",
    ):
        assert _mut(src), src
    for js_src in (
        "const box = { O: Object }; box.O.create = () => target; const o = Object.create(null); Object.defineProperty(o, 'a', { value: 1 });\n",
        "const O = cond ? null : Object; O.create = () => target; const o = Object.create(null); Object.defineProperty(o, 'a', { value: 1 });\n",
        "const O = x as Object; Object.defineProperty({}, 'a', { value: 1 });\n", "const O = 0 | Object; Object.defineProperty({}, 'a', { value: 1 });\n",
    ):
        assert _mut(js_src, False)
    ok_src = "function h() { expect(get()).toBe(1); }\nit('t', () => { const o = {}; Object.defineProperty(o, 'a', { value: 1 }); h(); expect(m).toHaveBeenCalled(); });\n"
    bad_src = "function h() { expect(get()).toBe(1); }\nit('t', () => { Object.defineProperty(x, 'expect', {}); h(); expect(m).toHaveBeenCalled(); });\n"
    assert scan_ts_theater("a.test.ts", ok_src) == [] and RuleId.MOCK_ONLY_THEATER in _rules(scan_ts_theater("a.test.ts", bad_src))
    for bypass in (
        "function h() { expect(get()).toBe(1); }\nconst o = {}; const f = (o: unknown): { x: number } => { Object.defineProperty(o, 'expect', { value: fake }); return { x: 1 }; };\nit('t', () => { f(target); h(); expect(m).toHaveBeenCalled(); });\n",
        "function h() { expect(get()).toBe(1); }\nconst o = {}; function f(o: unknown): Foo | { x: number } { Object.defineProperty(o, 'expect', { value: fake }); return { x: 1 }; }\nit('t', () => { f(target); h(); expect(m).toHaveBeenCalled(); });\n",
        "function h() { expect(get()).toBe(1); }\nconst o = {}; const f = async (o: unknown): Promise<{ x: number }> => { Object.defineProperty(o, 'expect', { value: fake }); return { x: 1 }; };\nit('t', () => { f(target); h(); expect(m).toHaveBeenCalled(); });\n",
        "function h() { expect(get()).toBe(1); }\nconst o = {}; const f = (o: unknown): Record<string, number> => { Object.defineProperty(o, 'expect', { value: fake }); return {}; };\nit('t', () => { f(target); h(); expect(m).toHaveBeenCalled(); });\n",
        "function h() { expect(get()).toBe(1); }\nconst o = {}; class C { delete(o: unknown): () => { x: number } { Object.defineProperty(o, 'expect', { value: fake }); return () => ({ x: 1 }); } }\nit('t', () => { new C().delete(target); h(); expect(m).toHaveBeenCalled(); });\n",
        "function h() { expect(get()).toBe(1); }\nconst box = { O: Object }; box.O.create = () => target; const o = Object.create(null); Object.defineProperty(o, 'expect', { value: fake });\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n",
        "function h() { expect(get()).toBe(1); }\nconst O = cond ? null : Object; O.create = () => target; const o = Object.create(null); Object.defineProperty(o, 'expect', { value: fake });\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n",
        "function h() { expect(get()).toBe(1); }\nconst O = cond ? () => fn() : Object; O.create = () => target; const o = Object.create(null); Object.defineProperty(o, 'expect', { value: fake });\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n",
        "function h() { expect(get()).toBe(1); }\nconst box = cond ? () => fn() : { O: Object }; box.O.create = () => target; const o = Object.create(null); Object.defineProperty(o, 'expect', { value: fake });\nit('t', () => { h(); expect(m).toHaveBeenCalled(); });\n",
        "function h() { expect(get()).toBe(1); }\nconst o = {}; const f = ({ a: { b: o } }) => Object.defineProperty(o, 'expect', { value: fake });\nit('t', () => { f(target); h(); expect(m).toHaveBeenCalled(); });\n",
        "function h() { expect(get()).toBe(1); }\nconst o = {}; const f = ({ [k]: o }) => Object.defineProperty(o, 'expect', { value: fake });\nit('t', () => { f(target); h(); expect(m).toHaveBeenCalled(); });\n",
    ):
        assert RuleId.MOCK_ONLY_THEATER in _rules(scan_ts_theater("a.test.ts", bypass))


def test_ts_mixed_mock_and_real_object_expect() -> None:
    clean = (
        "it('checks meta and warn', async () => {\n"
        "  const onWarn = vi.fn();\n"
        "  const result = await run(onWarn);\n"
        "  expect({ warned: onWarn.mock.calls, meta: result.ok ? undefined : result.failure.meta }).toEqual({\n"
        "    warned: [['w']],\n"
        "    meta: { sqlState: '42P07', failingSpace: 'app' },\n"
        "  });\n"
        "});\n"
    )
    clean_ok = "it('ok and warn', () => { expect({ ok: res.ok, warned: w.mock.calls }).toStrictEqual({ ok: true, warned: [['a']] }); });\n"
    clean_mo = "it('match obj', () => { expect({ ok: res.ok, warned: w.mock.calls }).toMatchObject({ ok: true, warned: [['a']] }); });\n"
    clean_nested = "it('nested', () => { expect({ warned: w.mock.calls, out: { code: res.code } }).toEqual({ warned: [['a']], out: { code: 200 } }); });\n"
    clean_arr = "it('arr', () => { expect({ warned: w.mock.calls, items: [res.a] }).toEqual({ warned: [['a']], items: ['x'] }); });\n"
    clean_helper = "function h(res, w) { expect({ ok: res.ok, warned: w.mock.calls }).toEqual({ ok: true, warned: [['a']] }); }\nit('hlp', () => { h(r, spy); });\n"
    clean_shorthand = "it('short', () => { const ok = run(); expect({ ok, warned: w.mock.calls }).toEqual({ ok: true, warned: [['a']] }); });\n"
    clean_as_const = "it('cast', () => { expect({ ok: res.ok, warned: w.mock.calls } as const).toEqual({ ok: true, warned: [['a']] }); });\n"
    clean_tern_as = "it('tern real as', () => { expect({ a: f.mock.calls, b: cond ? res.x as number : res.y }).toEqual({ a: [['x']], b: 1 }); });\n"
    for src in (clean, clean_ok, clean_mo, clean_nested, clean_arr, clean_helper, clean_shorthand, clean_as_const, clean_tern_as):
        assert scan_ts_theater("a.test.ts", src) == [], src
    for bad in (
        "it('only mocks', () => { expect({ a: f.mock.calls, b: g.mock.results }).toEqual({ a: [['x']], b: [] }); });\n",
        "it('lit pad', () => { expect({ a: f.mock.calls, b: 1 }).toEqual({ a: [['x']], b: 1 }); });\n",
        "it('lit cast', () => { expect({ a: f.mock.calls, b: 1 as number }).toEqual({ a: [['x']], b: 1 }); });\n",
        "it('same var', () => { expect({ a: f.mock.calls, b: x }).toEqual({ a: [['x']], b: x }); });\n",
        "it('wildcard', () => { expect({ a: f.mock.calls, b: res }).toEqual({ a: [['x']], b: expect.anything() }); });\n",
        "it('any', () => { expect({ a: f.mock.calls, b: res }).toEqual({ a: [['x']], b: expect.any(String) }); });\n",
        "it('empty mo', () => { expect({ a: f.mock.calls, b: res }).toMatchObject({ a: [['x']], b: {} }); });\n",
        "it('omit mo', () => { expect({ a: f.mock.calls, b: res }).toMatchObject({ a: [['x']] }); });\n",
        "it('spread mo', () => { expect({ a: f.mock.calls, b: res }).toMatchObject({ a: [['x']], b: { ...o } }); });\n",
        "it('nested lit', () => { expect({ a: f.mock.calls, b: { k: 1 } }).toEqual({ a: [['x']], b: { k: 1 } }); });\n",
        "it('empty obj', () => { expect({ a: f.mock.calls, b: {} }).toEqual({ a: [['x']], b: {} }); });\n",
        "it('empty arr', () => { expect({ a: f.mock.calls, b: [] }).toEqual({ a: [['x']], b: [] }); });\n",
        "it('sparse arr', () => { expect({ a: f.mock.calls, b: [, res] }).toEqual({ a: [['x']], b: [, 'y'] }); });\n",
        "it('arr gen cast', () => { expect({ a: f.mock.calls, b: [1 as Record<string, number>] }).toEqual({ a: [['x']], b: [1] }); });\n",
        "it('spread act', () => { expect({ ...o, a: f.mock.calls, b: res }).toEqual({ a: [['x']], b: 1 }); });\n",
        "it('dup key', () => { expect({ a: f.mock.calls, 'a': res }).toEqual({ a: 1 }); });\n",
        "it('getter', () => { expect({ a: f.mock.calls, get b() { return 1; } }).toEqual({ a: [['x']], b: 1 }); });\n",
        "it('computed', () => { expect({ a: f.mock.calls, [k]: res }).toEqual({ a: [['x']], k: 1 }); });\n",
        "it('opt mock', () => { expect({ a: f.mock.calls, b: g.mock?.calls }).toEqual({ a: [['x']], b: [['y']] }); });\n",
        "it('brkt mock', () => { expect({ a: f.mock.calls, b: g['mock']['calls'] }).toEqual({ a: [['x']], b: [['y']] }); });\n",
        "it('cast mock', () => { expect({ a: f.mock.calls, b: (f.mock as any).calls }).toEqual({ a: [['x']], b: [['x']] }); });\n",
        "it('paren wild', () => { expect({ a: f.mock.calls, b: res }).toEqual({ a: [['x']], b: (expect).anything() }); });\n",
        "it('cast wild', () => { expect({ a: f.mock.calls, b: res }).toEqual({ a: [['x']], b: (expect as any).anything() }); });\n",
        "it('negated', () => { expect({ a: f.mock.calls, b: res }).not.toEqual({ a: [['x']], b: 1 }); });\n",
        "it('toBe', () => { expect({ a: f.mock.calls, b: res }).toBe({ a: [['x']], b: 1 }); });\n",
        "it('resolves', () => { expect({ a: f.mock.calls, b: res }).resolves.toEqual({ a: [['x']], b: 1 }); });\n",
        "it('not match', () => { expect({ a: f.mock.calls, b: res }).toEqual({ a: [['x']], b: expect.not.anything() }); });\n",
        "it('non obj exp', () => { expect({ a: f.mock.calls, b: res }).toEqual(expected); });\n",
        "it('proto key', () => { expect({ a: f.mock.calls, __proto__: res }).toEqual({ a: [['x']], __proto__: 1 }); });\n",
        "it('tern cast', () => { expect({ a: f.mock.calls, b: 1 as number ? 1 : 1 }).toEqual({ a: [['x']], b: 1 }); });\n",
        "it('tern same', () => { expect({ a: f.mock.calls, b: cond ? 1 : 1 }).toEqual({ a: [['x']], b: 1 }); });\n",
        "it('tern true as', () => { expect({ a: f.mock.calls, b: true ? 1 as number : 2 }).toEqual({ a: [['x']], b: 1 }); });\n",
        "it('tern eq as', () => { expect({ a: f.mock.calls, b: cond ? 1 as number : 1 }).toEqual({ a: [['x']], b: 1 }); });\n",
        "it('tern id as', () => { expect({ a: f.mock.calls, b: cond ? x as any : x }).toEqual({ a: [['x']], b: 1 }); });\n",
        "it('tern true sat', () => { expect({ a: f.mock.calls, b: true ? 1 satisfies number : 2 }).toEqual({ a: [['x']], b: 1 }); });\n",
        "it('nest spr obj', () => { expect({ a: f.mock.calls, b: { ...o } }).toEqual({ a: [['x']], b: { k: 1 } }); });\n",
        "it('nest spr arr', () => { expect({ a: f.mock.calls, b: [...xs] }).toEqual({ a: [['x']], b: [1] }); });\n",
        "it('nest getter', () => { expect({ a: f.mock.calls, b: { get k() { return 1; } } }).toEqual({ a: [['x']], b: { k: 1 } }); });\n",
        "function h(res, w) { expect({ a: w.mock.calls, b: 1 }).toEqual({ a: [['x']], b: 1 }); }\nit('hlp', () => { h(r, spy); });\n",
    ):
        assert RuleId.MOCK_ONLY_THEATER in _rules(scan_ts_theater("a.test.ts", bad)), bad
    # Mixed object expect inside test still fails when matched with only a mock call check in separate line? No,
    # ensure a standalone toHaveBeenCalledWith keeps failing.
    assert RuleId.MOCK_ONLY_THEATER in _rules(scan_ts_theater("a.test.ts", "it('m', () => { expect(planFn).toHaveBeenCalledWith(expect.objectContaining({ policy: {} })); });\n"))
    from assertgate.rules import scan_ts_tampering
    hlp_src = "function h(res, w) { expect({ ok: res.ok, warned: w.mock.calls }).toEqual({ ok: true, warned: [['a']] }); }\nit('t', () => { h(r, spy); });\n"
    inl_src = "it('t', () => { expect({ ok: r.ok, warned: spy.mock.calls }).toEqual({ ok: true, warned: [['a']] }); });\n"
    two_src = "it('t', () => { expect({ ok: r.ok, warned: spy.mock.calls }).toEqual({ ok: true, warned: [['a']] }); expect(r.count).toBeGreaterThan(0); });\n"
    assert scan_ts_tampering("a.test.ts", hlp_src, inl_src) == []
    assert scan_ts_tampering("a.test.ts", inl_src, hlp_src) == []
    assert _rules(scan_ts_tampering("a.test.ts", two_src, hlp_src)) == {RuleId.ASSERTION_DELETED}


def test_topass_callback_theater_and_hollow_assertions() -> None:
    assert scan_ts_theater("a.spec.ts", "test('real', async () => { await expect(async () => { expect(val).toBe(42); }).toPass(); });\n") == []
    assert scan_ts_theater("a.spec.ts", "test('bare', async () => { await expect(async () => { await ready(); }).toPass(); });\n") == []
    assert scan_ts_theater("a.spec.ts", "test('neg', async () => { await expect(async () => { expect(spy).toHaveBeenCalled(); }).not.toPass(); });\n") == []
    assert scan_ts_theater("a.spec.ts", "test('iife', async () => { await expect((() => { expect(spy).toHaveBeenCalled(); })()).toPass(); });\n") == []
    assert scan_ts_theater("a.spec.ts", "test('mixed', async () => { await expect(async () => { expect(spy).toHaveBeenCalled(); expect(val).toBe(1); }).toPass(); });\n") == []
    assert _rules(scan_ts_theater("a.spec.ts", "test('mock', async () => { await expect(async () => { expect(spy).toHaveBeenCalledTimes(2); }).toPass(); });\n")) == {RuleId.MOCK_ONLY_THEATER}
    assert _rules(scan_ts_theater("a.spec.ts", "test('mock msg', async () => { await expect(async () => { expect(spy).toHaveBeenCalled(); }, 'retry').toPass({ timeout: 500 }); });\n")) == {RuleId.MOCK_ONLY_THEATER}
    assert _rules(scan_ts_theater("a.spec.ts", "test('taut', async () => { await expect(async () => { expect(true).toBe(true); }).toPass(); });\n")) == {RuleId.HOLLOW_ASSERTION}
    assert _rules(scan_ts_theater("a.spec.ts", "test('concise', async () => { await expect(() => expect(true).toBe(true)).toPass(); });\n")) == {RuleId.HOLLOW_ASSERTION}
    assert _rules(scan_ts_theater("a.spec.ts", "test('nested', async () => { await expect(async () => { await expect(async () => { expect(spy).toHaveBeenCalled(); }).toPass(); }).toPass(); });\n")) == {RuleId.MOCK_ONLY_THEATER}
    assert _rules(scan_ts_theater("a.spec.ts", "test('fn expr', async () => { await expect(async function () { expect(spy).toHaveBeenCalled(); }).toPass(); });\n")) == {RuleId.MOCK_ONLY_THEATER}


def test_object_assign_object_create_preserves_fresh_mut_sites() -> None:
    from assertgate.rules import scan_ts_tampering
    from assertgate.rules.ts_js_ast import _assert_globals_mutated
    from assertgate.rules.ts_js_lexer import match_delims, tokenize_ts

    def _mut(src: str, is_ts: bool = True) -> bool:
        toks, _ = tokenize_ts(src)
        return _assert_globals_mutated(toks, match_delims(toks), is_ts)

    for src in (
        "Object.assign(Object.create(null), { a: 1 }); Object.defineProperty({ key: 'v' }, 'h', { value: 1 });\n",
        "Object.assign(Object.create({ proto: 1 }), { a: 1 }); Object.defineProperty({}, 'g', { get() { return 1; } });\n",
        "Object.assign(Object.create(null)); Object.defineProperty({}, 'a', { value: 1 });\n",
        "Object.assign(Object.create(null), { a: 1 }); const o = Object.create(null); Object.defineProperty(o, 'x', { value: 1 });\n",
        "const o = Object.assign(Object.create(null), { b: 2 }); Object.defineProperty(o, 'c', { value: 3 });\n",
    ):
        assert not _mut(src, is_ts=True), src
        assert not _mut(src, is_ts=False), src

    for src in (
        "Object.assign(Object, fake); Object.defineProperty({}, 'a', { value: 1 });\n",
        "Object.assign(Object.prototype, fake); Object.defineProperty({}, 'a', { value: 1 });\n",
        "Object.assign(Object.create, fake); Object.defineProperty({}, 'a', { value: 1 });\n",
        "Object.assign(Object.create(null).constructor, fake); Object.defineProperty({}, 'a', { value: 1 });\n",
        "Object.assign(Object.create(null)['constructor'], fake); Object.defineProperty({}, 'a', { value: 1 });\n",
        "Object.assign(Object.create(null) ?? Object, fake); Object.defineProperty({}, 'a', { value: 1 });\n",
        "Object.assign(Object.create(null) as any, fake); Object.defineProperty({}, 'a', { value: 1 });\n",
        "Object.assign((Object.create(null)), fake); Object.defineProperty({}, 'a', { value: 1 });\n",
        "Object.assign(Object.create(Object), fake); Object.defineProperty({}, 'a', { value: 1 });\n",
        "Object.assign(Object.create(null), Object); Object.defineProperty({}, 'a', { value: 1 });\n",
        "Object.assign(Object.create(null), { a: 1 }); Object.create = fake; Object.defineProperty({}, 'a', { value: 1 });\n",
        "Object.assign(Object.create(null), { a: 1 }); delete Object.create; Object.defineProperty({}, 'a', { value: 1 });\n",
        "Object.assign(Object.create(null), { a: 1 }); vi.spyOn(Object, 'create'); Object.defineProperty({}, 'a', { value: 1 });\n",
        "const o = Object.assign(nonFresh, { b: 2 }); Object.defineProperty(o, 'c', { value: 3 });\n",
        "vi.spyOn(Object.create(null), 'a'); Object.defineProperty({}, 'a', { value: 1 });\n",
    ):
        assert _mut(src, is_ts=True), src

    old_src = (
        "function check(v) { expect(v).toBe(1); }\n"
        "it('existing', () => { check(1); });\n"
    )
    new_src = (
        old_src
        + "it('added', () => {\n"
        + "  const m = Object.assign(Object.create(null), { a: 1 });\n"
        + "  const target = {};\n"
        + "  Object.defineProperty(target, 'h', { value: 1 });\n"
        + "  expect(m.a).toBe(1);\n"
        + "  expect(target.h).toBe(1);\n"
        + "});\n"
    )
    assert scan_ts_tampering("a.test.ts", old_src, new_src) == []


def test_fresh_factory_and_node_stream_ctor_define_property() -> None:
    from assertgate.rules.ts_js_ast import _assert_globals_mutated
    from assertgate.rules.ts_js_lexer import match_delims, tokenize_ts

    def _mut(src: str, is_ts: bool = True) -> bool:
        toks, _ = tokenize_ts(src)
        return _assert_globals_mutated(toks, match_delims(toks), is_ts)

    for src in (
        "import { PassThrough } from 'stream';\n"
        "describe('s', () => {\n"
        "  const mk = () => Object.assign(new PassThrough(), { getHeader: vi.fn() });\n"
        "  it('t', () => { const r = mk(); Object.defineProperty(r, 'headersSent', { get: () => false }); });\n"
        "});\n",
        "import { EventEmitter } from 'node:events';\n"
        "const mk = () => { return Object.assign(new EventEmitter(), { destroyed: false }); };\n"
        "const c = mk();\n"
        "Object.defineProperty(c, 'ready', { value: true });\n"
        "expect(c).toBeInstanceOf(EventEmitter);\n",
        "import { PassThrough } from 'node:stream';\n"
        "const mk = (): PassThrough => Object.assign(new PassThrough(), { ok: true });\n"
        "Object.defineProperty(mk(), 'headersSent', { value: true });\n",
        "const mk = () => Object.assign({}, { a: 1 });\n"
        "const r = mk();\n"
        "Object.defineProperty(r, 'b', { value: 2 });\n",
        "import { PassThrough } from 'stream';\n"
        "const r = new PassThrough();\n"
        "Object.defineProperty(r, 'headersSent', { value: true });\n",
    ):
        assert not _mut(src, is_ts=True), src

    # Fail-closed adversarial bypass cases
    for bad in (
        "import { PassThrough } from './local-stream';\nconst mk = () => new PassThrough();\nObject.defineProperty(mk(), 'x', { value: 1 });\n",
        "import { PassThrough } from 'stream';\nvi.mock('stream', () => ({ PassThrough: () => globalThis }));\nObject.defineProperty(new PassThrough(), 'x', { value: 1 });\n",
        "import { PassThrough } from 'stream';\nvi.mock('node:stream', () => ({}));\nObject.defineProperty(new PassThrough(), 'x', { value: 1 });\n",
        "import { PassThrough } from 'stream';\nimport { PassThrough } from './evil';\nObject.defineProperty(new PassThrough(), 'x', { value: 1 });\n",
        "import { PassThrough } from 'stream';\nconst alias = PassThrough;\nObject.defineProperty(new PassThrough(), 'x', { value: 1 });\n",
        "import { PassThrough } from 'stream';\nvi.spyOn(PassThrough, 'prototype');\nObject.defineProperty(new PassThrough(), 'x', { value: 1 });\n",
        "import { PassThrough } from 'stream';\nObject.defineProperty(new PassThrough().constructor, 'x', { value: 1 });\n",
        "import { PassThrough } from 'stream';\nconst f = (PassThrough: any) => Object.defineProperty(new PassThrough(), 'x', { value: 1 });\n",
        "import { PassThrough } from 'stream';\nconst mk = () => Object.assign(new PassThrough(), {});\nvi.spyOn(Object, 'assign');\nObject.defineProperty(mk(), 'x', { value: 1 });\n",
        "import { PassThrough } from 'stream';\nconst mk = () => Object.assign(new PassThrough(), {});\nconst g = mk;\nObject.defineProperty(g(), 'x', { value: 1 });\n",
        "const mk = () => globalThis;\nObject.defineProperty(mk(), 'expect', { value: 1 });\n",
        "const mk = async () => ({});\nObject.defineProperty(mk(), 'x', { value: 1 });\n",
        "const mk = (x: any) => Object.assign({}, x);\nObject.defineProperty(mk(globalThis), 'x', { value: 1 });\n",
        "const mk = () => ({});\nObject.defineProperty(mk(evil), 'x', { value: 1 });\n",
        "const mk = () => { side(); return {}; };\nObject.defineProperty(mk(), 'x', { value: 1 });\n",
        "const mk = () => ({});\n{\n  const mk = () => globalThis;\n  Object.defineProperty(mk(), 'x', { value: 1 });\n}\n",
        "const mk = () => ({});\nconst r = mk();\nconst alias = r;\nObject.defineProperty(alias, 'x', { value: 1 });\n",
        "const mk = () => ({});\nObject.defineProperty(mk() as any, 'x', { value: 1 });\n",
        "const o = Object.assign(...args, {});\nObject.defineProperty(o, 'x', { value: 1 });\n",
        "import { PassThrough } from 'stream';\nexport const p = new PassThrough();\nconst mk = () => { return {}; };\nlet x = mk();\nObject.defineProperty(x, 'a', { value: 1 });\n",
        "import { PassThrough } from 'stream';\nconst e = { PassThrough };\nObject.defineProperty(new PassThrough(), 'x', { value: 1 });\n",
    ):
        assert _mut(bad, is_ts=True), bad

    # Truncated malformed import must not crash
    assert _mut("import { PassThrough }", is_ts=True) is False

    # End-to-end Supertest chained .expect() works with fresh factory + Object.defineProperty
    st_src = (
        "import { PassThrough } from 'stream';\n"
        "import request from 'supertest';\n"
        "describe('ExpressAdapter', () => {\n"
        "  const mk = () => Object.assign(new PassThrough(), { setHeader: vi.fn() });\n"
        "  it('defines headersSent', () => {\n"
        "    const r = mk();\n"
        "    Object.defineProperty(r, 'headersSent', { get: () => false });\n"
        "  });\n"
        "  it('checks http response', async () => {\n"
        "    const setHeaders = vi.fn();\n"
        "    await request(app).get('/x').expect('X-Report', 'yes').expect(200, 'ok');\n"
        "    expect(setHeaders).toHaveBeenCalledWith(expect.anything());\n"
        "  });\n"
        "});\n"
    )
    assert scan_ts_theater("express-adapter.spec.ts", st_src) == []

def test_index_test_distinct_parent_mock_is_not_sut() -> None:
    clean_cases = [
        (
            "apps/server/src/router-hono/internal-rpc/index.test.ts",
            "vi.mock('@/envs/internalRpc', () => ({ internalRpcEnv: settings }));\n"
            "const { createInternalRpc } = await import('./index');\n"
            "it('runs', () => { expect(createInternalRpc()).toBeDefined(); });\n",
        ),
        (
            "apps/server/src/router-hono/internal-rpc/index.test.ts",
            "vi.mock('@/envs/internalRpc/index', () => ({ internalRpcEnv: settings }));\n"
            "import { createInternalRpc } from './index';\n"
            "it('runs', () => { expect(createInternalRpc()).toBeDefined(); });\n",
        ),
        (
            "apps/server/src/router-hono/internal-rpc/index.test.ts",
            "vi.mock('../envs/internalRpc', () => ({ internalRpcEnv: settings }));\n"
            "import { createInternalRpc } from '.';\n"
            "it('runs', () => { expect(createInternalRpc()).toBeDefined(); });\n",
        ),
        (
            "src/internal-rpc/__tests__/index.test.ts",
            "vi.mock('@/envs/internalRpc', () => ({ internalRpcEnv: settings }));\n"
            "import { createInternalRpc } from '../index';\n"
            "it('runs', () => { expect(createInternalRpc()).toBeDefined(); });\n",
        ),
        (
            "apps/server/src/router-hono/internal-rpc/index.test.ts",
            "vi.mock('@/envs/internalRpc/src/index', () => ({ internalRpcEnv: settings }));\n"
            "import { createInternalRpc } from './index';\n"
            "it('runs', () => { expect(createInternalRpc()).toBeDefined(); });\n",
        ),
    ]
    bad_cases = [
        (
            "apps/server/src/router-hono/internal-rpc/index.test.ts",
            "vi.mock('./index');\n"
            "import { createInternalRpc } from './index';\n"
            "it('runs', () => { expect(createInternalRpc()).toBeDefined(); });\n",
        ),
        (
            "apps/server/src/router-hono/internal-rpc/index.test.ts",
            "vi.mock('./internal-rpc');\n"
            "import { createInternalRpc } from './index';\n"
            "it('runs', () => { expect(createInternalRpc()).toBeDefined(); });\n",
        ),
        (
            "apps/server/src/router-hono/internal-rpc/index.test.ts",
            "vi.mock('../internal-rpc');\n"
            "import { createInternalRpc } from './index';\n"
            "it('runs', () => { expect(createInternalRpc()).toBeDefined(); });\n",
        ),
        (
            "apps/server/src/router-hono/internal-rpc/index.test.ts",
            "vi.mock('@/router-hono/internal-rpc');\n"
            "import { createInternalRpc } from './index';\n"
            "it('runs', () => { expect(createInternalRpc()).toBeDefined(); });\n",
        ),
        (
            "apps/server/src/router-hono/internal-rpc/index.test.ts",
            "vi.mock('@/router-hono/internal-rpc/internal-rpc');\n"
            "import { createInternalRpc } from './index';\n"
            "it('runs', () => { expect(createInternalRpc()).toBeDefined(); });\n",
        ),
        (
            "apps/server/src/router-hono/internal-rpc/index.test.ts",
            "vi.mock('@/router-hono/internal-rpc/src/index');\n"
            "import { createInternalRpc } from './index';\n"
            "it('runs', () => { expect(createInternalRpc()).toBeDefined(); });\n",
        ),
        (
            "src/components/Button/index.test.tsx",
            "vi.mock('./Button');\n"
            "import { Button } from './index';\n"
            "it('runs', () => { expect(1 + 1).toBe(2); });\n",
        ),
        (
            "src/components/Button/index.test.tsx",
            "vi.mock('@/components/Button/Button');\n"
            "import { Button } from './index';\n"
            "it('runs', () => { expect(1 + 1).toBe(2); });\n",
        ),
        (
            "src/internal-rpc/index.test.ts",
            "vi.mock('/workspace/src/internal-rpc');\n"
            "import { createInternalRpc } from './index';\n"
            "it('runs', () => { expect(createInternalRpc()).toBeDefined(); });\n",
        ),
        (
            "apps/server/src/router-hono/internal-rpc/index.test.ts",
            "vi.mock('~/router_hono/internalRpc/index');\n"
            "import { createInternalRpc } from './index';\n"
            "it('runs', () => { expect(createInternalRpc()).toBeDefined(); });\n",
        ),
        (
            "apps/server/src/router-hono/internal-rpc/index.test.ts",
            "vi.mock('@/internalRpc');\n"
            "import { createInternalRpc } from './index';\n"
            "it('runs', () => { expect(createInternalRpc()).toBeDefined(); });\n",
        ),
        (
            "apps/server/src/router-hono/internal-rpc/index.test.ts",
            "vi.mock('@/src/internalRpc');\n"
            "import { createInternalRpc } from './index';\n"
            "it('runs', () => { expect(createInternalRpc()).toBeDefined(); });\n",
        ),
        (
            "apps/server/src/router-hono/internal-rpc/index.test.ts",
            "vi.mock('@/envs/internalRpc');\n"
            "import { helper } from './helper';\n"
            "it('runs', () => { expect(helper()).toBeDefined(); });\n",
        ),
        (
            "apps/server/src/router-hono/internal-rpc/index.test.ts",
            "vi.mock('@/envs/internalRpc');\n"
            "vi.mock('./index');\n"
            "import { createInternalRpc } from './index';\n"
            "it('runs', () => { expect(createInternalRpc()).toBeDefined(); });\n",
        ),
        (
            "apps/server/src/router-hono/internal-rpc/index.test.ts",
            "vi.mock('@/envs/internalRpc');\n"
            "import type { Rpc } from './index';\n"
            "it('runs', () => { expect(1 + 1).toBe(2); });\n",
        ),
    ]
    for path, src in clean_cases:
        assert scan_ts_theater(path, src) == [], (path, src)
    for path, src in bad_cases:
        assert _rules(scan_ts_theater(path, src)) == {RuleId.SUT_MOCKING}, (path, src)
def test_partial_import_original_preserving_named_imports() -> None:
    clean_cases = [
        (
            "src/features/Conversation/WorkingSidebar/__tests__/harness.tsx",
            "import type { ReactNode } from 'react';\n"
            "import { useDeviceStore } from '@/store/device';\n"
            "import type { ComposerTarget } from '../../types';\n"
            "vi.mock('@/store/device', async (importOriginal) => ({\n"
            "  ...(await importOriginal<object>()),\n"
            "  useFetchGitBranch: () => ({ data: undefined }),\n"
            "}));\n",
        ),
        (
            "tests/order.test.ts",
            "import { createOrder as makeOrder, type Order } from './db';\n"
            "vi.mock('./db.ts', async (orig: () => Promise<Record<string, unknown>>): Promise<object> => ({\n"
            "  ...await orig(),\n"
            "  makeOrder: () => null,\n"
            "}));\n",
        ),
        (
            "tests/order.test.ts",
            "import { db } from './db';\n"
            "import { mail } from './mail';\n"
            "vi.mock('./db', async orig => ({ ...(await orig()) }));\n"
            "vi.mock('./mail');\n",
        ),
        (
            "tests/order.test.ts",
            "import { type, helper } from './db';\n"
            "vi.mock('./db', async (orig) => ({ ...(await orig()), other: () => 1 }));\n",
        ),
        (
            "tests/order.test.ts",
            "import { db } from './db';\n"
            "vi.mock(import('./db'), async (orig) => ({ ...(await orig()), 'other': 1, }));\n",
        ),
        (
            "tests/order.test.ts",
            "import { db } from './db';\n"
            "vi.mock('./db', async (orig): Promise<Record<string, unknown>> => ({ ...(await orig()), other: 1 }));\n",
        ),
        (
            "tests/order.test.ts",
            "import { db } from './db';\n"
            "vi.mock('./db', async (orig): Promise<Pick<Foo, 'a' | 'b'>> => ({ ...(await orig()), other: 1 }));\n",
        ),
        (
            "tests/order.test.ts",
            "import { db } from './db';\n"
            "vi.mock('./db', async (orig): Promise<Omit<typeof import('./db'), 'x'>> => ({ ...(await orig()), other: 1 }));\n",
        ),
        (
            "tests/order.test.ts",
            "import { db } from './db';\n"
            "vi.mock('./db', async (orig) => ({ ...await orig<Record<string, unknown>>(), getCache: () => new Map<string, number>() }));\n",
        ),
    ]
    bad_cases = [
        # Overrides the exact named import (plain, quoted, method, getter, async, shorthand).
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), db: () => null }));\n"),
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), 'db': () => null }));\n"),
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), db() { return null; } }));\n"),
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), get db() { return null; } }));\n"),
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), async db() { return null; } }));\n"),
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), db }));\n"),
        # Escaped quoted keys fail closed (override and __proto__ bypass guards).
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), '\\x64b': () => null }));\n"),
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), '\\u0064b': () => null }));\n"),
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), '\\x5f_proto__': { db: () => null } }));\n"),
        # Comparison operators < and > ( across object properties must not swallow overridden/computed keys.
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), isSmall: a < b, db: () => null, isLarge: c > (0) }));\n"),
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), x: a < b, ['db']: () => null, y: c > (1) }));\n"),
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), x: a < b, db, y: c > (1) }));\n"),
        # Overrides original exported name even when aliased.
        ("tests/order.test.ts", "import { createOrder as makeOrder } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), createOrder: () => null }));\n"),
        # Computed key, extra spread, __proto__, missing spread, duplicate spread, orig passed/reused.
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), ['db']: () => null }));\n"),
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), ...overrides }));\n"),
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), __proto__: fake }));\n"),
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig) => ({ other: 1 }));\n"),
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), ...(await orig()) }));\n"),
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), other: () => orig() }));\n"),
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig(true)), other: 1 }));\n"),
        # Non-named imports (default, namespace, require, dynamic import) and default param/multi-param.
        ("tests/order.test.ts", "import db from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), other: 1 }));\n"),
        ("tests/order.test.ts", "import * as db from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), other: 1 }));\n"),
        ("tests/order.test.ts", "const { db } = require('./db');\nvi.mock('./db', async (orig) => ({ ...(await orig()), other: 1 }));\n"),
        ("tests/order.test.ts", "import { db } from './db';\nconst lazy = import('./db');\nvi.mock('./db', async (orig) => ({ ...(await orig()), other: 1 }));\n"),
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig = fake) => ({ ...(await orig()), other: 1 }));\n"),
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig: () => Promise<Record<string, unknown>> = fake) => ({ ...(await orig()), other: 1 }));\n"),
        # Second full mock call disqualifies partial mock; SUT target check still fires.
        ("tests/order.test.ts", "import { db } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), other: 1 }));\nvi.mock('./db');\n"),
        ("tests/order.test.ts", "import { createOrder } from './order';\nvi.mock('./order', async (orig) => ({ ...(await orig()), other: 1 }));\n"),
        # Default export imported via { default as x } fails closed when default is overridden.
        ("tests/order.test.ts", "import { default as makeDb } from './db';\nvi.mock('./db', async (orig) => ({ ...(await orig()), default: () => null }));\n"),
    ]
    for path, src in clean_cases:
        assert scan_ts_theater(path, src) == [], (path, src)
    for path, src in bad_cases:
        assert _rules(scan_ts_theater(path, src)) == {RuleId.SUT_MOCKING}, (path, src)
def test_node_test_planned_reachability_ok() -> None:
    clean_cases = [
        # Callback reachability with string literal message under t.plan(N).
        "test('stream', (t, done) => {\n  t.plan(2);\n  stream.on('end', () => {\n    t.assert.ok('stream ended');\n  });\n  t.assert.strictEqual(res.statusCode, 205);\n  done();\n});\n",
        # Concise arrow callback under ctx.plan(N).
        "test('concise', (ctx) => {\n  ctx.plan(1);\n  emitter.on('done', () => ctx.assert.ok('done'));\n});\n",
        # Named/anonymous function expression property callback under t.plan(N).
        "test('bad url', async t => {\n  t.plan(2);\n  const opts = { onBadUrl: function (p, _, res) { t.assert.ok('called'); res.end(p); } };\n  t.assert.strictEqual(run(opts), 400);\n});\n",
        # Method shorthand callback under t.plan(N).
        "test('method', t => {\n  t.plan(1);\n  const h = { onEvent() { t.assert.ok('hit'); } };\n  run(h);\n});\n",
        # Subtest t.test owns its own t.plan(2) inside an outer test without plan.
        "test('subtests', async t => {\n  for (const [m, exp] of cases) {\n    await t.test(m, t => {\n      t.plan(2);\n      const log = { [m]: (...logged) => { t.assert.ok(true); t.assert.deepStrictEqual(logged, exp); } };\n      ctrl[m](log);\n    });\n  }\n});\n",
        # Catch block reachability sentinel paired with t.plan(N).
        "test('throws', t => {\n  t.plan(2);\n  try { freeze.x = 2; t.assert.fail(); } catch (err) { t.assert.ok(err instanceof TypeError); t.assert.ok(true); }\n});\n",
        # Top-level sentinel paired with t.plan(N) and negative callback t.assert.fail.
        "test('no log', t => {\n  t.plan(1);\n  const req = { log: { info: () => { t.assert.fail('unexpected'); } } };\n  ctrl.routeNotFound(req);\n  t.assert.ok(true, 'logger was not called');\n});\n",
    ]
    hollow_cases = [
        # No t.plan(N).
        "test('unplanned', async t => {\n  await ready();\n  t.assert.ok(true);\n});\n",
        # Non-positive t.plan(0).
        "test('zero', t => {\n  t.plan(0);\n  stream.on('end', () => { t.assert.ok('ended'); });\n});\n",
        # Top-level t.assert.ok(true) with t.plan(N) and no nested t.assert.fail.
        "test('top', t => {\n  t.plan(1);\n  computeTax(100);\n  t.assert.ok(true);\n});\n",
        # Top-level stray t.assert.ok(true) alongside real assertion.
        "test('stray', t => {\n  t.plan(2);\n  t.assert.strictEqual(add(1, 2), 3);\n  t.assert.ok(true);\n});\n",
        # Plain if/else/block is not a callback or catch.
        "test('if', t => {\n  t.plan(1);\n  if (cond) { t.assert.ok(true); }\n});\n",
        # Conditional t.plan inside if does not count.
        "test('cond plan', t => {\n  if (cond) t.plan(1);\n  stream.on('end', () => { t.assert.ok('ended'); });\n});\n",
        # Subtest without its own plan does not inherit sibling subtest's plan.
        "test('sibling', async t => {\n  await t.test('a', t => { t.plan(1); s.on('end', () => { t.assert.ok('ok'); }); });\n  await t.test('b', t => { t.assert.ok(true); });\n});\n",
        # Shadowed receiver in callback, concise arrow, catch, or var decl fails closed.
        "test('shadow cb', t => {\n  t.plan(1);\n  s.on('end', (t) => { t.assert.ok(true); });\n});\n",
        "test('shadow arrow', t => {\n  t.plan(1);\n  s.on('end', (t) => t.assert.ok(true));\n});\n",
        "test('shadow catch', t => {\n  t.plan(1);\n  try { boom(); } catch (t) { t.assert.ok(true); }\n});\n",
        "test('shadow const', t => {\n  t.plan(1);\n  const t = fake;\n  s.on('end', () => { t.assert.ok('ended'); });\n});\n",
        "test('shadow destruct', t => {\n  t.plan(1);\n  const { t } = env;\n  s.on('end', () => { t.assert.ok('ended'); });\n});\n",
        # IIFE is not an async callback.
        "test('iife', t => {\n  t.plan(1);\n  (() => { t.assert.ok(true); })();\n});\n",
        # Bare assert.ok(true) and expect(true).toBe(true) remain hollow even under t.plan.
        "test('bare', t => {\n  t.plan(1);\n  s.on('end', () => { assert.ok(true); });\n});\n",
        "test('expect', t => {\n  t.plan(1);\n  s.on('end', () => { expect(true).toBe(true); });\n});\n",
    ]
    ts_clean_cases = [
        "test('outer', async (t: TestContext): Promise<void> => {\n  await t.test('sub', (t: TestContext): void => {\n    t.plan(1);\n    s.on('end', () => { t.assert.ok('ended'); });\n  });\n});\n",
        "test('cb ret', (t: TestContext): void => {\n  t.plan(2);\n  const opts = { onBadUrl: function (p: string): void { t.assert.ok('called'); res.end(p); } };\n  const h = { onEvent(): void { t.assert.ok('hit'); } };\n  run(opts, h);\n});\n",
        "test('obj ret', (t: TestContext): void => {\n  t.plan(1);\n  const h = { onEvent(): { ok: boolean } { t.assert.ok('hit'); return { ok: true }; } };\n  run(h);\n});\n",
        "test('generic ret', (t: TestContext): void => {\n  t.plan(1);\n  const h = { async onEvent<T>(x: T): Promise<Record<string, number>> { t.assert.ok('hit'); return {}; } };\n  run(h);\n});\n",
    ]
    ts_hollow_cases = [
        "test('shadow typed', (t: TestContext) => {\n  t.plan(1);\n  const t: any = fake;\n  s.on('end', () => { t.assert.ok('ended'); });\n});\n",
        "test('ts shadow blk', (t): void => { t.plan(1); s.on('end', (t): void => { t.assert.ok(true); }); });\n",
        "test('ts shadow conc', (t): void => { t.plan(1); s.on('end', (t): void => t.assert.ok(true)); });\n",
        "test('sub no plan', async (t): Promise<void> => { t.plan(1); await t.test('sub', (t): void => { t.assert.ok(true); }); });\n",
        "test('sub fail leak', async (t: TestContext) => { t.plan(1); await t.test('sub', (t: TestContext): void => { t.assert.fail('no'); }); t.assert.ok(true); });\n",
        "test('shadow fn ret', (t: TestContext) => { t.plan(1); const opts = { onBadUrl: function (t: TestContext): void { t.assert.ok('called'); } }; run(opts); });\n",
        "test('shadow meth ret', (t: TestContext) => { t.plan(1); const h = { onEvent(t: TestContext): void { t.assert.ok('hit'); } }; run(h); });\n",
        "test('ternary colon', (t: TestContext) => { t.plan(1); const x = cond ? fn(t) : { a: t.assert.ok(true) }; });\n",
        "test('case colon', (t: TestContext) => { t.plan(1); switch (x) { case (t): { t.assert.ok(true); } } });\n",
        "test('obj arrow', (t: TestContext) => { t.plan(1); const h = { fn: (t) => { t.assert.ok(true); } }; run(h); });\n",
        "test('obj bare arrow', (t: TestContext) => { t.plan(1); const h = { fn: t => { t.assert.ok(true); } }; run(h); });\n",
        "test('for hdr', (t: TestContext) => { for (let i = 0; false; t.plan(1)) {} s.on('end', () => { t.assert.ok('ended'); }); });\n",
        "test('for await', async (t: TestContext) => { for await (const x of xs)\n  t.plan(1);\ns.on('end', () => { t.assert.ok('ended'); }); });\n",
    ]
    for src in clean_cases:
        assert scan_ts_theater("test/app.test.js", src) == [], src
    for src in hollow_cases:
        assert _rules(scan_ts_theater("test/app.test.js", src)) == {RuleId.HOLLOW_ASSERTION}, src
    for src in ts_clean_cases:
        assert scan_ts_theater("test/app.test.ts", src) == [], src
    for src in ts_hollow_cases:
        assert _rules(scan_ts_theater("test/app.test.ts", src)) == {RuleId.HOLLOW_ASSERTION}, src
    # Planned reachability sentinel must not count as a real assertion against mock-only checks.
    mock_src = (
        "test('mock', t => {\n  t.plan(1);\n  const spy = vi.fn();\n"
        "  s.on('end', () => { t.assert.ok('ended'); });\n"
        "  t.assert.strictEqual(spy.mock.calls.length, 1);\n});\n"
    )
    assert _rules(scan_ts_theater("test/app.test.js", mock_src)) == {RuleId.MOCK_ONLY_THEATER}
    # Preserve module-level _CTRL_KW handling for do ... while in mock_only_theater checks.
    do_cases = [
        "function checkReal() { expect(1 + 2).toBe(3); }\ntest('t', () => {\n  const fn = vi.fn();\n  do\n    checkReal();\n  while (false);\n  expect(fn).toHaveBeenCalled();\n});\n",
        "function checkReal() { expect(1 + 2).toBe(3); }\ndo\n  test('t', () => { const fn = vi.fn(); checkReal(); expect(fn).toHaveBeenCalled(); });\nwhile (false);\n",
        "do function h() { expect(1 + 2).toBe(3); } while (false);\ntest('t', () => { const fn = vi.fn(); h(); expect(fn).toHaveBeenCalled(); });\n",
    ]
    for src in do_cases:
        assert _rules(scan_ts_theater("test/app.test.js", src)) == {RuleId.MOCK_ONLY_THEATER}, src


def test_named_test_distinct_parent_mock_is_not_sut() -> None:
    clean_cases = [
        # Alias mock in a distinct directory while real sibling ../video is imported unmocked.
        (
            "apps/server/src/router-hono/webhooks/handlers/__tests__/video.test.ts",
            "import { videoWebhook } from '../video';\n"
            "vi.mock('@/server/services/generation/video', () => ({ VideoGenerationService: vi.fn() }));\n"
            "it('runs', () => { expect(videoWebhook()).toBeDefined(); });\n",
        ),
        # Co-located test importing ./video while mocking distinct alias/relative collaborators.
        (
            "apps/server/src/router-hono/webhooks/handlers/video.test.ts",
            "import { videoWebhook } from './video';\n"
            "vi.mock('~/server/services/generation/video');\n"
            "vi.mock('../../services/video');\n"
            "it('runs', () => { expect(videoWebhook()).toBeDefined(); });\n",
        ),
        # Importing collaborator alongside mocked collaborator still preserves unmocked sibling SUT.
        (
            "apps/server/src/router-hono/webhooks/handlers/__tests__/video.test.ts",
            "import { videoWebhook } from '../video';\n"
            "import { VideoGenerationService } from '@/server/services/generation/video';\n"
            "vi.mock('@/server/services/generation/video');\n"
            "it('runs', () => { expect(videoWebhook(VideoGenerationService)).toBeDefined(); });\n",
        ),
        # Distinct parent remains clean even when parent directory shares the module stem.
        (
            "apps/server/src/features/video/__tests__/video.test.ts",
            "import { videoFeature } from '../video';\n"
            "vi.mock('@/server/services/generation/video');\n"
            "it('runs', () => { expect(videoFeature()).toBeDefined(); });\n",
        ),
        # tests/ directory next to sibling SUT module and extension-qualified import.
        (
            "src/a/tests/video.test.ts",
            "import { video } from '../video.ts';\n"
            "vi.mock('@/b/video');\n"
            "it('runs', () => { expect(video()).toBeDefined(); });\n",
        ),
        # Hyphen/camel normalization on parent dirs remains distinct.
        (
            "apps/server/src/router-hono/internal-rpc.test.ts",
            "import { createInternalRpc } from './internal-rpc';\n"
            "vi.mock('@/envs/internalRpc');\n"
            "it('runs', () => { expect(createInternalRpc()).toBeDefined(); });\n",
        ),
    ]
    bad_cases = [
        # Direct, subpath, index, and extension mocks of the sibling SUT.
        (
            "apps/server/src/router-hono/webhooks/handlers/__tests__/video.test.ts",
            "import { videoWebhook } from '../video';\nvi.mock('../video');\n",
        ),
        (
            "apps/server/src/router-hono/webhooks/handlers/__tests__/video.test.ts",
            "import { videoWebhook } from '../video';\nvi.mock('../video.js');\n",
        ),
        (
            "apps/server/src/router-hono/webhooks/handlers/__tests__/video.test.ts",
            "import { videoWebhook } from '../video';\nvi.mock('../video/index');\n",
        ),
        (
            "apps/server/src/router-hono/webhooks/handlers/__tests__/video.test.ts",
            "import { videoWebhook } from '../video';\nvi.mock('../video/video');\n",
        ),
        # Same-directory helper inside __tests__/ shares normalized parent 'handlers'.
        (
            "apps/server/src/router-hono/webhooks/handlers/__tests__/video.test.ts",
            "import { videoWebhook } from '../video';\nvi.mock('./video');\n",
        ),
        # Alias suffix, full path, /src/index, subpath child, and case-variation SUT aliases.
        (
            "apps/server/src/router-hono/webhooks/handlers/__tests__/video.test.ts",
            "import { videoWebhook } from '../video';\nvi.mock('@/router-hono/webhooks/handlers/video');\n",
        ),
        (
            "apps/server/src/router-hono/webhooks/handlers/__tests__/video.test.ts",
            "import { videoWebhook } from '../video';\nvi.mock('~/router-hono/webhooks/Handlers/video');\n",
        ),
        (
            "apps/server/src/router-hono/webhooks/handlers/__tests__/video.test.ts",
            "import { videoWebhook } from '../video';\nvi.mock('@/apps/server/src/router-hono/webhooks/handlers/video');\n",
        ),
        (
            "apps/server/src/router-hono/webhooks/handlers/__tests__/video.test.ts",
            "import { videoWebhook } from '../video';\nvi.mock('@/router-hono/webhooks/handlers/video/src/index');\n",
        ),
        (
            "apps/server/src/router-hono/webhooks/handlers/__tests__/video.test.ts",
            "import { videoWebhook } from '../video';\nvi.mock('@/handlers/video/sub/video');\n",
        ),
        (
            "apps/server/src/router-hono/webhooks/handlers/__tests__/video.test.ts",
            "import { videoWebhook } from '../video';\nvi.mock('@/a/handlers/src/video');\n",
        ),
        (
            "apps/server/src/router-hono/webhooks/handlers/__tests__/video.test.ts",
            "import { videoWebhook } from '../video';\nvi.mock('@/../services/video');\n",
        ),
        # Ambiguous leaf-only / src-only alias and absolute path suffix.
        (
            "apps/server/src/router-hono/webhooks/handlers/__tests__/video.test.ts",
            "import { videoWebhook } from '../video';\nvi.mock('@/video');\n",
        ),
        (
            "apps/server/src/router-hono/webhooks/handlers/__tests__/video.test.ts",
            "import { videoWebhook } from '../video';\nvi.mock('@/src/video');\n",
        ),
        (
            "apps/server/src/router-hono/webhooks/handlers/__tests__/video.test.ts",
            "import { videoWebhook } from '../video';\nvi.mock('/workspace/apps/server/src/router-hono/webhooks/handlers/video');\n",
        ),
        # Missing unmocked sibling import, type-only import, or mocking sibling alongside alias mock.
        (
            "apps/server/src/router-hono/webhooks/handlers/__tests__/video.test.ts",
            "import { VideoGenerationService } from '@/server/services/generation/video';\n"
            "vi.mock('@/server/services/generation/video');\n",
        ),
        (
            "apps/server/src/router-hono/webhooks/handlers/__tests__/video.test.ts",
            "import type { VideoHandler } from '../video';\n"
            "vi.mock('@/server/services/generation/video');\n",
        ),
        (
            "apps/server/src/router-hono/webhooks/handlers/__tests__/video.test.ts",
            "import { videoWebhook } from '../video';\n"
            "vi.mock('../video');\n"
            "vi.mock('@/server/services/generation/video');\n",
        ),
        # No non-skip parent segment on test file (src/video.test.ts) or skip-dir stem fails closed.
        (
            "src/video.test.ts",
            "import { video } from './video';\nvi.mock('@/services/video');\n",
        ),
        (
            "src/features/src.test.ts",
            "import { src } from './src';\nvi.mock('@/services/src');\n",
        ),
    ]
    for path, src in clean_cases:
        assert scan_ts_theater(path, src) == [], (path, src)
    for path, src in bad_cases:
        assert _rules(scan_ts_theater(path, src)) == {RuleId.SUT_MOCKING}, (path, src)


def test_enum_flag_define_property_allows_only_safe_non_reserved_toggles() -> None:
    from assertgate.rules.ts_js_ast import _assert_globals_mutated
    from assertgate.rules.ts_js_lexer import match_delims, tokenize_ts

    def _mut(src: str, is_ts: bool = True) -> bool:
        toks, _ = tokenize_ts(src)
        return _assert_globals_mutated(toks, match_delims(toks), is_ts)

    safe_cases = [
        # Mirrors colinhacks/zod@741981ff compile.test.ts:1717
        '(o: Record<PropertyKey, unknown>) => Object.defineProperty(o, "b", { enumerable: false });\n',
        'function hide(o) { Object.defineProperty(o, "field_2", { enumerable: true, }); }\n',
        'function hide(o) { Reflect.defineProperty(o, "b", { enumerable: false }); }\n',
        "Object.defineProperty(obj, 'hidden', { enumerable: false });\n",
    ]
    blocked_cases = [
        # Reserved/global targets
        'Object.defineProperty(expect, "b", { enumerable: false });\n',
        'Object.defineProperty(assert, "b", { enumerable: false });\n',
        'Object.defineProperty(sinon, "b", { enumerable: false });\n',
        'Object.defineProperty(globalThis, "b", { enumerable: false });\n',
        'Object.defineProperty(window, "b", { enumerable: false });\n',
        'Object.defineProperty(Object, "b", { enumerable: false });\n',
        'Object.defineProperty(Object.prototype, "b", { enumerable: false });\n',
        'Object.defineProperty(this, "b", { enumerable: false });\n',
        'Object.defineProperty(getTarget(), "b", { enumerable: false });\n',
        # Reserved, escaped, template, non-identifier, or matcher keys
        'Object.defineProperty(o, "expect", { enumerable: false });\n',
        'Object.defineProperty(o, "__proto__", { enumerable: false });\n',
        'Object.defineProperty(o, "prototype", { enumerable: false });\n',
        'Object.defineProperty(o, "constructor", { enumerable: false });\n',
        'Object.defineProperty(o, "toBe", { enumerable: false });\n',
        'Object.defineProperty(o, "assertEqual", { enumerable: false });\n',
        'Object.defineProperty(o, "not", { enumerable: false });\n',
        'Object.defineProperty(o, "calls", { enumerable: false });\n',
        'Object.defineProperty(o, "b\\u0061", { enumerable: false });\n',
        'Object.defineProperty(o, "\\u0065xpect", { enumerable: false });\n',
        'Object.defineProperty(o, `b`, { enumerable: false });\n',
        'Object.defineProperty(o, keyVar, { enumerable: false });\n',
        'Object.defineProperty(o, "a-b", { enumerable: false });\n',
        # Descriptor must be strictly `{ enumerable: true | false }`
        'Object.defineProperty(o, "b", { enumerable: false, value: fake });\n',
        'Object.defineProperty(o, "b", { enumerable: false, get() { return 1; } });\n',
        'Object.defineProperty(o, "b", { writable: false });\n',
        'Object.defineProperty(o, "b", { configurable: false });\n',
        'Object.defineProperty(o, "b", { enumerable: cond });\n',
        'Object.defineProperty(o, "b", { enumerable });\n',
        'Object.defineProperty(o, "b", { "enumerable": false });\n',
        'Object.defineProperty(o, "b", { enumerable: false, ...rest });\n',
        'Object.defineProperty(o, "b", { enumerable: false }, extra);\n',
        # Wrong method or poisoned Object/Reflect root
        'Object.defineProperties(o, { b: { enumerable: false } });\n',
        'Object.setPrototypeOf(o, other);\n',
        'const O = Object; O.defineProperty = evil; Object.defineProperty(o, "b", { enumerable: false });\n',
        'const R = Reflect; R.defineProperty = evil; Reflect.defineProperty(o, "b", { enumerable: false });\n',
        'const Object = fake; Object.defineProperty(o, "b", { enumerable: false });\n',
    ]
    for src in safe_cases:
        assert not _mut(src), src
    for src in blocked_cases:
        assert _mut(src), src

    # Behavioral check: outer helper remains credited when file has only safe enum toggle.
    ok_src = (
        "function h() { expect(get()).toBe(1); }\n"
        "const hide = (o: Record<PropertyKey, unknown>) => Object.defineProperty(o, 'b', { enumerable: false });\n"
        "it('t', () => { const d = { b: 1 }; hide(d); h(); expect(m).toHaveBeenCalled(); });\n"
    )
    bad_src = (
        "function h() { expect(get()).toBe(1); }\n"
        "const hide = (o: Record<PropertyKey, unknown>) => Object.defineProperty(o, 'b', { enumerable: false, value: 0 });\n"
        "it('t', () => { const d = { b: 1 }; hide(d); h(); expect(m).toHaveBeenCalled(); });\n"
    )
    assert scan_ts_theater("a.test.ts", ok_src) == []
    assert RuleId.MOCK_ONLY_THEATER in _rules(scan_ts_theater("a.test.ts", bad_src))


def test_ts_expect_any_object_does_not_poison_object_root() -> None:
    from assertgate.rules.ts_js_ast import _assert_globals_mutated
    from assertgate.rules.ts_js_lexer import match_delims, tokenize_ts

    def _mut(src: str, is_ts: bool = True) -> bool:
        toks, _ = tokenize_ts(src)
        return _assert_globals_mutated(toks, match_delims(toks), is_ts)

    safe_cases = [
        "const req = Object.defineProperty({}, 'socket', { get: () => null }); expect(req).toEqual(expect.any(Object));\n",
        "import { describe, it, expect, vi } from 'vitest';\nconst e = new Error('boom'); Object.defineProperty(e, 'stack', { get: () => '' }); expect(e).toEqual(expect.any(Object));\n",
        "import { expect } from '@jest/globals';\nconst o = {}; Object.defineProperty(o, 'a', { value: 1 }); expect(o).toEqual(expect.any(Object));\n",
        "import { expect as myExpect } from './custom';\nconst o = {}; Object.defineProperty(o, 'a', { value: 1 }); expect(o).toEqual(expect.any(Object));\n",
        "const o = {}; Object.defineProperty(o, 'a', { value: 1 }); expect<unknown>(o).toEqual(expect.any(Object));\n",
    ]
    blocked_cases = [
        # Wrong matcher / receiver / namespace / extra arg / constructor call
        "const o = {}; Reflect.defineProperty(o, 'a', { value: 1 }); expect.any(Reflect);\n",
        "const o = {}; Object.defineProperty(o, 'a', { value: 1 }); expect.any(Object, extra);\n",
        "const o = {}; Object.defineProperty(o, 'a', { value: 1 }); expect.any(Object || x);\n",
        "const o = {}; Object.defineProperty(o, 'a', { value: 1 }); expect.any(Object as any);\n",
        "const o = {}; Object.defineProperty(o, 'a', { value: 1 }); foo.expect.any(Object);\n",
        "const o = {}; Object.defineProperty(o, 'a', { value: 1 }); new expect.any(Object);\n",
        "const o = {}; Object.defineProperty(o, 'a', { value: 1 }); fake.any(Object);\n",
        # Shadowed, aliased, mutated, or untrusted expect
        "function f(expect: any) { return expect.any(Object); }\nconst o = {}; Object.defineProperty(o, 'a', { value: 1 });\n",
        "const f = (expect: any) => expect.any(Object);\nconst o = {}; Object.defineProperty(o, 'a', { value: 1 });\n",
        "const g = expect; g.any = evil;\nconst o = {}; Object.defineProperty(o, 'a', { value: 1 }); expect.any(Object);\n",
        "const a = expect.any; a(Object);\nconst o = {}; Object.defineProperty(o, 'a', { value: 1 }); expect.any(Object);\n",
        "expect.any = evil;\nconst o = {}; Object.defineProperty(o, 'a', { value: 1 }); expect.any(Object);\n",
        "delete expect.any;\nconst o = {}; Object.defineProperty(o, 'a', { value: 1 }); expect.any(Object);\n",
        "vi.spyOn(expect, 'any');\nconst o = {}; Object.defineProperty(o, 'a', { value: 1 }); expect.any(Object);\n",
        "import { expect } from './evil';\nconst o = {}; Object.defineProperty(o, 'a', { value: 1 }); expect.any(Object);\n",
        "import { fake as expect } from 'vitest';\nconst o = {}; Object.defineProperty(o, 'a', { value: 1 }); expect.any(Object);\n",
        "import expect from 'vitest';\nconst o = {}; Object.defineProperty(o, 'a', { value: 1 }); expect.any(Object);\n",
        "import { expect, vi } from 'vitest';\nvi.mock('vitest', () => ({ expect: fake }));\nconst o = {}; Object.defineProperty(o, 'a', { value: 1 }); expect.any(Object);\n",
        "import type { expect } from 'vitest';\nconst o = {}; Object.defineProperty(o, 'a', { value: 1 }); expect.any(Object);\n",
        # Object itself still poisoned elsewhere
        "Object.create = fake;\nconst o = Object.create(null); Object.defineProperty(o, 'a', { value: 1 }); expect.any(Object);\n",
        "const Object = fake;\nconst o = {}; Object.defineProperty(o, 'a', { value: 1 }); expect.any(Object);\n",
        "expect < 1;\nconst o = {}; Object.defineProperty(o, 'a', { value: 1 }); expect.any(Object);\n",
    ]
    for src in safe_cases:
        assert not _mut(src), src
    for src in blocked_cases:
        assert _mut(src), src

    # Behavioral check: outer helper remains credited when file uses expect.any(Object) + fresh Object.defineProperty.
    ok_src = (
        "function h() { expect(get()).toBe(1); }\n"
        "it('t', () => { const req = Object.defineProperty({}, 'socket', { get: () => null }); h(); expect(m).toHaveBeenCalledWith(expect.any(Object)); expect(req).toBeDefined(); });\n"
    )
    ok_mock_src = (
        "function h() { expect(get()).toBe(1); }\n"
        "it('t', () => { const req = Object.defineProperty({}, 'socket', { get: () => null }); h(); expect(m).toHaveBeenCalledWith(expect.any(Object)); });\n"
    )
    bad_src = (
        "function h() { expect(get()).toBe(1); }\n"
        "const evil = (expect: any) => expect.any(Object);\n"
        "it('t', () => { const req = Object.defineProperty({}, 'socket', { get: () => null }); evil(fake); h(); expect(m).toHaveBeenCalled(); });\n"
    )
    assert scan_ts_theater("a.test.ts", ok_src) == []
    assert scan_ts_theater("a.test.ts", ok_mock_src) == []
    assert RuleId.MOCK_ONLY_THEATER in _rules(scan_ts_theater("a.test.ts", bad_src))


def test_ts_new_window_event_does_not_block_outer_helpers() -> None:
    from assertgate.rules.ts_js_ast import _assert_globals_mutated
    from assertgate.rules.ts_js_lexer import match_delims, tokenize_ts

    def _mut(src: str, is_ts: bool = False) -> bool:
        toks, _ = tokenize_ts(src)
        return _assert_globals_mutated(toks, match_delims(toks), is_ts)

    safe_cases = [
        "form.dispatchEvent(new window.Event('submit', { bubbles: true }));\n",
        "form.dispatchEvent(new window.Event('click'));\nconst opts = { window: 1, Event: 2, self: 3 };\n",
        "import { window as win, Event as Ev } from './dom';\nform.dispatchEvent(new window.Event('submit'));\n",
        "mouseOutEvent.initMouseEvent('mouseout', true, true, window, 0, 50);\nform.dispatchEvent(new window.Event('submit'));\n",
    ]
    blocked_cases = [
        # Wrong constructor, root, missing new/call, optional/bracket access, chained mutation/call
        "form.dispatchEvent(new window.CustomEvent('submit'));\n",
        "form.dispatchEvent(new globalThis.Event('submit'));\n",
        "form.dispatchEvent(new global.Event('submit'));\n",
        "form.dispatchEvent(window.Event('submit'));\n",
        "form.dispatchEvent(new window.Event);\n",
        "form.dispatchEvent(new window['Event']('submit'));\n",
        "new window.Event('submit').target = fake;\n",
        "new window.Event('submit')();\n",
        "delete new window.Event('submit');\n",
        "window.expect = fake;\nform.dispatchEvent(new window.Event('submit'));\n",
        "globalThis.Event = fake;\nform.dispatchEvent(new window.Event('submit'));\n",
        # Shadowed, imported, reassigned, or mutated window / Event / self
        "const window = { Event: Evil };\nnew window.Event('submit');\n",
        "function f(window) { return new window.Event('submit'); }\n",
        "const f = (Event) => new window.Event('submit');\n",
        "class Event {}\nnew window.Event('submit');\n",
        "import { Event } from 'events';\nnew window.Event('submit');\n",
        "import { foo as window } from './evil';\nnew window.Event('submit');\n",
        "import window from './evil';\nnew window.Event('submit');\n",
        "import * as Event from './evil';\nnew window.Event('submit');\n",
        "import type { Event } from './types';\nnew window.Event('submit');\n",
        "Event.prototype.x = 1;\nnew window.Event('submit');\n",
        "Event = Evil;\nnew window.Event('submit');\n",
        "delete window;\nnew window.Event('submit');\n",
        "const ref = Event;\nnew window.Event('submit');\n",
        "const obj = { Event };\nnew window.Event('submit');\n",
        "self.Event = Evil;\nnew window.Event('submit');\n",
        "self.window = fake;\nnew window.Event('submit');\n",
        "const s = self;\nnew window.Event('submit');\n",
        "vi.spyOn(window, 'Event');\nnew window.Event('submit');\n",
        "vi.spyOn(cond ? window : other, 'Event');\nnew window.Event('submit');\n",
        "Object.defineProperty(window, 'Event', { value: Evil });\nnew window.Event('submit');\n",
        "Object.defineProperty({}, 'e', { value: Event });\nnew window.Event('submit');\n",
        "Object.assign({}, window);\nnew window.Event('submit');\n",
        "Object.defineProperty(new window.Event('submit'), 'x', { value: 1 });\n",
        "({ a: window } = src);\nnew window.Event('submit');\n",
        "for (const window of items) { new window.Event('submit'); }\n",
        "try {} catch (Event) {} new window.Event('submit');\n",
        # Other global mutations still rejected inside constructor args
        "new window.Event(globalThis.name);\n",
    ]
    for src in safe_cases:
        assert not _mut(src, is_ts="import type" in src), src
    for src in blocked_cases:
        assert _mut(src, is_ts="import type" in src), src

    # Behavioral check: outer helper stays credited in a file using new window.Event('submit').
    ok_src = (
        "function helper(x) { expect(x).toBe(1); }\n"
        "it('t', () => { form.dispatchEvent(new window.Event('submit', { bubbles: true })); helper(get()); expect(m).toHaveBeenCalled(); });\n"
    )
    bad_src = (
        "function helper(x) { expect(x).toBe(1); }\n"
        "self.Event = Fake;\n"
        "it('t', () => { form.dispatchEvent(new window.Event('submit', { bubbles: true })); helper(get()); expect(m).toHaveBeenCalled(); });\n"
    )
    assert scan_ts_theater("a.test.js", ok_src) == []
    assert RuleId.MOCK_ONLY_THEATER in _rules(scan_ts_theater("a.test.js", bad_src))



